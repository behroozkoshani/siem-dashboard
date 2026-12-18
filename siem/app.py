import csv
import io
import json
import os
import secrets
from collections import Counter
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, Depends, HTTPException, Request, Query
from fastapi.responses import FileResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field
from .parsers import parse, timestamp, FIELDS
from .store import Store, ROOT
from .demo import demo_lines

MAX_BODY = 2_000_000
class ImportBody(BaseModel):
    text: str = Field(max_length=MAX_BODY)
class TriageBody(BaseModel):
    status: Literal['open','investigating','closed']
    note: str = Field(default='',max_length=2000)

def credentials():
    path = ROOT / '.local' / 'credentials.json'
    path.parent.mkdir(exist_ok=True)
    if not path.exists():
        with path.open('x') as f:
            json.dump({r:secrets.token_urlsafe(32) for r in ('admin','analyst','collector')},f,indent=2)
        os.chmod(path,0o600)
    return json.loads(path.read_text())

def create_app(db_path=None, tokens=None):
    keys = credentials() if tokens is None else tokens
    store = Store(db_path or ROOT / '.local' / 'siem.db')
    app = FastAPI(title='SIEM Dashboard',docs_url=None,redoc_url=None,openapi_url=None)
    app.state.store = store
    app.add_middleware(TrustedHostMiddleware,allowed_hosts=['127.0.0.1','localhost','testserver'])
    bearer = HTTPBearer(auto_error=False)
    def require(*roles):
        def check(auth: HTTPAuthorizationCredentials | None = Depends(bearer)):
            if auth:
                for role,key in keys.items():
                    if secrets.compare_digest(auth.credentials,key):
                        if role in roles: return role
                        raise HTTPException(403,'This key cannot perform that action')
            raise HTTPException(401,'Enter a valid access key')
        return check
    read = require('admin','analyst')
    write = require('admin','collector')

    @app.middleware('http')
    async def limits(request, call_next):
        if request.method in ('POST','PATCH','PUT'):
            # Bound actual streamed bytes, not just a client-supplied Content-Length.
            body=bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body)>MAX_BODY: return Response('Import exceeds 2 MB',status_code=413)
            request._body=bytes(body)
        response = await call_next(request)
        response.headers['X-Content-Type-Options']='nosniff'
        response.headers['Cache-Control']='no-store'
        response.headers['Content-Security-Policy']="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
        response.headers['Referrer-Policy']='no-referrer'
        return response

    def filters(request):
        f=dict(request.query_params)
        for key in ('start','end'):
            if f.get(key):
                try: f[key]=timestamp(f[key])
                except ValueError as exc: raise HTTPException(422,str(exc))
        if f.get('start') and f.get('end') and f['start']>f['end']: raise HTTPException(422,'Start must be before end')
        return f

    def ingest_text(text):
        parsed,errors=[],[]
        lines=text.splitlines()
        if len(lines)>5000: raise HTTPException(422,'Limit: 5,000 lines per import')
        for i,line in enumerate(lines,1):
            if not line.strip(): continue
            try: parsed.append(parse(line))
            except (ValueError,TypeError,KeyError) as exc: errors.append({'line':i,'error':str(exc)[:200]})
        count=store.ingest(parsed)
        return {'inserted':count,'duplicates':len(parsed)-count,'rejected':len(errors),'errors':errors[:100]}

    @app.get('/api/me')
    def me(role=Depends(read)): return {'role':role}
    @app.get('/api/events')
    def events(request:Request,limit:int=Query(100,ge=1,le=500),offset:int=Query(0,ge=0),role=Depends(read)):
        return store.query(filters(request),limit,offset)
    @app.get('/api/events/{event_id}')
    def event(event_id:int,role=Depends(read)):
        with store.db() as db: row=db.execute('SELECT * FROM events WHERE id=?',(event_id,)).fetchone()
        if not row: raise HTTPException(404,'Event not found')
        return dict(row)
    @app.post('/api/ingest')
    def ingest(body:ImportBody,role=Depends(write)): return ingest_text(body.text)
    @app.post('/api/demo')
    def demo(role=Depends(require('admin'))): return ingest_text(demo_lines())
    @app.get('/api/rules')
    def rules(role=Depends(read)): return store.rules
    @app.get('/api/alerts')
    def alerts(role=Depends(read)):
        with store.db() as db:
            rows=db.execute('SELECT * FROM alerts ORDER BY timestamp DESC,id DESC LIMIT 500').fetchall()
        return [dict(r,event_ids=json.loads(r['event_ids'])) for r in rows]
    @app.patch('/api/alerts/{alert_id}')
    def triage(alert_id:int,body:TriageBody,role=Depends(read)):
        with store.db() as db:
            cur=db.execute('UPDATE alerts SET status=?,note=? WHERE id=?',(body.status,body.note,alert_id))
            if not cur.rowcount: raise HTTPException(404,'Alert not found')
        return {'ok':True}
    @app.get('/api/alerts/{alert_id}/events')
    def evidence(alert_id:int,role=Depends(read)):
        with store.db() as db:
            a=db.execute('SELECT event_ids FROM alerts WHERE id=?',(alert_id,)).fetchone()
            if not a: raise HTTPException(404,'Alert not found')
            ids=json.loads(a['event_ids'])
            return [dict(r) for r in db.execute('SELECT * FROM events WHERE id IN ('+','.join('?' for _ in ids)+') ORDER BY timestamp',ids)]
    @app.get('/api/summary')
    def summary(request:Request,role=Depends(read)):
        f=filters(request)
        result=store.query(f,50000)
        rows=result['events']
        counts=Counter(r['severity'] for r in rows)
        # Complete hourly buckets, including zero-volume hours. Range defaults to last 24 hours.
        end=datetime.fromisoformat(f['end']) if f.get('end') else datetime.now(timezone.utc)
        start=datetime.fromisoformat(f['start']) if f.get('start') else end-timedelta(hours=24)
        width=max(60,int((end-start).total_seconds()/48)+1)
        bins=[0]*48
        for r in rows:
            index=int((datetime.fromisoformat(r['timestamp'])-start).total_seconds()//width)
            if 0<=index<len(bins): bins[index]+=1
        timeline=[{'time':(start+timedelta(seconds=i*width)).isoformat(),'count':v} for i,v in enumerate(bins)]
        baseline=sum(bins[:-2])/max(1,len(bins)-2)
        heat=Counter((r['source_ip'],r['destination_ip']) for r in rows if r['source_ip'])
        locations=[]
        for row in rows:
            geo=json.loads(row['metadata']).get('geo')
            if not isinstance(geo,dict): continue
            lat,lon=geo.get('latitude'),geo.get('longitude')
            if isinstance(lat,(int,float)) and isinstance(lon,(int,float)) and -90<=lat<=90 and -180<=lon<=180:
                locations.append({'source_ip':row['source_ip'],'latitude':lat,'longitude':lon})
        return {'locations':locations[:1000],'total':result['total'],'sampled':len(rows),'truncated':result['total']>len(rows),
                'severity':counts,'types':Counter(r['event_type'] for r in rows),
                'sources':Counter(r['source'] for r in rows),'unique_ips':len({r['source_ip'] for r in rows if r['source_ip']}),
                'timeline':timeline,'baseline':round(baseline,2),
                'anomaly':bins[-2]>=max(10,baseline*3),
                'heatmap':[{'source':s,'destination':d,'count':c} for (s,d),c in heat.most_common(24)]}
    @app.get('/api/export')
    def export(request:Request,format:Literal['json','csv']='json',role=Depends(read)):
        result=store.query(filters(request),50000)
        if result['total']>50000: raise HTTPException(422,'Narrow filters to 50,000 events or fewer')
        if format=='json':
            return Response(json.dumps(result['events'],indent=2),media_type='application/json',headers={'Content-Disposition':'attachment; filename=events.json'})
        buffer=io.StringIO(newline=''); writer=csv.writer(buffer)
        writer.writerow(['id',*FIELDS])
        for e in result['events']:
            cells=[]
            for k in ('id',*FIELDS):
                v=str(e[k])
                if v.lstrip().startswith(('=','+','-','@')) or v.startswith(('\t','\r','\n')): v="'"+v
                cells.append(v)
            writer.writerow(cells)
        return Response(buffer.getvalue(),media_type='text/csv',headers={'Content-Disposition':'attachment; filename=events.csv'})
    app.mount('/static',StaticFiles(directory=ROOT/'static'),name='static')
    @app.get('/')
    def index(): return FileResponse(ROOT/'static'/'index.html')
    return app
