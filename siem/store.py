import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from .parsers import FIELDS, SEVERITIES

ROOT = Path(__file__).resolve().parent.parent

def load_rules(path=None):
    rules = json.loads(Path(path or ROOT / 'rules.json').read_text())
    ids = set()
    for r in rules:
        if r['id'] in ids or not r['group_by'] or any(k not in FIELDS for k in r['group_by']):
            raise ValueError('Invalid rule id or grouping fields')
        if r.get('distinct') and r['distinct'] not in FIELDS: raise ValueError('Invalid distinct field')
        if r['severity'] not in SEVERITIES or not 1 <= r['threshold'] <= 10000 or not 1 <= r['window_seconds'] <= 86400:
            raise ValueError('Invalid rule threshold, severity or window')
        if not 0 <= r['risk'] <= 100: raise ValueError('Invalid risk score')
        ids.add(r['id'])
    return rules

class Store:
    def __init__(self, path, rules=None):
        self.path = str(path)
        self.rules = load_rules() if rules is None else rules
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.db() as db:
            db.executescript('''
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL,
                timestamp TEXT NOT NULL, source TEXT, host TEXT, source_ip TEXT,
                destination_ip TEXT, destination_port TEXT, username TEXT,
                event_type TEXT, severity TEXT, message TEXT, raw TEXT, metadata TEXT);
            CREATE INDEX IF NOT EXISTS event_time ON events(timestamp);
            CREATE INDEX IF NOT EXISTS event_group ON events(event_type,source_ip,username,host,timestamp);
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY, rule_id TEXT, name TEXT, group_key TEXT,
                timestamp TEXT, last_seen TEXT, severity TEXT, risk INTEGER,
                event_ids TEXT, status TEXT DEFAULT 'open', note TEXT DEFAULT '');
            CREATE INDEX IF NOT EXISTS alert_group ON alerts(rule_id,group_key,timestamp);
            CREATE TABLE IF NOT EXISTS outbox (
                id INTEGER PRIMARY KEY, alert_id INTEGER UNIQUE, payload TEXT,
                status TEXT DEFAULT 'pending', attempts INTEGER DEFAULT 0, error TEXT DEFAULT '');
            ''')

    @contextmanager
    def db(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def ingest(self, events):
        inserted = 0
        with self.db() as db:
            for e in sorted(events, key=lambda x:x['timestamp']):
                columns = list(e)
                cur = db.execute(f"INSERT OR IGNORE INTO events ({','.join(columns)}) VALUES ({','.join('?' for _ in columns)})", list(e.values()))
                if not cur.rowcount: continue
                inserted += 1
                e = dict(e, id=cur.lastrowid)
                self.correlate(db,e)
        return inserted

    def correlate(self, db, event):
        for rule in self.rules:
            if event['event_type'] not in (rule['event_type'],rule.get('then')): continue
            groups = rule['group_by']
            if any(not event[k] for k in groups): continue
            group_key = json.dumps([event[k] for k in groups])
            clause = ' AND '.join(f'{k}=?' for k in groups)
            group_values = [event[k] for k in groups]
            ts = datetime.fromisoformat(event['timestamp'])
            end = (ts + timedelta(seconds=rule['window_seconds'])).isoformat(timespec='milliseconds')
            anchor_type = rule.get('then',rule['event_type'])
            # Revisit later anchors so late-arriving failures can complete a sequence.
            anchors = db.execute(f'SELECT * FROM events WHERE {clause} AND event_type=? AND timestamp>=? AND timestamp<=? ORDER BY timestamp,id', group_values+[anchor_type,event['timestamp'],end]).fetchall()
            for anchor in anchors:
                start = (datetime.fromisoformat(anchor['timestamp'])-timedelta(seconds=rule['window_seconds'])).isoformat(timespec='milliseconds')
                rows = db.execute(f'SELECT * FROM events WHERE {clause} AND event_type=? AND timestamp>=? AND timestamp<=? ORDER BY timestamp,id',group_values+[rule['event_type'],start,anchor['timestamp']]).fetchall()
                if rule.get('then'):
                    rows = [r for r in rows if r['timestamp'] < anchor['timestamp']]
                count = len({r[rule['distinct']] for r in rows if r[rule['distinct']]}) if rule.get('distinct') else len(rows)
                if count < rule['threshold']: continue
                ids = [r['id'] for r in rows]
                if anchor['id'] not in ids: ids.append(anchor['id'])
                # Group repeated matches during a rolling cooldown; keep original evidence plus new IDs.
                previous = db.execute('SELECT * FROM alerts WHERE rule_id=? AND group_key=? AND last_seen>=? AND timestamp<=? ORDER BY id DESC LIMIT 1',(rule['id'],group_key,start,anchor['timestamp'])).fetchone()
                if previous:
                    ids = sorted(set(ids+json.loads(previous['event_ids'])))
                    db.execute('UPDATE alerts SET last_seen=?,event_ids=? WHERE id=?',(max(previous['last_seen'],anchor['timestamp']),json.dumps(ids),previous['id']))
                else:
                    alert_id = db.execute('INSERT INTO alerts(rule_id,name,group_key,timestamp,last_seen,severity,risk,event_ids) VALUES(?,?,?,?,?,?,?,?)', (rule['id'],rule['name'],group_key,anchor['timestamp'],anchor['timestamp'],rule['severity'],rule['risk'],json.dumps(ids))).lastrowid
                    if rule['severity']=='critical':
                        payload = dict(alert_id=alert_id,rule=rule['id'],severity=rule['severity'],risk=rule['risk'],event_ids=ids)
                        db.execute('INSERT INTO outbox(alert_id,payload) VALUES(?,?)',(alert_id,json.dumps(payload)))

    def query(self, filters, limit=100, offset=0):
        clauses, values = [], []
        for key in ('source_ip','username','host','source','event_type','severity'):
            if filters.get(key): clauses.append(f'{key}=?'); values.append(filters[key])
        for key,op in (('start','>='),('end','<=')):
            if filters.get(key): clauses.append(f'timestamp{op}?'); values.append(filters[key])
        if filters.get('q'):
            clauses.append("(instr(lower(message),lower(?))>0 OR instr(lower(raw),lower(?))>0)")
            values.extend([filters['q']]*2)
        where = ' WHERE '+' AND '.join(clauses) if clauses else ''
        with self.db() as db:
            total = db.execute('SELECT count(*) FROM events'+where,values).fetchone()[0]
            rows = db.execute('SELECT * FROM events'+where+' ORDER BY timestamp DESC,id DESC LIMIT ? OFFSET ?',values+[limit,offset]).fetchall()
        return {'total':total,'events':[dict(r) for r in rows]}
