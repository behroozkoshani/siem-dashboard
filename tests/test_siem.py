import json,socket,tempfile,time,unittest
from pathlib import Path
from datetime import datetime,timezone,timedelta
import httpx
from fastapi.testclient import TestClient
from siem.app import create_app
from siem.parsers import parse
from siem.collector import Collector
from siem.notify import deliver_once

class SIEMTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.app=create_app(Path(self.temp.name)/'test.db',{'admin':'test-admin','analyst':'test-analyst','collector':'test-collector'})
        self.client=TestClient(self.app);self.headers={'Authorization':'Bearer test-admin'};self.store=self.app.state.store
    def tearDown(self):self.client.close();self.temp.cleanup()
    def event(self,sec=0,**extra):
        e=dict(timestamp=(datetime(2026,12,17,tzinfo=timezone.utc)+timedelta(seconds=sec)).isoformat(),source='test',host='server',source_ip='192.0.2.1',username='alice',event_type='auth_failure',severity='medium',message='test')
        e.update(extra);return parse(json.dumps(e))
    def test_auth_and_roles(self):
        for route in ('/api/events','/api/alerts','/api/summary','/api/rules','/api/export','/api/me'):self.assertEqual(self.client.get(route).status_code,401)
        self.assertEqual(self.client.get('/api/events',headers={'Authorization':'Bearer test-collector'}).status_code,403)
        self.assertEqual(self.client.post('/api/ingest',headers={'Authorization':'Bearer test-analyst'},json={'text':'x'}).status_code,403)
        self.assertEqual(self.client.post('/api/demo',headers={'Authorization':'Bearer test-collector'},json={}).status_code,403)
    def test_demo_end_to_end(self):
        r=self.client.post('/api/demo',headers=self.headers,json={})
        self.assertEqual(r.status_code,200,r.text);self.assertEqual(r.json()['inserted'],140)
        alerts=self.client.get('/api/alerts',headers=self.headers).json()
        self.assertEqual({a['rule_id'] for a in alerts},{'failed-logins','success-after-failures','many-ports','ids-alert'});self.assertEqual(len(alerts),4)
        a=next(a for a in alerts if a['severity']=='critical')
        evidence=self.client.get(f"/api/alerts/{a['id']}/events",headers=self.headers).json();self.assertEqual(len(evidence),7)
        self.assertEqual(self.client.patch(f"/api/alerts/{a['id']}",headers=self.headers,json={'status':'investigating','note':'Reviewed'}).status_code,200)
        self.assertEqual(self.client.get('/api/summary',headers=self.headers).json()['total'],140)
    def test_threshold_grouping_window_dedupe(self):
        self.store.ingest([self.event(i) for i in range(4)])
        self.assertEqual(self.client.get('/api/alerts',headers=self.headers).json(),[])
        self.store.ingest([self.event(5,username='bob'),self.event(6,host='other')])
        self.assertEqual(self.client.get('/api/alerts',headers=self.headers).json(),[])
        self.store.ingest([self.event(7),self.event(8)])
        alerts=self.client.get('/api/alerts',headers=self.headers).json();self.assertEqual(len(alerts),1);self.assertEqual(len(alerts[0]['event_ids']),6)
        self.assertEqual(self.store.ingest([self.event(7)]),0)
        self.store.ingest([self.event(400,event_type='auth_success')]);self.assertEqual(len(self.client.get('/api/alerts',headers=self.headers).json()),1)
    def test_late_events_and_sequence_direction(self):
        self.store.ingest([self.event(20,event_type='auth_success')]);self.store.ingest([self.event(i) for i in range(5)])
        self.assertIn('success-after-failures',{a['rule_id'] for a in self.client.get('/api/alerts',headers=self.headers).json()})
        self.store.ingest([self.event(0,username='early',event_type='auth_success')]+[self.event(i+1,username='early') for i in range(5)])
        alerts=self.client.get('/api/alerts',headers=self.headers).json();self.assertEqual(sum(a['rule_id']=='success-after-failures' for a in alerts),1)
    def test_distinct_ports(self):
        self.store.ingest([self.event(i,event_type='firewall_deny',destination_ip='192.0.2.50',destination_port=80) for i in range(10)])
        self.assertEqual(self.client.get('/api/alerts',headers=self.headers).json(),[])
        self.store.ingest([self.event(i+10,event_type='firewall_deny',destination_ip='192.0.2.50',destination_port=100+i) for i in range(9)])
        self.assertEqual(self.client.get('/api/alerts',headers=self.headers).json()[0]['rule_id'],'many-ports')
    def test_parser_and_input_validation(self):
        e=parse('<34>1 2026-12-17T00:00:00Z lab-host sshd - - - Failed password for invalid user bob from 192.0.2.5 port 22 ssh2')
        self.assertEqual((e['host'],e['username'],e['event_type']),('lab-host','bob','auth_failure'))
        self.assertEqual(parse('DROP SRC=192.0.2.1 DST=192.0.2.2 DPT=443')['event_type'],'firewall_deny')
        with self.assertRaises(ValueError):parse('{"source_ip":"not-an-ip"}')
        with self.assertRaises(ValueError):parse('{"timestamp":"2026-12-17"}')
        r=self.client.post('/api/ingest',headers=self.headers,json={'text':'{bad}\nhello syslog'});self.assertEqual(r.json()['rejected'],1);self.assertEqual(r.json()['inserted'],1)
        self.assertEqual(self.client.post('/api/ingest',headers=self.headers,content=b'x'*2000001).status_code,413)
    def test_search_export_and_invalid_range(self):
        self.store.ingest([self.event(1,message='=WEBSERVICE("test")'),self.event(2,username='bob')])
        self.assertEqual(self.client.get('/api/events?username=alice',headers=self.headers).json()['total'],1)
        self.assertEqual(self.client.get('/api/events?source_ip=%27%20OR%201=1--',headers=self.headers).json()['total'],0)
        self.assertIn("'=WEBSERVICE",self.client.get('/api/export?format=csv',headers=self.headers).text)
        self.assertEqual(len(self.client.get('/api/export?format=json',headers=self.headers).json()),2)
        self.assertEqual(self.client.get('/api/events?start=bad',headers=self.headers).status_code,422)
        self.assertEqual(self.client.get('/api/events?limit=-1',headers=self.headers).status_code,422)
    def test_udp_and_tcp(self):
        c=Collector(self.store,0);c.start()
        try:
            line=json.dumps({'timestamp':'2026-12-17T00:00:00Z','message':'udp-test'}).encode()
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.sendto(line,('127.0.0.1',c.port))
            with socket.create_connection(('127.0.0.1',c.port)) as s:s.sendall(b'{"timestamp":"2026-12-17T00:00:01Z","message":"tcp-test"}\n')
            deadline=time.monotonic()+3
            while self.store.query({})['total']<2 and time.monotonic()<deadline:time.sleep(.02)
            self.assertEqual(self.store.query({})['total'],2)
        finally:c.close()
    def test_notification_dedupe_retry(self):
        self.store.ingest([self.event(i) for i in range(5)]+[self.event(10,event_type='auth_success')]);calls=[]
        def handle(request):calls.append(request);return httpx.Response(200)
        with httpx.Client(transport=httpx.MockTransport(handle)) as c:
            deliver_once(self.store,'https://example.invalid/webhook',c);deliver_once(self.store,'https://example.invalid/webhook',c)
        self.assertEqual(len(calls),1);self.assertEqual(json.loads(calls[0].content)['severity'],'critical');self.assertIn('Idempotency-Key',calls[0].headers)
        with self.store.db() as db:db.execute("UPDATE outbox SET status='pending',attempts=4")
        with httpx.Client(transport=httpx.MockTransport(lambda r:httpx.Response(500))) as c:deliver_once(self.store,'https://example.invalid/webhook',c)
        with self.store.db() as db:self.assertEqual(db.execute('SELECT status FROM outbox').fetchone()[0],'failed')
if __name__=='__main__':unittest.main()
