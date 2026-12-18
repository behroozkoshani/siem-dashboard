"""Synthetic events only; documentation IP ranges, no traffic generated."""
import json
from datetime import datetime, timezone, timedelta

def demo_lines():
    now = datetime.now(timezone.utc).replace(microsecond=0)
    events=[]
    def add(seconds, **kwargs):
        e=dict(timestamp=(now-timedelta(seconds=seconds)).isoformat(), source='application', host='lab-web-01', source_ip='192.0.2.10', destination_ip='192.0.2.50', username='lab-user', event_type='request', severity='informational', message='Synthetic application request', synthetic=True)
        e.update(kwargs); events.append(e)
    for i in range(120):
        add(400+i*600,source_ip=f'192.0.2.{10+i%6}',username=f'lab-user-{i%4}')
    for i in range(6):
        add(120-i*10,source='openssh',source_ip='198.51.100.23',host='lab-linux-01',username='lab-admin',event_type='auth_failure',severity='medium',message='Synthetic failed SSH login')
    add(50,source='openssh',source_ip='198.51.100.23',host='lab-linux-01',username='lab-admin',event_type='auth_success',severity='low',message='Synthetic successful SSH login after failures')
    for i in range(12):
        add(45-i*2,source='firewall',source_ip='203.0.113.44',destination_port=8000+i,username='',event_type='firewall_deny',severity='medium',message='Synthetic firewall DENY')
    add(5,source='ids',source_ip='203.0.113.88',event_type='ids_alert',severity='high',message='Synthetic IDS signature match')
    return '\n'.join(json.dumps(e) for e in events)
