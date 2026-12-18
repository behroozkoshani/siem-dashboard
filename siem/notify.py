"""Opt-in critical-alert delivery to an operator-configured HTTPS webhook."""
import os
import time
import json
from urllib.parse import urlparse
import httpx
from .store import Store,ROOT

def deliver_once(store,url,client):
    with store.db() as db:rows=db.execute("SELECT * FROM outbox WHERE status='pending' AND attempts<5 ORDER BY id LIMIT 20").fetchall()
    for row in rows:
        try:
            result=client.post(url,json=json.loads(row['payload']),headers={'Idempotency-Key':f"siem-alert-{row['alert_id']}"})
            result.raise_for_status();status='sent';error=''
        except httpx.HTTPError:
            status='failed' if row['attempts']>=4 else 'pending';error='Delivery failed; verify destination and availability.'
        with store.db() as db:db.execute('UPDATE outbox SET status=?,attempts=attempts+1,error=? WHERE id=?',(status,error,row['id']))
if __name__=='__main__':
    url=os.environ.get('SIEM_WEBHOOK_URL','');parts=urlparse(url)
    if parts.scheme!='https' or not parts.hostname or parts.username or parts.password:raise SystemExit('Set SIEM_WEBHOOK_URL to your HTTPS webhook URL. No destination is enabled by default.')
    print('Notification worker enabled. Sends pending critical summaries; Ctrl+C to stop.')
    store=Store(ROOT/'.local'/'siem.db')
    try:
        with httpx.Client(timeout=5,follow_redirects=False) as client:
            while True:deliver_once(store,url,client);time.sleep(2)
    except KeyboardInterrupt:pass
