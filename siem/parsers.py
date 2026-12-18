"""Small parser registry: JSON, OpenSSH, firewall key=value and syslog text."""
import hashlib
import ipaddress
import json
import re
import shlex
from datetime import datetime, timezone

SEVERITIES = ('informational', 'low', 'medium', 'high', 'critical')
FIELDS = ('timestamp', 'source', 'host', 'source_ip', 'destination_ip', 'destination_port', 'username', 'event_type', 'severity', 'message')

def timestamp(value=None):
    if not value:
        return datetime.now(timezone.utc).isoformat(timespec='milliseconds')
    dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    if dt.tzinfo is None:
        raise ValueError('Timestamp must include a timezone, for example 2026-12-17T18:00:00Z')
    return dt.astimezone(timezone.utc).isoformat(timespec='milliseconds')

def normalize(data, raw):
    if not isinstance(data, dict):
        raise ValueError('Each JSON event must be an object')
    event = {k: str(data.get(k, '')) for k in FIELDS}
    event['timestamp'] = timestamp(data.get('timestamp'))
    event['source'] = event['source'] or 'json'
    event['event_type'] = event['event_type'] or 'log'
    event['severity'] = event['severity'] or 'informational'
    if event['severity'] not in SEVERITIES:
        raise ValueError('Unknown severity')
    for key in ('source_ip', 'destination_ip'):
        if event[key]:
            ipaddress.ip_address(event[key])
    if event['destination_port']:
        port = int(event['destination_port'])
        if not 0 <= port <= 65535:
            raise ValueError('Port outside 0–65535')
        event['destination_port'] = str(port)
    if any(len(v) > 16000 for v in event.values()):
        raise ValueError('Field too long')
    event['raw'] = raw
    event['metadata'] = json.dumps({k:v for k,v in data.items() if k not in FIELDS}, ensure_ascii=False)
    # Timestamp is included: replaying timestamped logs is idempotent; undated logs are new events.
    event['fingerprint'] = hashlib.sha256(json.dumps(event, sort_keys=True).encode()).hexdigest()
    return event

def json_parser(line):
    return json.loads(line) if line.lstrip().startswith('{') else None

def ssh_parser(line):
    match = re.search(r'(Failed|Accepted) (?:password|publickey) for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+)', line)
    if not match:
        return None
    return {'event_type':'auth_failure' if match[1] == 'Failed' else 'auth_success',
            'username':match[2], 'source_ip':match[3], 'severity':'medium' if match[1] == 'Failed' else 'low', 'source':'openssh'}

def firewall_parser(line):
    if 'SRC=' not in line or 'DPT=' not in line:
        return None
    fields = dict(re.findall(r'\b([A-Z]+)=([^\s]+)', line))
    return {'source':'firewall', 'source_ip':fields.get('SRC',''), 'destination_ip':fields.get('DST',''),
            'destination_port':fields.get('DPT',''), 'event_type':'firewall_deny' if re.search(r'\b(DROP|DENY|BLOCK|REJECT)\b',line) else 'firewall_allow', 'severity':'medium'}

PARSERS = [json_parser, ssh_parser, firewall_parser]

def parse(line, peer=''):
    if not line.strip() or len(line.encode()) > 65536:
        raise ValueError('Empty or oversized log line')
    for parser in PARSERS:
        result = parser(line)
        if result is not None:
            break
    else:
        result = {'source':'syslog', 'event_type':'log'}
    if not line.lstrip().startswith('{'):
        # RFC5424 header, or ISO timestamp prefix. Legacy yearless RFC3164 uses receive time.
        header = re.match(r'^<\d+>1 (\S+) (\S+) ', line)
        iso = re.match(r'^(\d{4}-\d\d-\d\dT\S+) (\S+) ', line)
        if header or iso:
            m = header or iso
            if m[1] != '-': result['timestamp'] = m[1]
            if m[2] != '-': result['host'] = m[2]
        result.setdefault('message',line)
        result.setdefault('source_ip',peer)
    return normalize(result,line)
