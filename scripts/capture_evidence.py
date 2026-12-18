"""Capture reproducible, synthetic SIEM evidence without using the user's runtime database."""
import argparse
import csv
import hashlib
import importlib.metadata
import io
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from siem.app import create_app
from siem.demo import demo_lines


def run(output, source_ref):
    output.mkdir(parents=True, exist_ok=True)
    generated = datetime.now(timezone.utc).isoformat()
    result = subprocess.run(
        [sys.executable, '-m', 'unittest', 'discover', '-s', 'tests', '-v'],
        cwd=ROOT, capture_output=True, text=True,
    )
    (output / 'test-run.txt').write_text(
        'Command: python -m unittest discover -s tests -v\n'
        + 'Captured UTC: ' + generated + '\n'
        + 'Exit code: ' + str(result.returncode) + '\n\n'
        + result.stdout + result.stderr, encoding='utf-8',
    )
    if result.returncode:
        raise SystemExit('Tests failed. Inspect test-run.txt; evidence capture stopped.')

    npm = shutil.which('npm')
    if not npm:
        raise SystemExit('npm is required to verify the frontend build. Install Node.js and run npm ci first.')
    build = subprocess.run([npm, 'run', 'build'], cwd=ROOT, capture_output=True, text=True)
    (output / 'frontend-build.txt').write_text(
        'Command: npm run build\nExit code: ' + str(build.returncode) + '\n\n'
        + build.stdout + build.stderr, encoding='utf-8',
    )
    if build.returncode:
        raise SystemExit('Frontend build failed; evidence capture stopped.')

    def save_json(name, value):
        (output / name).write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')

    with tempfile.TemporaryDirectory(prefix='siem-evidence-') as temp:
        keys = {role: secrets.token_urlsafe(32) for role in ('admin', 'analyst', 'collector')}
        app = create_app(Path(temp) / 'evidence.db', keys)
        headers = {'Authorization': 'Bearer ' + keys['admin']}
        with TestClient(app) as client:
            def get(url):
                response = client.get(url, headers=headers)
                response.raise_for_status()
                return response.json()

            data = demo_lines()
            (output / 'demo-input.jsonl').write_text(data + '\n', encoding='utf-8')
            response = client.post('/api/ingest', headers=headers, json={'text': data})
            response.raise_for_status()
            imported = response.json()
            assert imported['inserted'] == 140 and imported['rejected'] == 0, imported
            save_json('ingestion.json', imported)
            summary = get('/api/summary')
            assert summary['total'] == 140
            save_json('summary.json', summary)
            alerts = get('/api/alerts')
            assert len(alerts) == 4
            assert {a['rule_id'] for a in alerts} == {
                'failed-logins', 'success-after-failures', 'many-ports', 'ids-alert'
            }
            save_json('alerts.json', alerts)
            critical = next(a for a in alerts if a['rule_id'] == 'success-after-failures')
            events = get('/api/alerts/' + str(critical['id']) + '/events')
            assert len(events) == 7
            assert [e['event_type'] for e in events] == ['auth_failure'] * 6 + ['auth_success']
            save_json('critical-alert-events.json', events)
            pivot = get('/api/events?source_ip=198.51.100.23')
            assert pivot['total'] == 7
            save_json('source-ip-pivot.json', pivot)
            exported = client.get('/api/export?source_ip=198.51.100.23&format=csv', headers=headers)
            exported.raise_for_status()
            assert len(list(csv.DictReader(io.StringIO(exported.text)))) == 7
            (output / 'critical-alert-events.csv').write_bytes(exported.content)

            response = client.post('/api/ingest', headers=headers, json={'text': data})
            response.raise_for_status()
            replay = response.json()
            assert replay['inserted'] == 0 and replay['duplicates'] == 140
            assert len(get('/api/alerts')) == 4
            save_json('duplicate-replay.json', replay)

            note = ('Automated synthetic-lab exercise: six failed logins followed by one success '
                    'for lab-admin on lab-linux-01 from 198.51.100.23. Pattern merits review; '
                    'it is not proof of compromise. In production, validate with the account owner '
                    'and inspect endpoint and post-login session activity.')
            response = client.patch('/api/alerts/' + str(critical['id']), headers=headers,
                                    json={'status': 'investigating', 'note': note})
            response.raise_for_status()
            triage = next(a for a in get('/api/alerts') if a['id'] == critical['id'])
            assert triage['status'] == 'investigating' and triage['note'] == note
            save_json('triage.json', triage)
            access = {
                'no_key_read_events': client.get('/api/events').status_code,
                'collector_read_events': client.get('/api/events', headers={
                    'Authorization': 'Bearer ' + keys['collector']}).status_code,
                'analyst_ingest': client.post('/api/ingest', headers={
                    'Authorization': 'Bearer ' + keys['analyst']}, json={'text': data}).status_code,
            }
            assert access == {'no_key_read_events': 401, 'collector_read_events': 403, 'analyst_ingest': 403}
            save_json('access-control.json', access)

    paths = sorted(set(
        list(ROOT.glob('siem/*.py')) + list(ROOT.glob('tests/*.py'))
        + list(ROOT.glob('frontend/*'))
        + [ROOT / p for p in ('rules.json', 'requirements.txt', 'package.json', 'package-lock.json',
                              'static/index.html', 'static/styles.css', 'scripts/capture_evidence.py')]
    ))
    source_hashes = {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    output_hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(output.iterdir())
                     if p.is_file() and p.name != 'manifest.json'}
    save_json('manifest.json', {
        'generated_at_utc': generated,
        'application_source_ref': source_ref,
        'environment': {'os': platform.system(), 'python': platform.python_version(),
                        'packages': {p: importlib.metadata.version(p) for p in ('fastapi', 'uvicorn', 'httpx')}},
        'mode': 'In-process FastAPI TestClient with temporary SQLite database; synthetic input only',
        'tests_exit_code': result.returncode,
        'frontend_build_exit_code': build.returncode,
        'observed': {'events': 140, 'alerts': 4, 'critical_evidence_events': 7,
                     'duplicate_events_skipped': 140, 'csv_rows': 7},
        'source_sha256': source_hashes,
        'artifact_sha256': output_hashes,
        'limitations': ['No browser screenshot or end-to-end UI check',
                        'No live external notification delivery',
                        'No production compromise or monitoring claim'],
    })
    print('PASS: 140 events; 4 alerts; 7 critical evidence events; replay deduplicated; triage, exports, and role checks verified.')
    print('Evidence saved to ' + str(output))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / '.local' / 'evidence')
    parser.add_argument('--source-ref', default=os.environ.get('GITHUB_SHA', 'local working tree; see source hashes'))
    args = parser.parse_args()
    run(args.output.resolve(), args.source_ref)
