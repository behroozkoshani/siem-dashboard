# Validation record

## Recorded run
The [capture manifest](../evidence/recorded-run/manifest.json) records the exact UTC capture time, application source reference, environment, dependency versions, source hashes, and artifact hashes. The recorded run used Linux and Python 3.12. User-provided evidence separately established that the application starts on Windows; this automated capture is not a Windows execution record.

## Automated backend checks
Command: `python -m unittest discover -s tests -v`

**Result: 9 tests passed, exit code 0.** [Read the actual test output](../evidence/recorded-run/test-run.txt).

| Test | Behavior checked |
| --- | --- |
| Authentication and roles | Missing keys rejected; collector cannot read; analyst cannot ingest |
| Demo end-to-end | 140 events, four expected rule IDs, seven critical evidence events, saved triage |
| Threshold/group/window/deduplication | Threshold behavior, user/host separation, grouped repeats, stale failures excluded |
| Late events and ordering | Late failures complete a later success; an earlier success does not qualify |
| Distinct ports | Repeated blocks to one port do not satisfy a ten-port threshold |
| Parsing and validation | OpenSSH/firewall parsing, invalid IP/time, per-line rejection, 2 MB request limit |
| Search and export | User filter, SQL-like input treated literally, CSV formula defense, JSON export, invalid parameters |
| UDP/TCP | Real loopback datagram and newline TCP message persisted in temporary SQLite |
| Notifications | Mock critical delivery, no second send after success, failure status after maximum attempts |

## Recorded API exercise
The [capture script](../scripts/capture_evidence.py) additionally exercises actual API endpoints against a fresh temporary database. It asserts successful statuses and expected values before writing a manifest.

| Check | Recorded result |
| --- | --- |
| Initial import | 140 inserted, zero rejected |
| Alert queue | Four grouped alerts |
| Critical alert evidence | Six failures followed by one success |
| Source-IP pivot | Seven events |
| CSV export | Seven data rows |
| Identical input replay | Zero inserted, 140 duplicates skipped; four alerts remain |
| Triage | Status and note retrieved after saving |
| Access restrictions | 401 without key; 403 for collector read and analyst ingest |

Raw responses and exports: [Evidence index](../evidence/README.md).

## Frontend build
Command: `npm run build`

**Result: exit code 0.** [Read the actual build output](../evidence/recorded-run/frontend-build.txt). This verifies compilation, not interactive browser behavior or layout.

## Reproduce locally
```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
npm ci
.\.venv\Scripts\python.exe scripts/capture_evidence.py
```

New output appears in `.local/evidence`. A failed test, failed build, or failed scenario assertion makes the command fail. Capture timestamps and elapsed times naturally change between runs.

The [GitHub Actions workflow](https://github.com/behroozkoshani/siem-dashboard/actions/workflows/verify.yml) runs this command and uploads the results as a `siem-verification` artifact, retained for 14 days. Consult the workflow page for the actual run status. Checked-in evidence remains available independently of artifact retention.

## Limits
- No automated browser interaction or visual check is claimed.
- This capture uses FastAPI's in-process TestClient, not a deployed web server.
- No external notification was sent; webhook delivery was mocked.
- No production workload, crash durability, adversarial load, or formal security audit was performed.
- The existing test-client HTTPX integration emits a deprecation warning; the recorded run still passes. See the log rather than hiding the warning.
- The Windows startup screenshot contains an access key and is deliberately not published.

## Personal acceptance exercise
Start the Windows launcher, sign in, load the demo once, verify 140 events and four alerts, inspect the critical evidence, save a triage note, filter `198.51.100.23`, and export seven matching events. Confirm that restarting preserves data. Capture your own dashboard screenshots without access keys when you perform these steps.
