# Recorded verification evidence

These are actual outputs captured from the application and its tests in an isolated Linux execution environment. All security events are synthetic. They are not fabricated terminal screenshots, Windows screenshots, real attacks, or evidence of production monitoring.

## Start here
| Claim | Recorded evidence |
| --- | --- |
| Nine backend tests passed | [Test command and output](recorded-run/test-run.txt) |
| React production build succeeded | [Frontend build output](recorded-run/frontend-build.txt) |
| 140 events imported with no rejects | [Ingestion response](recorded-run/ingestion.json) and [exact input](recorded-run/demo-input.jsonl) |
| Four grouped detections created | [Alerts returned by the API](recorded-run/alerts.json) |
| Critical alert has six failures then one success | [Evidence JSON](recorded-run/critical-alert-events.json), [CSV export](recorded-run/critical-alert-events.csv), [case study](../docs/INVESTIGATION.md) |
| Source-IP pivot finds seven records | [Filtered API response](recorded-run/source-ip-pivot.json) |
| Identical timestamped input is deduplicated | [Replay response](recorded-run/duplicate-replay.json) |
| Triage update persists | [Read-back of updated alert](recorded-run/triage.json) |
| API role boundaries are enforced | [Observed HTTP status codes](recorded-run/access-control.json) |
| Capture environment and artifact integrity are inspectable | [Manifest with source and output SHA-256 hashes](recorded-run/manifest.json) |

## Reproduce
From the repository root, after installing Python dependencies and running `npm ci`:

```text
python scripts/capture_evidence.py
```

Run this with the project's virtual-environment Python on Windows. New files are saved to `.local/evidence`. The script uses temporary credentials and a temporary database and does not read `.local/credentials.json` or `.local/siem.db`. It sends no external notifications. The test suite includes real loopback UDP/TCP checks and mock-only webhook delivery.

New runs will have different timestamps, timings, and hashes. Compare the asserted counts and behavior rather than expecting byte-identical outputs. The manifest documents the source files used. Hashes make changes detectable against this record; they are not an independent attestation of authorship.

## Limits of this evidence
API interactions use FastAPI's in-process TestClient, not a browser or a deployed HTTP server. The build log establishes compilation, not visual correctness. User-provided Windows startup evidence was reviewed separately, but its terminal image contains an access key and is not published. Screenshots of the dashboard and a personally completed investigation remain separate evidence to collect.
