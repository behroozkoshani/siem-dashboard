# Project walkthrough

## What I set out to understand
My goal is to understand how a SIEM turns individual logs into an investigation: collect records, normalize their fields, store them, apply time-based rules, and let an analyst review the supporting evidence.

I started the application on Windows. The reproducible evidence linked here was captured separately by an automated runner in a Linux environment. It should not be presented as screenshots of my Windows session or as a real-world compromise.

## Architecture and responsibilities
| Layer | Project file | Responsibility |
| --- | --- | --- |
| Collection | `siem/import_file.py`, `siem/collector.py`, `/api/ingest` | Read log files or accept local syslog/API input |
| Parsing | `siem/parsers.py` | Convert supported formats to common fields and preserve raw input |
| Storage | `siem/store.py` | Persist events, evidence IDs, alerts and notification outbox |
| Detection | `rules.json`, `Store.correlate()` | Match grouped activity inside event-time windows |
| API/access | `siem/app.py` | Authenticate keys and enforce analyst/collector/admin capabilities |
| Interface | `frontend/app.jsx` | Show activity, filters, evidence, triage and exports |
| Verification | `tests/test_siem.py`, `scripts/capture_evidence.py` | Exercise behavior and save inspectable results |

## 1. Start the local application
Follow [the Windows guide](WINDOWS_GUIDE.md). The launcher creates the Python environment and starts a loopback web server. I enter the generated admin key into the dashboard. I keep the terminal key and runtime database private.

## 2. Load the synthetic scenario
From a fresh lab, choose **Import logs → Load demo logs** once. The demo generates 140 events: 120 application requests, six authentication failures, one authentication success, 12 firewall denies, and one IDS event.

For the recorded evidence, the capture script calls the same demo generator and submits the resulting lines to `/api/ingest`. It saves the exact input, then reads the real API responses. It uses an isolated temporary database and temporary credentials, not my personal runtime database.

## 3. Review the four detections
| Rule | Expected evidence | Why it matters |
| --- | --- | --- |
| Repeated failed logins | Six failures grouped by IP/user/host | May indicate guessing or ordinary user error |
| Success after failures | Six failures plus one later success | Warrants review of account access and subsequent activity |
| Many destination ports | Twelve distinct denied ports for a source/destination pair | May indicate scanning or legitimate tooling |
| IDS signature | One normalized IDS alert | Provides a signal to validate against surrounding evidence |

These are pattern matches, not confirmed incidents. Severity and risk come from the rule definition.

## 4. Follow the critical alert
Open **Alerts → Successful login after repeated failures → Investigate**. Review the event timestamps and confirm that source IP, username, and host match. Inspect a raw event, then pivot to `198.51.100.23`. The recorded API pivot returned exactly seven events.

The [investigation case study](INVESTIGATION.md) shows the actual recorded timeline and links the alert to its JSON/CSV evidence.

## 5. Record an assessment
Set the status to **investigating** and document the observation, uncertainty, and next steps. The recorded run saves an explicitly labelled automated lab note and reads the result back. This proves the triage API persisted the update; it does not establish that a person completed the browser workflow.

## 6. Check duplicate handling and access boundaries
The evidence runner replays the exact same timestamped input. The API reports zero new events and 140 duplicates; the alert count remains four. It also verifies that missing credentials receive 401, collector credentials cannot read events, and analyst credentials cannot ingest.

## 7. Reproduce the verification
```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
npm ci
.\.venv\Scripts\python.exe scripts/capture_evidence.py
```

Node.js is needed for this verification command because it rebuilds the UI. It is not needed just to run the prebuilt dashboard. Fresh verification output goes to `.local/evidence`, which is excluded from Git. The command exits unsuccessfully if an assertion, test, or build fails.

GitHub Actions runs the same capture command for pushes and pull requests and retains its output as an artifact. See [Verify SIEM lab](https://github.com/behroozkoshani/siem-dashboard/actions/workflows/verify.yml) for current execution status; the checked-in capture is a separate recorded run.

## What this demonstrates
- Normalization makes events from different sources comparable.
- Grouping by account and host avoids combining unrelated authentication activity.
- Time windows and event ordering change whether a sequence matches.
- Alert deduplication helps reduce repeated notifications.
- Raw logs, evidence IDs, and exportable records make findings inspectable.
- Automated checks support a claim about implementation behavior, not production readiness.

## Next personal practice
Connect an authorized lab log source, inspect normal activity, tune thresholds, and record false-positive examples. Add dashboard screenshots only after performing those steps, with credentials and unrelated personal information removed.
