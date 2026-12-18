# SIEM Dashboard

## Overview
My project is a local security monitoring lab that turns application, authentication, firewall, and IDS logs into searchable events and correlated alerts. I use it to explore how log normalization, time windows, detection tuning, and evidence review fit together in a SOC workflow.

I started the application on Windows and verified that the server launched successfully. The included automated tests validate backend behavior with synthetic logs; they do not claim a workplace deployment or a completed real-world investigation.

## Scope
This is an educational application for a single trusted workstation. It includes a FastAPI backend, SQLite storage, a bundled React interface, configurable correlation rules, UDP/TCP syslog collection, and an optional notification worker. The demo uses synthetic logs and documentation IP addresses. Loading it does not attack hosts or collect workplace data.

Project inspiration: [CarterPerez-dev — SIEM Dashboard synopsis](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/SYNOPSES/intermediate/SIEM.Dashboard.md). This is a fresh implementation of the project idea; upstream application code was not copied.

## Start on Windows
1. Install Python **3.11 or newer** from [python.org](https://www.python.org/downloads/windows/), including the Python launcher.
2. Extract the project ZIP. Open the extracted `siem-dashboard` folder.
3. Double-click `start-windows.cmd`. The first run needs internet access to install Python packages.
4. Keep the terminal open. Copy the **Admin access key** printed in it.
5. Open **http://127.0.0.1:8000**, paste the key, and select **Open dashboard**.
6. Select **Import logs → Load demo logs**. Return to **Overview**, then inspect **Alerts**.

The JavaScript bundle is included: Node.js is not required to run the project. The application, charts, and demo work locally after dependencies are installed. There are no required paid services.

Detailed setup, troubleshooting, API examples, and syslog commands: [Windows walkthrough](docs/WINDOWS_GUIDE.md).

## Tools and environment
| Component | Purpose |
| --- | --- |
| Python / FastAPI / Uvicorn | Local authenticated API and static web server |
| SQLite with WAL mode | Events, correlation evidence, triage, notification outbox |
| React / bundled JavaScript | Interactive dashboard, filters, investigation views |
| JSON rule definitions | Detection thresholds, grouping, severity, risk scores |
| Python socketserver | Loopback UDP and newline-delimited TCP syslog |
| unittest / HTTPX | Automated integration and notification tests |

## Data flow
```mermaid
flowchart TD
    A[Log files or ingestion API] --> C[Parse and normalize]
    B[UDP or TCP syslog] --> C
    C --> D[SQLite events]
    D --> E[Correlation rules]
    E --> F[Alerts and evidence]
    D --> G[React investigation dashboard]
    F --> G
    F --> H[Critical notification outbox]
```

## Procedure and commands
### 1. Collect and normalize
The parser registry in `siem/parsers.py` accepts JSON Lines, common OpenSSH password/publickey messages, firewall key=value messages, and a generic syslog fallback. Normalized fields include UTC timestamp, source, host, source/destination IP, destination port, username, event type, severity, and message. Raw input and additional JSON metadata are retained.

ISO timestamps and RFC5424-style headers preserve explicit timestamps and hosts. Generic or yearless legacy syslog messages receive the ingestion time; this is a deliberate limitation, not full RFC3164 support. Unrecognized IDS formats should be converted to JSON with `event_type: ids_alert`.

### 2. Detect patterns
| Rule | Trigger | Grouping | Severity / risk |
| --- | --- | --- | --- |
| Repeated failed logins | 5 failures within 300 seconds | Source IP + user + host | High / 70 |
| Success after failures | 5 failures then success within 300 seconds | Source IP + user + host | Critical / 90 |
| Many destination ports | 10 distinct denied destination ports within 60 seconds | Source + destination IP | High / 75 |
| IDS signature | An `ids_alert` event | Source IP + host | High / 80 |

Risk scores are fixed rule weights, not probabilities. Success-after-failures does **not** claim an unusual location. Location detection would require a trustworthy baseline and location data.

I can tune `rules.json` and restart both the app and collector. Missing grouping fields prevent a rule match. Rules use event time, not arrival time. Within each import, events are sorted; late-arriving events revisit later matching anchors within the rule window. Failures at exactly the success timestamp do not establish ordering and are excluded from that sequence.

Repeated matches during a rolling rule/group cooldown are combined into one alert, with accumulated evidence IDs. A closed alert is not automatically reopened when more evidence is grouped into it. Replaying identical timestamped lines is deduplicated. Different raw representations and undated messages may remain distinct. A new demo load uses current timestamps and can add another set of events.

### 3. Investigate
I can filter event time, source IP, username, host, log source, event type, severity, and case-insensitive log text. These filters combine with AND; there is no SPL/KQL query language. Clicking an IP or username pivots to related events within the selected time range. Each alert opens the specific evidence events, independent of dashboard filters.

The dashboard includes activity bars, severity distribution, an event-type donut, source/destination activity tiles, and source counts. The location panel plots **supplied** `geo.latitude` and `geo.longitude` metadata on a coordinate grid; it does not infer real locations from demo IPs or provide automatic GeoIP enrichment.

### 4. Triage and export
Alerts can be marked open, investigating, or closed, with an analyst note. JSON exports retain raw input and metadata. CSV exports include normalized fields and guard formula-like cell values. Exports follow the active filters and allow up to 50,000 events; narrower filters are required above that limit.

### 5. Review volume changes
Activity is grouped into 48 time buckets. A simple heuristic compares the previous complete bucket with the average of earlier buckets and marks a rise of at least 3× with a floor of 10 events. This is an exploratory volume indicator, not a trained anomaly model, and does not create an incident alert. A partially empty history, bursts, or small samples can distort the baseline.

### 6. Optional notifications
Critical alerts are persisted in an outbox immediately. An explicitly started worker checks every two seconds and posts a summary to a user-configured HTTPS webhook. Nothing is sent by default. Notifications include rule, severity, risk, alert ID, and evidence IDs, rather than full raw logs. See the guide before enabling the worker.

## Results and evidence
The recorded verification run imported **140 synthetic events** and created **four grouped alerts**. The critical success-after-failures alert contains **six failed logins followed by one success**. All nine backend tests passed, and the React production build completed successfully.

| Review item | Documentation or proof |
| --- | --- |
| End-to-end project explanation | [Project walkthrough](docs/PROJECT_WALKTHROUGH.md) |
| Investigation with a recorded event timeline | [Authentication case study](docs/INVESTIGATION.md) |
| Captured test output, API responses, CSV and input logs | [Evidence index](evidence/README.md) |
| Environment, timestamps and SHA-256 hashes | [Capture manifest](evidence/recorded-run/manifest.json) |
| Commands and verification limits | [Validation record](docs/VALIDATION.md) |
| Repeatable verification on GitHub | [Verify SIEM lab workflow](https://github.com/behroozkoshani/siem-dashboard/actions/workflows/verify.yml) |

The capture runner verifies the source-IP pivot, saved triage, CSV export, role restrictions, and replay deduplication. Replaying the exact 140 timestamped events adds zero records and leaves the alert count at four.

These artifacts are actual outputs from an automated run in an isolated Linux environment using synthetic logs. They are not dashboard screenshots or proof of a real attack. I separately verified Windows startup; dashboard screenshots and a personal manual investigation are not claimed here.

To reproduce the capture after installing Python dependencies and running `npm ci`:

```powershell
.\.venv\Scripts\python.exe scripts/capture_evidence.py
```

Fresh evidence is written to `.local/evidence`; temporary verification credentials and databases are not published.

## Defensive takeaways
- Multiple logs tied by source, user, host, and time are stronger investigation evidence than an isolated failure.
- Failed logins followed by success may be an intrusion or a legitimate user's password mistakes; validation matters.
- Port diversity is more useful for this scan-like pattern than counting repeated blocks to one port.
- Missing fields, clock errors, duplicate inputs, and incomplete collection can change detection results.
- Alert grouping reduces repetition, but tuning can hide recurring activity and must be reviewed.

## Access and limitations
Admin keys can read, triage, and ingest; analyst keys can read and triage; collector keys can only ingest through the API. Keys are generated per installation, stored in `.local/credentials.json`, and entered into the browser's memory. Reloading requires sign-in again. The database and credentials stay out of the source archive and `.gitignore` excludes runtime files.

The web server and syslog collector bind to **127.0.0.1**. Syslog itself is unauthenticated and intended for local testing. This is not a hardened multi-user SIEM: no TLS termination, identity provider, per-person audit history, retention scheduler, durable log shipping agent, full RFC5424 structured-data parser, RFC6587 octet framing, queue backpressure, or distributed ingestion. TCP lines are limited to 64 KiB; UDP delivery is inherently lossy. Do not expose these services publicly.

Charts summarize at most the latest 50,000 matching events and display a truncation notice. The alert queue displays the latest 500 alerts; its counts refer to that returned queue. Data grows until manually archived. The notification worker is single-process and retries up to five times; a crash after sending but before recording success can cause a duplicate, so destinations should honor the supplied idempotency key. Failed notifications remain in the outbox for inspection.

Unlike a production Splunk, Elastic, or ArcSight deployment, this lab concentrates on the core pipeline rather than mature integrations, scalable search, enterprise identity, and operations. It is a portfolio demonstration of SIEM concepts, not a replacement for a production monitoring service.

## Development
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
To edit the React UI, install Node.js, then:
```powershell
npm ci
npm run build
```
The Python server serves the resulting `static/app.js`. React's bundled license notices are retained in `static/app.js.LEGAL.txt`. Reference documentation: [FastAPI](https://fastapi.tiangolo.com/) and [React](https://react.dev/).

## Repository layout
- `siem/`: API, parsers, storage/rules, demo, file import, syslog, notifications
- `frontend/`: React source
- `static/`: prebuilt browser assets
- `tests/`: automated backend tests
- `docs/`: Windows walkthrough and validation record
- `samples/`: sample log formats
- `rules.json`: detection definitions
- `run.py` and `start-windows.cmd`: startup

Keep this as its own repository, such as `siem-dashboard`, rather than placing it inside the portfolio website repository. The backend cannot run on GitHub Pages.
