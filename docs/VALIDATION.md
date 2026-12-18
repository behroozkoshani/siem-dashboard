# Validation record

Prepared December 17, 2026. Validation was performed in the assistant's Linux execution environment with Python 3.12. This is not a claim of a Windows execution or a user's completed lab.

## Automated checks
Command: `python -m unittest discover -s tests -v`

**Result: 9 tests passed.**

| Test | Evidence checked |
| --- | --- |
| Authentication and roles | Protected reads reject missing keys; collector cannot read; analyst cannot ingest |
| Demo end-to-end | 140 events, four expected rule IDs, critical alert with seven evidence events, saved triage |
| Threshold/group/window/deduplication | Four failures do not alert, other users/hosts do not combine, fifth triggers, repeats group, stale failures do not complete success sequence |
| Late events and ordering | Late failures complete a later success; an earlier success does not qualify |
| Distinct ports | Repeated blocks to one port do not satisfy a ten-port threshold |
| Parsing and validation | OpenSSH and firewall parsing, invalid IP/time, per-line rejection, actual 2 MB body limit |
| Search and export | User filter, SQL-like input treated as literal, CSV formula defense, JSON export, invalid range/limit rejected |
| UDP/TCP | Real loopback datagram and newline TCP message persisted in temporary SQLite database |
| Notifications | Mocked critical delivery, duplicate-send prevention after success, terminal failure after maximum attempts |

Frontend production compilation: `npm run build` completed successfully. React and ReactDOM 19.3.1; esbuild 0.27.3. Source and prebuilt bundle are included.

## Verification limits
- Windows launcher and PowerShell walkthrough were prepared but could not be executed on a Windows machine in this environment.
- The available browser could not reach this execution environment's running app. End-to-end browser interaction and visual rendering have not been verified here; no fabricated screenshots are included.
- Webhook delivery used an HTTPX mock; no external notification was sent.
- No production workload, durability under process crashes, adversarial load, or formal security assessment was performed.
- FastAPI's test client emitted a deprecation warning for its HTTPX integration; the installed combination passed all tests.

## User acceptance check
On Windows, start the launcher, sign in, load the demo once, verify 140 events and four alerts, inspect the critical evidence, save a triage note, filter `198.51.100.23`, and export the seven matching events. Confirm that restarting retains events and triage. Save your own screenshots after completing these actions.
