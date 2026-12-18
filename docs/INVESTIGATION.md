# Investigation: successful login after repeated failures

## Scope and conclusion
I use this synthetic scenario to practice reasoning about authentication activity. The captured API evidence shows six failures followed by one success for the same source IP, account, and host within five minutes. This satisfies the configured correlation rule. It is not proof of compromise.

This case study is based on an automated evidence capture, not a claimed manual investigation in a production SOC.

## Alert details
| Field | Recorded value |
| --- | --- |
| Alert ID | 2 |
| Rule | `success-after-failures` |
| Severity / risk | Critical / 90 |
| Source IP | `198.51.100.23` (documentation address) |
| Account | `lab-admin` |
| Host | `lab-linux-01` |
| Supporting events | 7 |

## Recorded timeline
All timestamps are UTC and come directly from the captured API response.

| Event ID | Timestamp (UTC) | Event type | Username | Host |
| --- | --- | --- | --- | --- |
| 121 | 2026-12-18T03:29:32.000+00:00 | auth_failure | lab-admin | lab-linux-01 |
| 122 | 2026-12-18T03:29:42.000+00:00 | auth_failure | lab-admin | lab-linux-01 |
| 123 | 2026-12-18T03:29:52.000+00:00 | auth_failure | lab-admin | lab-linux-01 |
| 124 | 2026-12-18T03:30:02.000+00:00 | auth_failure | lab-admin | lab-linux-01 |
| 125 | 2026-12-18T03:30:12.000+00:00 | auth_failure | lab-admin | lab-linux-01 |
| 126 | 2026-12-18T03:30:22.000+00:00 | auth_failure | lab-admin | lab-linux-01 |
| 127 | 2026-12-18T03:30:42.000+00:00 | auth_success | lab-admin | lab-linux-01 |

Sources: [supporting event JSON](../evidence/recorded-run/critical-alert-events.json), [CSV export](../evidence/recorded-run/critical-alert-events.csv), and [original synthetic input](../evidence/recorded-run/demo-input.jsonl).

## How the correlation works
The rule counts `auth_failure` events for a matching source IP, username, and host in the 300 seconds before an `auth_success` event. At least five preceding failures are required. This run has six, followed by a later success. Events at the exact same timestamp as the success do not establish ordering and are excluded by the implementation.

## Investigation steps demonstrated by the runner
1. Ingest the recorded synthetic logs into a fresh temporary database.
2. Retrieve the four alerts and identify the critical success-after-failures alert.
3. Fetch its seven evidence events through the alert-evidence API.
4. Query the source IP and confirm the pivot returns the same seven records.
5. Export the matching events to CSV and verify seven data rows.
6. Replay the exact input and verify that no new events or alerts are created.
7. Change the alert status to `investigating`, save a clearly labelled lab note, and retrieve the saved update.

Links: [source-IP pivot](../evidence/recorded-run/source-ip-pivot.json), [replay result](../evidence/recorded-run/duplicate-replay.json), [saved triage](../evidence/recorded-run/triage.json).

## Assessment and next steps in a real case
Possible explanations include password guessing, a legitimate user correcting repeated mistakes, or an application repeatedly using a stale credential. I would verify the login with the account owner, check whether the source and device are expected, and inspect endpoint/session activity following the success. Escalation or containment would follow organizational procedures and the additional findings, not the rule match alone.

No containment action, endpoint investigation, account-owner contact, or external notification was performed in this lab evidence run.

## Defensive takeaway
A sequence across multiple events can be more useful than a single failed login. Preserving the evidence and recording uncertainty makes the finding easier for another analyst to review. This rule does not identify an unusual geographic location or calculate a probability of compromise.
