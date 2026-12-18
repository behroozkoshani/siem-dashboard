# Windows setup and first investigation

## 1. Extract and check Python
Download the ZIP, right-click it, choose **Extract All**, and open the `siem-dashboard` folder. Do not run the launcher from inside the compressed ZIP viewer.

Install Python 3.11 or newer from https://www.python.org/downloads/windows/ with the Python launcher enabled. In a new PowerShell window:
```powershell
py -3 --version
```

## 2. Run the launcher
Double-click `start-windows.cmd`. It creates a local `.venv`, installs three top-level dependencies, and starts the server. Keep its window open. First-time dependency installation needs internet access.

Manual equivalent, from PowerShell in the project folder:
```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run.py
```
This invokes Python directly, so PowerShell script activation or an execution-policy change is not needed.

Copy the **Admin access key** printed in the terminal. Open http://127.0.0.1:8000 and paste it into **Access key**, then select **Open dashboard**. This is a local app, not a public hosted site.

## 3. Load the lab
Select **Import logs → Load demo logs** once. Expect `140 events imported`, `0 duplicates skipped`, and `0 rejected`. Open **Overview** and use **Last 24 hours**.

The sample events cover normal application requests, six SSH failures, a successful SSH login, 12 firewall blocks to distinct ports, and one IDS alert. The demo spans about 20 hours, so Last hour shows fewer than 140 events.

## 4. Work the critical alert
1. Open **Alerts** and find **Successful login after repeated failures**.
2. Select **Investigate**. Review the seven evidence records and their order.
3. Select **Inspect** on an event to see its normalized fields and original log.
4. Click source IP `198.51.100.23` to pivot to its activity.
5. Return to the alert, set its status to **investigating**, and enter a note such as:

   > Synthetic lab: six failed logins preceded a successful login for lab-admin on lab-linux-01 from the same source within five minutes. In a real case I would verify the login with the account owner and review endpoint and session activity before deciding on containment.

6. Save triage. This is a simulated finding, not proof of an actual compromise.
7. Open **Events**, filter the same source IP, and export CSV and JSON.

## 5. Import a file
Use **Import logs → Select a log file**, inspect the loaded text, then **Import logs**. Each line should be a JSON object or supported text log. The interface reports rejected line numbers. Uploaded files have a 1.8 MB UI limit to leave room for JSON encoding within the API's 2 MB limit.

For larger files, run a local import from a second PowerShell window:
```powershell
.\.venv\Scripts\python.exe -m siem.import_file .\samples\example.jsonl
```
Static samples have fixed timestamps. Use a custom time range covering those timestamps to see them. The built-in demo always creates recent timestamps.

## 6. Test syslog
From a second PowerShell window in the project folder:
```powershell
.\.venv\Scripts\python.exe -m siem.collector
```
The collector listens on **127.0.0.1:5514** for UDP and newline-delimited TCP. No administrator rights or firewall opening should be needed for loopback use.

In a third PowerShell window, send one UDP test event:
```powershell
$udp = [System.Net.Sockets.UdpClient]::new()
$log = 'Failed password for lab-user from 192.0.2.77 port 22 ssh2'
$bytes = [System.Text.Encoding]::UTF8.GetBytes($log)
[void]$udp.Send($bytes, $bytes.Length, '127.0.0.1', 5514)
$udp.Close()
```
Send one TCP event:
```powershell
$tcp = [System.Net.Sockets.TcpClient]::new('127.0.0.1', 5514)
$stream = $tcp.GetStream()
$bytes = [System.Text.Encoding]::UTF8.GetBytes("DROP SRC=192.0.2.78 DST=192.0.2.50 DPT=443`n")
$stream.Write($bytes, 0, $bytes.Length)
$stream.Close()
$tcp.Close()
```
These create log messages; they do not attempt a login or scan a network. Open Events and refresh. Undated lines receive ingestion time. To correlate SSH activity, supply a supported header with a host or use JSON with a `host` field.

## 7. API usage and roles
Runtime keys are stored in `.local/credentials.json`. Keep this file private. The collector key cannot read events. The analyst key can investigate and update triage, but cannot ingest.

```powershell
$keys = Get-Content .\.local\credentials.json | ConvertFrom-Json
$headers = @{ Authorization = "Bearer $($keys.collector)" }
$event = @{
 timestamp = (Get-Date).ToUniversalTime().ToString('o')
 source = 'application'; host = 'lab-host'; source_ip = '192.0.2.20'
 username = 'lab-user'; event_type = 'auth_failure'
 severity = 'medium'; message = 'Synthetic login failure'
} | ConvertTo-Json -Compress
$body = @{ text = $event } | ConvertTo-Json -Compress
Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8000/api/ingest' -Headers $headers -ContentType 'application/json' -Body $body
```

Read events with an analyst key:
```powershell
$headers = @{ Authorization = "Bearer $($keys.analyst)" }
Invoke-RestMethod -Uri 'http://127.0.0.1:8000/api/events?severity=medium&limit=50' -Headers $headers
```
Endpoints: `GET /api/me`, `/api/events`, `/api/events/{id}`, `/api/summary`, `/api/alerts`, `/api/alerts/{id}/events`, `/api/rules`, `/api/export?format=csv|json`; `POST /api/ingest`, `/api/demo`; `PATCH /api/alerts/{id}`. Event filters are `start`, `end` (ISO timestamps with timezones), `source_ip`, `username`, `host`, `source`, `event_type`, `severity`, and `q`. Event pagination uses `limit` and `offset`.

## 8. Optional critical-alert notifications
Skip this for the initial lab. No email, Slack, or external webhook is configured or contacted by default.

If you own an HTTPS endpoint that accepts the app's generic JSON notification payload, set its URL and explicitly start one worker:
```powershell
$env:SIEM_WEBHOOK_URL = 'https://your-owned-endpoint.example/alerts'
.\.venv\Scripts\python.exe -m siem.notify
```
Replace the example with your actual endpoint. The worker sends **all pending** critical summaries, including alerts created before it started. Its JSON is not the native Slack message format; use a compatible receiver or adapter. Run only one worker. It retries each pending notification up to five times, then marks it failed. No external delivery was tested in the supplied validation.

## 9. Stop and restart
Press **Ctrl+C** in each running terminal. Events and triage remain in `.local/siem.db`. Running the launcher again reopens the same database and uses the same keys.

To rotate keys, stop the application, move `.local/credentials.json` to a private backup location, and restart; the app generates new keys. Never commit either credentials or database files. To start an empty lab, stop all processes and move the entire `.local` folder to a private backup location before restarting.

## Troubleshooting
| Symptom | What to do |
| --- | --- |
| `py` is not recognized | Install Python with the launcher, then open a new terminal. |
| Module not found | Run `.\.venv\Scripts\python.exe -m pip install -r requirements.txt`. |
| Port 8000 already in use | Close the other app or earlier SIEM terminal, then retry. |
| Browser cannot connect | Keep the server terminal open and use exactly `http://127.0.0.1:8000`. |
| Invalid access key | Copy the admin key from this installation's terminal; browser reload clears its in-memory key. |
| No events after static import | Choose a custom range covering the log timestamps, or use the recent demo. |
| No detections | Check grouping fields, event types, timestamps, thresholds, and current rule definitions. |
| Frontend source edits do not appear | Run `npm ci` and `npm run build`, then refresh the browser. |
| 403 for ingestion | An analyst key cannot ingest; use an admin or collector key. |
| Launcher exits with Python error | Read the displayed error; verify Python is 3.11+. |

## GitHub repository

This project is maintained as a standalone repository. Keep runtime credentials, databases, and real logs out of Git. The included `.gitignore` excludes `.local`, `.venv`, and `node_modules`. GitHub Pages cannot run this Python/SQLite backend.
