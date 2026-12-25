# TraceLock

A local evidence console for simulated security logs. Demo data and live ingestion use separate ledgers. Only use synthetic data.

![Dashboard](dashboard.png)

## Run the demo

Extract the zip, open a terminal in the folder containing this file and use Python 3.12 with venv, pip and SQLite JSON support.

    python start.py

On macOS/Linux you may need python3. On Windows use py -3.12 start.py. The launcher installs requirements in .venv on first use, requiring internet access, then runs the server. Open http://127.0.0.1:3000 in a browser. Use --port 3045 if needed. Stop with Ctrl+C. Subsequent launches retain the log. To create an independent demo, point TL_HOME at a new empty directory.

For manual installation, activate a Python virtual environment and run the following.

    python -m pip install -r requirements.txt
    python app.py --demo

Omit --demo for an empty live collector. Use a single process and one writer. Keep the loopback binding. This prototype has no user authentication. Anyone who can reach it can query the log and send events. Do not publish it.

## Five-minute walkthrough

1. Open Overview and select Verify chain. The fresh demo has 1,240 synthetic records, simulated observation times over the prior day and 13 signed checkpoints at the default interval. Inspect the most recent checkpoint in Checkpoints.
2. In Event explorer, select Redacted. Open #1239 to see the marker and rule counts. Reset, select Consistency warning and inspect the two clocks on #1238. Use Export report to download filtered rows plus the full verification result. Reports are unsigned snapshots and may contain personal data.
3. In Tamper lab select Modify event. The copy fails at #620. Delete record finds a missing position. Truncate tail conflicts with the signed head. Insert record fails the link check. Return to Overview and verify the original. Each simulation uses a new SQLite in-memory backup.
4. To show live traffic, from another activated terminal run **python generator.py --count 100 --delay 0.2**. The dashboard refreshes every five seconds. As new events arrive, the unsigned tail is shown until a batch crosses the next 100-event boundary. Use --url for a nondefault port. The generator accepts positive delays in seconds.
5. Open presentation.html locally and use arrow keys. Review REPORT.md for limitations, viva questions and results. The dashboard and slides require no CDN.

## API and tests

Open /docs for the interactive schema. POST /api/v1/events accepts one JSON object or 1–100 objects per array, with Content-Length up to 1 MiB. Do not supply observed_timestamp. Example input follows. An old timestamp will generate a warning.

    {
      "event_id":"AUTH-125","source_id":"auth-service","source_epoch":"boot-a",
      "source_sequence":125,"timestamp":"2026-12-22T10:30:00Z",
      "actor":"student_104","action":"login_failed","severity":"warning",
      "attributes":{"authorization":"Bearer synthetic-example"}
    }

GET /api/v1/events accepts source, severity, q, start, end, limit and offset. Times must include offsets. GET /api/v1/health shows source freshness. GET /api/v1/checkpoints validates signatures. POST /api/v1/verify verifies the chain. GET /api/v1/snapshot powers the dashboard. POST /api/v1/simulate/{edit,delete,insert,truncate} tests a copy. A 201 response with checkpoint_error true means the write committed and signing failed. Investigate before further writes. Do not automatically resend.

Run in the activated environment.

    python -m unittest -v
    python evaluate.py
    python ledger.py .local/demo

The last command uses only the database and trusted public material. Exit codes are 0 for fully verified, 1 for integrity failure, 2 for empty or unsigned tail. Use --anchors PATH to select the directory containing public.key and checkpoint JSON files. Run evaluate.py from this directory to replace manifest.json and results.json with your measurements. It creates separate temporary databases. The optional smoke.py uses Playwright Chromium against a fresh running demo, overwriting dashboard.png and simulation.png. Install playwright separately and run python -m playwright install chromium. Set TL_URL or CHROMIUM to override the URL or executable.

## Configuration

Set environment variables before starting. TL_HOME defaults to .local beside app.py, with demo and live subfolders. TL_ANCHORS redirects the anchors directory to a separate base, also split by demo/live. Configure this before initializing a ledger. TL_INTERVAL defaults to 100 events, TL_DRIFT to 60 seconds and TL_SILENCE to 3600 seconds. TL_FIELDS adds comma-separated sensitive field names. Keep settings stable throughout an experiment. A source is marked silent based on its last message, including heartbeat events. Demo sources naturally age when the generator stops.

Back up data using SQLite's backup API or a clean shutdown. Preserve the independent checkpoint archive and trusted public key. Never include private.key when sharing evidence. See REPORT.md before changing keys.
