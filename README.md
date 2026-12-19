# evtx-attack-mapper

Parses Windows Event Log (`.evtx`) files, matches events against a set of
detection rules, and maps the matches to **MITRE ATT&CK** technique IDs —
producing a heatmap layer you can load straight into
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).

```
.evtx file  -->  parser.py  -->  matcher.py + rules/*.json  -->  navigator_export.py
                 (raw XML      (field conditions per rule,        (Navigator-ready
                  -> dicts)      tagged with technique IDs)         heatmap JSON)
```

## Live dashboard mode (new)

A background engine feeds events through the rules every few seconds and stores
the detections in SQLite; a small web API serves them to a dashboard.

```
recorded attack logs (.evtx)            real Windows event log (optional)
        |  src/ingest.py (once)                  |
        v                                        v
 data/events/*.jsonl  --->  ReplaySource  /  LiveSource   (src/sources.py)
                                  |   every N seconds: next batch of events
                                  v
                    engine.py  --  matcher.py + rules/sample_rules.json (hot-reloaded)
                                  |
                                  v
                    store.py (output/detections.db)  --->  server.py (Flask JSON API)  --->  dashboard
```

```bash
pip install -r requirements.txt
python run.py                      # replay mode, 1 cycle / 10 s, http://127.0.0.1:5000
python run.py --tick 3 --batch 40  # faster
python run.py --fresh              # wipe old detections first
python run.py --source live        # Windows only, run terminal as Administrator (untested)
```

The dashboard (`static/index.html`) has Dashboard, Mappings, Detections, Reports, Settings and About pages. Quick Actions: **Start/Pause Analysis**, **Load EVTX Files** (your own logs, e.g. exported from Event Viewer) and **Generate Report**.

Edit `rules/sample_rules.json` while it runs: it is re-read automatically each cycle.

### API endpoints (what the dashboard uses)

| Endpoint | Returns |
|---|---|
| `/api/status` | mode, cycles run, rules loaded, scenario being replayed + progress |
| `/api/summary` | totals + counts by technique / tactic / severity / host / rule |
| `/api/matches?limit=50&since_id=0` | newest detections with event details |
| `/api/timeline?last=60` | per-cycle events + detections |
| `/api/trend?range=1h\|24h\|7d\|30d` | events + detections over time, bucketed for the Event Trend chart |
| `/api/rules` | the loaded rules |
| `/api/layer` | live ATT&CK Navigator layer of everything detected so far |
| `GET /api/report` | downloadable HTML detection report |
| `POST /api/control` | `{"action":"pause"}` or `{"action":"resume"}` |
| `POST /api/upload` | upload `.evtx` files (multipart field `files`); they play next |
| `POST /api/reset` | clear detections |

### Where the data comes from

`sample_data/demo_samples/` holds 24 real attack recordings (from
[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)), already converted into
`data/events/`. To use more: put `.evtx` files (in one folder per tactic) into a directory and run
`python src/ingest.py --samples <dir> --out data`. Replay then picks them up automatically.

## One-shot mode (original)

## Why

Security teams commonly need to answer "what ATT&CK techniques does this
log cover / did we actually detect in this incident". This is a minimal,
hackable version of that workflow — no SIEM required, pure Python.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

```bash
python main.py --evtx sample_data/sample_logon_failures.evtx \
               --rules rules/sample_rules.json \
               --out output/
```

This writes to `output/`:
- `matches.json` — every rule hit, with the event's timestamp, host, and the ATT&CK technique it maps to
- `navigator_layer.json` — drag this file into [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) to see a heatmap of what was detected

Try it against the included sample first to confirm your environment works:

```bash
python main.py --evtx sample_data/sample_logon_failures.evtx --out output/
# Expect: 1 match -> T1110 (Brute Force), from a 4625 logon-failure event
```

## Project layout

```
evtx-attack-mapper/
├── main.py                  # CLI entry point
├── src/
│   ├── parser.py             # .evtx -> list of plain dicts
│   ├── matcher.py            # dicts + rules -> list of matches
│   └── navigator_export.py   # matches -> ATT&CK Navigator layer JSON
├── run.py                   # NEW: live engine + web API
├── src/ (also: engine, sources, store, server, ingest)
├── rules/
│   └── sample_rules.json     # 20 rules with tactic + severity labels
├── sample_data/
│   └── sample_logon_failures.evtx   # real sample log to test against
└── requirements.txt
```

## Writing your own rules

Each rule in `rules/*.json` looks like:

```json
{
  "id": "R001",
  "name": "PowerShell Encoded Command",
  "technique": "T1059.001",
  "event_id": 1,
  "channel": "Microsoft-Windows-Sysmon/Operational",
  "conditions": {
    "Image_endswith": "powershell.exe",
    "CommandLine_contains_any": ["-enc", "-EncodedCommand"]
  }
}
```

Supported condition suffixes: `_contains`, `_contains_any`, `_endswith`,
`_endswith_any`, or an exact-match key with no suffix. Fields are whatever
`Name="..."` attributes show up under `<EventData>` in the raw XML for that
event (use `python src/parser.py yourfile.evtx` to dump raw parsed events
and see what fields are available for a given Event ID).

## Where to get more sample data

- [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) — hundreds of evtx files, one attack technique each
- [Security-Datasets (Mordor)](https://github.com/OTRF/Security-Datasets) — logs from real atomic-test executions, labeled by ATT&CK technique
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) — run these yourself on a test VM to generate fresh logs for techniques not covered yet

## Roadmap ideas

- Swap the hand-rolled matcher for [pySigma](https://github.com/SigmaHQ/pySigma) to run the full public [SigmaHQ](https://github.com/SigmaHQ/sigma) ruleset
- Add a small Flask/Streamlit dashboard instead of raw JSON output
- Score coverage against the full ATT&CK matrix using [DeTT&CT](https://github.com/rabobank-cdc/DeTTECT)
