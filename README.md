
<img width="1672" height="941" alt="EVTX Mapper Cybersecurity Dashboard" src="https://github.com/user-attachments/assets/a4cc9ea0-f0ee-4a08-996c-69f34e739629" />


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
├── rules/
│   └── sample_rules.json     # 9 example rules covering common techniques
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

- Swap the hand-rolled matcher for [pySigma](https://github.com/SigmaHQ/pySigma) to run the full public [SigmaHQ](https://github.com/SigmaHQ/sigma) ruleset instead of the 9 sample rules here
- Add a small Flask/Streamlit dashboard instead of raw JSON output
- Score coverage against the full ATT&CK matrix using [DeTT&CT](https://github.com/rabobank-cdc/DeTTECT)
