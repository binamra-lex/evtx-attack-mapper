# evtx-attack-mapper

Parses Windows Event Log (`.evtx`) files, matches events against detection rules, and maps the hits to **MITRE ATT&CK** techniques — producing a heatmap layer you can load into [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).

## Install

```bash
pip install -r requirements.txt
```

## Usage

### Live dashboard mode

```bash
python run.py                      # replay mode, http://127.0.0.1:5000
python run.py --tick 3 --batch 40  # faster replay
python run.py --fresh              # wipe old detections first
python run.py --source live        # Windows only, run as Administrator
```

Replays recorded attack logs from `data/events/`, matches them against `rules/sample_rules.json` (hot-reloads on edit), and serves live results to a dashboard — Dashboard, Mappings, Detections, Reports, Settings, About.

### One-shot mode (CLI)

```bash
python main.py --evtx sample_data/sample_logon_failures.evtx \
               --rules rules/sample_rules.json \
               --out output/
```

Writes `matches.json` (every rule hit) and `navigator_layer.json` (drag into ATT&CK Navigator) to `output/`.
