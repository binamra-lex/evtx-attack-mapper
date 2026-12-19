#!/usr/bin/env python3
"""
run.py - start the live engine + web API.

  python run.py                       replay recorded attacks, one cycle every 10 s, http://127.0.0.1:5000
  python run.py --tick 3 --batch 40   faster / bigger batches
  python run.py --source live         read THIS Windows machine's real event log (admin terminal, Windows only)
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "src"))

from engine import Engine      # noqa: E402
from server import create_app  # noqa: E402
from sources import LiveSource, ReplaySource  # noqa: E402
from store import Store        # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", choices=["replay", "live"], default="replay")
    ap.add_argument("--tick", type=float, default=10.0, help="seconds between cycles")
    ap.add_argument("--batch", type=int, default=25, help="events per cycle (replay)")
    ap.add_argument("--rules", default=os.path.join(HERE, "rules", "sample_rules.json"))
    ap.add_argument("--data", default=os.path.join(HERE, "data"))
    ap.add_argument("--db", default=os.path.join(HERE, "output", "detections.db"))
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--paused", action="store_true", help="start paused; press Start Analysis in the dashboard")
    ap.add_argument("--fresh", action="store_true", help="wipe old detections on start")
    a = ap.parse_args()

    os.makedirs(os.path.dirname(a.db), exist_ok=True)
    store = Store(a.db)
    if a.fresh:
        store.reset()
    source = ReplaySource(a.data, batch=a.batch) if a.source == "replay" else LiveSource()
    engine = Engine(source, a.rules, store, tick=a.tick)
    if a.paused:
        engine.pause()
    engine.start_thread()
    print(f"[*] {a.source} mode, 1 cycle every {a.tick}s, {len(engine.ruleset.rules)} rules")
    print(f"[+] Dashboard/API: http://127.0.0.1:{a.port}   (edit {a.rules} any time - it hot-reloads)")
    create_app(engine, store, a.data).run(host="127.0.0.1", port=a.port, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
