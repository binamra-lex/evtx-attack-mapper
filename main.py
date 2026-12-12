#!/usr/bin/env python3
"""
evtx-attack-mapper
Parse a Windows .evtx log, match events against detection rules, map hits
to MITRE ATT&CK technique IDs, and export an ATT&CK Navigator heatmap layer.

Usage:
    python main.py --evtx path/to/file.evtx --rules rules/sample_rules.json --out output/

Outputs (written to --out):
    matches.json     every individual rule hit, with event time + technique
    navigator_layer.json   drag-and-drop file for https://mitre-attack.github.io/attack-navigator/
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from parser import parse_evtx_file
from matcher import load_rules, match_events
from navigator_export import save_layer


def main():
    ap = argparse.ArgumentParser(description="Map EVTX logs to MITRE ATT&CK techniques")
    ap.add_argument("--evtx", required=True, help="Path to a .evtx file")
    ap.add_argument("--rules", default="rules/sample_rules.json", help="Path to rules JSON")
    ap.add_argument("--out", default="output", help="Output directory")
    ap.add_argument("--layer-name", default="EVTX Detection Results")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)

    print(f"[*] Parsing {args.evtx} ...")
    events = list(parse_evtx_file(args.evtx))
    print(f"[*] Parsed {len(events)} event records")

    print(f"[*] Loading rules from {args.rules} ...")
    rules = load_rules(args.rules)
    print(f"[*] Loaded {len(rules)} rules")

    matches = list(match_events(events, rules))
    print(f"[*] Found {len(matches)} matches")

    matches_path = os.path.join(args.out, "matches.json")
    with open(matches_path, "w") as f:
        json.dump(matches, f, indent=2)
    print(f"[+] Wrote {matches_path}")

    layer_path = os.path.join(args.out, "navigator_layer.json")
    save_layer(matches, layer_path, args.layer_name)
    print(f"[+] Wrote {layer_path}  (import this into https://mitre-attack.github.io/attack-navigator/)")

    if matches:
        print("\n[*] Summary (technique: hit count):")
        seen = {}
        for m in matches:
            seen[m["technique"]] = seen.get(m["technique"], 0) + 1
        for tech, count in sorted(seen.items()):
            print(f"    {tech}: {count}")
    else:
        print("\n[*] No matches — try a different sample evtx or loosen the rules.")


if __name__ == "__main__":
    main()
