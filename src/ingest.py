"""
ingest.py
One-time (or occasional) step: convert a folder of .evtx files into a fast
JSONL cache that the replay engine reads.

Why a cache? Reading .evtx with python-evtx is slow (hundreds of events per
second). The replay engine needs to stream events every few seconds, so we
parse each file ONCE here and replay from plain JSON lines afterwards.

Output:
    data/events/<scenario_id>.jsonl     one parsed event per line
    data/manifest.json                  list of scenarios (one per .evtx file)

A "scenario" = one .evtx file = one recorded attack/test. Its tactic is taken
from the folder it lives in (e.g. "Credential Access", "Lateral Movement").

Usage:
    python src/ingest.py --samples sample_data/attack_samples --out data --max-records 1500
"""

import argparse
import json
import os
import re
import sys
from multiprocessing import Pool

sys.path.insert(0, os.path.dirname(__file__))
from parser import parse_evtx_file  # noqa: E402


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def _ingest_one(args):
    path, root, out_dir, max_records = args
    rel = os.path.relpath(path, root)
    parts = rel.split(os.sep)
    tactic = parts[0] if len(parts) > 1 else "Uncategorized"
    name = os.path.splitext(os.path.join(*parts[1:]) if len(parts) > 1 else parts[0])[0]
    scenario_id = _slug(f"{tactic}_{name}")[:120]
    out_path = os.path.join(out_dir, "events", scenario_id + ".jsonl")

    count = 0
    errors = 0
    try:
        with open(out_path, "w", encoding="utf-8") as f:
            for ev in parse_evtx_file(path, max_records=max_records):
                if ev.get("_parse_error") or ev.get("EventID") is None:
                    errors += 1
                    continue
                f.write(json.dumps(ev) + "\n")
                count += 1
    except Exception as exc:
        return {"id": scenario_id, "error": str(exc)[:200], "source": rel}

    return {
        "id": scenario_id,
        "tactic": tactic,
        "name": name.replace(os.sep, " / "),
        "source": rel.replace(os.sep, "/"),
        "events": count,
        "skipped": errors,
        "file": f"events/{scenario_id}.jsonl",
    }


def ingest_file(path: str, out_dir: str, tactic: str = "Uploaded", max_records: int = 1500):
    """Parse ONE .evtx into the cache and register it in manifest.json. Returns the manifest entry."""
    os.makedirs(os.path.join(out_dir, "events"), exist_ok=True)
    name = os.path.splitext(os.path.basename(path))[0]
    scenario_id = _slug(f"{tactic}_{name}")[:120]
    rel = f"events/{scenario_id}.jsonl"
    count = 0
    with open(os.path.join(out_dir, rel), "w", encoding="utf-8") as f:
        for ev in parse_evtx_file(path, max_records=max_records):
            if ev.get("_parse_error") or ev.get("EventID") is None:
                continue
            f.write(json.dumps(ev) + "\n")
            count += 1
    entry = {"id": scenario_id, "tactic": tactic, "name": name, "source": os.path.basename(path),
             "events": count, "skipped": 0, "file": rel}
    mpath = os.path.join(out_dir, "manifest.json")
    manifest = json.load(open(mpath)) if os.path.exists(mpath) else []
    manifest = [m for m in manifest if m["id"] != scenario_id] + ([entry] if count else [])
    with open(mpath, "w") as f:
        json.dump(manifest, f, indent=2)
    return entry


def ingest(samples_dir: str, out_dir: str, max_records: int = 1500, workers: int = 8):
    os.makedirs(os.path.join(out_dir, "events"), exist_ok=True)
    files = []
    for dirpath, _, names in os.walk(samples_dir):
        for n in names:
            if n.lower().endswith(".evtx"):
                files.append(os.path.join(dirpath, n))
    files.sort()
    print(f"[*] Ingesting {len(files)} .evtx files (cap {max_records} records each) ...")

    jobs = [(p, samples_dir, out_dir, max_records) for p in files]
    with Pool(workers) as pool:
        results = pool.map(_ingest_one, jobs, chunksize=2)

    ok = [r for r in results if "error" not in r and r["events"] > 0]
    bad = [r for r in results if "error" in r]
    empty = [r for r in results if "error" not in r and r["events"] == 0]
    for r in empty:
        os.remove(os.path.join(out_dir, r["file"]))
    manifest = sorted(ok, key=lambda r: (r["tactic"], r["name"]))
    with open(os.path.join(out_dir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)

    print(f"[+] {len(ok)} scenarios, {sum(r['events'] for r in ok)} events -> {out_dir}/manifest.json")
    if empty:
        print(f"[!] {len(empty)} files had no usable events (skipped)")
    for r in bad:
        print(f"[!] failed: {r['source']}: {r['error']}")
    return manifest


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Convert .evtx files into a JSONL replay cache")
    ap.add_argument("--samples", default="sample_data/attack_samples")
    ap.add_argument("--out", default="data")
    ap.add_argument("--max-records", type=int, default=1500)
    ap.add_argument("--workers", type=int, default=8)
    a = ap.parse_args()
    ingest(a.samples, a.out, a.max_records, a.workers)
