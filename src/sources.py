"""
sources.py - where events come from. An engine only needs `next_batch()`:

    {"scenario": id, "name": str, "tactic": str, "events": [event dicts]}

ReplaySource : replays the recorded attack logs (data/events/*.jsonl) a few events at a time
LiveSource   : reads the REAL Windows event log of the machine it runs on (Windows + admin only)
"""
import json
import os
import random
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(__file__))
from parser import parse_record_xml  # noqa: E402


class ReplaySource:
    mode = "replay"

    def __init__(self, data_dir="data", batch=25, seed=None):
        self.data_dir = data_dir
        self.batch = batch
        self.rng = random.Random(seed)
        with open(os.path.join(data_dir, "manifest.json")) as f:
            self.manifest = json.load(f)
        self.queue = []
        self.current = None
        self.events = []
        self.cursor = 0

    def add_scenario(self, entry, play_next=True):
        """Add a freshly ingested log to the rotation (used by the Load EVTX Files button)."""
        self.manifest = [m for m in self.manifest if m["id"] != entry["id"]] + [entry]
        self.queue = [m for m in self.queue if m["id"] != entry["id"]]
        if play_next:
            self.queue.append(entry)   # queue is popped from the end -> plays next
            self.current = None        # stop the current scenario at the next cycle

    def _next_scenario(self):
        if not self.queue:
            self.queue = list(self.manifest)
            self.rng.shuffle(self.queue)
        self.current = self.queue.pop()
        with open(os.path.join(self.data_dir, self.current["file"]), encoding="utf-8") as f:
            self.events = [json.loads(line) for line in f]
        self.cursor = 0

    def next_batch(self):
        if self.current is None or self.cursor >= len(self.events):
            self._next_scenario()
        chunk = self.events[self.cursor: self.cursor + self.batch]
        self.cursor += self.batch
        return {"scenario": self.current["id"], "name": self.current["name"],
                "tactic": self.current["tactic"], "events": chunk,
                "progress": min(self.cursor, len(self.events)), "total": len(self.events)}


class LiveSource:
    """UNTESTED against a real machine (needs Windows + an Administrator terminal for Security log).
    Uses the built-in `wevtutil` tool, so no extra Python packages are needed."""
    mode = "live"
    DEFAULT_CHANNELS = ["Security", "Microsoft-Windows-Sysmon/Operational",
                        "Microsoft-Windows-PowerShell/Operational"]

    def __init__(self, channels=None, max_per_poll=300):
        self.channels = channels or self.DEFAULT_CHANNELS
        self.max_per_poll = max_per_poll
        self.last_id = {}
        self.last_error = None

    def _query(self, channel, query=None, count=None, newest_first=False):
        cmd = ["wevtutil", "qe", channel, "/f:xml"]
        if query:
            cmd.append(f"/q:{query}")
        if count:
            cmd.append(f"/c:{count}")
        if newest_first:
            cmd.append("/rd:true")
        res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if res.returncode != 0:
            self.last_error = f"{channel}: {res.stderr.strip()[:150]}"
            return []
        return re.findall(r"<Event .*?</Event>", res.stdout, flags=re.DOTALL)

    def next_batch(self):
        events = []
        for ch in self.channels:
            if ch not in self.last_id:  # first run: start "from now", ignore history
                latest = self._query(ch, count=1, newest_first=True)
                self.last_id[ch] = parse_record_xml(latest[0])["RecordID"] if latest else 0
                continue
            q = f"*[System[EventRecordID>{self.last_id[ch]}]]"
            for xml in self._query(ch, query=q, count=self.max_per_poll):
                try:
                    ev = parse_record_xml(xml)
                except Exception:
                    continue
                if ev["RecordID"]:
                    self.last_id[ch] = max(self.last_id[ch], ev["RecordID"])
                events.append(ev)
        return {"scenario": "live", "name": "Live Windows event log", "tactic": "",
                "events": events, "progress": len(events), "total": len(events)}
