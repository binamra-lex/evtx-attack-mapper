"""store.py - tiny SQLite store shared by the engine (writer) and the web API (reader)."""
import json
import math
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS matches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  detected_at REAL, event_time TEXT, rule_id TEXT, rule_name TEXT,
  technique TEXT, technique_name TEXT, tactic TEXT, severity TEXT,
  computer TEXT, event_id INTEGER, scenario TEXT, details TEXT, channel TEXT
);
CREATE TABLE IF NOT EXISTS ticks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL, scenario TEXT, events INTEGER, matches INTEGER, high INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_matches_tech ON matches(technique);
"""
RANGES = {"1h": 3600, "24h": 86400, "7d": 604800, "30d": 2592000}


class Store:
    def __init__(self, path: str):
        self.path = path
        with self._conn() as c:
            c.executescript(SCHEMA)
            for table, col, ddl in [("matches", "channel", "TEXT"), ("ticks", "high", "INTEGER DEFAULT 0")]:
                cols = [r[1] for r in c.execute(f"PRAGMA table_info({table})")]
                if col not in cols:  # database created by an older version
                    c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")

    def _conn(self):
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        return c

    def reset(self):
        with self._conn() as c:
            c.execute("DELETE FROM matches")
            c.execute("DELETE FROM ticks")

    def add_tick(self, scenario, events, matches):
        now = time.time()
        high = sum(1 for m in matches if m["severity"] in ("high", "critical"))
        with self._conn() as c:
            c.execute("INSERT INTO ticks(ts,scenario,events,matches,high) VALUES (?,?,?,?,?)",
                      (now, scenario, events, len(matches), high))
            c.executemany(
                "INSERT INTO matches(detected_at,event_time,rule_id,rule_name,technique,technique_name,"
                "tactic,severity,computer,event_id,scenario,details,channel) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(now, m["time"], m["rule_id"], m["rule_name"], m["technique"], m["technique_name"],
                  m["tactic"], m["severity"], m["computer"], m["event_id"], scenario,
                  json.dumps(m["details"]), m.get("channel")) for m in matches])

    # ---------- read side (used by the API) ----------
    def recent_matches(self, limit=50, since_id=0):
        with self._conn() as c:
            rows = c.execute("SELECT * FROM matches WHERE id>? ORDER BY id DESC LIMIT ?",
                             (since_id, limit)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["details"] = json.loads(d["details"] or "{}")
            out.append(d)
        return out

    def summary(self):
        with self._conn() as c:
            q = lambda sql: [dict(r) for r in c.execute(sql).fetchall()]
            one = lambda sql: c.execute(sql).fetchone()
            ev = one("SELECT COALESCE(SUM(events),0) n, COUNT(*) t FROM ticks")
            return {
                "total_matches": one("SELECT COUNT(*) n FROM matches")["n"],
                "high_risk": one("SELECT COUNT(*) n FROM matches WHERE severity IN ('high','critical')")["n"],
                "total_events": ev["n"],
                "total_ticks": ev["t"],
                "unique_techniques": one("SELECT COUNT(DISTINCT technique) n FROM matches")["n"],
                "by_technique": q("SELECT technique, technique_name, tactic, COUNT(*) count FROM matches "
                                  "GROUP BY technique ORDER BY count DESC"),
                "by_tactic": q("SELECT tactic, COUNT(*) count FROM matches GROUP BY tactic ORDER BY count DESC"),
                "by_severity": q("SELECT severity, COUNT(*) count FROM matches GROUP BY severity"),
                "by_host": q("SELECT computer, COUNT(*) count FROM matches GROUP BY computer "
                             "ORDER BY count DESC LIMIT 10"),
                "by_rule": q("SELECT rule_id, rule_name, COUNT(*) count FROM matches GROUP BY rule_id "
                             "ORDER BY count DESC"),
            }

    def timeline(self, last=60):
        with self._conn() as c:
            rows = c.execute("SELECT ts, scenario, events, matches FROM ticks ORDER BY id DESC LIMIT ?",
                             (last,)).fetchall()
        return [dict(r) for r in reversed(rows)]

    def trend(self, range_key="24h", min_bucket=1.0, max_points=30):
        """Events/detections per time bucket for the chart. Always fits the data we actually have:
        if only 5 minutes of history exist, the '24h' chart shows those 5 minutes."""
        window = RANGES.get(range_key, 86400)
        now = time.time()
        with self._conn() as c:
            first = c.execute("SELECT MIN(ts) m FROM ticks").fetchone()["m"]
            if first is None:
                return {"range": range_key, "points": [], "start": now, "end": now}
            start = max(now - window, first)
            rows = c.execute("SELECT ts, events, matches, high FROM ticks WHERE ts>=? ORDER BY ts", (start,)).fetchall()
        span = max(now - start, 1.0)
        bucket = max(span / max_points, min_bucket)
        n = max(1, min(max_points, math.ceil(span / bucket)))
        pts = [{"ts": start + bucket * (i + 0.5), "events": 0, "matches": 0, "high": 0} for i in range(n)]
        for r in rows:
            i = min(n - 1, int((r["ts"] - start) / bucket))
            pts[i]["events"] += r["events"]; pts[i]["matches"] += r["matches"]; pts[i]["high"] += r["high"] or 0
        return {"range": range_key, "start": start, "end": now, "bucket_seconds": bucket, "points": pts}
