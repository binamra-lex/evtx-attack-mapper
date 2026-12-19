"""engine.py - every `tick` seconds: pull a batch of events, match them, save the results."""
import threading
import time

from matcher import RuleSet, match_events


class Engine:
    def __init__(self, source, rules_path, store, tick=10.0):
        self.source = source
        self.ruleset = RuleSet(rules_path)
        self.rules_path = rules_path
        self.store = store
        self.tick = tick
        self.stop_event = threading.Event()
        self.started_at = None
        self.paused = False
        self._accum = 0.0      # seconds spent analysing before the current run stretch
        self._since = None     # when the current run stretch began (None while paused)
        self.state = {"ticks": 0, "last_scenario": None, "last_name": None, "last_tactic": None,
                      "progress": 0, "total": 0, "rules_reloaded_at": None, "last_error": None}

    # ---- start / pause ----
    def pause(self):
        if not self.paused:
            if self._since:
                self._accum += time.time() - self._since
            self._since, self.paused = None, True

    def resume(self):
        if self.paused:
            self._since, self.paused = time.time(), False

    def analysis_seconds(self):
        return self._accum + (time.time() - self._since if self._since else 0.0)

    # ---- one cycle ----
    def tick_once(self):
        if self.ruleset.reload_if_changed():
            self.state["rules_reloaded_at"] = time.time()
        batch = self.source.next_batch()
        matches = list(match_events(batch["events"], self.ruleset.rules))
        self.store.add_tick(batch["scenario"], len(batch["events"]), matches)
        self.state.update(ticks=self.state["ticks"] + 1, last_scenario=batch["scenario"],
                          last_name=batch["name"], last_tactic=batch["tactic"],
                          progress=batch["progress"], total=batch["total"],
                          last_error=getattr(self.source, "last_error", None))
        return batch, matches

    def run_forever(self):
        self.started_at = time.time()
        if not self.paused:
            self._since = self.started_at
        while not self.stop_event.is_set():
            if not self.paused:
                try:
                    self.tick_once()
                except Exception as exc:  # never let one bad tick kill the loop
                    self.state["last_error"] = repr(exc)
            self.stop_event.wait(self.tick)

    def start_thread(self):
        t = threading.Thread(target=self.run_forever, daemon=True)
        t.start()
        return t

    def status(self):
        return {"mode": self.source.mode, "tick_seconds": self.tick, "running": not self.paused,
                "paused": self.paused, "started_at": self.started_at, "rules_loaded": len(self.ruleset.rules),
                "rules_path": self.rules_path, "batch": getattr(self.source, "batch", None),
                "analysis_seconds": self.analysis_seconds(), **self.state}
