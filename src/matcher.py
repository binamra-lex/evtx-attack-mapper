"""
matcher.py
Takes parsed events (from parser.py) and a list of rules (rules/*.json)
and returns every match: which rule fired, on which event, mapped to which
ATT&CK technique ID.

Rule fields:
  id, name, technique, technique_name, tactic, severity   (labels shown in the dashboard)
  event_id  or  event_ids [..]   which Event ID(s) to look at
  channel / provider             optional extra filters (ETW traces have a provider but no channel)
  conditions                     dict, ALL must pass:

Condition keys:
  "<Field>_contains"       substring (case-insensitive)
  "<Field>_contains_any"   any substring of a list
  "<Field>_endswith"       / "<Field>_endswith_any"
  "<Field>_startswith"     / "<Field>_startswith_any"
  "<Field>"                exact match (case-insensitive)
An empty "conditions" dict = match on event id / channel alone.

RuleSet re-reads the rules file whenever it changes on disk, so you can edit
rules while the engine is running and they apply on the next cycle.
"""

import json
import os

DETAIL_FIELDS = ["Image", "CommandLine", "ParentImage", "User", "TargetImage", "GrantedAccess",
                 "TargetObject", "TargetFilename", "PipeName", "ImageLoaded", "ShareName",
                 "RelativeTargetName", "IpAddress", "TargetUserName", "LogonType",
                 "DestinationIp", "DestinationPort", "jobTitle", "url",
                 "SubjectUserName", "SubjectDomainName"]

_SUFFIXES = ["_contains_any", "_endswith_any", "_startswith_any", "_contains", "_endswith", "_startswith"]


def load_rules(path: str) -> list:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


class RuleSet:
    def __init__(self, path: str):
        self.path = path
        self.rules = []
        self._mtime = None
        self.reload_if_changed()

    def reload_if_changed(self) -> bool:
        mtime = os.path.getmtime(self.path)
        if mtime == self._mtime:
            return False
        try:
            self.rules = load_rules(self.path)
            self._mtime = mtime
            return True
        except (json.JSONDecodeError, OSError):
            return False  # half-saved file: keep the old rules, try again next cycle


def _field_value(event: dict, field: str):
    return event.get("EventData", {}).get(field)


def _check_condition(event: dict, key: str, expected) -> bool:
    for suffix in _SUFFIXES:
        if key.endswith(suffix):
            field = key[: -len(suffix)]
            value = (_field_value(event, field) or "").lower()
            opts = expected if isinstance(expected, list) else [expected]
            opts = [str(o).lower() for o in opts]
            if suffix.startswith("_contains"):
                return any(o in value for o in opts)
            if suffix.startswith("_endswith"):
                return any(value.endswith(o) for o in opts)
            return any(value.startswith(o) for o in opts)
    value = _field_value(event, key) or ""
    return value.lower() == str(expected).lower()


def rule_matches(event: dict, rule: dict) -> bool:
    ids = rule.get("event_ids")
    if ids is None and rule.get("event_id") is not None:
        ids = [rule["event_id"]]
    if ids is not None and event.get("EventID") not in ids:
        return False
    if rule.get("channel") and event.get("Channel") != rule["channel"]:
        return False
    if rule.get("provider") and event.get("Provider") != rule["provider"]:
        return False
    for key, expected in rule.get("conditions", {}).items():
        if not _check_condition(event, key, expected):
            return False
    return True


def _details(event: dict, rule: dict) -> dict:
    wanted = [k for k in (rule.get("conditions") or {})]
    fields = []
    for k in wanted:
        for s in _SUFFIXES:
            if k.endswith(s):
                k = k[: -len(s)]
                break
        fields.append(k)
    out = {}
    for f in fields + DETAIL_FIELDS:
        v = _field_value(event, f)
        if v and f not in out and len(out) < 6:
            out[f] = v[:200]
    return out


def match_events(events, rules: list):
    """Generator of match dicts."""
    for event in events:
        if event.get("EventID") is None:
            continue
        for rule in rules:
            if rule_matches(event, rule):
                yield {
                    "rule_id": rule["id"],
                    "rule_name": rule["name"],
                    "technique": rule["technique"],
                    "technique_name": rule.get("technique_name", ""),
                    "tactic": rule.get("tactic", ""),
                    "severity": rule.get("severity", "medium"),
                    "event_id": event["EventID"],
                    "time": event.get("TimeCreated"),
                    "computer": event.get("Computer"),
                    "channel": event.get("Channel") or event.get("Provider"),
                    "details": _details(event, rule),
                }
