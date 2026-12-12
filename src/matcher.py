"""
matcher.py
Takes parsed events (from parser.py) and a list of rules (rules/*.json)
and returns every match: which rule fired, on which event, mapped to which
ATT&CK technique ID.

Condition keys supported in a rule's "conditions" dict:
  "<Field>_contains"          : field contains substring (case-insensitive)
  "<Field>_contains_any"      : field contains any of a list of substrings
  "<Field>_endswith"          : field ends with substring
  "<Field>_endswith_any"      : field ends with any of a list of substrings
  "<Field>"                   : exact match (case-insensitive)

A rule with channel/event_id set only matches events from that channel+ID.
An empty "conditions" dict means: match on event_id/channel alone (e.g. "any
4625 logon failure is interesting", no extra field filtering needed).
"""

import json


def load_rules(path: str) -> list:
    with open(path, "r") as f:
        return json.load(f)


def _field_value(event: dict, field: str):
    return event.get("EventData", {}).get(field)


def _check_condition(event: dict, key: str, expected) -> bool:
    if key.endswith("_contains_any"):
        field = key[: -len("_contains_any")]
        value = _field_value(event, field) or ""
        return any(opt.lower() in value.lower() for opt in expected)

    if key.endswith("_endswith_any"):
        field = key[: -len("_endswith_any")]
        value = _field_value(event, field) or ""
        return any(value.lower().endswith(opt.lower()) for opt in expected)

    if key.endswith("_contains"):
        field = key[: -len("_contains")]
        value = _field_value(event, field) or ""
        return expected.lower() in value.lower()

    if key.endswith("_endswith"):
        field = key[: -len("_endswith")]
        value = _field_value(event, field) or ""
        return value.lower().endswith(expected.lower())

    # exact match
    value = _field_value(event, key) or ""
    return value.lower() == str(expected).lower()


def rule_matches(event: dict, rule: dict) -> bool:
    if rule.get("event_id") is not None and event.get("EventID") != rule["event_id"]:
        return False
    if rule.get("channel") and event.get("Channel") != rule["channel"]:
        return False
    for key, expected in rule.get("conditions", {}).items():
        if not _check_condition(event, key, expected):
            return False
    return True


def match_events(events, rules: list):
    """Generator of match dicts: {rule_id, rule_name, technique, event}"""
    for event in events:
        if event.get("EventID") is None:
            continue
        for rule in rules:
            if rule_matches(event, rule):
                yield {
                    "rule_id": rule["id"],
                    "rule_name": rule["name"],
                    "technique": rule["technique"],
                    "event_id": event["EventID"],
                    "time": event.get("TimeCreated"),
                    "computer": event.get("Computer"),
                }
