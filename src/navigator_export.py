"""
navigator_export.py
Turns a list of matches (each with a "technique" ATT&CK ID) into a layer file
that can be dragged-and-dropped straight into MITRE ATT&CK Navigator
(https://mitre-attack.github.io/attack-navigator/) to show a heatmap of
which techniques were observed in the log, and how many times.
"""

import json
from collections import Counter


def build_layer(matches, layer_name="EVTX Detection Results"):
    counts = Counter(m["technique"] for m in matches)
    max_count = max(counts.values()) if counts else 1

    techniques = []
    for tech_id, count in counts.items():
        techniques.append({
            "techniqueID": tech_id,
            "score": count,
            "color": "",
            "comment": f"{count} matching event(s)",
            "enabled": True,
            "metadata": [],
            "showSubtechniques": True
        })

    layer = {
        "name": layer_name,
        "versions": {"attack": "15", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Auto-generated from parsed EVTX logs by evtx-attack-mapper",
        "filters": {"platforms": ["Windows"]},
        "sorting": 3,
        "layout": {"layout": "side", "showID": True, "showName": True},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {
            "colors": ["#ffffff", "#ff6666"],
            "minValue": 0,
            "maxValue": max_count
        },
        "legendItems": [],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False
    }
    return layer


def save_layer(matches, out_path: str, layer_name="EVTX Detection Results"):
    layer = build_layer(matches, layer_name)
    with open(out_path, "w") as f:
        json.dump(layer, f, indent=2)
    return out_path
