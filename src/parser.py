"""
parser.py
Reads a .evtx file and yields one plain dict per event record:

{
    "EventID": 1,
    "Channel": "Microsoft-Windows-Sysmon/Operational",
    "TimeCreated": "2026-01-01T00:00:00Z",
    "Computer": "WIN10-VM",
    "EventData": {"Image": "C:\\...\\powershell.exe", "CommandLine": "...", ...}
}

This is the ONLY file that needs to know about the raw evtx/XML format.
Everything downstream (matcher.py) just works with plain dicts.
"""

from Evtx.Evtx import Evtx
from lxml import etree

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _text(el):
    return el.text if el is not None else None


def parse_record_xml(xml_string: str) -> dict:
    root = etree.fromstring(xml_string.encode("utf-8"))

    system = root.find("e:System", NS)
    event_id_el = system.find("e:EventID", NS)
    event_id = int(event_id_el.text) if event_id_el is not None else None

    channel = _text(system.find("e:Channel", NS))
    computer = _text(system.find("e:Computer", NS))
    time_created_el = system.find("e:TimeCreated", NS)
    time_created = time_created_el.get("SystemTime") if time_created_el is not None else None

    event_data = {}
    data_container = root.find("e:EventData", NS)
    if data_container is not None:
        for data in data_container.findall("e:Data", NS):
            name = data.get("Name")
            if name:
                event_data[name] = data.text

    return {
        "EventID": event_id,
        "Channel": channel,
        "Computer": computer,
        "TimeCreated": time_created,
        "EventData": event_data,
    }


def parse_evtx_file(path: str):
    """Generator: yields one parsed dict per record in the .evtx file."""
    with Evtx(path) as log:
        for record in log.records():
            try:
                yield parse_record_xml(record.xml())
            except Exception as exc:  # malformed / truncated record — skip, don't crash the run
                yield {"EventID": None, "Channel": None, "Computer": None,
                       "TimeCreated": None, "EventData": {}, "_parse_error": str(exc)}


if __name__ == "__main__":
    import sys, json
    for ev in parse_evtx_file(sys.argv[1]):
        print(json.dumps(ev))
