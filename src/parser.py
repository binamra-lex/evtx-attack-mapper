"""
parser.py
Reads a .evtx file (or a raw event XML string) and yields one plain dict per
event record:

{
    "EventID": 1,
    "Channel": "Microsoft-Windows-Sysmon/Operational",   # may be None (ETW traces)
    "Provider": "Microsoft-Windows-Sysmon",
    "RecordID": 1234,
    "TimeCreated": "2026-01-01T00:00:00Z",
    "Computer": "WIN10-VM",
    "EventData": {"Image": "C:\\...\\powershell.exe", "CommandLine": "...", ...}
}

This is the ONLY file that needs to know about the raw evtx/XML format.
Everything downstream (matcher.py) just works with plain dicts.

What's new compared to v1:
  * Provider + RecordID are captured (ETW traces have NO channel, only a provider)
  * <UserData> sections are flattened into EventData (some channels use them)
  * <Data> elements without a Name become Data_0, Data_1, ...
  * parse_evtx_file(path, max_records=N) so huge files can be capped
  * parse_record_xml works on any event XML, so the live Windows source can reuse it
"""

from lxml import etree

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _text(el):
    if el is None:
        return None
    return el.text or None


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def parse_record_xml(xml_string: str) -> dict:
    root = etree.fromstring(xml_string.encode("utf-8"))

    system = root.find("e:System", NS)
    event_id_el = system.find("e:EventID", NS)
    event_id = int(event_id_el.text) if event_id_el is not None and event_id_el.text else None

    provider_el = system.find("e:Provider", NS)
    provider = (provider_el.get("Name") or None) if provider_el is not None else None

    channel = _text(system.find("e:Channel", NS))
    computer = _text(system.find("e:Computer", NS))
    record_id = _text(system.find("e:EventRecordID", NS))
    time_created_el = system.find("e:TimeCreated", NS)
    time_created = time_created_el.get("SystemTime") if time_created_el is not None else None

    event_data = {}

    data_container = root.find("e:EventData", NS)
    if data_container is not None:
        unnamed = 0
        for data in data_container.findall("e:Data", NS):
            name = data.get("Name")
            if not name:
                name = f"Data_{unnamed}"
                unnamed += 1
            event_data[name] = data.text

    user_data = root.find("e:UserData", NS)
    if user_data is not None:
        # <UserData><SomeEvent xmlns="..."><Field>value</Field>...</SomeEvent></UserData>
        for child in user_data:
            for field in child:
                event_data[_strip_ns(field.tag)] = field.text

    return {
        "EventID": event_id,
        "Channel": channel,
        "Provider": provider,
        "RecordID": int(record_id) if record_id and record_id.isdigit() else None,
        "Computer": computer,
        "TimeCreated": time_created,
        "EventData": event_data,
    }


def parse_evtx_file(path: str, max_records: int = None):
    """Generator: yields one parsed dict per record in the .evtx file."""
    from Evtx.Evtx import Evtx  # imported here so live mode doesn't need python-evtx

    with Evtx(path) as log:
        for i, record in enumerate(log.records()):
            if max_records is not None and i >= max_records:
                break
            try:
                yield parse_record_xml(record.xml())
            except Exception as exc:  # malformed / truncated record - skip, don't crash the run
                yield {"EventID": None, "Channel": None, "Provider": None, "RecordID": None,
                       "Computer": None, "TimeCreated": None, "EventData": {},
                       "_parse_error": str(exc)}


if __name__ == "__main__":
    import sys, json
    for ev in parse_evtx_file(sys.argv[1]):
        print(json.dumps(ev))
