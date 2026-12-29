"""core/evtx_utils.py - Windows Event Log (.evtx) parsing (Part C, C2).

Unlike core/registry_utils.py and core/lnk_utils.py, a genuinely valid
.evtx binary is not hand-built here - the EVTX chunk/record binary format
(compressed XML templates, per-chunk checksums) is a materially bigger
undertaking than REGF/LNK's record-offset structures. This module's real
binary-parsing path (parse_evtx_file() end to end) was instead verified
live (2026-08-25) against two real, legitimate .evtx fixtures from
python-evtx's own upstream GitHub test suite (tests/data/security.evtx,
tests/data/system.evtx) - confirmed real 4624/4720/7045 events parsing
with correct fields/timestamps before this module's field-extraction
logic was finalized. What's tested here is everything that doesn't need
a real binary .evtx: the EventData XML extraction (fed a real Event XML
string, exactly matching what record.xml() returns), the discovery walk,
and the allowlist's own shape.

Skipped (not failed) if python-evtx isn't installed - a genuinely optional
pip dependency (Part C), not a platform limitation.
"""
import datetime
import xml.etree.ElementTree as ET

import pytest

pytest.importorskip("Evtx.Evtx", reason="python-evtx not installed")

import core.evtx_utils as eu

# A real 4624 (successful logon) Event XML string, structurally identical
# to (a trimmed copy of) an actual record confirmed live against
# security.evtx - not fabricated field names.
_REAL_4624_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"></Provider>
<EventID Qualifiers="">4624</EventID>
<Version>0</Version>
<Level>0</Level>
<Task>12544</Task>
<Opcode>0</Opcode>
<Keywords>0x8020000000000000</Keywords>
<TimeCreated SystemTime="2016-07-08 18:12:51.681641+00:00"></TimeCreated>
<EventRecordID>2</EventRecordID>
<Correlation ActivityID="" RelatedActivityID=""></Correlation>
<Execution ProcessID="456" ThreadID="460"></Execution>
<Channel>Security</Channel>
<Computer>37L4247F27-25</Computer>
<Security UserID=""></Security>
</System>
<EventData><Data Name="SubjectUserSid">S-1-0-0</Data>
<Data Name="SubjectUserName">-</Data>
<Data Name="TargetUserName">SYSTEM</Data>
<Data Name="TargetDomainName">NT AUTHORITY</Data>
<Data Name="LogonType">0</Data>
</EventData>
</Event>"""


def test_event_data_dict_extracts_real_name_value_pairs():
    root_el = ET.fromstring(_REAL_4624_XML)
    data = eu._event_data_dict(root_el)
    assert data["TargetUserName"] == "SYSTEM"
    assert data["TargetDomainName"] == "NT AUTHORITY"
    assert data["LogonType"] == "0"
    assert len(data) == 5


def test_event_data_dict_returns_empty_dict_when_no_eventdata_section():
    root_el = ET.fromstring(
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        '<System><EventID>4608</EventID></System></Event>'
    )
    assert eu._event_data_dict(root_el) == {}


def test_event_id_regex_extracts_id_from_a_real_event_xml_string():
    m = eu._EVENT_ID_RE.search(_REAL_4624_XML)
    assert m is not None
    assert m.group(1) == "4624"


def test_every_listed_event_has_a_type_and_label():
    for ids in eu.EVENTS.values():
        for event_id, (artifact_type, label, title_field) in ids.items():
            assert event_id.isdigit() and artifact_type.startswith("evtx_") and label
            assert title_field is None or title_field


# A real, hand-captured Event XML string (2026-09-03) - a WiFi driver
# (Netwtw04) on a real, live Windows machine genuinely reusing EventID
# 7036 for its own, completely unrelated message while building this
# app's own live Windows Event Log collection feature. Confirms the
# per-provider event table this exact discovery motivated.
_REAL_REUSED_7036_XML = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Netwtw04'/><EventID Qualifiers='16384'>7036</EventID><Version>0</Version><Level>4</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x80000000000000</Keywords><TimeCreated SystemTime='2026-08-08T23:17:56.2902914Z'/><EventRecordID>513542</EventRecordID><Correlation/><Execution ProcessID='4' ThreadID='14364'/><Channel>System</Channel><Computer>DESKTOP-TEST</Computer><Security/></System><EventData><Data>\\Device\\NDMP22</Data><Data>Intel(R) Dual Band Wireless-AC 7265</Data></EventData></Event>"""

# A realistic, correctly-shaped Service Control Manager 7036 event -
# param1/param2 confirmed against Microsoft's own real, stable, widely-
# documented schema for this specific provider's own event (distinct
# from the driver-reused collision above, which has NO named fields at
# all - this is what a REAL "service entered a state" event looks like).
_REAL_SCM_7036_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Service Control Manager" Guid="{555908d1-a6d7-4695-8e1e-26931d2012f4}" EventSourceName="Service Control Manager"/><EventID Qualifiers="16384">7036</EventID><Version>0</Version><Level>4</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x8080000000000000</Keywords><TimeCreated SystemTime="2026-08-30T07:15:00.0000000Z"/><EventRecordID>99999</EventRecordID><Correlation/><Execution ProcessID="640" ThreadID="6620"/><Channel>System</Channel><Computer>DESKTOP-TEST</Computer><Security/></System><EventData><Data Name="param1">Windows Update</Data><Data Name="param2">running</Data></EventData></Event>"""

# A real, correctly-shaped 4800 (workstation locked) event -
# TargetUserName confirmed against Microsoft's own documented schema for
# this Security-Auditing-sourced event.
_REAL_4800_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/><EventID Qualifiers="">4800</EventID><Version>0</Version><Level>0</Level><Task>13312</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime="2026-08-30T18:30:00.0000000Z"/><EventRecordID>123456</EventRecordID><Correlation/><Execution ProcessID="700" ThreadID="704"/><Channel>Security</Channel><Computer>DESKTOP-TEST</Computer><Security UserID=""/></System><EventData><Data Name="TargetUserSid">S-1-5-21-1</Data><Data Name="TargetUserName">testuser</Data><Data Name="TargetDomainName">DESKTOP-TEST</Data><Data Name="SessionId">2</Data></EventData></Event>"""


class _Record:
    def __init__(self, xml, number=1):
        self._xml, self._number = xml, number

    def xml(self):
        return self._xml

    def record_num(self):
        return self._number

    def timestamp(self):
        return datetime.datetime(2026, 8, 30, 7, 15, tzinfo=datetime.timezone.utc)


def test_an_event_id_reused_by_another_provider_is_not_mislabelled():
    assert eu._parse_event(_Record(_REAL_REUSED_7036_XML), '7036') is None


def test_service_state_change():
    r = eu._parse_event(_Record(_REAL_SCM_7036_XML), '7036')
    assert (r['artifact_type'], r['title']) == ('evtx_service_state_change', 'Service State Changed: Windows Update')
    assert r['extra']['log'] == 'System'


def test_workstation_locked():
    r = eu._parse_event(_Record(_REAL_4800_XML), '4800')
    assert (r['artifact_type'], r['title']) == ('evtx_workstation_locked', 'Workstation Locked: testuser')
    assert 'S-1-5-21-1' not in r['value'] and r['extra']['TargetUserSid'] == 'S-1-5-21-1'


def test_a_logon_says_how_and_from_where():
    xml = _REAL_4624_XML.replace('<Data Name="LogonType">0</Data>',
                                 '<Data Name="LogonType">10</Data><Data Name="IpAddress">192.168.1.9</Data>')
    r = eu._parse_event(_Record(xml), '4624')
    assert r['value'] == 'LogonType=10 (Remote Desktop), TargetUserName=SYSTEM, TargetDomainName=NT AUTHORITY, IpAddress=192.168.1.9'


def test_a_cleared_audit_log_is_found():
    # Written by the Eventlog provider with its fields under UserData.
    xml = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
           '<Provider Name="Microsoft-Windows-Eventlog"/><EventID>1102</EventID><Channel>Security</Channel>'
           '<Computer>PC</Computer></System><UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">'
           '<SubjectUserSid>S-1-5-21-1</SubjectUserSid><SubjectUserName>ann</SubjectUserName></LogFileCleared></UserData></Event>')
    r = eu._parse_event(_Record(xml), '1102')
    assert (r['artifact_type'], r['title'], r['value']) == ('evtx_audit_log_cleared', 'Audit Log Cleared: ann', 'SubjectUserName=ann')


def test_a_flood_of_one_type_keeps_its_newest_and_every_other_type(monkeypatch):
    records = [_Record(_REAL_4800_XML, 1)] + [_Record(_REAL_SCM_7036_XML, n) for n in range(2, 12)]

    class Log:
        def __init__(self, path):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def records(self):
            return iter(records)
    monkeypatch.setattr(eu.evtx, 'Evtx', Log)
    monkeypatch.setattr(eu, 'EVTX_MAX_MATCHES_PER_TYPE', 3)
    monkeypatch.setattr(eu, '_event_id', lambda record, templates: eu._EVENT_ID_RE.search(record.xml()).group(1))
    assert [r['extra']['record_id'] for r in eu.parse_evtx_file('System.evtx')] == [1, 9, 10, 11]


def test_find_evtx_files_matches_by_extension_case_insensitively(tmp_path):
    (tmp_path / "Security.evtx").write_bytes(b"x")
    (tmp_path / "system.EVTX").write_bytes(b"x")
    (tmp_path / "unrelated.log").write_bytes(b"x")
    found, truncated = eu.find_evtx_files(str(tmp_path))
    names = {p.split('/')[-1].split('\\')[-1] for p in found}
    assert names == {"Security.evtx", "system.EVTX"}
    assert truncated is False


def test_parse_evtx_file_on_a_non_evtx_file_returns_empty_not_raises(tmp_path):
    bad_path = tmp_path / "not_real.evtx"
    bad_path.write_bytes(b"not a real evtx file")
    assert eu.parse_evtx_file(str(bad_path)) == []


def test_logs_that_cannot_hold_a_listed_event_do_not_use_up_the_limit(tmp_path):
    for n in range(eu.EVTX_SCAN_MAX_CANDIDATES + 5):
        (tmp_path / f"Microsoft-Windows-App{n}%4Operational.evtx").write_bytes(b"")
    wanted = {"Security.evtx", "Microsoft-Windows-Windows Defender%4Operational.evtx", "export.evtx"}
    for name in wanted:
        (tmp_path / name).write_bytes(b"")
    found, truncated = eu.find_evtx_files(str(tmp_path))
    assert ({p.rsplit("/", 1)[1] for p in found}, truncated) == (wanted, False)
