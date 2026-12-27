"""core/scheduled_tasks_utils.py - task XML as Windows writes it (UTF-16LE with
a byte-order mark, no file extension)."""
import os

import core.scheduled_tasks_utils as st

_NS = 'xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"'
_TASK = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" {_NS}>
  <RegistrationInfo><Date>2009-01-01T00:00:00</Date><Author>PC\\bob</Author><URI>\\Fake</URI></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>PC\\bob</UserId></LogonTrigger>
    <CalendarTrigger><Repetition><Interval>PT5M</Interval></Repetition><StartBoundary>2026-01-01T09:00:00</StartBoundary>
      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Hidden>true</Hidden><Enabled>false</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>powershell.exe</Command><Arguments>-enc ZQ==</Arguments></Exec></Actions>
</Task>"""


def _write(tmp_path, rel, data):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


def test_parses_a_utf16_task(tmp_path):
    p = _write(tmp_path, "Windows/System32/Tasks/Updater/Check", _TASK.encode("utf-16"))
    os.utime(p, (1700000000, 1700000000))
    (r,) = st.parse_scheduled_task_file(str(p))
    assert r["artifact_type"] == "windows_scheduled_task"
    assert r["title"] == "\\Updater\\Check"  # where it is stored, not the URI it claims
    assert r["timestamp"] == 1700000000  # the file's time, not the Date its creator chose
    assert r["value"] == ("powershell.exe -enc ZQ== - runs at logon for PC\\bob, "
                          "daily from 2026-01-01T09:00:00 repeating every PT5M [disabled] [hidden]")
    e = r["extra"]
    assert (e["run_as"], e["run_level"], e["hidden"], e["enabled"]) == ("S-1-5-18", "HighestAvailable", True, False)
    assert e["registration_date"] == "2009-01-01T00:00:00" and e["in_microsoft_folder"] is False


def test_utf8_file_that_still_declares_utf16(tmp_path):
    p = _write(tmp_path, "t", _TASK.encode("utf-8"))
    (r,) = st.parse_scheduled_task_file(str(p), "Check", evidence_path="/Windows/System32/Tasks/Microsoft/Windows/X")
    assert r["title"] == "\\Microsoft\\Windows\\X" and r["extra"]["in_microsoft_folder"] is True


def test_com_handler_and_no_triggers(tmp_path):
    xml = f'<Task {_NS}><Actions><ComHandler><ClassId>{{AB}}</ClassId></ComHandler></Actions></Task>'
    (r,) = st.parse_scheduled_task_file(str(_write(tmp_path, "t", xml.encode())))
    assert r["value"] == "COM handler {AB}"


def test_damaged_or_unrelated_files_give_nothing(tmp_path):
    entity = b'<!DOCTYPE a [<!ENTITY x "y">]><Task>&x;</Task>'
    for data in (b"", b"\x00" * 50, b"\xff\xfe<", b"<Other/>", _TASK.encode("utf-16")[:300], entity):
        assert st.parse_scheduled_task_file(str(_write(tmp_path, "t", data))) == []


def test_finds_only_files_in_a_task_store(tmp_path):
    a = _write(tmp_path, "C/Windows/System32/Tasks/Microsoft/Windows/Defrag/ScheduledDefrag", b"x")
    b = _write(tmp_path, "C/windows/syswow64/tasks/Legacy", b"x")
    _write(tmp_path, "C/Users/bob/Tasks/notes", b"x")
    _write(tmp_path, "C/Windows/System32/drivers/etc/hosts", b"x")
    found, truncated = st.find_scheduled_task_files(str(tmp_path))
    assert set(found) == {str(a), str(b)} and truncated is False
