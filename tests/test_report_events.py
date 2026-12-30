"""What the report and the Overview call a job, and what they count
(2026-12-30 case walk-through)."""
import re
import sqlite3

import core.report_events as re_
from core.case_index_db import NOT_AN_EXTRACTED_COPY
from core.report_blocks import overview_blocks
from core.report_insights import _acquired_drives
from routes.reporting import CASE_TIMELINE_FLAGGABLE_TYPES, _timeline_flag

SERIAL = "4C530001230815117423"


def _event(tool, evidence_id="ITEM-01", **extra):
    return {"tool": tool, "case_metadata": {"evidence_id": evidence_id}, "acquisition_status": "COMPLETED",
            "acquisition_parameters": {}, **extra}


def test_recovery_runs_and_second_copies_are_not_more_evidence():
    events = [_event("dd"), _event("photorec"), _event("triage_scan"), _event("android_pull", "ITEM-02"),
              _event("android_bugreport", "item-02"), _event("logical_acquisition", "")]
    assert re_.evidence_item_count(events) == 3
    acquisitions, runs = re_.split_events(events)
    assert [e["tool"] for e in runs] == ["photorec", "triage_scan"]
    assert len(acquisitions) == 4
    assert re_.evidence_item_count(None) == 0


def test_the_page_counts_with_the_same_list_of_recovery_tools():
    with open("static/js/main.js", encoding="utf-8") as f:
        listed = re.search(r"const RECOVERY_RUN_TOOLS = \[(.*?)\];", f.read()).group(1)
    assert set(re.findall(r"'(\w+)'", listed)) == set(re_.RECOVERY_TOOLS)


def test_a_phone_is_named_in_the_inventory():
    event = _event("android_pull", device_serial="PHONE123", device_info={"manufacturer": "Google", "model": "Pixel_8a", "android_version": "16"})
    event["acquisition_parameters"] = {"platform": "Android"}
    assert re_.source_summary(event) == ("Android device", "Google Pixel 8a", "PHONE123", "")
    assert ("System", "Android 16") in re_.source_facts(event, str)


def test_capacity_and_smart_are_only_stated_for_a_drive():
    drive = {"device_path": "/dev/sda", "vendor_model": "Ultra Fit", "serial_number": SERIAL, "capacity_gb": 0.09, "capacity_bytes": 100663296}
    assert re_.source_summary(_event("dd", source_drive_telemetry=drive))[3] == "0.09 GiB"
    assert ("Capacity", "0.09 GiB (100,663,296 bytes)") in re_.source_facts(_event("dd", source_drive_telemetry=drive), str)
    for size in (None, "", "N/A"):
        assert re_.source_summary(_event("dd", source_drive_telemetry={**drive, "capacity_gb": size}))[3] == ""
    assert re_.source_facts(_event("mtp_pull"), str) == []


def test_method_facts_give_the_end_time_and_leave_out_what_is_unknown():
    event = _event("e01", timestamp_start="2026-10-20 23:59:30", execution_time_seconds=95.4)
    event["acquisition_parameters"] = {"output_image_path": "/cases/x/x_ITEM-01.E01"}
    facts = dict(re_.method_facts(event))
    assert facts["Finished"] == "2026-10-21 00:01:05 (1 min 35 s)"
    assert facts["Saved as"] == "x_ITEM-01.E01"
    assert "Command" not in facts and "Size" not in facts


def test_an_extracted_copy_is_not_a_second_tagged_file():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE tagged_items (tag_id, source_type, name, comment)")
    conn.executemany("INSERT INTO tagged_items VALUES (?,?,?,?)", [
        (1, "image", "a.pdf", "drawing"), (1, "real_fs", "a.pdf", "drawing"),  # the copy
        (1, "real_fs", "a.pdf", "another file with this name"), (2, "real_fs", "a.pdf", "drawing")])
    assert conn.execute(f"SELECT COUNT(*) FROM tagged_items ti WHERE {NOT_AN_EXTRACTED_COPY}").fetchone()[0] == 3


def test_commands_that_wipe_traces_are_flagged_and_ordinary_ones_are_not():
    for kind, command in (("powershell_console_history", "wevtutil cl Security"), ("powershell_console_history", "Clear-EventLog -LogName System"),
                          ("linux_shell_history", "history -c"), ("linux_shell_history", "shred -u notes.txt"),
                          ("evtx_powershell_script", "vssadmin delete shadows /all")):
        assert kind in CASE_TIMELINE_FLAGGABLE_TYPES
        assert _timeline_flag(kind, command, command, {}), command
    for command in ("wevtutil qe Security /c:5", "Get-EventLog System", "history | grep ssh", "rm notes.txt", "cipher /e folder"):
        assert _timeline_flag("powershell_console_history", command, command, {}) is None, command


def test_a_drive_in_a_computers_usb_history_is_matched_to_the_case():
    row = {"type": "registry_usb_history", "ev": "ITEM-02", "title": "SanDisk Ultra Fit USB Device", "value": SERIAL + "&0"}
    assert _acquired_drives([row], [("ITEM-01", SERIAL), ("ITEM-02", "S5T7NS0R112233")]) == [
        f"ITEM-01 had been connected to ITEM-02: same serial number, {SERIAL}."]
    assert row["value"].endswith("(this is ITEM-01)")
    other = {**row, "value": "0000AAAA1111&0"}
    assert _acquired_drives([other], [("ITEM-01", SERIAL), ("ITEM-03", None), ("ITEM-04", "N/A")]) == []


def test_overview_tile_says_items_and_copies():
    blocks = overview_blocks(None, 5, 0, [("Hash Verified", "good")] * 5, {}, item_count=4)
    assert blocks[0][0] == "chart"


def test_an_earlier_ddrescue_pass_is_a_run_not_a_second_copy():
    def one(strategy, path="/c/x_ITEM-03_ddrescue.dd", **params):
        e = _event("ddrescue", "ITEM-03")
        e["acquisition_parameters"] = {"strategy": strategy, "output_image_path": path, **params}
        return e
    first, last, other = one("stage1_fast"), one("stage3_intensive", unread_bytes=4096, unread_areas=2), one("stage1_fast", "/c/y.dd")
    assert re_.split_events([first, last, other]) == ([last, other], [first])
    assert "pass 1, fast copy" in re_.run_line(first)
    assert dict(re_.method_facts(last))["Not read"] == "4,096 bytes in 2 areas, left as zeros in the image"
