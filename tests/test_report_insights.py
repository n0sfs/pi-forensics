"""Report summary, charts and maps (2026-12-29)."""
import datetime
import json
import os
import re
import subprocess
import shutil

import pytest

pytest.importorskip("core.jobs", reason="routes need core.jobs, which imports POSIX-only pwd/fcntl")

import routes.reporting as reporting
from core import report_charts as charts
from core import report_insights as insights_mod
from core.case_index_db import _record_parsed_artifacts
from tests.test_fixed_report_templates_2026_11_21 import client  # noqa: F401  (fixture)

T0 = datetime.datetime(2026, 3, 2, 9, 0).timestamp()  # a Monday
KINDS = ["standard", "dfir", "police", "caseuco"]


def _rec(kind, title, ts, value="", url="", **extra):
    return {"artifact_type": kind, "title": title, "url": url, "value": value, "timestamp": ts, "extra": extra}


@pytest.fixture
def case(evidence_root):
    folder = os.path.join(evidence_root, "2026-INS")
    pc, phone = os.path.join(folder, "pc"), os.path.join(folder, "phone")
    os.makedirs(pc)
    os.makedirs(phone)
    events = [{"event_id": n, "tool": "logical_acquisition", "acquisition_status": "COMPLETED",
               "case_metadata": {"evidence_id": ev}, "acquisition_parameters": {"output_destination": path},
               "computed_verification_hashes": {"sha256": "ab" * 32}}
              for n, ev, path in (("e1", "PC-1", pc), ("e2", "PHONE-2", phone))]
    report = os.path.join(folder, "2026-INS_case.json")
    with open(report, "w") as f:
        json.dump({"schema_version": 1, "case_number": "2026-INS", "case_folder": folder, "case_status": "Open",
                   "events": events, "conclusion": "Done."}, f)
    _record_parsed_artifacts(folder, {"source_type": "real_fs", "path": os.path.join(pc, "a.db")}, [
        *[_rec("chrome_history", "Search", T0 + i * 60, url=f"https://www.google.com/search?q=boat+{i % 3}") for i in range(30)],
        *[_rec("srum_app_usage", "svchost.exe", T0 + i, on_screen_seconds=9000) for i in range(200)],
        _rec("prefetch_execution", "CALC.EXE", T0, run_count=4), _rec("prefetch_execution", "CALC.EXE", T0 - 60, run_count=4),
        _rec("evtx_logon_failure", "Failed Logon: ana", T0, TargetUserName="ana"),
        _rec("evtx_logon_failure", "Failed Logon: PC$", T0, TargetUserName="PC$"),
        _rec("evtx_audit_log_cleared", "Log cleared", T0),
        _rec("linux_passwd_account", "root", T0 + 9e6, timestamp_is_file_mtime=True)])
    _record_parsed_artifacts(folder, {"source_type": "real_fs", "path": os.path.join(phone, "b.db")}, [
        *[_rec("takeout_location_history", "Home", T0 + d * 86400, value="Secret Street", lat=35.78, lon=-78.64) for d in range(6)],
        _rec("android_contact", "Bob Example", None, phones=["+1 919 555 0101"]),
        *[_rec("android_sms_message", "Sent", T0 + i, "hi", address="9195550101", direction="Sent") for i in range(3)]])
    return folder, report


def _insights(folder, ids=("PC-1", "PHONE-2")):
    return reporting._collect_report_insights(folder, [{"case_metadata": {"evidence_id": i}} for i in ids], [])


def _export(client, report, template, fmt, **kw):
    if template == "standard":
        kw["sections"] = {"overview": True, "activity_analysis": True, **kw.get("sections", {})}
    res = client.post("/api/export_report", json={"report_path": report, "format": fmt, "template": template, "preview": True, **kw})
    assert res.status_code == 200, res.data[:300]
    return res.data


def test_counts_come_from_the_records(case):
    i = _insights(case[0])
    assert i["total"] == 30 + 200 + 2 + 3 + 1 + 6 + 4
    # The system's own counters and location points stay out of the charts, and are declared.
    assert i["background"] == 206 and i["undated"] == 2
    assert i["charted"] == sum(sum(b["values"].values()) for b in i["buckets"]) == i["total"] - 208
    assert i["sites"][0]["label"] == "google.com" and i["sites"][0]["value"] == 30
    assert i["search_total"] == 3
    assert i["program_runs"] == [{"label": "CALC.EXE", "value": 4, "text": "4 runs"}]  # not 8
    assert i["program_seconds"] == []  # a background service was never "in use"
    assert i["failed_logons"] == 1 and i["most_failed"] == "ana"
    assert i["flags"][0]["count"] == 1 and i["flags"][0]["evidence"] == ["PC-1"]
    assert i["contacts"][0]["label"] == "Bob Example" and i["contacts"][0]["value"] == 3
    assert len(i["places"]["points"]) == 6 and len(i["places"]["marks"]) == 1
    assert i["heat"][0][9] == 31 + 3  # the 08:59 run is in the hour before


def test_only_the_exported_items_are_counted(case):
    i = _insights(case[0], ["PC-1"])
    assert [x["id"] for x in i["items"]] == ["PC-1"]
    assert i["places"] is None and i["contacts"] == [] and i["total"] == 236


def test_one_place_split_over_two_grid_squares_is_one_place():
    points = [{"lat": 35.7804 + (0.0003 if n % 2 else 0), "lon": -78.64, "timestamp": T0 + n * 86400, "evidence_id": "P"} for n in range(10)]
    assert len(reporting._frequent_locations(points)) == 2
    marks = insights_mod._places(points, reporting._frequent_locations(points), set(), reporting._frequent_locations)["marks"]
    assert len(marks) == 1 and marks[0]["visit_count"] == 10


@pytest.mark.parametrize("template", KINDS)
def test_every_template_has_the_summary_charts_and_map(client, case, template):
    page = _export(client, case[1], template, "html").decode()
    for anchor in ('id="sec-overview"', "Activity Analysis", "What stands out", "The event log was erased", "Where the devices were"):
        assert anchor in page, anchor
    assert page.count("<svg") >= 10 and "(Not provided)" not in page
    for target in re.findall(r'href="#([^"]+)"', page):
        assert f'id="{target}"' in page, target
    ids = re.findall(r'<clipPath id="([^"]+)"', page)
    assert ids and len(ids) == len(set(ids))


@pytest.mark.skipif(not (shutil.which("pdftotext") and shutil.which("pdftohtml")), reason="needs poppler")
@pytest.mark.parametrize("template", KINDS)
def test_contents_page_numbers_and_bookmarks_are_right(client, case, template, tmp_path):
    path = tmp_path / "r.pdf"
    path.write_bytes(_export(client, case[1], template, "pdf"))
    pages = subprocess.run(["pdftotext", "-layout", str(path), "-"], capture_output=True, text=True).stdout.split("\f")
    listed = {m[0].strip(): int(m[1]) for m in re.findall(r"^\s*\d+\.\s+(.+?)[ .·]*\s(\d+)$", pages[0], re.M)}
    outline = subprocess.run(["pdftohtml", "-xml", "-i", "-stdout", str(path)], capture_output=True, text=True).stdout
    marks = {m[1].replace("&amp;", "&"): int(m[0]) for m in re.findall(r'<item page="(\d+)">([^<]+)</item>', outline)}
    assert len(marks) >= 5 and len(set(marks.values())) > 1  # they all used to open page 1
    for title, number in marks.items():
        assert next(n for name, n in listed.items() if name.startswith(title)) == number
    for title in ("Case at a Glance", "Activity Analysis"):
        assert title in pages[marks[title] - 1]
    assert "Not written by the examiner" in pages[0]


def test_redaction_reaches_charts_and_maps(client, case):
    page = _export(client, case[1], "standard", "html", redaction={"terms": ["Bob Example", "google.com", "Secret Street", "PC-1"]}).decode()
    assert "Activity Analysis" in page
    for word in ("Bob Example", "google.com", "Secret Street", "PC-1"):
        assert word not in page


def test_a_caller_that_does_not_ask_keeps_its_report(client, case):
    res = client.post("/api/export_report", json={"report_path": case[1], "format": "html", "template": "standard", "preview": True,
                                                  "sections": {"case_info": True}})
    assert b"Case at a Glance" not in res.data and b"<svg" not in res.data


@pytest.mark.parametrize("template", KINDS)
def test_key_events_are_printed_escaped_and_only_for_exported_items(client, case, template):
    with open(case[1]) as f:
        data = json.load(f)
    row = {"timestamp": T0, "source": "parsed_artifact", "activity": "android_sms_message", "detail": "<b>Sent</b>", "note": "Alibi & <i>time</i>"}
    data["timeline_key_events"] = [{**row, "evidence_id": "PHONE-2", "content_preview": "meet at noon"}, {**row, "note": "other item", "evidence_id": "PC-1"}]
    with open(case[1], "w") as f:
        json.dump(data, f)
    page = _export(client, case[1], template, "html", event_ids=["e2"]).decode()
    assert "Key events" in page and "Alibi &amp; &lt;i&gt;time&lt;/i&gt;" in page and "<b>Sent" not in page
    assert "other item" not in page and "meet at noon" not in page  # message text needs the station setting
    assert _export(client, case[1], template, "pdf").startswith(b"%PDF")
    assert "Alibi" not in _export(client, case[1], template, "html", redaction={"terms": ["Alibi"]}).decode()


def test_repeated_audit_entries_are_counted_once():
    entries = [{"timestamp": f"10:0{n}", "action": "detect", "details": {"path": "/a"}} for n in range(3)] + [
        {"timestamp": "10:09", "action": "detect", "details": {"path": "/b"}}]
    assert [(g[0], g[3]) for g in reporting._audit_groups(entries)] == [("10:00 to 10:02", " (3 times)"), ("10:09", "")]


def test_time_axis_keeps_empty_stretches():
    at = datetime.datetime
    unit, buckets = charts.time_buckets([(at(2024, 1, 5), "A", 2), (at(2024, 6, 5), "A", 1)])
    assert unit == "week" and len(buckets) == 23 and sum(1 for b in buckets if not b["values"]) == 21
    assert charts.time_buckets([(at(2001, 1, 1), "A", 1), (at(2026, 1, 1), "A", 1)])[0] == "year"


@pytest.mark.parametrize("points", [
    [(0.0, 0.0)], [(-33.87, 151.21)] * 3, [(89.9, 10.0), (-89.9, -170.0)], [(64.1, -21.9), (35.7, 139.7)],
    [(10.0, 179.9), (10.0, -179.9)]])
def test_map_draws_anywhere(points):
    pts = [{"lat": a, "lon": b} for a, b in points]
    for width in (330, 500):
        svg = charts.location_map(width, pts, pts[:1]).svg()
        assert "nan" not in svg and "inf" not in svg and svg.count("<circle") >= 1


def test_near_place_names_a_town():
    assert charts.near_place(35.78, -78.64) == "in or near Raleigh, North Carolina"
    assert charts.near_place(0, -30) is None


def test_chart_text_is_escaped():
    svg = charts.bars(300, [{"label": "<script>x", "value": 1, "text": "1"}]).svg()
    assert "<script" not in svg and "&lt;script" in svg
