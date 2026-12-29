"""What a narrowed timeline request returns from a case over the cap (2026-12-29)."""
import os

import pytest

pytest.importorskip("core.jobs", reason="routes.reporting needs core.jobs, which imports POSIX-only pwd/fcntl")

import routes.reporting as reporting
from core.case_index_db import _record_parsed_artifacts
from tests.test_case_timeline_route import _busy_case, app, client  # noqa: F401 - fixtures


@pytest.fixture
def ask(client, evidence_root, monkeypatch):  # noqa: F811
    monkeypatch.setattr(reporting, "CASE_TIMELINE_MAX_TOTAL_ENTRIES", 100)
    case = _busy_case(evidence_root)
    phone, laptop = os.path.join(case, "phone"), os.path.join(case, "laptop")
    monkeypatch.setattr(reporting, "_build_evidence_id_resolvers",
                        lambda c: ({}, {phone: "PHONE-7", laptop: "LAPTOP-7"}))

    def add(folder, *rows):
        _record_parsed_artifacts(case, {"source_type": "real_fs", "path": folder},
                                 [{"url": "", "value": "", "timestamp": None, "extra": {}, **r} for r in rows])
    add(phone,
        {"artifact_type": "android_contact", "title": "Jane Doe", "value": "Jane Doe", "extra": {"phones": ["+15557654321"]}},
        {"artifact_type": "android_sms_message", "title": "msg", "timestamp": 1300000000.0,
         "extra": {"address": "(555) 765-4321"}})
    add(laptop,
        {"artifact_type": "registry_system_info", "title": "Time zone", "value": "Tokyo Standard Time (UTC+9)"},
        *({"artifact_type": "evtx_time_changed", "title": f"clock {i}", "timestamp": 1690000000.0 + i,
           "extra": {"PreviousTime": "2023-07-22T04:26:40", "NewTime": "2023-07-22T04:26:40"}} for i in range(150)),
        {"artifact_type": "evtx_time_changed", "title": "clock moved", "timestamp": 1200000000.0,
         "extra": {"PreviousTime": "2008-01-10T21:20:00", "NewTime": "2008-01-08T21:20:00"}})

    def get(query=""):
        return client.get(f"/api/cases/timeline?case_folder={case}{query}").get_json()
    return get


def test_a_flagged_record_is_loaded_however_old_and_only_once(ask):
    flagged = [r["detail"] for r in ask()["events"] if r["suspicious"]]
    assert flagged == ["clock moved"]
    everything = [r["detail"] for r in ask("&activities=evtx_time_changed&to=1690000050")["events"]]
    assert everything.count("clock moved") == 1 and len(everything) == 51


def test_leaving_words_out_happens_before_the_cap(ask):
    data = ask("&file_times=0&x=svc&x=CLOCK")
    assert {r["activity"] for r in data["events"]} == {"android_sms_message"}
    assert len(data["events"]) == 13 and data["truncated"] is False


def test_one_evidence_item(ask):
    data = ask("&file_times=0&evidence_id=PHONE-7")
    assert [r["evidence_id"] for r in data["events"]] == ["PHONE-7"]
    assert data["truncated"] is False


def test_a_contact_name_finds_their_messages(ask):
    assert [r["timestamp"] for r in ask("&file_times=0&q=jane&q=doe")["events"]] == [1300000000.0]


def test_contacts_only_loads_messages_calls_and_email(ask):
    data = ask("&file_times=0&contacts=1")
    assert {r["activity"] for r in data["events"]} == {"android_sms_message"} and len(data["events"]) == 13


def test_a_windows_time_zone_is_offered_by_its_common_name(ask):
    assert ask()["truncation_reasons"]["device_zones"] == [
        {"evidence_id": "LAPTOP-7", "name": "Tokyo Standard Time", "zone": "Asia/Tokyo"}]


def test_every_windows_zone_maps_to_a_real_zone():
    zoneinfo = pytest.importorskip("zoneinfo")
    known = zoneinfo.available_timezones()
    if not known:
        pytest.skip("no time zone database here")
    assert {z for z in reporting.WINDOWS_ZONES.values() if z not in known} == set()
