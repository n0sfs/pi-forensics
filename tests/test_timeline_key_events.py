"""Key events and the full record behind one timeline row (2026-12-29)."""
import json
import os

import pytest

pytest.importorskip("core.jobs", reason="routes.reporting needs core.jobs, which imports POSIX-only pwd/fcntl")

import routes.reporting as reporting
from core.case_index_db import _record_parsed_artifacts
from tests.test_case_timeline_route import _make_real_case, app, client  # noqa: F401 - fixtures

EVENT = {"source": "macb", "activity": "MC", "timestamp": 1786784400.5, "detail": "/Users/x/plan.docx",
         "evidence_id": "EV-1", "category": "Filesystem", "counterparts": []}


def _case_data(case_folder):
    with open(os.path.join(case_folder, f"{os.path.basename(case_folder)}_case.json")) as f:
        return json.load(f)


def _post(client, case_folder, **body):  # noqa: F811
    return client.post("/api/cases/timeline/key_event", json={"case_folder": case_folder, "key": "k1", **body})


def test_a_key_event_is_kept_in_the_case_file_and_returned_with_the_timeline(client, evidence_root):  # noqa: F811
    case = _make_real_case(evidence_root)
    res = _post(client, case, event=EVENT, note="  copied before the wipe ")
    assert res.status_code == 200, res.get_json()
    [saved] = _case_data(case)["timeline_key_events"]
    assert saved["note"] == "copied before the wipe" and saved["added_by"] == "admin_user"
    assert saved["timestamp"] == EVENT["timestamp"] and saved["detail"] == EVENT["detail"]
    assert client.get(f"/api/cases/timeline?case_folder={case}").get_json()["key_events"] == [saved]


def test_a_second_save_changes_the_note_and_remove_removes(client, evidence_root):  # noqa: F811
    case = _make_real_case(evidence_root)
    _post(client, case, event=EVENT, note="one")
    _post(client, case, event={**EVENT, "detail": "something else"}, note="two")
    [saved] = _case_data(case)["timeline_key_events"]
    assert saved["note"] == "two" and saved["detail"] == EVENT["detail"], "the saved copy itself never changes"
    assert _post(client, case, remove=True).get_json()["key_events"] == []
    assert _post(client, case, remove=True).status_code == 200


@pytest.mark.parametrize("body", [
    {"event": None}, {"event": {**EVENT, "timestamp": "x"}}, {"event": {**EVENT, "timestamp": True}},
    {"key": ""}, {"key": "k" * 5001}, {"event": EVENT, "note": "n" * 2001}, {"event": EVENT, "note": 5}])
def test_a_malformed_key_event_is_refused(client, evidence_root, body):  # noqa: F811
    case = _make_real_case(evidence_root)
    assert _post(client, case, **body).status_code == 400
    assert "timeline_key_events" not in _case_data(case)


def test_a_closed_case_refuses_key_events(client, evidence_root):  # noqa: F811
    case = _make_real_case(evidence_root)
    path = os.path.join(case, f"{os.path.basename(case)}_case.json")
    data = _case_data(case)
    data["case_status"] = "Closed"
    with open(path, "w") as f:
        json.dump(data, f)
    assert _post(client, case, event=EVENT).status_code == 409


def test_saving_the_report_cannot_drop_key_events():
    """The report page sends back the case it loaded, which can predate them."""
    assert "timeline_key_events" in reporting._SERVER_OWNED_CASE_KEYS


def test_the_full_record_of_a_row(client, evidence_root):  # noqa: F811
    case = _make_real_case(evidence_root)
    source = os.path.join(case, "History")
    open(source, "w").close()
    _record_parsed_artifacts(case, {"source_type": "real_fs", "path": source}, [
        {"artifact_type": "chrome_history", "title": "Inbox", "url": "https://a.example/", "value": "v" * 900,
         "timestamp": 1786784400.0, "extra": {"visit_count": 3}}])
    [row] = client.get(f"/api/cases/timeline?case_folder={case}").get_json()["events"]
    data = client.get(f"/api/cases/timeline/event?case_folder={case}&id={row['id']}").get_json()
    assert data["record"]["value"] == "v" * 900, "the list shortens it, this must not"
    assert data["record"]["extra"] == {"visit_count": 3} and data["record"]["url"] == "https://a.example/"
    assert data["source"] == {"kind": "folder", "target_path": source, "inner_path": "", "is_file": True}
    assert client.get(f"/api/cases/timeline/event?case_folder={case}&id=999").status_code == 404


def test_a_file_time_leads_to_its_file_and_never_outside_the_evidence(client, evidence_root):  # noqa: F811
    case = _make_real_case(evidence_root)
    dest = os.path.join(case, "pull")
    os.makedirs(dest)
    for name in (os.path.join(dest, "a.txt"), os.path.join(case, "secret.txt")):
        open(name, "w").close()
    data = _case_data(case)
    data["events"] = [{"acquisition_status": "COMPLETED", "case_metadata": {"evidence_id": "EV-1"},
                       "acquisition_parameters": {"output_destination": dest}}]
    with open(os.path.join(case, f"{os.path.basename(case)}_case.json"), "w") as f:
        json.dump(data, f)

    def source(path):
        return client.get("/api/cases/timeline/event", query_string={
            "case_folder": case, "evidence_id": "EV-1", "path": path}).get_json()["source"]
    assert source("/a.txt")["target_path"] == os.path.join(dest, "a.txt")
    assert source("/gone.txt") is None
    assert source("/../secret.txt") is None
