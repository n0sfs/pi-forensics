"""Recovered files are hashed when they are recovered, and FAT times say so
that they have no time zone (2026-12-30)."""
import json
import os

import pytest

from core import case_index_db, folder_manifest
from core.report_events import RECOVERY_TOOLS, run_line, split_events
from routes import recovery, reporting


def test_a_carving_run_lists_every_file_and_a_changed_one_is_found(tmp_path, monkeypatch):
    out = tmp_path / "ITEM-01_foremost"
    (out / "jpg").mkdir(parents=True)
    (out / "jpg" / "1.jpg").write_bytes(b"one")
    (out / "audit.txt").write_bytes(b"log")
    monkeypatch.setattr(recovery, "reclaim_ownership", lambda path: None)
    report = {"acquisition_parameters": {"output_destination": str(out)}}
    recovery._hash_recovered_files(report, str(out), lambda line: None)
    listed = report["acquisition_parameters"]["manifest_path"]
    assert report["acquisition_parameters"]["file_count"] == 2
    assert report["computed_verification_hashes"] == {"sha256": folder_manifest.sha256_of_file(listed)}
    assert folder_manifest.verify_listed_files(listed)["altered"] == []
    (out / "jpg" / "1.jpg").write_bytes(b"two")
    assert folder_manifest.verify_listed_files(listed)["altered"] == ["jpg/1.jpg"]


def test_nothing_recovered_is_not_an_error(tmp_path):
    report = {"acquisition_parameters": {}}
    recovery._hash_recovered_files(report, str(tmp_path / "missing"), lambda line: None)
    assert report == {"acquisition_parameters": {}}


def test_run_line_names_the_list_its_hash_and_what_checking_it_found():
    event = {"tool": "recover_deleted", "acquisition_status": "COMPLETED", "timestamp_start": "2026-01-01 10:00:00",
             "acquisition_parameters": {"source": "/c/a.dd", "output_destination": "/c/a_recovered_deleted", "file_count": 1,
                                        "manifest_path": "/c/a_recovered_deleted_acquired_files_sha256.json"},
             "computed_verification_hashes": {"sha256": "ab" * 32}}
    line = run_line(event, "mismatch", "2026-01-02 10:00:00")
    assert "1 file," in line and "ab" * 32 in line and "RECOVERED FILES CHANGED OR MISSING when checked 2026-01-02" in line
    assert "when checked" not in run_line(event)
    assert "recover_deleted" in RECOVERY_TOOLS and split_events([event]) == ([], [event])


def test_a_wrong_type_flag_and_a_files_own_records_do_not_replace_each_other(tmp_path, monkeypatch):
    case = tmp_path / "C1"
    case.mkdir()
    (case / "C1_case.json").write_text(json.dumps({"case_number": "C1", "events": []}))
    db = str(case / "index.db")
    monkeypatch.setattr(case_index_db, "case_consolidated_path", lambda folder: str(case / "C1_case.json"))
    monkeypatch.setattr(case_index_db, "case_status_blocking_new_work", lambda folder: None)
    monkeypatch.setattr(case_index_db, "case_index_db_path", lambda folder: db)
    where = {"source_type": "image", "image_path": "/c/a.dd", "fs_offset": 0, "inode": "5", "path": "/x.txt"}
    flag, other = {"artifact_type": "file_type_mismatch"}, {"artifact_type": "powershell_console_history"}
    for records in ([flag], [other], [flag], [other]):
        assert case_index_db._record_parsed_artifacts(str(case), where, records) == 1
    conn = case_index_db._case_index_connect(db)
    assert sorted(r[0] for r in conn.execute("SELECT artifact_type FROM parsed_artifacts")) == [
        "file_type_mismatch", "powershell_console_history"]
    conn.close()


@pytest.mark.parametrize("volume,expected", [("FAT32", True), ("", False)])
def test_the_report_says_which_items_have_fat_times(tmp_path, monkeypatch, volume, expected):
    image = tmp_path / "a.dd"
    image.write_bytes(b"x")
    monkeypatch.setattr(reporting, "safe_path", lambda p: p)
    monkeypatch.setattr(reporting, "_tsk_resolve_filesystems", lambda p: [{"offset": 0, "label": "v"}])
    monkeypatch.setattr(reporting, "_tsk_open_fs", lambda p, o: object())
    monkeypatch.setattr(reporting, "fat_volume_type", lambda fs: volume)
    event = {"tool": "raw", "acquisition_status": "COMPLETED", "case_metadata": {"evidence_id": "ITEM-01"},
             "acquisition_parameters": {"output_image_path": str(image)}}
    text = reporting._report_clock_sentence([event, event])
    assert text.startswith("All times in this report are this station's local time")
    assert ("FAT volumes of ITEM-01 are" in text) is expected
    assert os.path.exists(image)
