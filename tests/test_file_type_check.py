"""Files whose content is not what their name says (core/file_type_check.py)."""
import struct
from unittest import mock

import pytest

from core import file_type_check as ftc
from core.auto_analyze_steps import FOLDER_STEPS, IMAGE_DEFAULT_STEPS, steps_for_evidence
from routes import file_explorer

ZIP = b"PK\x03\x04" + b"\x00" * 60
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 60
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 60
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 60
PDF = b"%PDF-1.7\n" + b"\x00" * 60
PE = b"MZ" + b"\x00" * 58 + struct.pack("<I", 64) + b"PE\x00\x00"
MP4 = b"\x00\x00\x00\x18ftypisom" + b"\x00" * 60
HEIC = b"\x00\x00\x00\x18ftypheic" + b"\x00" * 60


@pytest.mark.parametrize("name,header,content", [
    ("holiday.jpg", ZIP, "ZIP archive"), ("notes.txt", PE, "Windows program"), ("invoice.PDF", PE, "Windows program"),
    ("scan.pdf", JPEG, "JPEG picture"), ("song.mp3", ZIP, "ZIP archive"), ("photo.png", MP4, "MP4 or QuickTime video"),
    ("setup.exe", PDF, "PDF document"), ("report.docx", b"Rar!\x1a\x07\x00" + b"\x00" * 60, "RAR archive"),
])
def test_disguised_files_are_named(name, header, content):
    record = ftc.check_file(name, header, 70, 1000.0)
    assert record["extra"]["content"] == content and record["title"] == name and record["timestamp"] == 1000.0
    assert content in record["value"]


@pytest.mark.parametrize("name,header", [
    ("a.jpg", JPEG), ("a.jpg", PNG), ("a.jpg", HEIC), ("a.png", b"RIFF\x00\x00\x00\x00WEBP" + b"\x00" * 60),
    ("locked.docx", OLE), ("a.docx", ZIP), ("old.doc", b"{\\rtf1"), ("a.xls", ZIP), ("a.odt", ZIP), ("a.zip", b"7z\xbc\xaf\x27\x1c"),
    ("a.exe", PE), ("a.mp4", MP4), ("a.txt", b"plain words"), ("a.txt", b"MZ is how this sentence starts" + b" " * 60),
    ("a.jpg", b"\x9c\x11 encrypted"), ("a.jpg", b""), ("a.apk", ZIP), ("noext", ZIP), ("cache.dat", PE), ("a.db", ZIP),
])
def test_ordinary_files_and_unknown_content_are_left_alone(name, header):
    assert ftc.check_file(name, header, len(header), None) is None


def test_every_folder_and_disk_profile_runs_it():
    assert all("file_types" in steps for steps in IMAGE_DEFAULT_STEPS.values())
    assert all("file_types" in FOLDER_STEPS[k][0] for k in ("pull_folder", "windows_folder", "linux_folder", "macos_folder"))
    assert steps_for_evidence("/nowhere.dd", "disk_image")["default_steps"][:2] == ["hash_manifest", "file_types"]


def test_folder_step_records_only_the_disguised_file_and_logs_the_run(tmp_path):
    (tmp_path / "DCIM").mkdir()
    (tmp_path / "DCIM" / "holiday.jpg").write_bytes(ZIP)
    (tmp_path / "DCIM" / "real.jpg").write_bytes(JPEG)
    (tmp_path / "readme").write_bytes(ZIP)
    with mock.patch.object(file_explorer, "_record_parsed_artifacts") as record, \
         mock.patch.object(file_explorer, "log_chain_of_custody") as log:
        result = file_explorer._auto_analyze_mobile_step_file_types(str(tmp_path), "/case")
    assert (result["files_checked"], result["counts"]) == (2, {"file_type_mismatch": 1})
    assert [c.args[1]["path"] for c in record.call_args_list] == [str(tmp_path / "DCIM" / "holiday.jpg")]
    assert log.call_args.args[0] == "file_types_checked"
