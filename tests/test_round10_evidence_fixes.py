"""UI/bug round 10 (2026-12-29): photo capture times in KML, duplicate exports
counted as visits, evidence logs filed as station output, Android databases in
a plain folder, and a missing program worded as a missing evidence file."""
import os
import sqlite3
import subprocess

import pytest

import core.geo_utils as geo
from core.android_artifacts import find_android_artifact_files
from core.errors import friendly_error
from core.paths import classify_case_role_at


def _entry(**kw):
    return {"FileName": "IMG.jpg", "Directory": "/d", "GPSLatitude": 39.7, "GPSLongitude": -104.9, **kw}


@pytest.mark.parametrize("entry,expected", [
    ({"GPSDateTime": "2026:09:01 16:00:00Z", "DateTimeOriginal": "2026:09:01 10:00:00"}, "2026-09-01T16:00:00Z"),
    ({"DateTimeOriginal": "2026:09:01 10:00:00", "OffsetTimeOriginal": "-06:00"}, "2026-09-01T10:00:00-06:00"),
    ({"DateTimeOriginal": "2026:09:01 10:00:00"}, "2026-09-01T10:00:00"),
    ({"DateTimeOriginal": "0000:00:00 00:00:00"}, None),
    ({"DateTimeOriginal": "2026:13:41 10:00:00"}, None),
    ({}, None),
])
def test_exif_capture_time_is_valid_iso_and_never_guesses_a_zone(entry, expected):
    assert geo._geo_points_from_exiftool_entries([_entry(**entry)])[0]["timestamp"] == expected


def test_kml_when_is_iso_and_an_unzoned_time_is_labelled():
    points = geo._geo_points_from_exiftool_entries([_entry(DateTimeOriginal="2026:09:01 10:00:00")])
    kml = geo._build_geo_kml(points, "t")
    assert "<when>2026-09-01T10:00:00</when>" in kml
    assert "time zone not recorded" in kml


def test_missing_program_is_named_but_a_missing_file_is_not_called_a_program():
    with pytest.raises(FileNotFoundError) as e:
        subprocess.run(["no-such-forensic-tool"])
    assert friendly_error(e.value) == "The program 'no-such-forensic-tool' is not installed on this station."
    assert "no longer exists" in friendly_error(FileNotFoundError(2, "x", "/mnt/case/a.txt"))


@pytest.mark.parametrize("rel,role", [
    ("scan.log", "analysis_log"),
    ("item_dc3dd.log", "analysis_log"),
    ("images/item_dc3dd.log", "analysis_log"),
    ("images/item_sha256.log", "analysis_log"),
    ("sim_read_20260101.log", "analysis_log"),
    ("phone_aleapp_output/run.log", "analysis_log"),
    ("phone_pull/var/log/auth.log", None),
    ("phone_pull/sdcard/track.kml", None),
    ("phone_pull/x_geolocation_export.kml", "geolocation"),
    ("photos.kml", "geolocation"),
])
def test_logs_inside_an_extraction_are_evidence_not_station_output(rel, role):
    assert classify_case_role_at(os.path.join("/mnt/case", rel), "/mnt/case") == role


def test_find_android_databases_skips_links(tmp_path):
    d = tmp_path / "data" / "data" / "com.android.providers.telephony" / "databases"
    d.mkdir(parents=True)
    sqlite3.connect(d / "mmssms.db").close()
    (d / "contacts2.db").symlink_to("/etc/passwd")
    assert find_android_artifact_files(str(tmp_path)) == ([str(d / "mmssms.db")], False)


def test_same_photo_in_two_kml_files_is_one_recording(tmp_path, monkeypatch):
    reporting = pytest.importorskip("routes.reporting")
    mark = {"name": "IMG.jpg", "description": "", "lat": 39.7, "lon": -104.9, "timestamp": None,
            "local_time": "2026-09-01T10:00:00"}
    monkeypatch.setattr(reporting, "_collect_case_geolocation", lambda *a: [
        {"name": "a.kml", "path": "/a.kml", "placemarks": [dict(mark)]},
        {"name": "b.kml", "path": "/b.kml", "placemarks": [dict(mark)]}])
    monkeypatch.setattr(reporting, "_case_index_open_readonly", lambda c: None)
    monkeypatch.setattr(reporting, "_build_evidence_id_resolvers", lambda c: ({}, {}))
    points, frequent, _, _ = reporting._collect_case_geo_activity(str(tmp_path), [])
    assert [p["duplicate"] for p in points] == [False, True]
    assert "time zone not recorded" in points[0]["time_note"]
    assert frequent == []




def _attributed(text, prefix=None):
    raw = text.encode("utf-8")
    n = len(raw)
    length = prefix if prefix is not None else (bytes([n]) if n < 0x80 else b"\x81" + n.to_bytes(2, "little"))
    return b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x08NSString\x01\x94\x84\x01+" + length + raw + b"\x86\x84"


@pytest.mark.parametrize("text", ["Hi", "caf\u00e9 \U0001F4B5", "x" * 127, "y" * 128, "z" * 3000])
def test_ios_message_text_is_read_from_attributed_body(text):
    from core.mobile_artifacts import _attributed_body_text
    assert _attributed_body_text(_attributed(text)) == text


@pytest.mark.parametrize("blob", [None, "text", b"", b"NSString", b"no marker", _attributed("cut", b"\x50"),
                                  _attributed("\ufffc")])
def test_ios_attributed_body_never_returns_a_partial_guess(blob):
    from core.mobile_artifacts import _attributed_body_text
    assert _attributed_body_text(blob) is None
