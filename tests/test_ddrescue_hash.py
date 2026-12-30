"""A ddrescue image gets a hash of its own once no later pass will change it,
and the record says what could not be read (2026-12-30)."""
import hashlib

import pytest

from routes import acquisition


def _finish(tmp_path, monkeypatch, map_rows, strategy, returncode=0, status="Processing"):
    image, mapfile = tmp_path / "x.dd", tmp_path / "x.map"
    image.write_bytes(b"data")
    mapfile.write_text("# Mapfile\n0x0 + 1\n" + map_rows)
    monkeypatch.setattr(acquisition, "snapshot_job", lambda: {"status": status})
    monkeypatch.setattr(acquisition, "update_job", lambda **kw: None)
    report, log = {"acquisition_parameters": {"mapfile": str(mapfile), "strategy": strategy}}, []
    return acquisition._finish_ddrescue_pass(report, str(image), returncode, log.append), report["acquisition_parameters"], "\n".join(log)


SHA = {"sha256": hashlib.sha256(b"data").hexdigest()}
WHOLE, HOLED = "0x0 0x1000 +\n", "0x0 0x1000 +\n0x1000 0x200 -\n0x1200 0x200 +\n0x1400 0x200 -\n"


@pytest.mark.parametrize("rows,strategy,expected", [
    (WHOLE, "stage1_fast", SHA), (HOLED, "stage1_fast", {}), (HOLED, "stage2_trim", {}),
    (HOLED, "stage3_intensive", SHA), (HOLED, "reverse", SHA), ("", "stage3_intensive", SHA)])
def test_when_the_image_is_hashed(tmp_path, monkeypatch, rows, strategy, expected):
    assert _finish(tmp_path, monkeypatch, rows, strategy)[0] == expected


def test_what_was_not_read_is_recorded(tmp_path, monkeypatch):
    _, params, log = _finish(tmp_path, monkeypatch, HOLED, "stage3_intensive")
    assert (params["unread_bytes"], params["unread_areas"]) == (1024, 2)
    assert "1,024 bytes could not be read" in log
    assert _finish(tmp_path, monkeypatch, WHOLE, "stage1_fast")[1]["unread_bytes"] == 0
    assert "unread_bytes" not in _finish(tmp_path, monkeypatch, "", "stage1_fast")[1]


def test_a_failed_or_stopped_pass_is_not_hashed(tmp_path, monkeypatch):
    assert _finish(tmp_path, monkeypatch, WHOLE, "stage3_intensive", returncode=1)[0] == {}
    assert _finish(tmp_path, monkeypatch, WHOLE, "stage3_intensive", status="Stopped")[0] == {}
