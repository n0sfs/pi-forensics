"""core/image_io.py: an E01 is read as the disk inside it, not as its own
compressed bytes. Builds a real FAT image and a real E01 of it when the
station's tools are there."""
import hashlib
import os
import shutil
import subprocess

import pytest

pytest.importorskip("pytsk3")
pyewf = pytest.importorskip("pyewf")

from core import image_io, tsk_utils


@pytest.fixture
def raw_and_e01(tmp_path):
    for tool in ("mkfs.vfat", "mcopy", "ewfacquirestream"):
        if not shutil.which(tool):
            pytest.skip(f"{tool} is not installed")
    raw = tmp_path / "stick.dd"
    raw.write_bytes(b"\0" * (4 * 1024 * 1024))
    note = tmp_path / "note.txt"
    note.write_text("the original text")
    subprocess.run(["mkfs.vfat", "-n", "MY_STICK", str(raw)], check=True, capture_output=True)
    subprocess.run(["mcopy", "-i", str(raw), str(note), "::note.txt"], check=True, capture_output=True)
    with open(raw, "rb") as f:
        subprocess.run(["ewfacquirestream", "-t", str(tmp_path / "stick"), "-q", "-f", "encase6"], stdin=f,
                       check=True, capture_output=True)
    return raw, tmp_path / "stick.E01"


def _tree(path):
    fs = tsk_utils._tsk_open_fs(str(path), 0)
    return [(e["name"], e["size"], e["is_virtual"]) for e in tsk_utils._tsk_list_dir(fs, None)]


def test_an_e01_reads_as_the_disk_it_holds(raw_and_e01):
    raw, e01 = raw_and_e01
    assert image_io.is_ewf(str(e01)) and not image_io.is_ewf(str(raw))
    assert image_io.media_size(str(e01)) == raw.stat().st_size
    with image_io.open_media(str(e01)) as media:
        assert hashlib.sha256(media.read()).digest() == hashlib.sha256(raw.read_bytes()).digest()
    assert _tree(e01) == _tree(raw)
    assert ("note.txt", 17, False) in _tree(e01)


def test_a_stick_is_storage_and_its_label_is_not_a_file(raw_and_e01):
    raw, e01 = raw_and_e01
    assert tsk_utils.classify_image_profile(str(e01))["profile"] == "storage"
    assert all(virtual for name, _, virtual in _tree(raw) if "Volume Label" in name)
    assert any("Volume Label" in name for name, _, _ in _tree(raw))


def test_an_aff_is_refused_by_name(tmp_path):
    aff = tmp_path / "x.aff"
    aff.write_bytes(b"AFF10\r\n\0" + b"\0" * 1024)
    with pytest.raises(image_io.UnsupportedImageFormat, match="AFF"):
        image_io.open_tsk_image(str(aff))


@pytest.mark.skipif(not shutil.which("affconvert"), reason="afflib-tools is not installed")
def test_the_media_inside_an_aff_can_be_hashed(tmp_path):
    """Verify All Evidence skipped every AFF, saying it was a folder."""
    raw = tmp_path / "x.raw"
    raw.write_bytes(os.urandom(300_000))
    aff = tmp_path / "x.aff"
    subprocess.run(["affconvert", "-o", str(aff), str(raw)], check=True, capture_output=True)
    with image_io.open_media_to_hash(str(aff)) as f:
        assert b"".join(iter(lambda: f.read(65536), b"")) == raw.read_bytes()
