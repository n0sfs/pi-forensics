"""core/folder_manifest.py: a phone copy is hashed file by file, and a later
check finds a changed, missing or added file for what it is."""
import json
import os

from core.folder_manifest import MANIFEST_SUFFIX, verify_listed_files, write_folder_manifest


def _pull(tmp_path):
    folder = tmp_path / "ITEM-03_android_pull"
    (folder / "DCIM").mkdir(parents=True)
    (folder / "DCIM" / "a.jpg").write_bytes(b"photo a")
    (folder / "b.pdf").write_bytes(b"")
    os.symlink("/etc/hostname", folder / "link")
    return folder


def test_every_file_is_listed_and_an_untouched_copy_verifies(tmp_path):
    folder = _pull(tmp_path)
    made = write_folder_manifest(str(folder) + "/", {"evidence_id": "ITEM-03"})
    assert made["manifest_path"] == str(folder) + MANIFEST_SUFFIX
    listed = json.load(open(made["manifest_path"]))
    assert [e["relative_output_path"] for e in listed["entries"]] == ["b.pdf", "DCIM/a.jpg"]  # links are not evidence bytes
    assert verify_listed_files(made["manifest_path"]) == {"checked": 2, "altered": [], "missing": [], "unreadable": []}


def test_changed_and_missing_files_are_named(tmp_path):
    folder = _pull(tmp_path)
    made = write_folder_manifest(str(folder))
    (folder / "DCIM" / "a.jpg").write_bytes(b"photo A")
    (folder / "b.pdf").unlink()
    found = verify_listed_files(made["manifest_path"])
    assert (found["altered"], found["missing"]) == (["DCIM/a.jpg"], ["b.pdf"])


def test_a_stopped_run_keeps_no_partial_list(tmp_path):
    folder = _pull(tmp_path)
    assert write_folder_manifest(str(folder), should_stop=lambda: True) is None
    assert not os.path.exists(str(folder) + MANIFEST_SUFFIX)


def test_the_manifest_inside_a_logical_acquisition_is_understood(tmp_path):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "x.txt").write_bytes(b"abc")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"entries": [
        {"relative_output_path": "docs/x.txt", "hashes": {"md5": "900150983cd24fb0d6963f7d28e17f72"}},
        {"relative_output_path": "../outside", "hashes": {"md5": "x"}}]}))
    assert verify_listed_files(str(manifest)) == {"checked": 1, "altered": [], "missing": [], "unreadable": []}


def test_a_list_with_nothing_to_check_says_so(tmp_path):
    manifest = tmp_path / "manifest.json"
    for text in ("", "[]", '{"entries": []}'):
        manifest.write_text(text)
        assert verify_listed_files(str(manifest)) is None
