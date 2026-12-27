"""core/evidence_walk.py - folder scanners must never read a file through a
symbolic link in the evidence, which can point at this station's own files."""
import os

from core.evidence_walk import walk_evidence
import core.linux_artifacts as la


def test_same_files_as_os_walk_without_links_or_fifos(tmp_path):
    (tmp_path / "a" / "b").mkdir(parents=True)
    (tmp_path / "a" / "b" / "f.txt").write_text("x")
    (tmp_path / "top.txt").write_text("x")
    os.symlink("/etc/passwd", tmp_path / "a" / "passwd")
    os.symlink("/etc", tmp_path / "a" / "linked_dir")
    os.mkfifo(tmp_path / "a" / "pipe")
    seen = {os.path.join(root, f) for root, _d, files in walk_evidence(str(tmp_path)) for f in files}
    assert seen == {str(tmp_path / "top.txt"), str(tmp_path / "a" / "b" / "f.txt")}


def test_dirs_can_be_pruned_in_place(tmp_path):
    for name in ("keep", "skip"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "f").write_text("x")
    seen = []
    for root, dirs, files in walk_evidence(str(tmp_path)):
        dirs[:] = [d for d in dirs if d != "skip"]
        seen += [os.path.join(root, f) for f in files]
    assert seen == [str(tmp_path / "keep" / "f")]


def test_unreadable_root_is_reported_not_raised(tmp_path):
    errors = []
    assert list(walk_evidence(str(tmp_path / "gone"), errors.append)) == []
    assert len(errors) == 1


def test_linked_passwd_in_evidence_does_not_import_the_stations_accounts(tmp_path):
    (tmp_path / "etc").mkdir()
    os.symlink("/etc/passwd", tmp_path / "etc" / "passwd")
    found, _gaps = la.find_linux_artifact_files(str(tmp_path), la.LINUX_ARTIFACT_DEFAULT_TYPES)
    assert found == []
