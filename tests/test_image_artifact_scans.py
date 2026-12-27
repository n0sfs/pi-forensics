"""In-image artifact scans against a real ext4 image (2026-12-27).

- Files extracted for a parser were dated to the moment of the scan, and that
  time was recorded as the evidence's own for cron jobs, accounts and so on.
- A SQLite database was extracted without its write-ahead log, so the newest
  rows of one from a machine that lost power were missing with no warning.
- A symbolic link's target path was parsed as if it were the file's content.
"""
import os
import shutil
import sqlite3
import subprocess

import pytest

pytest.importorskip("pytsk3")
pytest.importorskip("core.jobs", reason="core.jobs imports POSIX-only pwd/fcntl")
if not shutil.which("mke2fs"):
    pytest.skip("mke2fs is needed to build the image", allow_module_level=True)

import routes.image_browser as ib

_MTIME = 1700000000
_TASK = ('<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><Exec>'
         '<Command>C:\\x.exe</Command></Exec></Actions></Task>').encode("utf-16")


@pytest.fixture
def image(tmp_path, monkeypatch):
    root = tmp_path / "root"
    files = {
        "etc/passwd": b"bob:x:1000:1000::/home/bob:/bin/bash\n",
        "etc/cron.d/job": b"* * * * * root /tmp/x\n",
        "Windows/System32/Tasks/Updater/Check": _TASK,
    }
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        os.utime(p, (_MTIME, _MTIME))
    (root / "root").mkdir()
    os.symlink("/dev/null", root / "root" / ".bash_history")

    # Firefox history whose newest visit is only in the write-ahead log.
    profile = root / "home" / "bob" / "ff"
    profile.mkdir(parents=True)
    live = tmp_path / "places.sqlite"
    conn = sqlite3.connect(live)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.executescript(
        "CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER);"
        "CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER);"
        "INSERT INTO moz_places VALUES (1,'https://old.example/','old',1,1700000000000000);"
        "INSERT INTO moz_historyvisits VALUES (1,1,1700000000000000);")
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.execute("INSERT INTO moz_places VALUES (2,'https://newest.example/','new',1,1700000100000000)")
    conn.execute("INSERT INTO moz_historyvisits VALUES (2,2,1700000100000000)")
    conn.commit()
    for suffix in ("", "-wal"):
        shutil.copy(str(live) + suffix, profile / ("places.sqlite" + suffix))
    conn.close()

    img = tmp_path / "disk.dd"
    with open(img, "wb") as f:
        f.truncate(16 * 1024 * 1024)
    subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-d", str(root), str(img)], check=True, capture_output=True)
    monkeypatch.setattr(ib, "log_chain_of_custody", lambda *a, **k: None)
    recorded = []
    monkeypatch.setattr(ib, "_record_parsed_artifacts",
                        lambda case, identity, records: recorded.extend((identity["path"], r) for r in records))
    return str(img), recorded


def test_linux_scan_dates_records_by_the_evidence_and_skips_links(image):
    img, recorded = image
    result = ib._run_linux_artifacts_scan(img, "case", ib.LINUX_ARTIFACT_DEFAULT_TYPES)
    assert result["success"] and result["counts"] == {"linux_passwd_account": 1, "linux_cron_job": 1}
    assert {r["timestamp"] for _p, r in recorded} == {float(_MTIME)}


def test_scheduled_task_is_named_by_its_path_in_the_image(image):
    img, recorded = image
    result = ib._auto_analyze_step_scheduled_tasks(img, "case")
    assert result["counts"] == {"windows_scheduled_task": 1}
    ((path, record),) = recorded
    assert path == "/Windows/System32/Tasks/Updater/Check"
    assert (record["title"], record["value"], record["timestamp"]) == ("\\Updater\\Check", "C:\\x.exe", float(_MTIME))


def test_browser_history_includes_rows_still_in_the_write_ahead_log(image):
    img, recorded = image
    before = set(os.listdir(os.environ.get("TMPDIR", "/tmp")))
    ib._auto_analyze_step_browser_artifacts(img, "case")
    assert {r["url"] for _p, r in recorded} == {"https://old.example/", "https://newest.example/"}
    left = {n for n in set(os.listdir(os.environ.get("TMPDIR", "/tmp"))) - before if n.endswith("-wal")}
    assert not left
