"""Tests for core/macos_launchd_utils.py, built against real plist files
(both XML and Apple's own binary encoding, via stdlib plistlib itself -
proving the format-agnostic parsing claim directly, not assumed) matching
the real, confirmed launchd.plist(5) schema - not mocks."""
import datetime
import plistlib
import sqlite3

import core.macos_launchd_utils as mlu


def _write_plist(path, data, binary=False):
    with open(path, 'wb') as f:
        plistlib.dump(data, f, fmt=plistlib.FMT_BINARY if binary else plistlib.FMT_XML)


def test_parse_launchd_plist_extracts_real_fields_xml(tmp_path):
    launch_dir = tmp_path / "Library" / "LaunchDaemons"
    launch_dir.mkdir(parents=True)
    p = launch_dir / "com.evil.backdoor.plist"
    _write_plist(str(p), {
        "Label": "com.evil.backdoor",
        "Program": "/usr/local/bin/backdoor",
        "RunAtLoad": True,
        "KeepAlive": True,
        "StartInterval": 300,
    })

    records = mlu.parse_launchd_plist_file(str(p))
    assert len(records) == 1
    r = records[0]
    assert r["artifact_type"] == "macos_launchd_item"
    assert r["title"] == "com.evil.backdoor"
    assert r["value"] == "/usr/local/bin/backdoor"
    assert r["timestamp"] is not None and r["timestamp"] > 0
    assert r["extra"]["run_at_load"] is True
    assert r["extra"]["keep_alive"] is True
    assert r["extra"]["start_interval"] == 300
    assert r["extra"]["is_system_item"] is False


def test_parse_launchd_plist_extracts_real_fields_binary_format(tmp_path):
    # Apple's own binary plist encoding - stdlib plistlib auto-detects it
    # with zero special handling needed, proving the format-agnostic claim
    # directly rather than assuming XML is the only real-world shape.
    launch_dir = tmp_path / "System" / "Library" / "LaunchDaemons"
    launch_dir.mkdir(parents=True)
    p = launch_dir / "com.apple.something.plist"
    _write_plist(str(p), {
        "Label": "com.apple.something",
        "ProgramArguments": ["/usr/libexec/something", "-daemon", "-v"],
        "RunAtLoad": True,
    }, binary=True)

    records = mlu.parse_launchd_plist_file(str(p))
    assert len(records) == 1
    r = records[0]
    assert r["title"] == "com.apple.something"
    assert r["value"] == "/usr/libexec/something -daemon -v"
    assert r["extra"]["is_system_item"] is True  # sits under /System/


def test_parse_launchd_plist_missing_label_falls_back_to_filename(tmp_path):
    launch_dir = tmp_path / "Library" / "LaunchAgents"
    launch_dir.mkdir(parents=True)
    p = launch_dir / "no_label_here.plist"
    _write_plist(str(p), {"Program": "/bin/echo"})
    records = mlu.parse_launchd_plist_file(str(p))
    assert records[0]["title"] == "no_label_here"


def test_parse_launchd_plist_missing_program_reports_honestly(tmp_path):
    launch_dir = tmp_path / "Library" / "LaunchAgents"
    launch_dir.mkdir(parents=True)
    p = launch_dir / "com.example.watcher.plist"
    _write_plist(str(p), {"Label": "com.example.watcher", "WatchPaths": ["/tmp/trigger"]})
    records = mlu.parse_launchd_plist_file(str(p))
    assert records[0]["value"] == "(no Program/ProgramArguments found)"
    assert records[0]["extra"]["watch_paths"] == ["/tmp/trigger"]


def test_parse_launchd_plist_caps_long_program_arguments_list(tmp_path):
    launch_dir = tmp_path / "Library" / "LaunchDaemons"
    launch_dir.mkdir(parents=True)
    p = launch_dir / "com.example.manyargs.plist"
    args = ["/usr/bin/tool"] + [f"--flag{i}" for i in range(30)]
    _write_plist(str(p), {"Label": "com.example.manyargs", "ProgramArguments": args})
    records = mlu.parse_launchd_plist_file(str(p))
    assert records[0]["value"].endswith('...')
    shown = records[0]["value"][:-4].split()
    assert len(shown) == mlu.LAUNCHD_MAX_PROGRAM_ARGUMENTS_SHOWN


def test_parse_launchd_plist_not_a_real_plist_returns_empty(tmp_path):
    p = tmp_path / "fake.plist"
    p.write_bytes(b'this is not a real plist file at all')
    assert mlu.parse_launchd_plist_file(str(p)) == []


def test_parse_launchd_plist_missing_file_returns_empty(tmp_path):
    assert mlu.parse_launchd_plist_file(str(tmp_path / "gone.plist")) == []


def test_find_launchd_plist_files_matches_only_the_right_parent_directories(tmp_path):
    real_agent_dir = tmp_path / "Users" / "victim" / "Library" / "LaunchAgents"
    real_agent_dir.mkdir(parents=True)
    (real_agent_dir / "com.example.agent.plist").write_bytes(b'x')

    real_daemon_dir = tmp_path / "Library" / "LaunchDaemons"
    real_daemon_dir.mkdir(parents=True)
    (real_daemon_dir / "com.example.daemon.plist").write_bytes(b'x')

    unrelated_dir = tmp_path / "Library" / "Preferences"
    unrelated_dir.mkdir(parents=True)
    (unrelated_dir / "com.example.notlaunchd.plist").write_bytes(b'x')

    found, truncated = mlu.find_launchd_plist_files(str(tmp_path))
    names = {p.split('/')[-1].split('\\')[-1] for p in found}
    assert names == {"com.example.agent.plist", "com.example.daemon.plist"}
    assert truncated is False


def test_find_launchd_plist_files_matches_parent_dir_case_insensitively(tmp_path):
    launch_dir = tmp_path / "Library" / "launchdaemons"  # real-world casing can vary if re-cased
    launch_dir.mkdir(parents=True)
    (launch_dir / "com.example.x.plist").write_bytes(b'x')
    found, _truncated = mlu.find_launchd_plist_files(str(tmp_path))
    assert len(found) == 1


def test_is_system_item_detects_system_ancestor():
    assert mlu._is_system_item('/mnt/case/System/Library/LaunchDaemons/x.plist') is True
    assert mlu._is_system_item('/mnt/case/Library/LaunchDaemons/x.plist') is False
    assert mlu._is_system_item('/mnt/case/Users/bob/Library/LaunchAgents/x.plist') is False


def test_damaged_xml_plist_returns_empty_instead_of_failing_the_scan(tmp_path):
    """plistlib lets xml.parsers.expat.ExpatError through for a cut-off XML
    plist. That was not caught, so one such file ended the scan with an error."""
    p = tmp_path / "x.plist"
    p.write_bytes(b'<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key><str')
    assert mlu.parse_launchd_plist_file(str(p)) == []


def test_system_item_is_judged_by_the_evidence_path_not_the_temp_file(tmp_path):
    p = tmp_path / "tmpabc.plist"
    _write_plist(str(p), {"Label": "a", "Program": "/bin/a"})
    (r,) = mlu.parse_macos_artifact_file(str(p), "a.plist", evidence_path="/System/Library/LaunchDaemons/a.plist")
    assert r["extra"]["is_system_item"] is True


def test_quarantine_events(tmp_path):
    p = tmp_path / mlu.QUARANTINE_FILENAME
    conn = sqlite3.connect(p)
    conn.execute("CREATE TABLE LSQuarantineEvent (LSQuarantineEventIdentifier TEXT PRIMARY KEY NOT NULL, "
                 "LSQuarantineTimeStamp REAL, LSQuarantineAgentBundleIdentifier TEXT, LSQuarantineAgentName TEXT, "
                 "LSQuarantineDataURLString TEXT, LSQuarantineSenderName TEXT, LSQuarantineSenderAddress TEXT, "
                 "LSQuarantineTypeNumber INTEGER, LSQuarantineOriginTitle TEXT, LSQuarantineOriginURLString TEXT, "
                 "LSQuarantineOriginAlias BLOB)")
    conn.execute("INSERT INTO LSQuarantineEvent VALUES ('E1', 721692800.5, 'com.apple.Safari', 'Safari', "
                 "'https://example.com/a.dmg', NULL, NULL, 0, 'Downloads', 'https://example.com/', NULL)")
    conn.commit()
    conn.close()
    found, _ = mlu.find_launchd_plist_files(str(tmp_path))
    assert found == [str(p)]
    (r,) = mlu.parse_macos_artifact_file(found[0])
    assert r["artifact_type"] == "macos_quarantine_event"
    assert r["url"] == "https://example.com/a.dmg"
    assert r["timestamp"] == 1700000000.5
    assert r["value"] == "Downloaded by Safari - Downloads"
    p.write_bytes(b"not a database at all, just text that is long enough" * 10)
    assert mlu.parse_macos_artifact_file(str(p)) == []


def test_program_and_arguments_are_both_shown(tmp_path):
    p = tmp_path / "a.plist"
    _write_plist(str(p), {"Label": "a", "Program": "/bin/hidden", "ProgramArguments": ["--flag", "x"]})
    assert mlu.parse_macos_artifact_file(str(p))[0]["value"] == "/bin/hidden --flag x"


def test_install_history(tmp_path):
    p = tmp_path / "InstallHistory.plist"
    _write_plist(str(p), [{"date": datetime.datetime(2023, 11, 14, 22, 13, 20), "displayName": "Tool", "displayVersion": "2.1",
                           "processName": "Installer", "packageIdentifiers": ["com.example.tool"]}, "junk"])
    (r,) = mlu.parse_macos_artifact_file(str(p))
    assert (r["title"], r["value"], r["timestamp"]) == ("Tool 2.1", "Installed by Installer", 1700000000.0)


def test_privacy_permissions_old_and_new_layout(tmp_path):
    for column, value, answer in (("allowed", 0, "Refused"), ("auth_value", 2, "Allowed")):
        folder = tmp_path / column
        folder.mkdir()
        conn = sqlite3.connect(folder / "TCC.db")
        conn.execute(f"CREATE TABLE access (service TEXT, client TEXT, {column} INTEGER, indirect_object_identifier TEXT, last_modified INTEGER)")
        conn.execute("INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.app', ?, 'UNUSED', 1700000000)", (value,))
        conn.commit()
        conn.close()
        (r,) = mlu.parse_macos_artifact_file(str(folder / "TCC.db"))
        assert (r["title"], r["value"], r["timestamp"]) == ("com.example.app", f"{answer}: camera", 1700000000.0)


def test_app_usage(tmp_path):
    conn = sqlite3.connect(tmp_path / "knowledgeC.db")
    conn.execute("CREATE TABLE ZOBJECT (ZSTREAMNAME TEXT, ZVALUESTRING TEXT, ZVALUEINTEGER INTEGER, ZSTARTDATE REAL, ZENDDATE REAL)")
    conn.executemany("INSERT INTO ZOBJECT VALUES (?,?,?,?,?)", [
        ("/app/inFocus", "com.example.app", 7, 721692800, 721692875), ("/device/isLocked", None, 1, 721692700, 721692800),
        ("/activity/level", None, 1, 721692700, 721692800)])
    conn.commit()
    conn.close()
    used, locked = mlu.parse_macos_artifact_file(str(tmp_path / "knowledgeC.db"))
    assert (used["title"], used["value"], used["timestamp"]) == ("com.example.app", "In use for 1 min 15 s", 1700000000)
    assert (locked["title"], locked["value"]) == ("Device locked", "for 1 min 40 s")
