"""core/linux_artifacts.py - Linux forensic artifact parsing (shell
history, /etc/passwd, cron jobs, auth.log, wtmp login records).

Unlike every prior Windows-artifact test file, 4 of these 5 types are
plain text - trivial to fixture directly, no binary-container-building
needed. wtmp is the one binary format, built from the same verified
400-byte layout core/linux_artifacts.py itself uses.

No skip guard needed - this module is pure stdlib, no optional pip
dependency.
"""
import bz2
import gzip
import lzma
import sqlite3
import json
import struct
import time
from unittest.mock import patch, MagicMock

import pytest

import core.linux_artifacts as la


# --- Shell history ---

def test_find_shell_history_matches_known_filenames(tmp_path):
    (tmp_path / ".bash_history").write_text("ls -la\n")
    (tmp_path / ".zsh_history").write_text("whoami\n")
    (tmp_path / "unrelated_history.txt").write_text("x\n")
    found, truncated = la.find_linux_shell_history_files(str(tmp_path))
    names = {p.split('/')[-1].split('\\')[-1] for p in found}
    assert names == {".bash_history", ".zsh_history"}
    assert truncated is False


def test_parse_shell_history_without_timestamps(tmp_path):
    p = tmp_path / ".bash_history"
    p.write_text("ls -la\ncd /tmp\nrm -rf /important_data\n")
    records = la.parse_linux_shell_history_file(str(p))
    assert [r["title"] for r in records] == ["ls -la", "cd /tmp", "rm -rf /important_data"]
    assert all(r["timestamp"] is None for r in records)


def test_parse_shell_history_with_histtimeformat_markers(tmp_path):
    p = tmp_path / ".bash_history"
    p.write_text("#1700000000\nls -la\n#1700000100\nrm -rf /\n")
    records = la.parse_linux_shell_history_file(str(p))
    assert len(records) == 2
    assert records[0]["title"] == "ls -la"
    assert records[0]["timestamp"] == 1700000000.0
    assert records[1]["title"] == "rm -rf /"
    assert records[1]["timestamp"] == 1700000100.0


def test_parse_zsh_extended_history_simple_entries(tmp_path):
    p = tmp_path / ".zsh_history"
    p.write_text(": 1700000000:0;ls -la\n: 1700000100:2;rm -rf /important\n")
    records = la.parse_linux_shell_history_file(str(p))
    assert len(records) == 2
    assert records[0]["title"] == "ls -la"
    assert records[0]["timestamp"] == 1700000000.0
    assert records[0]["extra"]["is_multiline"] is False
    assert records[1]["title"] == "rm -rf /important"
    assert records[1]["timestamp"] == 1700000100.0


def test_parse_zsh_extended_history_reassembles_a_real_multiline_command(tmp_path):
    # Exact real on-disk byte sequence zsh's EXTENDED_HISTORY writer
    # produces for a genuine 3-line command (a literal trailing backslash
    # immediately before each embedded newline, confirmed via a real
    # zsh-project mailing-list bug thread) - hand-traced before trusting
    # this as a fixture, matching this project's own established
    # discipline (already caught a real mistake once this session doing
    # exactly this for core/srum_utils.py's own test fixture).
    raw = ": 1700000200:0;for i in 1 2 3; do\\\n  echo $i\\\ndone\n"
    p = tmp_path / ".zsh_history"
    p.write_text(raw)
    records = la.parse_linux_shell_history_file(str(p))
    assert len(records) == 1
    assert records[0]["value"] == "for i in 1 2 3; do\n  echo $i\ndone"
    assert records[0]["timestamp"] == 1700000200.0
    assert records[0]["extra"]["is_multiline"] is True


def test_parse_zsh_extended_history_truncated_continuation_still_surfaced(tmp_path):
    # A file that ends mid-continuation (a corrupted/truncated write) must
    # still surface the partial command, never silently drop it.
    raw = ": 1700000300:0;echo first\\\n  echo second"
    p = tmp_path / ".zsh_history"
    p.write_text(raw)
    records = la.parse_linux_shell_history_file(str(p))
    assert len(records) == 1
    assert records[0]["value"] == "echo first\n  echo second"


def test_parse_zsh_history_stock_plain_format_still_works_unaffected(tmp_path):
    # zsh's EXTENDED_HISTORY is confirmed NOT macOS's real default (2026-
    # 09-01 research) - a stock, unmodified .zsh_history is plain text,
    # and this real regression check confirms that common case is still
    # handled correctly, completely unaffected by the new detection logic.
    p = tmp_path / ".zsh_history"
    p.write_text("git status\ngit commit -am 'wip'\n")
    records = la.parse_linux_shell_history_file(str(p))
    assert [r["title"] for r in records] == ["git status", "git commit -am 'wip'"]
    assert all(r["timestamp"] is None for r in records)


def test_parse_zsh_extended_history_mixed_with_plain_lines_in_the_same_file(tmp_path):
    # Per-line detection (not a whole-file mode decision) - a file that's
    # accumulated content across a shell-config change over time must
    # still parse each entry correctly.
    p = tmp_path / ".zsh_history"
    p.write_text("plain old command\n: 1700000400:0;newer timestamped command\n")
    records = la.parse_linux_shell_history_file(str(p))
    assert len(records) == 2
    assert records[0]["title"] == "plain old command"
    assert records[0]["timestamp"] is None
    assert records[1]["title"] == "newer timestamped command"
    assert records[1]["timestamp"] == 1700000400.0


# --- /etc/passwd ---

def test_find_passwd_requires_etc_parent_directory(tmp_path):
    real = tmp_path / "etc"
    real.mkdir()
    (real / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n")
    # A same-named file NOT under an 'etc' directory must not match -
    # the exact false-positive scenario this discovery function guards
    # against (an unrelated file that happens to be named "passwd").
    other = tmp_path / "somewhere_else"
    other.mkdir()
    (other / "passwd").write_text("not a real passwd file\n")
    found, truncated = la.find_linux_passwd_files(str(tmp_path))
    assert len(found) == 1
    assert found[0].endswith("etc/passwd") or found[0].endswith("etc\\passwd")


def test_parse_passwd_extracts_real_account_fields(tmp_path):
    p = tmp_path / "passwd"
    p.write_text(
        "# comment line\n"
        "\n"
        "root:x:0:0:root:/root:/bin/bash\n"
        "suspect:x:1000:1000:Suspect User,,,:/home/suspect:/bin/bash\n"
    )
    records = la.parse_linux_passwd_file(str(p))
    assert len(records) == 2
    assert records[0]["title"] == "root"
    assert records[1]["title"] == "suspect"
    assert records[1]["extra"]["home"] == "/home/suspect"
    assert records[1]["extra"]["shell"] == "/bin/bash"
    assert all(r["timestamp"] is not None for r in records)  # file mtime proxy
    assert all(r["extra"]["timestamp_is_file_mtime"] for r in records)


# --- Cron ---

def test_find_cron_files_matches_cron_d_and_spool_and_crontab(tmp_path):
    (tmp_path / "etc" / "cron.d").mkdir(parents=True)
    (tmp_path / "etc" / "cron.d" / "myjob").write_text("* * * * * root echo hi\n")
    (tmp_path / "var" / "spool" / "cron" / "crontabs").mkdir(parents=True)
    (tmp_path / "var" / "spool" / "cron" / "crontabs" / "suspect").write_text("0 3 * * * /tmp/exfil.sh\n")
    (tmp_path / "etc").mkdir(exist_ok=True) if not (tmp_path / "etc").exists() else None
    (tmp_path / "etc" / "crontab").write_text("PATH=/usr/bin\n* * * * * root /usr/bin/cleanup\n")
    (tmp_path / "unrelated.txt").write_text("x\n")
    found, truncated = la.find_linux_cron_files(str(tmp_path))
    assert len(found) == 3
    assert truncated is False


def test_parse_cron_skips_comments_blank_and_env_assignments(tmp_path):
    p = tmp_path / "crontab"
    p.write_text(
        "# a comment\n"
        "\n"
        "PATH=/usr/bin:/bin\n"
        "SHELL=/bin/sh\n"
        "0 3 * * * root /usr/bin/backup.sh\n"
        "*/5 * * * * suspect /tmp/beacon.sh\n"
    )
    records = la.parse_linux_cron_file(str(p))
    assert len(records) == 2
    assert "backup.sh" in records[0]["title"]
    assert "beacon.sh" in records[1]["title"]


# --- auth.log ---

def test_find_auth_log_requires_log_parent(tmp_path):
    logdir = tmp_path / "var" / "log"
    logdir.mkdir(parents=True)
    (logdir / "auth.log").write_text("x\n")
    (logdir / "auth.log.1").write_text("x\n")
    (logdir / "auth.log.2.gz").write_text("x\n")
    (logdir / "secure").write_text("x\n")
    other = tmp_path / "not_log_dir"
    other.mkdir()
    (other / "auth.log").write_text("x\n")
    found, truncated = la.find_linux_auth_log_files(str(tmp_path))
    names = {p.split('/')[-1].split('\\')[-1] for p in found}
    assert names == {"auth.log", "auth.log.1", "auth.log.2.gz", "secure"}


def test_parse_auth_log_damaged_compressed_file_returns_nothing(tmp_path):
    p = tmp_path / "auth.log.1.gz"
    p.write_bytes(b"\x1f\x8b\x08\x00fake gzip bytes")
    assert la.parse_linux_auth_log_file(str(p)) == []


def test_parse_auth_log_extracts_curated_event_kinds(tmp_path):
    p = tmp_path / "auth.log"
    p.write_text(
        "Aug 20 14:03:11 webserver sshd[1234]: Accepted password for admin from 10.0.0.5\n"
        "Aug 20 14:05:22 webserver sshd[1234]: Failed password for invalid user root from 203.0.113.9\n"
        "Aug 20 14:06:00 webserver sudo:  admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/rm -rf /var/log\n"
        "Aug 20 14:07:00 webserver systemd-logind: New session 5 opened for user admin.\n"
        "Aug 20 14:08:00 webserver systemd-logind: session closed for user admin\n"
        "Aug 20 14:09:00 webserver kernel: unrelated line with no known pattern\n"
    )
    # Set mtime to a known date so the year-inference is deterministic.
    import os
    mtime = time.mktime((2026, 8, 20, 15, 0, 0, 0, 0, -1))
    os.utime(str(p), (mtime, mtime))

    records = la.parse_linux_auth_log_file(str(p))
    kinds = [r["extra"]["event_kind"] for r in records]
    assert kinds == ["ssh_login_success", "ssh_login_failure", "sudo_command", "session_opened", "session_closed"]
    assert all(r["timestamp"] is not None for r in records)
    # confirm real year inference: August (month 8) is not after the
    # mtime's month (8), so year stays 2026, not rolled back.
    ts_struct = time.localtime(records[0]["timestamp"])
    assert ts_struct.tm_year == 2026
    assert ts_struct.tm_mon == 8
    assert ts_struct.tm_mday == 20


def test_parse_auth_log_session_opened_handles_both_pam_and_systemd_logind_phrasing(tmp_path):
    p = tmp_path / "auth.log"
    p.write_text(
        "Aug 20 14:00:00 host sshd[1]: pam_unix(sshd:session): session opened for user admin(uid=1000) by (uid=0)\n"
        "Aug 20 14:01:00 host systemd-logind[1]: New session 5 opened for user admin.\n"
    )
    import os
    mtime = time.mktime((2026, 8, 20, 15, 0, 0, 0, 0, -1))
    os.utime(str(p), (mtime, mtime))
    records = la.parse_linux_auth_log_file(str(p))
    assert len(records) == 2
    assert all(r["extra"]["event_kind"] == "session_opened" for r in records)


def test_infer_syslog_year_handles_december_to_january_rollover():
    # File's own mtime is January (rotated at year start) - a log LINE
    # dated December must be inferred as the PREVIOUS year, not the
    # mtime's own year.
    mtime = time.mktime((2027, 1, 2, 0, 0, 0, 0, 0, -1))
    assert la._infer_syslog_year(12, mtime) == 2026  # December line -> previous year
    assert la._infer_syslog_year(1, mtime) == 2027    # January line -> same year as mtime


# --- wtmp (Experimental) ---

def _build_utmp_record(ut_type, pid, line, uid_field, user, host, session, sec, usec):
    return struct.pack(
        '<h2xi32s4s32s256shhqqq4i24x',
        ut_type, pid,
        line.encode()[:32].ljust(32, b'\x00'),
        uid_field.encode()[:4].ljust(4, b'\x00'),
        user.encode()[:32].ljust(32, b'\x00'),
        host.encode()[:256].ljust(256, b'\x00'),
        0, 0,  # exit status
        session, sec, usec,
        0, 0, 0, 0,  # addr_v6
    )


def test_build_utmp_record_matches_verified_400_byte_size():
    raw = _build_utmp_record(7, 1234, "pts/0", "ts/0", "suspect", "10.0.0.5", 1, 1700000000, 0)
    assert len(raw) == 400


def test_parse_wtmp_extracts_boot_login_and_logout(tmp_path):
    p = tmp_path / "wtmp"
    data = b""
    data += _build_utmp_record(2, 0, "~", "~", "reboot", "6.1.0-18", 0, 1699999000, 0)  # BOOT_TIME
    data += _build_utmp_record(7, 1234, "pts/0", "ts/0", "suspect", "10.0.0.5", 1, 1700000000, 0)  # real login
    data += _build_utmp_record(8, 1234, "pts/0", "ts/0", "", "", 1, 1700003600, 0)  # DEAD_PROCESS: ends pts/0
    p.write_bytes(data)
    boot, login = la.parse_linux_wtmp_file(str(p))
    assert (boot["title"], boot["value"], boot["timestamp"]) == ("System boot", "kernel 6.1.0-18", 1699999000.0)
    assert login["title"] == "Login: suspect"
    assert login["extra"]["host"] == "10.0.0.5"
    assert login["timestamp"] == 1700000000.0
    assert login["extra"]["logout_time"] == 1700003600.0
    assert login["extra"]["session_seconds"] == 3600


def test_parse_wtmp_rejects_wrong_size_file_without_guessing(tmp_path):
    p = tmp_path / "wtmp"
    p.write_bytes(b"\x00" * 137)  # not a multiple of 400
    records = la.parse_linux_wtmp_file(str(p))
    assert len(records) == 1
    assert records[0]["extra"]["layout_check_failed"] is True
    assert "not a multiple" in records[0]["extra"]["reason"]


def test_parse_wtmp_rejects_plausible_size_but_garbage_content(tmp_path):
    # Exactly 400 bytes (passes the size check) but not real utmp data -
    # the self-check gate (not just the size guard) must still catch this.
    p = tmp_path / "wtmp"
    p.write_bytes(b"\xff" * 400)
    records = la.parse_linux_wtmp_file(str(p))
    assert len(records) == 1
    assert records[0]["extra"]["layout_check_failed"] is True


def test_find_wtmp_files_requires_log_parent_directory(tmp_path):
    logdir = tmp_path / "var" / "log"
    logdir.mkdir(parents=True)
    (logdir / "wtmp").write_bytes(b"\x00" * 400)
    (logdir / "btmp").write_bytes(b"\x00" * 400)
    other = tmp_path / "elsewhere"
    other.mkdir()
    (other / "wtmp").write_bytes(b"\x00" * 400)
    found, truncated = la.find_linux_wtmp_files(str(tmp_path))
    assert len(found) == 2


# --- systemd journal (journald) ---
# Deliberately no skip guard, unlike a genuine binary-fixture test would
# need - these mock subprocess.run() entirely rather than requiring a real
# journalctl binary or a hand-constructed .journal file (impractical - only
# journald's own writer can produce a valid one), so they run identically
# on the Windows dev machine and the real Pi. The mocked stdout shape below
# matches real journalctl -o json output confirmed live against this app's
# own deployed station (2026-08-25) - see core/linux_artifacts.py's own
# module comment for the live verification.

def test_is_journald_candidate_requires_journal_ancestor_and_extension(tmp_path):
    assert la.is_journald_candidate("system.journal", "/var/log/journal/abc123") is True
    assert la.is_journald_candidate("system@boot-1-real.journal", "/run/log/journal/abc123") is True
    assert la.is_journald_candidate("system.journal", "/var/log/elsewhere") is False
    assert la.is_journald_candidate("notes.txt", "/var/log/journal/abc123") is False


def test_find_journald_files_matches_real_and_rotated_names(tmp_path):
    jdir = tmp_path / "var" / "log" / "journal" / "abc123"
    jdir.mkdir(parents=True)
    (jdir / "system.journal").write_bytes(b"")
    (jdir / "system@boot-1-real.journal").write_bytes(b"")
    (jdir / "user-1000.journal").write_bytes(b"")
    other = tmp_path / "elsewhere"
    other.mkdir()
    (other / "system.journal").write_bytes(b"")
    found, truncated = la.find_linux_journald_files(str(tmp_path))
    assert len(found) == 3
    assert not truncated


def _mock_journalctl_result(entries):
    res = MagicMock()
    res.returncode = 0
    res.stdout = "\n".join(json.dumps(e) for e in entries)
    res.stderr = ""
    return res


def test_parse_journald_extracts_curated_event_kinds_and_real_timestamp(tmp_path):
    p = tmp_path / "system.journal"
    p.write_bytes(b"")
    entries = [
        {"MESSAGE": "Accepted publickey for testuser from 10.0.2.15 port 21662 ssh2",
         "__REALTIME_TIMESTAMP": "1787708799712997", "_SYSTEMD_UNIT": "ssh.service",
         "_HOSTNAME": "testhost", "SYSLOG_IDENTIFIER": "sshd"},
        {"MESSAGE": "some unrelated kernel message with no curated pattern match",
         "__REALTIME_TIMESTAMP": "1787708800000000"},
    ]
    with patch("core.linux_artifacts.subprocess.run", return_value=_mock_journalctl_result(entries)):
        records = la.parse_linux_journald_file(str(p), "system.journal")
    assert len(records) == 1
    r = records[0]
    assert r["artifact_type"] == "linux_journald_log"
    assert r["extra"]["event_kind"] == "ssh_login_success"
    assert r["extra"]["unit"] == "ssh.service"
    assert r["extra"]["journal_file"] == "system.journal"
    # 1787708799712997 microseconds -> 1787708799.712997 seconds - real
    # __REALTIME_TIMESTAMP unit confirmed live (microseconds since the
    # standard Unix epoch, no offset math needed unlike WebKit/Firefox-
    # PRTime/FILETIME elsewhere in this app).
    assert r["timestamp"] == 1787708799.712997


def test_parse_journald_caps_matches_and_stops_at_the_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(la, "JOURNALD_MAX_MATCHES_PER_FILE", 2)
    p = tmp_path / "system.journal"
    p.write_bytes(b"")
    entries = [{"SYSLOG_IDENTIFIER": "sudo", "MESSAGE": f"testuser : TTY=pts/0 ; PWD=/home ; USER=root ; COMMAND=/bin/ls{i}",
                "__REALTIME_TIMESTAMP": "1787708799712997"} for i in range(5)]
    with patch("core.linux_artifacts.subprocess.run", return_value=_mock_journalctl_result(entries)):
        records = la.parse_linux_journald_file(str(p))
    assert len(records) == 3  # 2 events, then what the cap left out
    assert records[-1]["title"] == "3 more sudo command event(s) not listed"


def test_parse_journald_returns_empty_list_on_journalctl_nonzero_exit(tmp_path):
    p = tmp_path / "system.journal"
    p.write_bytes(b"")
    res = MagicMock(returncode=1, stdout="", stderr="Failed to open files: No such file or directory")
    with patch("core.linux_artifacts.subprocess.run", return_value=res):
        records = la.parse_linux_journald_file(str(p))
    assert records == []


def test_parse_journald_returns_empty_list_when_journalctl_binary_missing(tmp_path):
    p = tmp_path / "system.journal"
    p.write_bytes(b"")
    with patch("core.linux_artifacts.subprocess.run", side_effect=FileNotFoundError("journalctl")):
        records = la.parse_linux_journald_file(str(p))
    assert records == []


def test_parse_journald_skips_unparseable_json_lines_without_crashing(tmp_path):
    p = tmp_path / "system.journal"
    p.write_bytes(b"")
    res = MagicMock(returncode=0, stderr="")
    res.stdout = "not valid json\n" + json.dumps({
        "SYSLOG_IDENTIFIER": "sudo", "MESSAGE": "admin : COMMAND=/usr/bin/whoami", "__REALTIME_TIMESTAMP": "1787708799712997"})
    with patch("core.linux_artifacts.subprocess.run", return_value=res):
        records = la.parse_linux_journald_file(str(p))
    assert len(records) == 1
    assert records[0]["extra"]["event_kind"] == "sudo_command"


# --- 2026-12-27: gaps found against real files ---

def test_journald_ssh_and_sudo_events_match_without_a_tag_in_message(tmp_path):
    """journald keeps "sshd[123]" out of MESSAGE. The patterns required it, so
    every SSH login and sudo command in a real journal was dropped."""
    entries = [
        {"SYSLOG_IDENTIFIER": "sshd-session", "_PID": "812", "MESSAGE": "Accepted password for bob from 203.0.113.7 port 22 ssh2"},
        {"SYSLOG_IDENTIFIER": "sshd", "MESSAGE": "Failed password for invalid user admin from 203.0.113.7 port 22 ssh2"},
        {"SYSLOG_IDENTIFIER": "sudo", "MESSAGE": "    bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh"},
        {"SYSLOG_IDENTIFIER": "useradd", "MESSAGE": "new user: name=backdoor, UID=1001, GID=1001, home=/home/backdoor"},
        {"SYSLOG_IDENTIFIER": "myapp", "MESSAGE": "Accepted connection for bob from cache"},
        {"MESSAGE": [1, 2, 3]},
    ]
    with patch("core.linux_artifacts.subprocess.run", return_value=_mock_journalctl_result(entries)):
        records = la.parse_linux_journald_file(str(tmp_path / "system.journal"))
    assert [r["extra"]["event_kind"] for r in records] == [
        "ssh_login_success", "ssh_login_failure", "sudo_command", "user_created"]
    assert records[0]["extra"]["pid"] == "812"
    assert records[2]["value"].startswith("bob : TTY")


def test_auth_log_reads_rfc3339_timestamps_and_sshd_session(tmp_path):
    p = tmp_path / "auth.log"
    p.write_text(
        "2026-03-01T10:15:30.123456+02:00 web sshd-session[99]: Accepted publickey for bob from 203.0.113.7 port 5 ssh2\n"
        "2026-03-01T08:15:31Z web sudo:      bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh\n"
        "2026-03-01T08:15:32Z web usermod[5]: add 'bob' to group 'sudo'\n"
        "2026-03-01T08:15:33Z web passwd[6]: pam_unix(passwd:chauthtok): password changed for bob\n")
    records = la.parse_linux_auth_log_file(str(p))
    assert [r["extra"]["event_kind"] for r in records] == [
        "ssh_login_success", "sudo_command", "user_added_to_group", "password_changed"]
    assert records[0]["timestamp"] == 1772352930.123456
    assert records[1]["timestamp"] == 1772352931.0
    assert records[0]["extra"]["year_inferred"] is False


@pytest.mark.parametrize("ext,opener", [(".gz", gzip.open), (".xz", lzma.open), (".bz2", bz2.open)])
def test_auth_log_reads_rotated_compressed_logs(tmp_path, ext, opener):
    p = tmp_path / "extracted-temp-name"
    with opener(p, "wb") as f:
        f.write(b"2026-03-01T08:15:31Z web sshd[1]: Accepted password for bob from 203.0.113.7 port 5 ssh2\n")
    assert len(la.parse_linux_auth_log_file(str(p), "auth.log.2" + ext)) == 1
    assert la.is_auth_log_candidate("secure-20260301" + ext, "/var/log")


def test_failed_login_flood_does_not_hide_the_successful_login(tmp_path, monkeypatch):
    monkeypatch.setattr(la, "LINUX_AUTH_LOG_MAX_MATCHES_PER_FILE", 3)
    p = tmp_path / "auth.log"
    fail = "2026-03-01T08:15:31Z web sshd[1]: Failed password for root from 203.0.113.7 port 5 ssh2\n"
    p.write_text(fail * 10 + "2026-03-01T08:20:00Z web sshd[1]: Accepted password for root from 203.0.113.7 port 5 ssh2\n")
    records = la.parse_linux_auth_log_file(str(p))
    kinds = [r["extra"].get("event_kind") for r in records]
    assert kinds.count("ssh_login_failure") == 3 and kinds.count("ssh_login_success") == 1
    assert records[-1]["title"] == "7 more ssh login failure event(s) not listed"


def test_infer_syslog_year_uses_the_day_too():
    mtime = time.mktime((2026, 3, 10, 12, 0, 0, 0, 0, -1))
    assert la._infer_syslog_year(3, mtime, 9) == 2026
    assert la._infer_syslog_year(3, mtime, 20) == 2025  # a year-old line in the same month


def _utmp_x86(ut_type, line, user, host, sec):
    return la.UTMP_RECORD_STRUCT_X86.pack(ut_type, 1, line.encode(), b"ts/0", user.encode(), host.encode(),
                                          0, 0, 0, sec, 0, 0, 0, 0, 0)


def test_wtmp_reads_the_384_byte_x86_layout(tmp_path):
    """x86_64 glibc writes 384-byte records. Only aarch64's 400 was known, so
    every x86_64 machine's login history was refused."""
    p = tmp_path / "wtmp"
    p.write_bytes(_utmp_x86(2, "~", "reboot", "6.8.0-45", 1700000000) + _utmp_x86(7, "pts/0", "bob", "203.0.113.7", 1700000100)
                  + _utmp_x86(8, "pts/0", "", "", 1700000160))
    boot, login = la.parse_linux_wtmp_file(str(p))
    assert boot["title"] == "System boot"
    assert (login["title"], login["value"], login["timestamp"]) == ("Login: bob", "pts/0 from 203.0.113.7", 1700000100.0)
    assert login["extra"]["session_seconds"] == 60


@pytest.mark.parametrize("build,count", [
    (lambda i: _utmp_x86(7, "pts/0", f"u{i}", "h", 1700000000 + i), 25),
    (lambda i: _build_utmp_record(7, 1, "pts/0", "ts/0", f"u{i}", "h", 1, 1700000000 + i, 0), 24),
])
def test_wtmp_layout_is_told_apart_when_the_size_fits_both(tmp_path, build, count):
    p = tmp_path / "wtmp"
    p.write_bytes(b"".join(build(i) for i in range(count)))
    assert p.stat().st_size == 9600
    records = la.parse_linux_wtmp_file(str(p))
    assert [r["title"] for r in records] == [f"Login: u{i}" for i in range(count)]


def test_btmp_records_are_failed_logins(tmp_path):
    p = tmp_path / "btmp"
    p.write_bytes(_utmp_x86(6, "ssh:notty", "root", "203.0.113.7", 1700000000))
    records = la.parse_linux_wtmp_file(str(p))
    assert [r["title"] for r in records] == ["Failed login: root"]
    assert la.parse_linux_wtmp_file(str(p), "btmp.1")[0]["extra"]["event"] == "failed_login"


def test_wtmp_over_the_cap_keeps_the_newest_and_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(la, "LINUX_WTMP_MAX_RECORDS_PER_FILE", 2)
    p = tmp_path / "wtmp"
    p.write_bytes(b"".join(_utmp_x86(7, "pts/0", f"u{i}", "", 1700000000 + i) for i in range(5)))
    records = la.parse_linux_wtmp_file(str(p))
    assert [r["title"] for r in records] == ["Login: u3", "Login: u4", "Older records not listed"]


def test_empty_wtmp_is_not_a_layout_problem(tmp_path):
    p = tmp_path / "btmp"
    p.write_bytes(b"")
    assert la.parse_linux_wtmp_file(str(p)) == []


def test_wtmpdb_sqlite_logins(tmp_path):
    d = tmp_path / "var" / "lib" / "wtmpdb"
    d.mkdir(parents=True)
    p = d / "wtmp.db"
    conn = sqlite3.connect(p)
    conn.execute("CREATE TABLE wtmp(ID INTEGER PRIMARY KEY, Type INTEGER NOT NULL, User TEXT NOT NULL, "
                 "Login INTEGER NOT NULL, Logout INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT) STRICT")
    conn.executemany("INSERT INTO wtmp(Type,User,Login,Logout,TTY,RemoteHost,Service) VALUES (?,?,?,?,?,?,?)", [
        (1, "reboot", 1700000000_000000, None, "~", "6.12.0", None),
        (3, "bob", 1700000100_500000, 1700000160_500000, "pts/0", "203.0.113.7", "sshd")])
    conn.commit()
    conn.close()
    assert la.is_wtmp_candidate("wtmp.db", str(d))
    boot, login = la.parse_linux_wtmp_file(str(p))
    assert boot["title"] == "System boot"
    assert login["timestamp"] == 1700000100.5 and login["extra"]["session_seconds"] == 60
    assert sorted(x.name for x in d.iterdir()) == ["wtmp.db"]  # nothing written beside the evidence


def test_fish_history(tmp_path):
    p = tmp_path / "fish_history"
    p.write_text("- cmd: ls\n  when: 1700000000\n- cmd: echo a\\nb\n  when: 1700000005\n  paths:\n    - /tmp\n")
    records = la.parse_linux_shell_history_file(str(p))
    assert [(r["value"], r["timestamp"]) for r in records] == [("ls", 1700000000.0), ("echo a\nb", 1700000005.0)]


def test_systemd_service_timer_and_dropin(tmp_path):
    d = tmp_path / "etc" / "systemd" / "system"
    (d / "ssh.service.d").mkdir(parents=True)
    (d / "evil.service").write_text("[Unit]\nDescription=Updater\n[Service]\nExecStart=\nExecStart=/tmp/.x \\\n  --quiet\n"
                                    "User=root\nRestart=always\n[Install]\nWantedBy=multi-user.target\n")
    (d / "evil.timer").write_text("[Timer]\nOnCalendar=*:0/5\nUnit=evil.service\n")
    (d / "ssh.service.d" / "override.conf").write_text("[Service]\nExecStartPost=/usr/bin/curl http://198.51.100.1\n")
    (d / "ssh.service.d" / "limits.conf").write_text("[Service]\nLimitNOFILE=100\n")
    (d / "not-a-unit.service").write_text("/lib/systemd/system/other.service")
    found, _ = la.find_linux_systemd_unit_files(str(tmp_path))
    records = {r["title"]: r for p in found for r in la.parse_linux_systemd_unit_file(p)}
    assert set(records) == {"evil.service", "evil.timer", "ssh.service (drop-in override.conf)"}
    service = records["evil.service"]
    assert service["value"] == "/tmp/.x --quiet"
    assert service["extra"]["run_as_user"] == "root" and service["extra"]["vendor_unit"] is False
    assert records["evil.timer"]["value"] == "OnCalendar=*:0/5"
    vendor = la.parse_linux_systemd_unit_file(str(d / "evil.service"), "evil.service",
                                              evidence_path="/usr/lib/systemd/system/evil.service")
    assert vendor[0]["extra"]["vendor_unit"] is True


def test_ssh_authorized_keys_and_known_hosts(tmp_path):
    blob = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
    d = tmp_path / ".ssh"
    d.mkdir()
    (d / "authorized_keys").write_text(
        f"# comment\nssh-ed25519 {blob} attacker@box\ncommand=\"/bin/sh -i\",no-pty ssh-ed25519 {blob}\nnot a key\n")
    (d / "known_hosts").write_text(f"198.51.100.4,db1 ssh-ed25519 {blob}\n|1|abc=|def= ssh-ed25519 {blob}\n")
    keys = la.parse_linux_ssh_keys_file(str(d / "authorized_keys"))
    # github.com's published ed25519 fingerprint, for its published key above.
    assert keys[0]["extra"]["fingerprint"] == "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
    assert [k["title"] for k in keys] == ["attacker@box", "(key with no comment)"]
    assert keys[1]["extra"]["options"] == 'command="/bin/sh -i",no-pty'
    hosts = la.parse_linux_ssh_keys_file(str(d / "known_hosts"))
    assert [h["title"] for h in hosts] == ["198.51.100.4,db1", "(hashed host name)"]


def test_ld_so_preload(tmp_path):
    p = tmp_path / "ld.so.preload"
    p.write_text("# x\n/usr/lib/libhide.so:/lib/b.so\n")
    assert [r["title"] for r in la.parse_linux_ld_preload_file(str(p))] == ["/usr/lib/libhide.so", "/lib/b.so"]


def test_folder_scan_sorts_types_in_one_walk_and_reports_a_full_type(tmp_path, monkeypatch):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "passwd").write_text("x")
    for user in "abc":
        (tmp_path / "home" / user).mkdir(parents=True)
        (tmp_path / "home" / user / ".bash_history").write_text("ls\n")
    monkeypatch.setitem(la.LINUX_ARTIFACT_MAX_CANDIDATES, "shell_history", 2)
    found, gaps = la.find_linux_artifact_files(str(tmp_path), la.LINUX_ARTIFACT_DEFAULT_TYPES)
    assert sorted(k for k, _ in found) == ["passwd_account", "shell_history", "shell_history"]
    assert gaps == ["only the first 2 shell history files were read."]


def test_package_logs(tmp_path):
    apt = tmp_path / "var" / "log" / "apt"
    apt.mkdir(parents=True)
    (tmp_path / "history.log").write_text("Commandline: not apt\n")
    (tmp_path / "dpkg.log").write_text("2023-11-14 10:00:00 startup archives unpack\n2023-11-14 10:00:01 install nmap:amd64 <none> 7.93\n"
                                       "2023-11-14 10:00:02 status installed nmap:amd64 7.93\n2023-11-15 10:00:00 purge nmap:amd64 7.93 <none>\n")
    (tmp_path / "dnf.rpm.log").write_text("2023-11-14T22:13:20+0000 SUBDEBUG Erased: wipe-0.23.x86_64\n")
    with gzip.open(apt / "history.log.1.gz", "wt") as f:
        f.write("\nStart-Date: 2023-11-14  10:00:00\nCommandline: apt install nmap\nRequested-By: ann (1000)\nEnd-Date: 2023-11-14  10:00:05\n")
    found, _ = la.find_linux_artifact_files(str(tmp_path), ["package_log"])
    assert len(found) == 3
    records = [r for key, p in sorted(found, key=lambda f: f[1].rsplit("/", 1)[1]) for r in la.parse_linux_artifact(key, p)]
    assert [(r["title"], r["value"]) for r in records] == [
        ("wipe-0.23.x86_64", "Removed"), ("nmap:amd64", "Installed 7.93"), ("nmap:amd64", "Purged 7.93"),
        ("apt install nmap", "Package manager command")]
    assert records[0]["timestamp"] == 1700000000.0
    assert records[-1]["extra"]["requested_by"] == "ann (1000)"
