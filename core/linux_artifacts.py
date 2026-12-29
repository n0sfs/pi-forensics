"""Linux forensic artifact parsing - shell history, /etc/passwd, cron jobs,
systemd units, SSH keys and known hosts, ld.so.preload, auth logs, the systemd
journal, and login records (wtmp/btmp/wtmpdb). Mirrors the existing
5 artifact-parser modules (core/browser_artifacts.py, core/registry_utils.py,
core/evtx_utils.py, core/prefetch_utils.py, core/recyclebin_utils.py) exactly
in shape - same {artifact_type, title, url, value, timestamp, extra} record
dict, so the shared, already-generic _record_parsed_artifacts()/
parsed_artifacts table and File Views' "Parsed Artifacts" rendering need
zero changes to support this new source.

This app had NO Linux-specific artifact parsing before this module - Sleuth
Kit (pytsk3) already reads ext2/3/4/xfs filesystems fine for browsing, but
nothing extracted artifact *content* the way the Windows modules already do.

Checked directly before writing this, not assumed: Sleuth Kit's own tool
suite (mmls/fls/icat/istat) is filesystem/volume-*structure* only, with no
concept of file content semantics - no Linux-artifact reuse available there.
For wtmp/utmp, struct utmp has two real on-disk layouts and both are read here:
384 bytes on x86/x86_64 (glibc keeps 32-bit time fields there for
compatibility) and 400 bytes on aarch64 (64-bit time fields). See the wtmp
section below.
"""
import os
import re
import json
import struct
import time
import subprocess
import zlib
import base64
import binascii
import bz2
import datetime
import gzip
import hashlib
import lzma
import sqlite3
from collections import Counter

from core.browser_artifacts import _open_sqlite_readonly
from core.evidence_walk import walk_evidence

_SCAN_SKIP_DIR_NAMES = {'RECOVERED_FILES'}
_SCAN_SKIP_DIR_SUFFIXES = ('_photorec', '_foremost', '_scalpel', '_triagescan')

# A root filesystem holds 200,000+ files, most of them under /usr. The walk
# order is arbitrary, so a cap below that could stop before reaching /home.
LINUX_SCAN_MAX_WALKED = 1_000_000

LINUX_SHELL_HISTORY_FILENAMES = {
    '.bash_history', '.zsh_history', '.zhistory', '.sh_history', '.ash_history', '.ksh_history',
    '.python_history', '.mysql_history', '.psql_history', '.sqlite_history', 'fish_history',
}
LINUX_SHELL_HISTORY_MAX_CANDIDATES = 100
LINUX_SHELL_HISTORY_MAX_WALKED = LINUX_SCAN_MAX_WALKED
LINUX_SHELL_HISTORY_MAX_LINES_PER_FILE = 20_000

LINUX_PASSWD_MAX_CANDIDATES = 20
LINUX_PASSWD_MAX_WALKED = LINUX_SCAN_MAX_WALKED

LINUX_CRON_MAX_CANDIDATES = 200
LINUX_CRON_MAX_WALKED = LINUX_SCAN_MAX_WALKED

LINUX_AUTH_LOG_MAX_CANDIDATES = 100
LINUX_AUTH_LOG_MAX_WALKED = LINUX_SCAN_MAX_WALKED
LINUX_AUTH_LOG_MAX_LINES_PER_FILE = 2_000_000
LINUX_AUTH_LOG_MAX_MATCHES_PER_FILE = 5_000  # per event kind

LINUX_WTMP_MAX_CANDIDATES = 50
LINUX_WTMP_MAX_WALKED = LINUX_SCAN_MAX_WALKED
LINUX_WTMP_MAX_RECORDS_PER_FILE = 50_000


def _walk_matching(root_dir, matcher, max_candidates, max_walked):
    """Shared os.walk-with-skip-list driver every find_* function below
    uses - matcher(dirpath, filename) -> bool decides what counts as a
    candidate. Returns (paths, truncated)."""
    found = []
    walked = 0
    for root, dirs, files in walk_evidence(root_dir):
        dirs[:] = [d for d in dirs if d not in _SCAN_SKIP_DIR_NAMES and not d.endswith(_SCAN_SKIP_DIR_SUFFIXES)]
        for fname in files:
            walked += 1
            if walked > max_walked:
                return found, True
            if matcher(root, fname):
                found.append(os.path.join(root, fname))
                if len(found) >= max_candidates:
                    return found, True
    return found, False


def _mtime_epoch(path):
    try:
        return os.path.getmtime(path) or None  # 0: the image recorded no time for this file
    except OSError:
        return None


def _parent_dir(path):
    return path.rsplit('/', 1)[0] if '/' in path else ''


_COMPRESSED_OPENERS = {'.gz': gzip.open, '.xz': lzma.open, '.bz2': bz2.open}
_READ_LINE_MAX_CHARS = 65_536  # a "line" longer than this is not a log line


def _open_maybe_compressed(path, display_name):
    """Binary handle on a log that logrotate may have compressed. The
    extension comes from display_name: an in-image caller's path is a temp
    file with no meaningful name."""
    return _COMPRESSED_OPENERS.get(os.path.splitext(display_name)[1].lower(), open)(path, 'rb')


def _read_text_lines(path, display_name):
    with _open_maybe_compressed(path, display_name) as f:
        while True:
            raw = f.readline(_READ_LINE_MAX_CHARS)
            if not raw:
                return
            yield raw.decode('utf-8', errors='replace').rstrip('\r\n')


# --- Shell history ---

_HISTTIMEFORMAT_MARKER_RE = re.compile(r'^#(\d{9,10})$')

# zsh's EXTENDED_HISTORY option (`setopt EXTENDED_HISTORY`) - NOT macOS's
# real default (confirmed via research, 2026-09-01: stock macOS's own
# /etc/zshrc doesn't set it; it needs explicit opt-in, e.g. an MDM-deployed
# .zshrc or a security-conscious user's own config) but a real, well-
# documented format worth auto-detecting rather than assuming either way -
# a stock Mac's plain .zsh_history is already handled correctly by the
# fallback path below. On-disk shape: ": <start_epoch>:<elapsed_seconds>;
# <command>", cross-validated against dfir.ch's own writeup and zsh's real
# community documentation. A command containing a literal embedded newline
# is preserved via a real, confirmed continuation scheme distinct from
# both bash's HISTTIMEFORMAT marker above and PowerShell's own backtick
# scheme (core/powershell_history_utils.py) - every physical line except
# the command's last ends with a literal trailing backslash immediately
# before the newline (confirmed via a real zsh-project mailing-list bug
# thread describing this exact behavior).
# A known, inherent, accepted ambiguity in this detection (same category
# as PowerShell's own backtick-continuation edge case, core/powershell_
# history_utils.py's own docstring): a real command that itself literally
# starts with a shape matching this pattern (bash/zsh's own ":" no-op
# builtin, e.g. a genuinely typed ": 123:45;echo hi") would be
# misclassified as an EXTENDED_HISTORY entry - an extremely rare real
# command shape, not something this module attempts to fully disambiguate.
_ZSH_EXTENDED_HISTORY_RE = re.compile(r'^:\s*(\d+):(\d+);(.*)$')


def _parse_fish_history(path, display_name):
    """fish keeps '- cmd: <command>' entries, each followed by an indented
    'when: <epoch>' and an optional 'paths:' list. Newlines and backslashes
    inside a command are escaped as \\n and \\\\."""
    records = []
    for i, line in enumerate(_read_text_lines(path, display_name)):
        if i >= LINUX_SHELL_HISTORY_MAX_LINES_PER_FILE:
            break
        if line.startswith('- cmd: '):
            cmd = re.sub(r'\\(n|\\)', lambda m: '\n' if m.group(1) == 'n' else '\\', line[7:])
            records.append({
                "artifact_type": "linux_shell_history", "title": cmd, "url": "",
                "value": cmd, "timestamp": None,
                "extra": {"shell_history_file": display_name},
            })
        elif records and re.fullmatch(r'\s+when: \d{1,11}', line):
            records[-1]["timestamp"] = float(line.split(':')[1])
    return records


def is_shell_history_candidate(name, path=None):
    return name in LINUX_SHELL_HISTORY_FILENAMES


def find_linux_shell_history_files(root_dir):
    return _walk_matching(root_dir, lambda dirpath, fname: is_shell_history_candidate(fname),
                           LINUX_SHELL_HISTORY_MAX_CANDIDATES, LINUX_SHELL_HISTORY_MAX_WALKED)


def parse_linux_shell_history_file(path, filename=None):
    """.bash_history/.zsh_history/.python_history - one command per line
    by default. Two possible sources of a real per-command timestamp are
    auto-detected line-by-line (never assumed for the whole file, so a
    file that's had mixed-format content appended across shell-config
    changes over time still parses each entry correctly): bash's
    HISTTIMEFORMAT convention (a standalone '#<epoch>' marker line
    immediately before the command it timestamps) and zsh's
    EXTENDED_HISTORY format (see this module's own comment above the
    regex for the real, confirmed on-disk shape and its own distinct
    multi-line continuation scheme). Neither is ever guessed when absent -
    a genuinely untimestamped file (the common real-world case for both
    shells) still parses correctly, just with timestamp: None per entry.

    filename defaults to path's own basename (correct for a real-fs call,
    where path already IS the real file) - the in-image route passes the
    real in-image entry name explicitly, since path there is a meaningless
    temp-extracted filename, mirroring core/registry_utils.py's
    parse_registry_hive_file(path, filename) precedent for the exact same
    reason."""
    display_name = filename or os.path.basename(path)
    records = []
    try:
        if display_name == 'fish_history':
            return _parse_fish_history(path, display_name)
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            pending_ts = None
            zsh_continuation = None  # {"epoch": float, "parts": [str, ...]} or None
            for i, line in enumerate(f):
                if i >= LINUX_SHELL_HISTORY_MAX_LINES_PER_FILE:
                    break
                line = line.rstrip('\n')

                if zsh_continuation is not None:
                    if line.endswith('\\'):
                        zsh_continuation["parts"].append(line[:-1])
                        continue
                    zsh_continuation["parts"].append(line)
                    cmd = '\n'.join(zsh_continuation["parts"])
                    records.append({
                        "artifact_type": "linux_shell_history", "title": cmd, "url": "",
                        "value": cmd, "timestamp": zsh_continuation["epoch"],
                        "extra": {"shell_history_file": display_name, "is_multiline": True},
                    })
                    zsh_continuation = None
                    continue

                zsh_m = _ZSH_EXTENDED_HISTORY_RE.match(line)
                if zsh_m:
                    epoch = float(zsh_m.group(1))
                    first_part = zsh_m.group(3)
                    if first_part.endswith('\\'):
                        zsh_continuation = {"epoch": epoch, "parts": [first_part[:-1]]}
                        continue
                    if first_part.strip():
                        records.append({
                            "artifact_type": "linux_shell_history", "title": first_part, "url": "",
                            "value": first_part, "timestamp": epoch,
                            "extra": {"shell_history_file": display_name, "is_multiline": False},
                        })
                    continue

                m = _HISTTIMEFORMAT_MARKER_RE.match(line.strip())
                if m:
                    pending_ts = float(m.group(1))
                    continue
                cmd = line.strip()
                if not cmd:
                    continue
                records.append({
                    "artifact_type": "linux_shell_history", "title": cmd, "url": "",
                    "value": cmd, "timestamp": pending_ts,
                    "extra": {"shell_history_file": display_name},
                })
                pending_ts = None

            # A file that ends mid-continuation (a truncated/corrupted
            # write) - still surface the partial command rather than
            # silently dropping it, matching this app's own established
            # tolerance for a truncated write elsewhere (e.g. core/
            # powershell_history_utils.py's _join_continuation_lines()).
            if zsh_continuation is not None and any(p.strip() for p in zsh_continuation["parts"]):
                cmd = '\n'.join(zsh_continuation["parts"])
                records.append({
                    "artifact_type": "linux_shell_history", "title": cmd, "url": "",
                    "value": cmd, "timestamp": zsh_continuation["epoch"],
                    "extra": {"shell_history_file": display_name, "is_multiline": True},
                })
    except Exception as e:
        print(f"Warning: could not parse shell history {path}: {e}")
        return []
    return records


# --- /etc/passwd ---

def is_passwd_candidate(name, containing_dir):
    """containing_dir is the directory the file itself sits in - real-fs
    callers pass os.walk()'s own dirpath directly; in-image callers derive
    it from the full in-image path (see routes/image_browser.py's
    in-image counterpart) - both shapes land here identically so there is
    exactly one definition of 'what counts as a passwd file', not two
    that could drift apart."""
    if name.lower() != 'passwd':
        return False
    return os.path.basename((containing_dir or '').rstrip('/\\')).lower() == 'etc'


def find_linux_passwd_files(root_dir):
    return _walk_matching(root_dir, lambda dirpath, fname: is_passwd_candidate(fname, dirpath),
                           LINUX_PASSWD_MAX_CANDIDATES, LINUX_PASSWD_MAX_WALKED)


def parse_linux_passwd_file(path, filename=None):
    """/etc/passwd - colon-delimited username:x:uid:gid:gecos:home:shell.
    No per-record timestamp exists in this format at all - the file's own
    mtime is used as an honest 'state as of' proxy, same convention this
    app's core/registry_utils.py already established for Amcache/Uninstall
    keys when no dedicated timestamp value exists. filename is accepted
    (unused - the passwd record shape has no filename field to fill) only
    to keep all 5 parse_linux_*_file() signatures uniform, so the shared
    dispatchers below can call every one of them the same way."""
    records = []
    mtime = _mtime_epoch(path)
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                fields = line.split(':')
                if len(fields) < 7:
                    continue
                username, _pw, uid, gid, gecos, home, shell = fields[:7]
                records.append({
                    "artifact_type": "linux_passwd_account", "title": username, "url": "",
                    "value": f"uid={uid} gid={gid} home={home} shell={shell}",
                    "timestamp": mtime,
                    "extra": {"uid": uid, "gid": gid, "gecos": gecos, "home": home, "shell": shell,
                              "timestamp_is_file_mtime": True},
                })
    except Exception as e:
        print(f"Warning: could not parse passwd file {path}: {e}")
        return []
    return records


# --- Cron jobs ---

_CRON_ENV_ASSIGNMENT_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*\s*=')


def is_cron_candidate(name, containing_dir):
    parts = (containing_dir or '').replace('\\', '/').lower().split('/')
    if 'cron.d' in parts:
        return True
    if 'spool' in parts and 'cron' in parts:
        return True
    return name in ('crontab', 'anacrontab')


def find_linux_cron_files(root_dir):
    return _walk_matching(root_dir, lambda dirpath, fname: is_cron_candidate(fname, dirpath),
                           LINUX_CRON_MAX_CANDIDATES, LINUX_CRON_MAX_WALKED)


def parse_linux_cron_file(path, filename=None):
    """/etc/crontab, /etc/cron.d/*, /var/spool/cron/**  - plain cron
    syntax lines. Skips comments, blank lines, and shell-style env-var
    assignment lines (e.g. PATH=/usr/bin) that aren't real scheduled jobs.
    filename - see parse_linux_shell_history_file()'s own docstring."""
    display_name = filename or os.path.basename(path)
    records = []
    mtime = _mtime_epoch(path)
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if _CRON_ENV_ASSIGNMENT_RE.match(line):
                    continue
                records.append({
                    "artifact_type": "linux_cron_job", "title": line, "url": "",
                    "value": line, "timestamp": mtime,
                    "extra": {"cron_file": display_name, "timestamp_is_file_mtime": True},
                })
    except Exception as e:
        print(f"Warning: could not parse cron file {path}: {e}")
        return []
    return records


# --- auth.log / secure ---

# auth.log, auth.log.1, auth.log.2.gz, secure-20260101, secure-20260101.xz
_AUTH_LOG_FILENAME_RE = re.compile(r'^(auth\.log|secure)([.-]\d+)?(\.(gz|xz|bz2))?$', re.IGNORECASE)

_SYSLOG_LINE_RE = re.compile(
    r'^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<hh>\d{2}):(?P<mm>\d{2}):(?P<ss>\d{2})\s+'
    r'(?P<host>\S+)\s+(?P<msg>.*)$'
)
# rsyslog's default since Debian 12 / Ubuntu 24.04: an RFC 3339 timestamp with
# year, fraction and UTC offset in place of the classic "Aug 20 14:03:11".
_SYSLOG_ISO_LINE_RE = re.compile(
    r'^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+'
    r'(?P<host>\S+)\s+(?P<msg>.*)$'
)
_MONTH_NUM = {m: i + 1 for i, m in enumerate(
    ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'])}

# Curated allowlist, matching this app's established EVTX-Event-ID-style
# curation - (event_kind, compiled regex against the syslog message body).
# OpenSSH 9.8 moved logins from "sshd" to a "sshd-session" process.
_SSHD_TAG = r'^sshd(?:-session)?(?:\[\d+\])?:\s+'
_AUTH_LOG_PATTERNS = [
    ("ssh_login_success", re.compile(_SSHD_TAG + r'Accepted (\S+) for (\S+) from (\S+)')),
    ("ssh_login_failure", re.compile(_SSHD_TAG + r'Failed (\S+) for (?:invalid user )?(\S*) from (\S+)')),
    ("sudo_command", re.compile(r'^sudo(?:\[\d+\])?:\s*(\S+)\s*:.*COMMAND=(.*)')),
    ("user_created", re.compile(r'^useradd(?:\[\d+\])?:\s+new user: name=([^,\s]+)')),
    ("user_deleted", re.compile(r"^userdel(?:\[\d+\])?:\s+delete user '([^']+)'")),
    ("user_added_to_group", re.compile(r"^(?:usermod|gpasswd|useradd)(?:\[\d+\])?:\s+(?:add '[^']+' to group|user \S+ added by \S+ to group)")),
    ("password_changed", re.compile(r'^\S+\s+.*password changed for (\S+)')),
    # Two real, distinct message formats seen in the wild: classic PAM
    # ("session opened for user admin(uid=1000) by (uid=0)") and newer
    # systemd-logind ("New session 5 opened for user admin.", which
    # inserts a session number between "session" and "opened" - a real
    # bug caught by this module's own test suite before shipping, not
    # found live) - \w+ (not \S+) for the username capture so it stops at
    # the first non-word character rather than swallowing trailing
    # punctuation/parenthesized uid info from either format.
    ("session_opened", re.compile(r'[Ss]ession(?: \d+)? opened for user (\w+)')),
    ("session_closed", re.compile(r'[Ss]ession closed for user (\w+)')),
]


class _EventRecorder:
    """Collects matched auth events, capped per event kind. One shared cap let
    a brute-forced server's first few thousand failed logins use it all up,
    hiding the successful login that came after them. What a cap leaves out is
    stated in a record of its own."""

    def __init__(self, artifact_type, cap_per_kind):
        self.artifact_type = artifact_type
        self.cap = cap_per_kind
        self.records = []
        self.seen = Counter()

    @staticmethod
    def match(line):
        for event_kind, pattern in _AUTH_LOG_PATTERNS:
            if pattern.search(line):
                return event_kind
        return None

    def wants(self, event_kind):
        self.seen[event_kind] += 1
        return self.seen[event_kind] <= self.cap

    def add(self, event_kind, value, timestamp, extra):
        self.records.append({
            "artifact_type": self.artifact_type, "title": event_kind.replace('_', ' ').title(),
            "url": "", "value": value[:300], "timestamp": timestamp,
            "extra": {"event_kind": event_kind, **extra},
        })

    def note(self, title, value, extra):
        self.records.append({
            "artifact_type": self.artifact_type, "title": title, "url": "", "value": value,
            "timestamp": None, "extra": {"incomplete": True, **extra},
        })

    def finish(self, extra):
        for event_kind, total in self.seen.items():
            if total > self.cap:
                self.note(f"{total - self.cap} more {event_kind.replace('_', ' ')} event(s) not listed",
                          f"{total} found in this file; the first {self.cap} are listed.", extra)
        return self.records


def is_auth_log_candidate(name, containing_dir):
    if os.path.basename((containing_dir or '').rstrip('/\\')).lower() != 'log':
        return False
    return bool(_AUTH_LOG_FILENAME_RE.match(name))


def find_linux_auth_log_files(root_dir):
    return _walk_matching(root_dir, lambda dirpath, fname: is_auth_log_candidate(fname, dirpath),
                           LINUX_AUTH_LOG_MAX_CANDIDATES, LINUX_AUTH_LOG_MAX_WALKED)


def _infer_syslog_year(month_num, mtime_epoch, day=1):
    """Classic syslog lines carry no year. The log file's own mtime is an
    upper bound for its latest line, so a line dated later in the year than
    the mtime is from the previous year (the file spans a Dec->Jan rotation).
    One day of slack covers a log written in another time zone. Worked out
    per line, so a file spanning the boundary is still handled correctly."""
    if mtime_epoch is None:
        return None
    limit = time.localtime(mtime_epoch + 86400)
    mtime_struct = time.localtime(mtime_epoch)
    if limit.tm_year == mtime_struct.tm_year and (month_num, day) > (limit.tm_mon, limit.tm_mday):
        return mtime_struct.tm_year - 1
    if limit.tm_year > mtime_struct.tm_year and month_num == 1 and day == 1:
        return limit.tm_year
    return mtime_struct.tm_year


def _classic_syslog_epoch(m, mtime):
    month_num, day = _MONTH_NUM.get(m.group('mon')), int(m.group('day'))
    if month_num is None:
        return None
    year = _infer_syslog_year(month_num, mtime, day)
    if year is None:
        return None
    try:
        return time.mktime((year, month_num, day, int(m.group('hh')), int(m.group('mm')), int(m.group('ss')),
                            0, 0, -1))
    except (ValueError, OverflowError):
        return None


def _iso_syslog_epoch(m):
    try:
        return datetime.datetime.fromisoformat(m.group('iso')).timestamp()
    except (ValueError, OverflowError):
        return None


def parse_linux_auth_log_file(path, filename=None):
    """auth.log/secure, including rotated and compressed ones - curated regex
    allowlist for SSH logins, sudo commands, account changes, and PAM session
    open/close. Reads both the classic syslog timestamp and the RFC 3339 one.
    filename - see parse_linux_shell_history_file()'s own docstring."""
    display_name = filename or os.path.basename(path)
    file_extra = {"log_file": display_name}
    events = _EventRecorder("linux_auth_log", LINUX_AUTH_LOG_MAX_MATCHES_PER_FILE)
    mtime = _mtime_epoch(path)
    try:
        for i, line in enumerate(_read_text_lines(path, display_name)):
            if i >= LINUX_AUTH_LOG_MAX_LINES_PER_FILE:
                events.note("Log not read to the end",
                            f"Only the first {LINUX_AUTH_LOG_MAX_LINES_PER_FILE} lines were read.", file_extra)
                break
            m = _SYSLOG_ISO_LINE_RE.match(line)
            has_year = bool(m)
            m = m or _SYSLOG_LINE_RE.match(line)
            if not m:
                continue
            event_kind = events.match(m.group('msg'))
            if not event_kind or not events.wants(event_kind):
                continue
            ts = _iso_syslog_epoch(m) if has_year else _classic_syslog_epoch(m, mtime)
            events.add(event_kind, m.group('msg'), ts,
                       {"host": m.group('host'), "year_inferred": not has_year, **file_extra})
    except (OSError, EOFError, lzma.LZMAError, zlib.error) as e:
        # A damaged compressed log can still have given real events first.
        print(f"Warning: could not fully read auth log {path}: {e}")
        if events.records:
            events.note("Log not read to the end", f"The file is damaged: {e}", file_extra)
    return events.finish(file_extra)


# --- systemd journal (journald) logs ---
# Unlike every other artifact type in this module, this one deliberately
# shells out to `journalctl` rather than hand-parsing the binary journal
# format directly. The journal format is genuinely complex (a hash-table-
# indexed structure with optional per-field XZ/LZ4/ZSTD compression and
# real format-version differences across systemd releases) - a much higher
# hand-rolling risk than wtmp's fixed-size C struct above, and unlike
# wtmp, there's an authoritative parser already sitting on every systemd
# Linux system for free: journalctl is part of the base `systemd` package
# (not a new dependency to add anywhere), and is the same tool that
# produced the format in the first place. Same "use the canonical system
# tool for a genuinely complex format" reasoning already applied to
# dislocker/cryptsetup for BitLocker/LUKS rather than hand-rolling
# decryption there.
#
# Confirmed live (2026-08-25) against this app's own deployed Pi that
# `journalctl --file=<path> -o json` correctly reads an ARBITRARY journal
# file given by path - not just the live system's own active journal -
# which is exactly what offline/dead-box analysis of an extracted journal
# file from acquired evidence needs. Real per-entry fields confirmed live
# too (not assumed from documentation): __REALTIME_TIMESTAMP (integer
# microseconds since the standard Unix epoch - simpler than every other
# timestamp format this app already converts, no offset math needed),
# MESSAGE, _SYSTEMD_UNIT, _HOSTNAME, SYSLOG_IDENTIFIER, _COMM, _PID, _UID.
#
# Reuses _AUTH_LOG_PATTERNS (the exact same curated SSH/sudo/session
# detection already used for classic syslog auth.log parsing above)
# rather than inventing a second detection ruleset. Those patterns expect the
# "sshd[123]: ..." tag of a text log, which journald does not put in MESSAGE -
# it stores the tag separately in SYSLOG_IDENTIFIER/_PID - so the tag is put
# back before matching. A modern systemd-based Debian/Ubuntu install often
# has NOTHING useful in /var/log/auth.log at all (many minimal installs
# never configure rsyslog to also mirror to text files), making this the
# more reliable of the two sources on current real-world Linux evidence,
# not just a nice-to-have alongside it - hence a default type, not
# Experimental/opt-in like wtmp.
JOURNALD_MAX_CANDIDATES = 100
JOURNALD_MAX_WALKED = LINUX_SCAN_MAX_WALKED
JOURNALD_MAX_ENTRIES_PER_FILE = 200_000
JOURNALD_MAX_MATCHES_PER_FILE = 5_000  # per event kind
# Limits each entry's JSON to what is used below - about a fifth of the output.
_JOURNALD_OUTPUT_FIELDS = 'MESSAGE,_SYSTEMD_UNIT,_HOSTNAME,SYSLOG_IDENTIFIER,_COMM,_PID,SYSLOG_PID'
JOURNALCTL_TIMEOUT_SECONDS = 120


def is_journald_candidate(name, containing_dir):
    if not name.lower().endswith(('.journal', '.journal~')):  # '~': set aside after an unclean shutdown
        return False
    # Any-ancestor check (like cron's own /etc/cron.d vs /var/spool/cron
    # shapes), not an immediate-parent check like auth_log's - a real
    # journal file's immediate parent is always a random machine-id hex
    # folder, not literally named "journal" (that's the grandparent):
    # /var/log/journal/<machine-id>/system.journal or the volatile
    # /run/log/journal/<machine-id>/system.journal equivalent.
    parts = [p.lower() for p in (containing_dir or '').replace('\\', '/').split('/') if p]
    return 'journal' in parts


def find_linux_journald_files(root_dir):
    return _walk_matching(root_dir, lambda dirpath, fname: is_journald_candidate(fname, dirpath),
                           JOURNALD_MAX_CANDIDATES, JOURNALD_MAX_WALKED)


def parse_linux_journald_file(path, filename=None):
    """filename - see parse_linux_shell_history_file()'s own docstring
    (the in-image caller passes the real in-image name, since `path` there
    is a meaningless extracted temp-file path)."""
    display_name = filename or os.path.basename(path)
    try:
        res = subprocess.run(
            ['journalctl', '--file', path, '-o', 'json', '--no-pager',
             '--output-fields=' + _JOURNALD_OUTPUT_FIELDS, '-n', str(JOURNALD_MAX_ENTRIES_PER_FILE)],
            capture_output=True, text=True, errors='replace', timeout=JOURNALCTL_TIMEOUT_SECONDS,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        print(f"Warning: could not run journalctl against {path}: {e}")
        return []
    if res.returncode != 0:
        print(f"Warning: journalctl failed against {path}: {res.stderr.strip()[:300]}")
        return []

    file_extra = {"journal_file": display_name}
    events = _EventRecorder("linux_journald_log", JOURNALD_MAX_MATCHES_PER_FILE)
    entries_read = 0
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        entries_read += 1
        msg = entry.get('MESSAGE')
        if not isinstance(msg, str):
            continue
        tag = entry.get('SYSLOG_IDENTIFIER') or entry.get('_COMM')
        event_kind = events.match(f"{tag}: {msg}" if tag else msg)
        if not event_kind or not events.wants(event_kind):
            continue
        ts = None
        raw_ts = entry.get('__REALTIME_TIMESTAMP')
        if raw_ts:
            try:
                ts = int(raw_ts) / 1_000_000
            except (TypeError, ValueError):
                ts = None
        events.add(event_kind, msg.strip(), ts,
                   {"unit": entry.get('_SYSTEMD_UNIT'), "hostname": entry.get('_HOSTNAME'),
                    "syslog_identifier": entry.get('SYSLOG_IDENTIFIER'),
                    "pid": entry.get('_PID') or entry.get('SYSLOG_PID'), **file_extra})
    if entries_read >= JOURNALD_MAX_ENTRIES_PER_FILE:
        events.note("Journal not read to the start",
                    f"Only the newest {JOURNALD_MAX_ENTRIES_PER_FILE} entries were read.", file_extra)
    return events.finish(file_extra)


# --- wtmp/btmp login records ---
# struct utmp is a raw C struct, not a defined wire format, and its size depends
# on the architecture that wrote it. Both layouts below were checked against
# the real thing: 400 bytes on this app's own aarch64 station (a small C
# program printing every field offset, 2026-08-25), and 384 bytes against
# util-linux utmpdump on x86_64 (2026-12-27). x86_64 glibc keeps ut_session and
# ut_tv 32-bit so 32-bit programs can share the file - and most evidence is
# x86_64. A file is only parsed when its records look right under exactly the
# layout chosen; otherwise it is reported as not parsed, never guessed at.
UTMP_RECORD_STRUCT = struct.Struct('<h2xi32s4s32s256shhqqq4i24x')
UTMP_RECORD_STRUCT_X86 = struct.Struct('<h2xi32s4s32s256shhiii4i20x')
assert UTMP_RECORD_STRUCT.size == 400, f"unexpected utmp record size {UTMP_RECORD_STRUCT.size}, expected 400"
assert UTMP_RECORD_STRUCT_X86.size == 384, f"unexpected utmp record size {UTMP_RECORD_STRUCT_X86.size}, expected 384"
_UTMP_LAYOUTS = (UTMP_RECORD_STRUCT_X86, UTMP_RECORD_STRUCT)

UTMP_TYPE_RUN_LVL = 1
UTMP_TYPE_BOOT_TIME = 2
UTMP_TYPE_LOGIN_PROCESS = 6  # in btmp: what sshd and login write for a failed attempt
UTMP_TYPE_USER_PROCESS = 7  # a real login
UTMP_TYPE_DEAD_PROCESS = 8  # the end of the session on the same ut_line
_UTMP_VALID_TYPE_RANGE = range(0, 10)
_UTMP_VALID_SEC_MIN = 631152000    # 1990-01-01
_UTMP_VALID_SEC_MAX = 4102444800   # 2100-01-01
_UTMP_LAYOUT_SAMPLE = 5

_WTMP_FILENAME_RE = re.compile(r'^(wtmp|btmp)([.-]\d+)?(\.(gz|xz|bz2))?$', re.IGNORECASE)
WTMPDB_FILENAME = 'wtmp.db'  # Debian 13+ and openSUSE: /var/lib/wtmpdb/wtmp.db replaces wtmp
_WTMPDB_BOOT, _WTMPDB_USER = 1, 3


def is_wtmp_candidate(name, containing_dir):
    parent = os.path.basename((containing_dir or '').rstrip('/\\')).lower()
    if name.lower() == WTMPDB_FILENAME:
        return parent == 'wtmpdb'
    return parent == 'log' and bool(_WTMP_FILENAME_RE.match(name))


def find_linux_wtmp_files(root_dir):
    return _walk_matching(root_dir, lambda dirpath, fname: is_wtmp_candidate(fname, dirpath),
                           LINUX_WTMP_MAX_CANDIDATES, LINUX_WTMP_MAX_WALKED)


def _wtmp_layout_plausible(records_raw):
    """Requires every sampled record (the first and last few) to look like a
    real utmp record before trusting the layout at all."""
    for raw in records_raw[:_UTMP_LAYOUT_SAMPLE] + records_raw[-_UTMP_LAYOUT_SAMPLE:]:
        ut_type, sec, usec = raw[0], raw[9], raw[10]
        if ut_type not in _UTMP_VALID_TYPE_RANGE:
            return False
        if sec != 0 and not (_UTMP_VALID_SEC_MIN <= sec <= _UTMP_VALID_SEC_MAX):
            return False
        if not 0 <= usec < 1_000_000:
            return False
    return True


def _wtmp_not_parsed(reason, display_name):
    return [{
        "artifact_type": "linux_wtmp_login", "title": "Layout mismatch - not parsed", "url": "",
        "value": reason, "timestamp": None,
        "extra": {"layout_check_failed": True, "reason": reason, "wtmp_file": display_name},
    }]


def _read_utmp_records(path, display_name):
    """Returns (raw records, total records in the file, None) or
    (None, 0, reason). A file with more records than the cap gives its newest
    ones: a btmp on an internet-facing server can hold millions."""
    compressed = os.path.splitext(display_name)[1].lower() in _COMPRESSED_OPENERS
    max_bytes = LINUX_WTMP_MAX_RECORDS_PER_FILE * UTMP_RECORD_STRUCT.size
    if compressed:
        with _open_maybe_compressed(path, display_name) as f:
            data = f.read(max_bytes * 4 + 1)
        if len(data) > max_bytes * 4:
            return None, 0, "the decompressed file is too large to read here; decompress it and scan it on its own"
        size = len(data)
    else:
        size = os.path.getsize(path)
    layouts = [st for st in _UTMP_LAYOUTS if size and size % st.size == 0]
    if not layouts:
        return None, 0, "file size is not a multiple of 384 or 400 bytes"
    for layout in layouts:
        total = size // layout.size
        kept = min(total, LINUX_WTMP_MAX_RECORDS_PER_FILE)
        start = (total - kept) * layout.size
        if compressed:
            chunk = data[start:]
        else:
            with open(path, 'rb') as f:
                f.seek(start)
                chunk = f.read(kept * layout.size)
        raw_records = list(layout.iter_unpack(chunk[:len(chunk) - len(chunk) % layout.size]))
        if raw_records and _wtmp_layout_plausible(raw_records):
            return raw_records, total, None
    return None, 0, "decoded fields did not look like real utmp records under either known layout"


def _utmp_text(raw):
    return raw.split(b'\x00', 1)[0].decode('utf-8', errors='replace').strip()


def parse_linux_wtmp_file(path, filename=None):
    """wtmp/btmp (rotated and compressed ones too) and wtmp.db. From wtmp:
    logins with their logout time where one was recorded, boots and
    shutdowns. From btmp: failed logins.
    filename - see parse_linux_shell_history_file()'s own docstring."""
    display_name = filename or os.path.basename(path)
    if display_name.lower() == WTMPDB_FILENAME:
        return _parse_wtmpdb(path, display_name)
    is_btmp = display_name.lower().startswith('btmp')
    try:
        raw_records, total, problem = _read_utmp_records(path, display_name)
    except (OSError, EOFError, lzma.LZMAError, zlib.error) as e:
        print(f"Warning: could not read wtmp file {path}: {e}")
        return []
    if problem:
        # An empty wtmp/btmp is normal (just rotated), not a layout problem.
        if os.path.getsize(path) == 0:
            return []
        return _wtmp_not_parsed(problem, display_name)

    records = []
    open_sessions = {}  # tty -> its login record, until a logout or reboot ends it

    def _add(title, value, ts, **extra):
        records.append({"artifact_type": "linux_wtmp_login", "title": title, "url": "", "value": value,
                        "timestamp": float(ts) if ts else None, "extra": {**extra, "wtmp_file": display_name}})
        return records[-1]

    for raw in raw_records:
        ut_type, _pid, ut_line, _id, ut_user, ut_host, _e0, _e1, _session, sec, _usec, *_addr = raw
        user, line, host = _utmp_text(ut_user), _utmp_text(ut_line), _utmp_text(ut_host)
        where = f"{line}{' from ' + host if host else ''}"
        if is_btmp:
            if ut_type in (UTMP_TYPE_LOGIN_PROCESS, UTMP_TYPE_USER_PROCESS):
                _add(f"Failed login: {user or '(no user name)'}", where, sec, event="failed_login", tty=line, host=host)
        elif ut_type == UTMP_TYPE_USER_PROCESS and user:
            open_sessions[line] = _add(f"Login: {user}", where, sec, event="login", tty=line, host=host)
        elif ut_type == UTMP_TYPE_DEAD_PROCESS:
            login = open_sessions.pop(line, None)
            if login and sec and login["timestamp"] and sec >= login["timestamp"]:
                login["extra"]["logout_time"] = float(sec)
                login["extra"]["session_seconds"] = int(sec - login["timestamp"])
        elif ut_type == UTMP_TYPE_BOOT_TIME:
            open_sessions.clear()
            _add("System boot", f"kernel {host}" if host else '', sec, event="boot")
        elif ut_type == UTMP_TYPE_RUN_LVL and user == 'shutdown':
            open_sessions.clear()
            _add("System shutdown", f"kernel {host}" if host else '', sec, event="shutdown")
    if total > len(raw_records):
        _add("Older records not listed", f"{total} records in this file; the newest {len(raw_records)} were read.",
             None, incomplete=True)
    return records


def _parse_wtmpdb(path, display_name):
    """/var/lib/wtmpdb/wtmp.db - SQLite, times in microseconds (wtmpdb's own
    lib/sqlite.c and include/wtmpdb.h)."""
    records = []
    try:
        conn, cleanup = _open_sqlite_readonly(path)
        try:
            rows = conn.execute("SELECT Type, User, Login, Logout, TTY, RemoteHost, Service FROM wtmp "
                                "ORDER BY Login DESC LIMIT ?", (LINUX_WTMP_MAX_RECORDS_PER_FILE,)).fetchall()
        finally:
            conn.close()
            cleanup()
    except (sqlite3.Error, UnicodeDecodeError) as e:
        print(f"Warning: could not read {path}: {e}")
        return []
    for rec_type, user, login, logout, tty, host, service in reversed(rows):
        if rec_type not in (_WTMPDB_BOOT, _WTMPDB_USER) or not isinstance(login, int):
            continue
        is_boot = rec_type == _WTMPDB_BOOT
        extra = {"event": "boot" if is_boot else "login", "tty": tty or '', "host": host or '', "wtmp_file": display_name}
        if service:
            extra["service"] = service
        if isinstance(logout, int) and logout >= login:
            extra["shutdown_time" if is_boot else "logout_time"] = logout / 1_000_000
            extra["session_seconds"] = (logout - login) // 1_000_000
        value = (f"kernel {host}" if host else '') if is_boot else f"{tty or ''}{' from ' + host if host else ''}"
        records.append({"artifact_type": "linux_wtmp_login", "title": "System boot" if is_boot else f"Login: {user}",
                        "url": "", "value": value, "timestamp": login / 1_000_000, "extra": extra})
    return records


# --- systemd units and timers ---
# Persistence: a service or timer dropped in a unit directory runs at boot or
# on a schedule without touching cron. Units from the vendor directories
# (/usr/lib/systemd) are kept and marked rather than left out, the same choice
# macos_launchd_utils.py makes for Apple's own launch items: root can write
# there, so leaving them out would hide exactly the ones trying to blend in.

SYSTEMD_UNIT_MAX_CANDIDATES = 2_000  # a desktop install ships several hundred
SYSTEMD_UNIT_MAX_WALKED = LINUX_SCAN_MAX_WALKED
SYSTEMD_UNIT_MAX_BYTES = 256 * 1024
_SYSTEMD_UNIT_EXTENSIONS = ('.service', '.timer')
_SYSTEMD_DROPIN_DIR_RE = re.compile(r'\.(service|timer)\.d$')
_SYSTEMD_EXEC_KEYS = ('ExecStart', 'ExecStartPre', 'ExecStartPost', 'ExecReload', 'ExecStop', 'ExecStopPost')
_SYSTEMD_TIMER_KEYS = ('OnCalendar', 'OnBootSec', 'OnStartupSec', 'OnActiveSec', 'OnUnitActiveSec', 'OnUnitInactiveSec')


def is_systemd_unit_candidate(name, containing_dir):
    parts = [p.lower() for p in (containing_dir or '').replace('\\', '/').split('/') if p]
    if name.endswith('.conf'):  # a drop-in can override ExecStart
        if not parts or not _SYSTEMD_DROPIN_DIR_RE.search(parts[-1]):
            return False
        parts = parts[:-1]
    elif not name.endswith(_SYSTEMD_UNIT_EXTENSIONS):
        return False
    return len(parts) >= 2 and parts[-2] == 'systemd' and parts[-1] in ('system', 'user')


def find_linux_systemd_unit_files(root_dir):
    return _walk_matching(root_dir, lambda dirpath, fname: is_systemd_unit_candidate(fname, dirpath),
                           SYSTEMD_UNIT_MAX_CANDIDATES, SYSTEMD_UNIT_MAX_WALKED)


def _parse_unit_ini(text):
    """systemd's unit syntax: repeated keys are kept in order, a trailing
    backslash continues the line. Returns {key: [values]}, or None when the
    text has no [Section] at all (not a unit file)."""
    values, has_section, pending = {}, False, ''
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(('#', ';')) or (not stripped and not pending):
            continue
        pending += stripped
        if pending.endswith('\\'):
            pending = pending[:-1].rstrip() + ' '
            continue
        statement, pending = pending, ''
        if statement.startswith('[') and statement.endswith(']'):
            has_section = True
        elif has_section and '=' in statement:
            key, value = statement.split('=', 1)
            values.setdefault(key.strip(), []).append(value.strip())
    return values if has_section else None


def parse_linux_systemd_unit_file(path, filename=None, evidence_path=None):
    """One record per .service, .timer or drop-in. evidence_path is where the
    file sits in the evidence (path is a temp file for an in-image caller); it
    decides vendor_unit."""
    display_name = filename or os.path.basename(path)
    where = (evidence_path or path).replace('\\', '/')
    try:
        with open(path, 'rb') as f:
            unit = _parse_unit_ini(f.read(SYSTEMD_UNIT_MAX_BYTES).decode('utf-8', errors='replace'))
    except OSError as e:
        print(f"Warning: could not read systemd unit {path}: {e}")
        return []
    if not unit:
        return []
    commands = [c for key in _SYSTEMD_EXEC_KEYS for c in unit.get(key, []) if c]
    schedule = [f"{key}={v}" for key in _SYSTEMD_TIMER_KEYS for v in unit.get(key, []) if v]
    is_dropin = display_name.endswith('.conf')
    if is_dropin and not commands and not schedule:
        return []  # a resource limit or dependency tweak, nothing that runs
    title = display_name
    if is_dropin:
        title = f"{os.path.basename(_parent_dir(where))[:-2]} (drop-in {display_name})"
    value = '; '.join(commands or schedule) or '(no command or schedule)'
    extra = {
        "description": (unit.get('Description') or [None])[-1],
        "commands": commands, "schedule": schedule,
        "activates": (unit.get('Unit') or [None])[-1],
        "run_as_user": (unit.get('User') or [None])[-1],
        "restart": (unit.get('Restart') or [None])[-1],
        "wanted_by": unit.get('WantedBy') or [],
        "vendor_unit": '/lib/systemd/' in where and '/usr/local/' not in where,
        "timestamp_is_file_mtime": True, "unit_file": display_name,
    }
    return [{
        "artifact_type": "linux_systemd_unit", "title": title, "url": "", "value": value[:500],
        "timestamp": _mtime_epoch(path), "extra": {k: v for k, v in extra.items() if v not in (None, [])},
    }]


# --- SSH keys and known hosts ---
# authorized_keys: who can log in without a password (a common way to keep
# access). known_hosts: which machines this user connected out to.

SSH_KEYS_MAX_CANDIDATES = 200
SSH_KEYS_MAX_WALKED = LINUX_SCAN_MAX_WALKED
SSH_KEYS_MAX_LINES_PER_FILE = 5_000
_SSH_AUTHORIZED_KEYS_NAMES = {'authorized_keys', 'authorized_keys2'}
_SSH_KNOWN_HOSTS_NAMES = {'known_hosts', 'known_hosts.old', 'ssh_known_hosts'}
_SSH_KEY_RE = re.compile(
    r'(?:^|\s)(?P<type>(?:sk-)?(?:ssh|ecdsa)-[A-Za-z0-9@.\-]+)\s+(?P<blob>[A-Za-z0-9+/]{16,}={0,2})(?:\s+(?P<comment>.*))?$')


def is_ssh_keys_candidate(name, containing_dir):
    parent = os.path.basename((containing_dir or '').rstrip('/\\')).lower()
    if parent == 'authorized_keys.d':
        return True
    return parent in ('.ssh', 'ssh') and name in (_SSH_AUTHORIZED_KEYS_NAMES | _SSH_KNOWN_HOSTS_NAMES)


def find_linux_ssh_key_files(root_dir):
    return _walk_matching(root_dir, lambda dirpath, fname: is_ssh_keys_candidate(fname, dirpath),
                           SSH_KEYS_MAX_CANDIDATES, SSH_KEYS_MAX_WALKED)


def _ssh_fingerprint(blob):
    """The SHA256:... form ssh-keygen -l and sshd's own log lines use, so a
    key here can be matched to an "Accepted publickey" event."""
    try:
        raw = base64.b64decode(blob, validate=True)
    except (binascii.Error, ValueError):
        return None
    return 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')


def parse_linux_ssh_keys_file(path, filename=None):
    """filename - see parse_linux_shell_history_file()'s own docstring."""
    display_name = filename or os.path.basename(path)
    is_known_hosts = display_name in _SSH_KNOWN_HOSTS_NAMES
    mtime = _mtime_epoch(path)
    records = []
    try:
        for i, line in enumerate(_read_text_lines(path, display_name)):
            if i >= SSH_KEYS_MAX_LINES_PER_FILE:
                break
            line = line.strip()
            m = None if line.startswith('#') else _SSH_KEY_RE.search(line)
            if not m:
                continue
            fingerprint = _ssh_fingerprint(m.group('blob'))
            if not fingerprint:
                continue
            before, comment = line[:m.start()].strip(), (m.group('comment') or '').strip()
            extra = {"key_type": m.group('type'), "fingerprint": fingerprint, "comment": comment,
                     "timestamp_is_file_mtime": True, "key_file": display_name}
            if is_known_hosts:
                hashed = '|1|' in before
                extra.update(host=before, host_is_hashed=hashed)
                artifact_type, title = "linux_ssh_known_host", '(hashed host name)' if hashed else before
            else:
                if before:
                    extra["options"] = before
                artifact_type, title = "linux_ssh_authorized_key", comment or '(key with no comment)'
            value = f"{m.group('type')} {fingerprint}"
            if before and not is_known_hosts:
                value += f" options: {before}"
            records.append({"artifact_type": artifact_type, "title": title, "url": "", "value": value[:500],
                            "timestamp": mtime, "extra": extra})
    except OSError as e:
        print(f"Warning: could not read {path}: {e}")
    return records


# --- /etc/ld.so.preload ---
# Absent or empty on nearly every real system. A library listed here is loaded
# into every program, which is how userland rootkits hide files and processes.

LD_PRELOAD_MAX_CANDIDATES = 20
LD_PRELOAD_MAX_WALKED = LINUX_SCAN_MAX_WALKED


def is_ld_preload_candidate(name, containing_dir):
    return name == 'ld.so.preload' and os.path.basename((containing_dir or '').rstrip('/\\')).lower() == 'etc'


def find_linux_ld_preload_files(root_dir):
    return _walk_matching(root_dir, lambda dirpath, fname: is_ld_preload_candidate(fname, dirpath),
                           LD_PRELOAD_MAX_CANDIDATES, LD_PRELOAD_MAX_WALKED)


def parse_linux_ld_preload_file(path, filename=None):
    mtime = _mtime_epoch(path)
    try:
        with open(path, 'rb') as f:
            text = f.read(65_536).decode('utf-8', errors='replace')
    except OSError as e:
        print(f"Warning: could not read {path}: {e}")
        return []
    libraries = [lib for line in text.splitlines() for lib in re.split(r'[\s:]+', line.split('#', 1)[0]) if lib]
    return [{
        "artifact_type": "linux_ld_preload", "title": lib, "url": "", "value": "Loaded into every program on this system",
        "timestamp": mtime, "extra": {"timestamp_is_file_mtime": True},
    } for lib in libraries]


# --- Software installed and removed (dpkg, apt, dnf/yum) ---

PACKAGE_LOG_MAX_CANDIDATES = 60
PACKAGE_LOG_MAX_EVENTS = 20_000
_PACKAGE_LOG_NAME = re.compile(r'(dpkg\.log|dnf\.rpm\.log|history\.log)([.-][\w.-]+)?$')
_DPKG_LINE = re.compile(r'(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d) (install|upgrade|remove|purge) (\S+) (\S+) (\S+)')
_DNF_LINE = re.compile(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)([+-]\d{4}|Z)\s+\S+\s+(Installed|Upgraded|Upgrade|Erased|Removed|Downgraded): (\S+)')
_NO_ZONE = "the computer's local time, read as this station's time zone"


def is_package_log_candidate(name, containing_dir):
    if not _PACKAGE_LOG_NAME.match(name):
        return False
    return not name.startswith('history') or os.path.basename((containing_dir or '').rstrip('/\\')).lower() == 'apt'


def _local_epoch(text):
    try:
        return time.mktime(time.strptime(text, '%Y-%m-%d %H:%M:%S'))
    except (ValueError, OverflowError):
        return None


def parse_linux_package_log_file(path, filename=None):
    name = filename or os.path.basename(path)
    records = []

    def add(title, value, timestamp, **extra):
        records.append({"artifact_type": "linux_package_change", "title": title, "url": "", "value": value,
                        "timestamp": timestamp, "extra": {"log_file": name, **extra}})
    try:
        with _open_maybe_compressed(path, name) as f:
            started = who = None
            for raw in f:
                if len(records) >= PACKAGE_LOG_MAX_EVENTS:
                    break
                line = (raw.decode('utf-8', errors='replace') if isinstance(raw, bytes) else raw).rstrip()
                if name.startswith('history'):  # apt: who asked for what; dpkg.log has the packages
                    if line.startswith('Start-Date: '):
                        started = _local_epoch(' '.join(line[12:].split()))
                        who = None
                    elif line.startswith('Requested-By: '):
                        if records and who is None and records[-1]['timestamp'] == started:
                            records[-1]['extra']['requested_by'] = who = line[14:]
                    elif line.startswith('Commandline: '):
                        add(line[13:], "Package manager command", started, timestamp_is=_NO_ZONE)
                    continue
                m = _DPKG_LINE.match(line)
                if m:
                    action = {'install': 'Installed', 'upgrade': 'Upgraded', 'remove': 'Removed', 'purge': 'Purged'}[m.group(3)]
                    version = m.group(6) if m.group(3) in ('install', 'upgrade') else m.group(5)
                    add(m.group(4), f"{action} {version}", _local_epoch(f"{m.group(1)} {m.group(2)}"), timestamp_is=_NO_ZONE)
                    continue
                m = _DNF_LINE.match(line)
                if m:
                    at = datetime.datetime.fromisoformat(m.group(1) + m.group(2).replace('Z', '+0000'))
                    add(m.group(4), {'Upgrade': 'Upgraded', 'Erased': 'Removed'}.get(m.group(3), m.group(3)), at.timestamp())
    except (OSError, EOFError, lzma.LZMAError) as e:
        print(f"Warning: could not read all of {path}: {e}")
    return records


# Shared dispatcher for the in-image route (routes/image_browser.py) -
# (is_candidate(name, containing_dir) -> bool, parse_fn(path) -> records)
# per artifact key. The real-fs route (routes/file_explorer.py) has its
# own equivalent (find_fn, parse_fn) dispatcher since its discovery
# already walks a real directory tree directly - this one exists because
# the in-image route instead drives _image_scan_candidate_files() with a
# single (name, in_image_path) matcher callback per type.
def _on_parent_dir(is_candidate):
    return lambda name, path: is_candidate(name, _parent_dir(path))


LINUX_ARTIFACT_IMAGE_MATCHERS = {
    "shell_history": (lambda name, path: is_shell_history_candidate(name), parse_linux_shell_history_file),
    "passwd_account": (_on_parent_dir(is_passwd_candidate), parse_linux_passwd_file),
    "cron_job": (_on_parent_dir(is_cron_candidate), parse_linux_cron_file),
    "systemd_unit": (_on_parent_dir(is_systemd_unit_candidate), parse_linux_systemd_unit_file),
    "ssh_keys": (_on_parent_dir(is_ssh_keys_candidate), parse_linux_ssh_keys_file),
    "ld_preload": (_on_parent_dir(is_ld_preload_candidate), parse_linux_ld_preload_file),
    "auth_log": (_on_parent_dir(is_auth_log_candidate), parse_linux_auth_log_file),
    "journald_log": (_on_parent_dir(is_journald_candidate), parse_linux_journald_file),
    "wtmp_login": (_on_parent_dir(is_wtmp_candidate), parse_linux_wtmp_file),
    "package_log": (_on_parent_dir(is_package_log_candidate), parse_linux_package_log_file),
}
LINUX_ARTIFACT_DEFAULT_TYPES = list(LINUX_ARTIFACT_IMAGE_MATCHERS)


LINUX_ARTIFACT_MAX_CANDIDATES = {
    "shell_history": LINUX_SHELL_HISTORY_MAX_CANDIDATES, "passwd_account": LINUX_PASSWD_MAX_CANDIDATES,
    "cron_job": LINUX_CRON_MAX_CANDIDATES, "systemd_unit": SYSTEMD_UNIT_MAX_CANDIDATES,
    "ssh_keys": SSH_KEYS_MAX_CANDIDATES, "ld_preload": LD_PRELOAD_MAX_CANDIDATES,
    "auth_log": LINUX_AUTH_LOG_MAX_CANDIDATES, "journald_log": JOURNALD_MAX_CANDIDATES,
    "wtmp_login": LINUX_WTMP_MAX_CANDIDATES, "package_log": PACKAGE_LOG_MAX_CANDIDATES,
}


class LinuxArtifactSelector:
    """Sorts files into artifact types during ONE walk of the evidence, for
    both the folder and the in-image scan. Each type used to get a walk of its
    own, which on a whole image is most of the run time."""

    def __init__(self, types):
        self.types = list(types)
        self.found = Counter()
        self.capped = set()

    def pick(self, name, path):
        """The type `path` belongs to, or None (no type, or that type is full)."""
        for key in self.types:
            if LINUX_ARTIFACT_IMAGE_MATCHERS[key][0](name, path):
                if self.found[key] >= LINUX_ARTIFACT_MAX_CANDIDATES[key]:
                    self.capped.add(key)
                    return None
                self.found[key] += 1
                return key
        return None

    def gaps(self):
        return [f"only the first {LINUX_ARTIFACT_MAX_CANDIDATES[key]} {key.replace('_', ' ')} files were read."
                for key in sorted(self.capped)]


def find_linux_artifact_files(root_dir, types):
    """Returns ([(type, path), ...], gaps) for a real folder."""
    selector = LinuxArtifactSelector(types)
    found, walked, gaps = [], 0, []
    for root, dirs, files in walk_evidence(root_dir):
        dirs[:] = [d for d in dirs if d not in _SCAN_SKIP_DIR_NAMES and not d.endswith(_SCAN_SKIP_DIR_SUFFIXES)]
        walked += len(files)
        for fname in files:
            path = os.path.join(root, fname)
            key = selector.pick(fname, path)
            if key:
                found.append((key, path))
        if walked > LINUX_SCAN_MAX_WALKED:
            gaps.append(f"the search stopped after {LINUX_SCAN_MAX_WALKED} files.")
            break
    return found, gaps + selector.gaps()


def parse_linux_artifact(artifact_key, path, filename=None, evidence_path=None):
    """Runs one type's parser. Only the systemd one needs to know where the
    file sits in the evidence, not just its name."""
    parse_fn = LINUX_ARTIFACT_IMAGE_MATCHERS[artifact_key][1]
    if artifact_key == "systemd_unit":
        return parse_fn(path, filename, evidence_path=evidence_path)
    return parse_fn(path, filename)
