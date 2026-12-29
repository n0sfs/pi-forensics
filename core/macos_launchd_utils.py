"""macOS LaunchAgents/LaunchDaemons persistence artifacts, and the download
history LaunchServices keeps (QuarantineEventsV2, at the end of this file) -
~/Library/LaunchAgents/*.plist (per-user), /Library/LaunchAgents/*.plist
and /Library/LaunchDaemons/*.plist (system-wide, admin-installed), and
/System/Library/LaunchDaemons/*.plist (Apple's own built-in ones) -
macOS's closest rough equivalent to Windows Registry Run keys, and a
real, current, dominant malware-persistence technique.

Grounded via real research (2026-09-01) before any code was written:

- **Real, confirmed field semantics from Apple's own launchd.plist(5) man
  page**: `Label` (a unique job identifier), `Program`/`ProgramArguments`
  (the actual executable + arguments actually launched), `RunAtLoad`,
  `KeepAlive`, `StartInterval`/`StartCalendarInterval` (scheduling info),
  `WatchPaths`/`QueueDirectories` (trigger-based launch conditions - a job
  fires when a watched path changes, a technique real malware has used to
  re-launch itself).
- **This is a real, current, dominant technique - cross-validated against
  multiple independent credible sources**: SentinelOne's "How Malware
  Persists on macOS," and Patrick Wardle/Objective-See's own compiled
  research (in 2021, EVERY newly-discovered Mac malware variant attempted
  launch-item persistence; 80% in 2020).
- **Apple's own `/System/Library/LaunchDaemons` items are deliberately
  NOT filtered out**, correcting an initial assumption this module was
  first drafted against: real DFIR practice doesn't bulk-exclude them as
  noise (confirmed via research) - System Integrity Protection (SIP,
  OS X 10.11+) means real malware genuinely cannot write there, but
  practitioners still collect them and diff against a known-good baseline
  or sort by modification time, rather than skip them outright. Every
  found item is returned, tagged with `is_system_item` in `extra` so an
  examiner can filter/sort, never silently dropped.
- **plist format (XML vs. Apple's own binary plist encoding) needs no
  special handling** - stdlib `plistlib.load()` auto-detects and parses
  either transparently, already proven elsewhere in this app (Safari's
  own Bookmarks.plist/Downloads.plist, core/browser_artifacts.py).

Works on a real, already-extracted evidence folder and inside a disk image.
Modern Macs use APFS, which pytsk3 cannot open; core/apfs_utils.py reads those
containers instead, behind the same in-image walk. An encrypted (FileVault)
volume still can't be read.
"""
import os
import plistlib
import sqlite3

from core.browser_artifacts import _open_sqlite_readonly, _plist_date_to_unix
from core.evidence_walk import walk_evidence

_SCAN_SKIP_DIR_NAMES = {'RECOVERED_FILES'}
_SCAN_SKIP_DIR_SUFFIXES = ('_photorec', '_foremost', '_scalpel', '_triagescan')

LAUNCHD_PLIST_EXTENSION = '.plist'
LAUNCHD_PARENT_DIR_NAMES = {'launchagents', 'launchdaemons'}
LAUNCHD_SCAN_MAX_CANDIDATES = 500  # a real macOS system can easily have 100+ LaunchDaemons alone
LAUNCHD_SCAN_MAX_WALKED = 1_000_000  # one macOS install is several hundred thousand files
LAUNCHD_MAX_PROGRAM_ARGUMENTS_SHOWN = 20


def is_launchd_plist_candidate(name, containing_dir):
    """containing_dir is the directory the file itself sits in - real-fs
    callers pass os.walk()'s own dirpath directly; in-image callers derive
    it from the full in-image path, mirroring core/linux_artifacts.py's
    is_passwd_candidate(name, containing_dir) precedent for the exact same
    reason (one definition of 'what counts as a candidate', not two that
    could drift apart)."""
    if not name.lower().endswith(LAUNCHD_PLIST_EXTENSION):
        return False
    parent_name = os.path.basename((containing_dir or '').rstrip('/\\'))
    return parent_name.lower() in LAUNCHD_PARENT_DIR_NAMES


def find_launchd_plist_files(root_dir):
    """Recursively finds real LaunchAgents/LaunchDaemons .plist files
    (matched by extension + immediate parent directory name) and
    the files in _BY_NAME anywhere under root_dir. Returns (paths, truncated)."""
    found = []
    walked = 0
    for root, dirs, files in walk_evidence(root_dir):
        dirs[:] = [d for d in dirs if d not in _SCAN_SKIP_DIR_NAMES and not d.endswith(_SCAN_SKIP_DIR_SUFFIXES)]
        for fname in files:
            walked += 1
            if walked > LAUNCHD_SCAN_MAX_WALKED:
                return found, True
            if is_macos_artifact_candidate(fname, root):
                found.append(os.path.join(root, fname))
                if len(found) >= LAUNCHD_SCAN_MAX_CANDIDATES:
                    return found, True
    return found, False


# --- Download history (QuarantineEventsV2) ---
# ~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2 is a SQLite
# table with one row per file an app marked as downloaded: when, by which app,
# from which URL, and the page or sender it came from. It outlives the browser's
# own history being cleared.

QUARANTINE_FILENAME = 'com.apple.LaunchServices.QuarantineEventsV2'
QUARANTINE_MAX_ROWS = 20_000
_MAC_EPOCH_OFFSET = 978307200  # 2001-01-01 UTC


def parse_quarantine_file(path, filename=None):
    display_name = filename or os.path.basename(path)
    try:
        conn, cleanup = _open_sqlite_readonly(path)
        try:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(LSQuarantineEvent)")}
            wanted = ['LSQuarantineTimeStamp', 'LSQuarantineAgentName', 'LSQuarantineAgentBundleIdentifier',
                      'LSQuarantineDataURLString', 'LSQuarantineOriginURLString', 'LSQuarantineOriginTitle',
                      'LSQuarantineSenderName', 'LSQuarantineSenderAddress', 'LSQuarantineEventIdentifier']
            if 'LSQuarantineTimeStamp' not in columns:
                return []
            rows = conn.execute(
                f"SELECT {', '.join(c if c in columns else 'NULL' for c in wanted)} FROM LSQuarantineEvent "
                "ORDER BY LSQuarantineTimeStamp DESC LIMIT ?", (QUARANTINE_MAX_ROWS,)).fetchall()
        finally:
            conn.close()
            cleanup()
    except (sqlite3.Error, UnicodeDecodeError) as e:
        print(f"Warning: could not read {path}: {e}")
        return []
    records = []
    for ts, agent, bundle_id, data_url, origin_url, origin_title, sender, sender_address, event_id in rows:
        url = data_url or origin_url or ''
        source = origin_title or sender or sender_address or (origin_url if origin_url != url else '')
        extra = {"agent": agent, "agent_bundle_id": bundle_id, "origin_url": origin_url, "origin_title": origin_title,
                 "sender_name": sender, "sender_address": sender_address, "event_id": event_id,
                 "source_file": display_name}
        records.append({
            "artifact_type": "macos_quarantine_event",
            "title": url or source or '(no source recorded)', "url": url,
            "value": f"Downloaded by {agent or bundle_id or 'an unknown app'}" + (f" - {source}" if source else ''),
            "timestamp": ts + _MAC_EPOCH_OFFSET if isinstance(ts, (int, float)) else None,
            "extra": {k: v for k, v in extra.items() if v},
        })
    return records


# --- Installed software, privacy permissions, app usage ---

def _record(artifact_type, title, value, timestamp, url='', **extra):
    return {"artifact_type": artifact_type, "title": title or '(no name)', "url": url, "value": value,
            "timestamp": timestamp, "extra": {k: v for k, v in extra.items() if v not in (None, '')}}


def _mac_time(value):
    return value + _MAC_EPOCH_OFFSET if isinstance(value, (int, float)) and value > 0 else None


def _read_rows(path, table, columns, order, limit, where=''):
    """Rows as dicts, with None for a column this macOS version lacks."""
    try:
        conn, cleanup = _open_sqlite_readonly(path)
        try:
            present = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
            if not present or order not in present:
                return []
            select = ', '.join(c if c in present else 'NULL' for c in columns)
            return [dict(zip(columns, r)) for r in conn.execute(
                f"SELECT {select} FROM {table} {where} ORDER BY {order} DESC LIMIT ?", (limit,))]
        finally:
            conn.close()
            cleanup()
    except (sqlite3.Error, UnicodeDecodeError) as e:
        print(f"Warning: could not read {path}: {e}")
        return []


def parse_install_history_file(path, filename=None):
    """/Library/Receipts/InstallHistory.plist: every installer and system
    update that ran, with its time."""
    try:
        with open(path, 'rb') as f:
            entries = plistlib.load(f)
    except Exception as e:
        print(f"Warning: could not read {path}: {e}")
        return []
    return [_record("macos_software_install", f"{e.get('displayName') or '(no name)'} {e.get('displayVersion') or ''}".strip(),
                    f"Installed by {e.get('processName') or 'an unknown installer'}", _plist_date_to_unix(e.get('date')),
                    packages=', '.join(map(str, e.get('packageIdentifiers') or []))[:500])
            for e in (entries if isinstance(entries, list) else []) if isinstance(e, dict)]


_TCC_NAMES = {
    'SystemPolicyAllFiles': 'full disk access', 'ScreenCapture': 'screen recording', 'Accessibility': 'control of this computer',
    'ListenEvent': 'keyboard monitoring', 'PostEvent': 'sending keystrokes', 'Microphone': 'microphone', 'Camera': 'camera',
    'AddressBook': 'contacts', 'Calendar': 'calendar', 'Photos': 'photos', 'AppleEvents': 'control of other apps',
    'SystemPolicyDesktopFolder': 'Desktop folder', 'SystemPolicyDocumentsFolder': 'Documents folder',
    'SystemPolicyDownloadsFolder': 'Downloads folder', 'SystemPolicyRemovableVolumes': 'removable drives',
    'SystemPolicyNetworkVolumes': 'network drives', 'Ubiquity': 'iCloud', 'Liverpool': 'iCloud (CloudKit)', 'Location': 'location',
}


def parse_tcc_file(path, filename=None):
    """TCC.db: which app was allowed or refused the camera, microphone,
    screen, full disk and so on."""
    records = []
    for r in _read_rows(path, 'access', ['service', 'client', 'allowed', 'auth_value', 'indirect_object_identifier', 'last_modified'],
                        'last_modified', QUARANTINE_MAX_ROWS):
        service = (r['service'] or '').removeprefix('kTCCService')
        answer = r['auth_value'] if r['auth_value'] is not None else 2 if r['allowed'] else 0
        target = r['indirect_object_identifier']
        records.append(_record(
            "macos_privacy_permission", r['client'],
            f"{ {0: 'Refused', 2: 'Allowed', 3: 'Allowed (limited)'}.get(answer, 'Not decided')}: {_TCC_NAMES.get(service, service)}"
            + (f" ({target})" if target and target != 'UNUSED' else ''),
            float(r['last_modified']) if r['last_modified'] else None, service=service))
    return records


_KNOWLEDGE_STREAMS = {'/app/inFocus': 'In use', '/app/usage': 'In use', '/app/webUsage': 'Web use', '/app/install': 'App installed',
                      '/safari/history': 'Safari page', '/device/isLocked': None, '/device/isPluggedIn': None}


def parse_knowledgec_file(path, filename=None):
    """knowledgeC.db (macOS, and iPhone full extractions): how long each app was
    in front, Safari pages, and when the device was locked or charging."""
    records = []
    where = "WHERE ZSTREAMNAME IN (" + ', '.join(f"'{s}'" for s in _KNOWLEDGE_STREAMS) + ")"
    for r in _read_rows(path, 'ZOBJECT', ['ZSTREAMNAME', 'ZVALUESTRING', 'ZVALUEINTEGER', 'ZSTARTDATE', 'ZENDDATE', 'ZSECONDSFROMGMT'],
                        'ZSTARTDATE', KNOWLEDGEC_MAX_ROWS, where):
        stream, subject, start, end = r['ZSTREAMNAME'], r['ZVALUESTRING'], _mac_time(r['ZSTARTDATE']), _mac_time(r['ZENDDATE'])
        if stream.startswith('/device/'):
            state = {'/device/isLocked': ('Unlocked', 'Locked'), '/device/isPluggedIn': ('Unplugged', 'Plugged in')}[stream]
            subject, value = 'Device ' + state[1 if r['ZVALUEINTEGER'] else 0].lower(), ''
        else:
            value = _KNOWLEDGE_STREAMS[stream]
        seconds = round(end - start) if start and end and end >= start else None
        if seconds:
            value = f"{value} for {seconds // 60} min {seconds % 60} s".strip() if seconds >= 60 else f"{value} for {seconds} s".strip()
        records.append(_record("macos_app_usage", subject, value or subject, start,
                               url=subject if stream == '/safari/history' and subject else '', stream=stream, end_timestamp=end,
                               seconds=seconds, utc_offset_seconds=r['ZSECONDSFROMGMT']))
    return records


KNOWLEDGEC_MAX_ROWS = 40_000
_BY_NAME = {
    QUARANTINE_FILENAME: parse_quarantine_file,
    'InstallHistory.plist': parse_install_history_file,
    'TCC.db': parse_tcc_file,
    'knowledgeC.db': parse_knowledgec_file,
}


def is_macos_artifact_candidate(name, containing_dir):
    return name in _BY_NAME or is_launchd_plist_candidate(name, containing_dir)


def parse_macos_artifact_file(path, filename=None, evidence_path=None):
    name = filename or os.path.basename(path)
    if name in _BY_NAME:
        return _BY_NAME[name](path, name)
    return parse_launchd_plist_file(path, name, evidence_path=evidence_path)


def _is_system_item(path):
    """Whether this plist sits somewhere under a '/System/' path
    component - Apple's own built-in items (SIP-protected, real malware
    can't write there) vs. an admin/user-installed one. Never used to
    filter results (see this module's own docstring) - only to tag them
    for the examiner's own sorting/filtering."""
    parts = path.replace('\\', '/').split('/')
    return any(p.lower() == 'system' for p in parts)


def _resolve_program_command(plist_data):
    program = plist_data.get('Program')
    args = plist_data.get('ProgramArguments')
    if isinstance(args, list) and args:
        shown = [str(a) for a in args[:LAUNCHD_MAX_PROGRAM_ARGUMENTS_SHOWN]]
        # With both keys, Program is what runs and the first argument is only
        # the name it is given.
        if program and shown[0] != str(program):
            shown.insert(0, str(program))
        cmd = ' '.join(shown)
        if len(args) > LAUNCHD_MAX_PROGRAM_ARGUMENTS_SHOWN:
            cmd += ' ...'
        return cmd
    if program:
        return str(program)
    return None


def parse_launchd_plist_file(path, filename=None, evidence_path=None):
    """Parses one real LaunchAgents/LaunchDaemons .plist into a single
    record (a launchd job description is one file, one job - unlike the
    Registry/EVTX modules' one-file-many-records shape). Returns [] on
    any failure to parse (not a real plist, corrupted, genuinely empty) -
    the same best-effort tolerance every other parser in this app already
    applies, never raises out to the caller. Timestamp is the plist
    file's own mtime (a real, if imprecise, proxy for "when was this
    persistence mechanism installed/modified" - the same convention this
    app's own core/registry_utils.py already established for Amcache/
    Uninstall keys with no dedicated timestamp value of their own)."""
    display_name = filename or os.path.basename(path)
    try:
        with open(path, 'rb') as f:
            data = plistlib.load(f)
    except Exception as e:
        # Not a fixed list: plistlib lets ExpatError and others through for a
        # damaged file, and one of those used to fail the whole folder scan.
        print(f"Warning: could not parse launchd plist {path}: {e}")
        return []
    if not isinstance(data, dict):
        return []

    label = data.get('Label')
    title = str(label) if label else display_name.rsplit('.', 1)[0]
    command = _resolve_program_command(data)
    value = command if command else "(no Program/ProgramArguments found)"

    try:
        mtime = os.path.getmtime(path) or None
    except OSError:
        mtime = None

    return [{
        "artifact_type": "macos_launchd_item", "title": title, "url": "",
        "value": value, "timestamp": mtime,
        "extra": {
            "label": label,
            "program": data.get('Program'),
            "program_arguments": data.get('ProgramArguments'),
            "run_at_load": data.get('RunAtLoad'),
            "keep_alive": data.get('KeepAlive'),
            "start_interval": data.get('StartInterval'),
            "start_calendar_interval": data.get('StartCalendarInterval'),
            "watch_paths": data.get('WatchPaths'),
            "queue_directories": data.get('QueueDirectories'),
            "is_system_item": _is_system_item(evidence_path or path),
            "source_file": display_name,
            "timestamp_is_file_mtime": True,
        },
    }]
