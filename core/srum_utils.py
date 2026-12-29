"""SRUM (System Resource Usage Monitor) - SRUDB.dat - widely regarded as
one of the single highest-value modern Windows forensic artifacts: per-
application network data usage and execution/timeline history, tracked
over a rolling ~30-day window, even for applications that have since been
uninstalled/deleted. Lives at C:\\Windows\\System32\\sru\\SRUDB.dat.

The first ESE/.edb-format database this app has ever parsed. A prior
write-up in this codebase declined to build Windows Search Index
(Windows.edb) parsing, calling it "too complex" - re-litigated directly
via real research (2026-09-01) before starting this module: that
rejection was specifically about the FUZZY problem of correlating
Windows Search's internal doc IDs back to real file paths/hashes, not
about ESE parsing itself. SRUM's own ID resolution (AppId/UserId ->
SruDbIdMapTable.IdIndex -> IdBlob) is a deterministic, documented 1:1
key lookup - genuinely comparable in difficulty to this app's existing
Prefetch/USN-journal parsers, not to Windows Search's fuzzy problem.

libesedb-python (import name pyesedb) is real and current (latest
release 20260704, confirmed live-installable on this app's real deployed
ARM64/Debian-trixie venv as a prebuilt manylinux2014_aarch64 wheel - no
source compile step, the same vendoring pattern already proven for
libpff-python/libscca-python/libvshadow-python). Its real API surface was
inspected directly via help()/dir() on the live installed package before
writing any of this module's code, not assumed from documentation:
pyesedb.file().open(path) -> .get_table_by_name(name) -> a table object
exposing .get_number_of_records()/.get_record(i) -> a record object
exposing .get_value_data_as_integer(col_index)/
get_value_data_as_floating_point(col_index)/get_value_data_as_string(
col_index)/get_value_data(col_index) (raw bytes). Column type info
(pyesedb.column_types.DATE_TIME/DOUBLE_64BIT/etc.) is also real and
confirmed present on the installed package.

Real schema, cross-validated against 2+ independent sources (libyal/
esedb-kb's own formal ESE-schema spec, log2timeline/plaso's real
production srum.py parser, and real pyesedb-using tools - devgc/
SrumMonkey, MarkBaggett/srum-dump):

- SruDbIdMapTable: IdType (uint8), IdIndex (int32 - the foreign key every
  other table's AppId/UserId column references), IdBlob (binary - the
  resolved string, typically a UTF-16LE executable path or a SID).
- Application Resource Usage, table GUID
  {D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}: AutoIncId, TimeStamp, AppId,
  UserId, ForegroundCycleTime, BackgroundCycleTime, ForegroundBytesRead/
  Written, BackgroundBytesRead/Written, and several other per-process
  resource counters.
- Network Data Usage, table GUID
  {973F5D5C-1D90-4944-BE8E-24B94231A174}: AutoIncId, TimeStamp, AppId,
  UserId, InterfaceLuid, L2ProfileId, BytesSent, BytesRecvd.
- Network Connectivity, table GUID {DD6636C4-8929-4683-974E-22C046A43763}:
  InterfaceLuid, ConnectedTime (seconds), ConnectStartTime (a FILETIME).

A real, important correction found during research, worth recording so a
future session doesn't assume otherwise: TimeStamp is NOT Windows
FILETIME (every other artifact this app has ever attempted assumed that
first, this one genuinely isn't it). It's stored as a raw binary value
that decodes as an OLE Automation Date - a double-precision float, days
since 1899-12-30, with 1970-01-01 = 25569.0 exactly - confirmed
identically by both libyal/esedb-kb's formal spec and plaso's own real
source (_ConvertValueBinaryDataToFloatingPointValue ->
OLEAutomationDate(timestamp=...)). ole_automation_date_to_unix() below is
this app's newest genuinely distinct timestamp conversion.

Checked 2026-12-29 against a real Windows 10 SRUDB.dat (18,283 rows). That
found every record without a time: the TimeStamp column is an ESE DATE_TIME,
which pyesedb refuses to return as a floating point number, and the refusal
was read as "no value". See core/ese_utils.py. The fixtures in the tests now
carry each column's real type.

Deliberately out of scope for this version: replaying uncommitted data
from SRUDB.dat's own ESE transaction logs (edb*.log) - a much larger
undertaking than this app's already-established SQLite-WAL-sidecar
recovery (a different, much simpler journaling mechanism), and ESE's own
crash-recovery log replay is a real, separate piece of complexity this
version doesn't attempt. Only the main SRUDB.dat file's already-committed
data is read.
"""
import os
import re

from core.ese_utils import ese_rows, open_ese
from core.evidence_walk import walk_evidence
from core.registry_utils import filetime_to_unix

_SCAN_SKIP_DIR_NAMES = {'RECOVERED_FILES'}
_SCAN_SKIP_DIR_SUFFIXES = ('_photorec', '_foremost', '_scalpel', '_triagescan')

SRUM_FILENAME = 'SRUDB.dat'
SRUM_SCAN_MAX_CANDIDATES = 20
SRUM_SCAN_MAX_WALKED = 1_000_000  # one Windows folder alone is well past 100,000 files
# Application usage is by far the largest; a case stores up to 60,000 per file.
SRUM_MAX_RECORDS_PER_TABLE = 40_000

SRUM_ID_MAP_TABLE_NAME = 'SruDbIdMapTable'
SRUM_APP_RESOURCE_TABLE_GUID = '{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}'
SRUM_NETWORK_TABLE_GUID = '{973F5D5C-1D90-4944-BE8E-24B94231A174}'
SRUM_CONNECTIVITY_TABLE_GUID = '{DD6636C4-8929-4683-974E-22C046A43763}'

_OLE_AUTOMATION_DATE_UNIX_EPOCH_DAYS = 25569.0
_SECONDS_PER_DAY = 86400.0


def ole_automation_date_to_unix(ole_days):
    """OLE Automation Date (double, days since 1899-12-30, with
    1970-01-01 == 25569.0 exactly) -> Unix epoch seconds. See this
    module's own docstring for why this - not FILETIME - is SRUM's real
    TimeStamp format, and why that's a genuinely different conversion
    from every other timestamp this app parses."""
    if ole_days is None:
        return None
    try:
        ole_days = float(ole_days)
    except (TypeError, ValueError):
        return None
    if ole_days <= 0:
        return None
    try:
        return round((ole_days - _OLE_AUTOMATION_DATE_UNIX_EPOCH_DAYS) * _SECONDS_PER_DAY, 3)
    except (OverflowError, ValueError):
        return None


def find_srum_files(root_dir):
    """Recursively finds real SRUDB.dat files (matched by exact basename,
    case-insensitive - mirrors core/prefetch_utils.py's find_prefetch_files())
    anywhere under root_dir. Returns (paths, truncated)."""
    found = []
    walked = 0
    for root, dirs, files in walk_evidence(root_dir):
        dirs[:] = [d for d in dirs if d not in _SCAN_SKIP_DIR_NAMES and not d.endswith(_SCAN_SKIP_DIR_SUFFIXES)]
        for fname in files:
            walked += 1
            if walked > SRUM_SCAN_MAX_WALKED:
                return found, True
            if fname.lower() == SRUM_FILENAME.lower():
                found.append(os.path.join(root, fname))
                if len(found) >= SRUM_SCAN_MAX_CANDIDATES:
                    return found, True
    return found, False


def _sid_to_string(raw):
    """A binary SID as S-1-5-21-..., or None if the bytes are not one."""
    if len(raw) < 8 or raw[0] != 1 or len(raw) != 8 + 4 * raw[1]:
        return None
    parts = [int.from_bytes(raw[2:8], 'big')] + [int.from_bytes(raw[i:i + 4], 'little') for i in range(8, len(raw), 4)]
    return 'S-1-' + '-'.join(map(str, parts))


def _decode_id_blob(raw):
    """An IdBlob as text: a SID, or a UTF-16 path, service or app name."""
    if not raw:
        return None
    sid = _sid_to_string(raw)
    if sid:
        return sid
    try:
        text = raw.decode('utf-16-le').rstrip('\x00')
        if text and sum(c.isprintable() for c in text) / len(text) > 0.8:
            return text
    except UnicodeDecodeError:
        pass
    return '0x' + raw[:32].hex() + ('...' if len(raw) > 32 else '') + ' (binary)'


def _program_name(identifier):
    """The part of an SRUM application identifier a reader recognises:
    '\\Device\\HarddiskVolume2\\Windows\\System32\\svchost.exe [netsvcs]' and
    '!!vim.exe!2011/03/19:19:37:14!187828!' both come down to the program."""
    stamped = re.match(r'!!([^!]+)!', identifier)
    if stamped:
        return stamped.group(1)
    if identifier.lower().startswith('\\device\\') or identifier[1:3] == ':\\':
        return identifier.rsplit('\\', 1)[-1]
    return identifier


def _duration(seconds):
    minutes, seconds = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min" if hours else f"{minutes} min {seconds} s" if minutes else f"{seconds} s"


def _count(value):
    return '?' if value is None else f"{value:,}"


def _sum(*values):
    known = [v for v in values if v is not None]
    return sum(known) if known else None


def _app_usage(row):
    face = row.get('FaceTime')  # 100 ns units
    parts = [f"on screen {_duration(face / 1e7)}"] if face else []
    parts.append(f"read {_count(_sum(row.get('ForegroundBytesRead'), row.get('BackgroundBytesRead')))} bytes")
    parts.append(f"wrote {_count(_sum(row.get('ForegroundBytesWritten'), row.get('BackgroundBytesWritten')))} bytes")
    return ', '.join(parts), {
        "on_screen_seconds": None if face is None else round(face / 1e7, 1),
        "foreground_cycle_time": row.get('ForegroundCycleTime'), "background_cycle_time": row.get('BackgroundCycleTime'),
        "foreground_bytes_read": row.get('ForegroundBytesRead'), "foreground_bytes_written": row.get('ForegroundBytesWritten'),
        "background_bytes_read": row.get('BackgroundBytesRead'), "background_bytes_written": row.get('BackgroundBytesWritten'),
    }


def _network_usage(row):
    sent, received = row.get('BytesSent'), row.get('BytesRecvd')
    return f"sent {_count(sent)} bytes, received {_count(received)} bytes", {"bytes_sent": sent, "bytes_recvd": received}


def _connectivity(row):
    started, seconds = filetime_to_unix(row.get('ConnectStartTime')), row.get('ConnectedTime')
    # The interface type is the top 16 bits of its LUID.
    kind = {6: 'wired', 71: 'Wi-Fi', 243: 'mobile broadband', 244: 'mobile broadband', 131: 'tunnel', 24: 'loopback'}.get(
        ((row.get('InterfaceLuid') or 0) >> 48) & 0xFFFF, 'network')
    return f"{kind} connection, connected for {_duration(seconds or 0)}", {
        "interface": kind, "connected_seconds": seconds, "connection_started": started}


_TABLES = (
    (SRUM_APP_RESOURCE_TABLE_GUID, "srum_app_usage", _app_usage),
    (SRUM_NETWORK_TABLE_GUID, "srum_network_usage", _network_usage),
    (SRUM_CONNECTIVITY_TABLE_GUID, "srum_network_connection", _connectivity),
)


def parse_srum_file(path, filename=None):
    """Every record of the application, network usage and network connection
    tables; the newest SRUM_MAX_RECORDS_PER_TABLE of each. [] when the file is
    not a readable database. A table this Windows version lacks is skipped."""
    db = open_ese(path)
    if db is None:
        return []
    try:
        ids = {row.get('IdIndex'): _decode_id_blob(row.get('IdBlob')) for row in ese_rows(db, SRUM_ID_MAP_TABLE_NAME)}

        def resolve(index):
            if index is None:
                return "(unknown)"
            return ids.get(index) or f"[unresolved id {index}]"

        records = []
        for guid, artifact_type, describe in _TABLES:
            for row in ese_rows(db, guid, newest=SRUM_MAX_RECORDS_PER_TABLE):
                value, extra = describe(row)
                identifier = resolve(row.get('AppId'))
                if artifact_type == "srum_network_connection":
                    title = "Network connection"
                    timestamp = extra["connection_started"] or ole_automation_date_to_unix(row.get('TimeStamp'))
                else:
                    title = _program_name(identifier)
                    # SRUM writes its totals about once an hour: this is when
                    # the period ended, not when the program ran.
                    timestamp = ole_automation_date_to_unix(row.get('TimeStamp'))
                    extra["application"] = identifier
                    extra["timestamp_is"] = "end of the recorded period (about an hour)"
                records.append({
                    "artifact_type": artifact_type, "title": title, "url": "", "value": value, "timestamp": timestamp,
                    "extra": {**extra, "app_id": row.get('AppId'), "user_id": row.get('UserId'), "user": resolve(row.get('UserId'))},
                })
        return records
    finally:
        db.close()
