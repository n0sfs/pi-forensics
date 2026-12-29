"""SRUM (SRUDB.dat) parsing."""
import pytest

pytest.importorskip("pyesedb", reason="libesedb-python not installed")

import core.ese_utils as ese
import core.srum_utils as su
from tests.fake_ese import DATE, INT32, INT64, LARGE_BINARY, FakeDatabase, FakeTable


@pytest.fixture
def tables(monkeypatch):
    db = FakeDatabase()
    monkeypatch.setattr(ese.pyesedb, 'file', lambda: db)
    yield db.tables
    assert db.closed or db.path is None


_USAGE = {'AutoIncId': INT32, 'TimeStamp': DATE, 'AppId': INT32, 'UserId': INT32, 'FaceTime': INT64,
          'ForegroundBytesRead': INT64, 'ForegroundBytesWritten': INT64, 'BackgroundBytesRead': INT64}
_NETWORK = {'TimeStamp': DATE, 'AppId': INT32, 'UserId': INT32, 'BytesSent': INT64, 'BytesRecvd': INT64}
_WHEN = 43132.5  # 2018-02-01 12:00 UTC
_SID = bytes.fromhex('010500000000000515000000010000000200000003000000e9030000')


def _ids(**blobs):
    rows = [{'IdType': b'\x00', 'IdIndex': int(k[1:]), 'IdBlob': v if isinstance(v, bytes) else (v + '\0').encode('utf-16-le')}
            for k, v in blobs.items()]
    return FakeTable({'IdIndex': INT32, 'IdBlob': LARGE_BINARY}, rows)


def test_ole_automation_date_to_unix_known_reference_value():
    # 1970-01-01 00:00:00 UTC is, by definition, OLE Automation Date
    # 25569.0 exactly - the standard cross-check reference value.
    assert su.ole_automation_date_to_unix(25569.0) == 0.0


def test_ole_automation_date_to_unix_is_genuinely_different_math_from_filetime():
    import core.registry_utils as ru
    # Feeds the SAME raw value through both conversions - a real, plausible
    # OLE Automation Date (days since 1899-12-30) correctly produces a
    # real 2025-ish date, but the identical raw number misinterpreted as a
    # raw FILETIME (100ns ticks since 1601-01-01) produces a nonsensical
    # pre-1601 negative timestamp - concrete proof SRUM's TimeStamp must
    # never accidentally be routed through filetime_to_unix(). Verified
    # precisely by hand before trusting this as a fixture, not assumed.
    ole_value = 46000.5
    correct_result = su.ole_automation_date_to_unix(ole_value)
    wrong_if_misread_as_filetime = ru.filetime_to_unix(ole_value)
    assert correct_result is not None and wrong_if_misread_as_filetime is not None
    assert correct_result > 1_700_000_000  # a real, plausible 2020s-era Unix timestamp
    assert wrong_if_misread_as_filetime < 0  # nonsense - proves the two are NOT interchangeable
    assert abs(correct_result - wrong_if_misread_as_filetime) > 10_000_000_000


def test_ole_automation_date_to_unix_handles_none_and_zero():
    assert su.ole_automation_date_to_unix(None) is None
    assert su.ole_automation_date_to_unix(0) is None
    assert su.ole_automation_date_to_unix(-5) is None


def test_application_usage_has_its_time_program_and_user(tables):
    tables[su.SRUM_ID_MAP_TABLE_NAME] = _ids(i1='\\Device\\HarddiskVolume2\\Tools\\x.exe', i2=_SID)
    tables[su.SRUM_APP_RESOURCE_TABLE_GUID] = FakeTable(_USAGE, [
        {'TimeStamp': _WHEN, 'AppId': 1, 'UserId': 2, 'FaceTime': 853 * 10**7, 'ForegroundBytesRead': 1000,
         'BackgroundBytesRead': 234, 'ForegroundBytesWritten': b'********'}])
    (r,) = su.parse_srum_file('SRUDB.dat')
    assert (r['artifact_type'], r['title'], r['timestamp']) == ('srum_app_usage', 'x.exe', 1517486400.0)
    assert r['value'] == 'on screen 14 min 13 s, read 1,234 bytes, wrote ? bytes'
    assert r['extra']['user'] == 'S-1-5-21-1-2-3-1001'
    assert r['extra']['application'].endswith('\\Tools\\x.exe')
    assert 'end of the recorded period' in r['extra']['timestamp_is']


def test_network_usage_and_connections(tables):
    tables[su.SRUM_ID_MAP_TABLE_NAME] = _ids(i1='!!vim.exe!2011/03/19:19:37:14!187828!')
    tables[su.SRUM_NETWORK_TABLE_GUID] = FakeTable(_NETWORK, [
        {'TimeStamp': _WHEN, 'AppId': 1, 'UserId': 9, 'BytesSent': 2048, 'BytesRecvd': 0}])
    tables[su.SRUM_CONNECTIVITY_TABLE_GUID] = FakeTable(
        {'TimeStamp': DATE, 'InterfaceLuid': INT64, 'ConnectedTime': INT32, 'ConnectStartTime': INT64},
        [{'TimeStamp': _WHEN, 'InterfaceLuid': 71 << 48, 'ConnectedTime': 7266, 'ConnectStartTime': 131619600000000000}])
    usage, connection = su.parse_srum_file('SRUDB.dat')
    assert (usage['title'], usage['value']) == ('vim.exe', 'sent 2,048 bytes, received 0 bytes')
    assert usage['extra']['user'] == '[unresolved id 9]'
    assert connection['value'] == 'Wi-Fi connection, connected for 2 h 1 min'
    assert connection['timestamp'] == 1517486400.0


def test_the_newest_rows_are_kept_when_a_table_is_over_the_limit(tables, monkeypatch):
    monkeypatch.setattr(su, 'SRUM_MAX_RECORDS_PER_TABLE', 3)
    tables[su.SRUM_NETWORK_TABLE_GUID] = FakeTable(_NETWORK, [
        {'TimeStamp': _WHEN + i, 'AppId': 1, 'UserId': 1, 'BytesSent': i, 'BytesRecvd': 0} for i in range(10)])
    assert [r['extra']['bytes_sent'] for r in su.parse_srum_file('SRUDB.dat')] == [7, 8, 9]


def test_a_file_without_the_tables_or_not_a_database_gives_nothing(tables):
    assert su.parse_srum_file('SRUDB.dat') == []
    assert su.parse_srum_file('x.broken') == []


def test_unknown_binary_identifiers_are_shown_as_hex():
    assert su._decode_id_blob(bytes([1, 5, 0, 0, 0, 0, 0, 5]) + b'\x15\0\0\0' * 3).endswith('(binary)')


def test_find_srum_files_matches_exact_basename_case_insensitively(tmp_path):
    (tmp_path / 'SRUDB.dat').write_bytes(b'x')
    (tmp_path / 'srudb.dat').write_bytes(b'x')  # lower-cased on-disk casing, real-world possible
    nested = tmp_path / 'Windows' / 'System32' / 'sru'
    nested.mkdir(parents=True)
    (nested / 'SRUDB.dat').write_bytes(b'x')
    (tmp_path / 'unrelated.dat').write_bytes(b'x')

    found, truncated = su.find_srum_files(str(tmp_path))
    assert len(found) == 3
    assert truncated is False


def test_find_srum_files_skips_recovery_tool_output_dirs(tmp_path):
    skip_dir = tmp_path / 'evidence_scalpel'
    skip_dir.mkdir()
    (skip_dir / 'SRUDB.dat').write_bytes(b'x')
    real_dir = tmp_path / 'real'
    real_dir.mkdir()
    (real_dir / 'SRUDB.dat').write_bytes(b'x')

    found, _truncated = su.find_srum_files(str(tmp_path))
    assert len(found) == 1
    assert 'real' in found[0]
