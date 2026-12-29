"""Windows Search index (Windows.edb) parsing."""
import pytest

pytest.importorskip("pyesedb", reason="libesedb-python not installed")

import core.ese_utils as ese
import core.winsearch_utils as wsu
from tests.fake_ese import BINARY, LARGE_BINARY, LARGE_TEXT, FakeDatabase, FakeTable


@pytest.fixture
def tables(monkeypatch):
    db = FakeDatabase()
    monkeypatch.setattr(ese.pyesedb, 'file', lambda: db)
    yield db.tables
    assert db.closed or db.path is None


_COLUMNS = {'System_ItemPathDisplayNarrow': LARGE_TEXT, 'System_ItemPathDisplay': LARGE_TEXT,
            'System_ItemNameDisplay': LARGE_TEXT, 'System_DateModified': BINARY, 'System_Size': BINARY,
            'System_Search_AutoSummary': LARGE_TEXT}
_AT = 1700000000


def _row(order, **more):
    return {'System_ItemPathDisplayNarrow': 'notes (C:\\Users)', 'System_ItemPathDisplay': 'C:\\Users\\notes.txt',
            'System_ItemNameDisplay': 'notes.txt', 'System_Size': (1266).to_bytes(8, order),
            'System_DateModified': int((_AT + 11644473600) * 10**7).to_bytes(8, order), **more}


def test_windows_7_layout(tables):
    columns = {**_COLUMNS, 'System_Search_AutoSummary': LARGE_BINARY}  # scrambled there
    tables['SystemIndex_0A'] = FakeTable(columns, [_row('big', System_Search_AutoSummary=b'BDgj.rcp8')])
    (r,) = wsu.parse_winsearch_file('Windows.edb')
    assert (r['title'], r['value'], r['timestamp']) == ('notes.txt', 'C:\\Users\\notes.txt', _AT)
    assert (r['extra']['size'], r['extra']['content_summary']) == (1266, None)


def test_windows_10_layout_with_numbered_columns(tables):
    number = {name: f'{4000 + i}-{name}' for i, name in enumerate(_COLUMNS)}
    row = {number[k]: v for k, v in _row('little', System_Search_AutoSummary='x' * 1000).items()}
    tables['SystemIndex_PropertyStore'] = FakeTable({number[k]: t for k, t in _COLUMNS.items()}, [row])
    (r,) = wsu.parse_winsearch_file('Windows.edb')
    assert (r['timestamp'], r['extra']['size'], r['extra']['path']) == (_AT, 1266, 'C:\\Users\\notes.txt')
    assert len(r['extra']['content_summary']) == wsu.WINSEARCH_MAX_SUMMARY_LEN + 3


def test_an_item_without_a_path_says_so(tables):
    tables['SystemIndex_PropertyStore'] = FakeTable(_COLUMNS, [_row('little', System_ItemPathDisplay=None), {}])
    (r,) = wsu.parse_winsearch_file('Windows.edb')
    assert (r['title'], r['value']) == ('notes.txt', '(path unavailable)')


def test_other_files_give_nothing(tables):
    assert wsu.parse_winsearch_file('Windows.edb') == []
    assert wsu.parse_winsearch_file('x.broken') == []


def test_find_winsearch_files_matches_exact_basename_case_insensitively(tmp_path):
    (tmp_path / 'Windows.edb').write_bytes(b'x')
    (tmp_path / 'windows.edb').write_bytes(b'x')
    (tmp_path / 'unrelated.edb').write_bytes(b'x')
    found, truncated = wsu.find_winsearch_files(str(tmp_path))
    assert len(found) == 2
    assert truncated is False
