"""Internet Explorer / legacy Edge WebCache parsing."""
import pytest

pytest.importorskip("pyesedb", reason="libesedb-python not installed")

import core.ese_utils as ese
import core.webcache_utils as wcu
from tests.fake_ese import INT64, LARGE_BINARY, LARGE_TEXT, TEXT, UINT32, FakeDatabase, FakeTable


@pytest.fixture
def tables(monkeypatch):
    db = FakeDatabase()
    monkeypatch.setattr(ese.pyesedb, 'file', lambda: db)
    yield db.tables
    assert db.closed or db.path is None


# UrlHash comes before Url, as it does on disk.
_ENTRY = {'EntryId': INT64, 'UrlHash': INT64, 'AccessCount': UINT32, 'ExpiryTime': INT64, 'ModifiedTime': INT64,
          'AccessedTime': INT64, 'Url': LARGE_TEXT, 'ResponseHeaders': LARGE_BINARY}
_AT = 1700000000


def _ft(unix):
    return int((unix + 11644473600) * 10**7)


def _containers(tables, *names):
    tables['Containers'] = FakeTable({'ContainerId': INT64, 'Name': TEXT},
                                     [{'ContainerId': i, 'Name': n} for i, n in enumerate(names, 1)])


def _row(url, **more):
    return {'EntryId': 1, 'UrlHash': 77, 'Url': url, 'AccessedTime': _ft(_AT), 'AccessCount': 3, **more}


def test_history_cookies_and_storage_are_read_and_the_page_cache_is_not(tables):
    _containers(tables, 'History', 'Cookies', 'DOMStore', 'Content')
    tables['Container_1'] = FakeTable(_ENTRY, [_row('Visited: ann@https://a.example/x?u=b@c')])
    tables['Container_2'] = FakeTable(_ENTRY, [_row('Cookie:ann@b.example/', AccessCount=1)])
    tables['Container_3'] = FakeTable(_ENTRY, [_row('DOMStore:https://c.example/')])
    tables['Container_4'] = FakeTable(_ENTRY, [_row('https://cached.example/i.png')])
    visit, cookie, storage = wcu.parse_webcache_file('WebCacheV01.dat')
    assert (visit['title'], visit['url']) == ('Visited: https://a.example/x?u=b@c', 'https://a.example/x?u=b@c')
    assert visit['value'].endswith('(3 accesses)') and cookie['value'] == 'b.example/ (1 access)'
    assert (visit['extra']['windows_user'], visit['extra']['kind']) == ('ann', 'history')
    assert storage['url'] == 'https://c.example/'


def test_daily_history_uses_utc_and_a_repeated_visit_counts_once(tables):
    _containers(tables, 'History', 'MSHist012023111420231115')
    tables['Container_1'] = FakeTable(_ENTRY, [_row('Visited: ann@https://a.example/', ModifiedTime=_ft(_AT))])
    # The daily list keeps ModifiedTime in local time.
    tables['Container_2'] = FakeTable(_ENTRY, [_row(':2023111420231115: ann@https://a.example/', ModifiedTime=_ft(_AT + 7200)),
                                               _row(':2023111420231115: ann@https://b.example/', ModifiedTime=_ft(_AT + 7200))])
    records = wcu.parse_webcache_file('WebCacheV01.dat')
    assert [(r['url'], r['timestamp']) for r in records] == [('https://a.example/', _AT), ('https://b.example/', _AT)]


def test_downloads_show_the_address_and_where_they_were_saved(tables):
    _containers(tables, 'iedownload')
    blob = b'\x05\0' * 40 + 'https://d.example/f.zip\0C:\\Users\\ann\\Downloads\\f.zip\0'.encode('utf-16-le')
    tables['Container_1'] = FakeTable(_ENTRY, [_row('iedownload:{A0236E38}', ResponseHeaders=blob)])
    (r,) = wcu.parse_webcache_file('WebCacheV01.dat')
    assert r['title'] == 'Downloaded: https://d.example/f.zip'
    assert r['extra']['saved_as'] == 'C:\\Users\\ann\\Downloads\\f.zip'


def test_windows_10_cookie_table(tables):
    _containers(tables, 'Cookies')
    tables['CookieEntryEx_1'] = FakeTable(
        {'RDomain': LARGE_TEXT, 'Path': LARGE_TEXT, 'Name': LARGE_BINARY, 'Value': LARGE_BINARY, 'LastModified': INT64},
        [{'RDomain': 'com.example', 'Path': '/', 'Name': b'id\0', 'Value': b'42\0', 'LastModified': _ft(_AT)}])
    (r,) = wcu.parse_webcache_file('WebCacheV01.dat')
    assert (r['title'], r['url'], r['value'], r['timestamp']) == ('Cookie: example.com', 'example.com/', 'id=42', _AT)


def test_missing_tables_empty_rows_and_other_files_give_nothing(tables):
    assert wcu.parse_webcache_file('WebCacheV01.dat') == []
    _containers(tables, 'History')
    tables['Container_1'] = FakeTable(_ENTRY, [_row(None)])
    assert wcu.parse_webcache_file('WebCacheV01.dat') == []
    assert wcu.parse_webcache_file('x.broken') == []


def test_find_webcache_files_matches_both_real_version_filenames(tmp_path):
    (tmp_path / 'WebCacheV01.dat').write_bytes(b'x')
    (tmp_path / 'WEBCACHEV24.DAT').write_bytes(b'x')
    (tmp_path / 'unrelated.dat').write_bytes(b'x')
    found, truncated = wcu.find_webcache_files(str(tmp_path))
    assert len(found) == 2
    assert truncated is False
