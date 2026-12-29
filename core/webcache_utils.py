"""Legacy Internet Explorer 10/11 and pre-Chromium ("EdgeHTML") Microsoft
Edge browser history/cookies - WebCacheV01.dat / WebCacheV24.dat, at
%LOCALAPPDATA%\\Microsoft\\Windows\\WebCache\\. A genuine 4th real browser
family this app hadn't covered - Chrome/Firefox/Safari (core/
browser_artifacts.py) are already built, and modern Chromium-based Edge
already falls under that same Chrome-family parser (identical History/
Cookies SQLite schema), but old IE10/11 and pre-Chromium EdgeHTML Edge
never got picked up anywhere, and both are still real, common finds on
older Windows images.

Grounded via real research (2026-09-01), a follow-up to the SRUM/Windows
Search work the same day: cross-validated the real correlation mechanism
against log2timeline/plaso's own real, actively-maintained production
parser (msie_webcache.py) plus a real, independent 3-part hands-on blog
series (jon.glass, "Misadventures/Adventure in Parsing the
WebCacheV01.dat"). The mechanism is deterministic, the same shape as
SRUM's/Windows Search's own ID-resolution chains: a master `Containers`
table maps a container's own `Name` (e.g. "History", "Cookies",
"DOMStore") to a `ContainerId`, which is then opened directly as a
dynamically-named table `Container_<id>` via pyesedb's own
get_table_by_name() - no fuzzy matching, a real, confirmed lookup.

Reads the History, MSHist (per-day history), iedownload, Cookies and DOMStore
containers, plus Windows 10's CookieEntryEx_<id> tables, not the raw page
cache (Content) or internal bookkeeping.

A well-known, real WebCache convention worth recording: the `Url` column
value is commonly prefixed with a colon-tagged marker indicating which
kind of entry it is (e.g. 'Visited: https://example.com/',
'Cookie:user@example.com/', a raw cache-fetch URL with no prefix at all)
- the prefix, when present, is stripped for the record's own title/value
display but preserved verbatim in extra['raw_url'] so nothing is lost.

Checked 2026-12-29 against three real files, which the first version read as
empty: it looked for the first column whose name contained "Url", and that is
UrlHash. Columns are now matched by their whole name.
"""
import os
import re

from core.ese_utils import ese_rows, open_ese
from core.registry_utils import filetime_to_unix
from core.evidence_walk import walk_evidence

WEBCACHE_FILENAMES = {'webcachev01.dat', 'webcachev24.dat'}
WEBCACHE_SCAN_MAX_CANDIDATES = 10
WEBCACHE_SCAN_MAX_WALKED = 1_000_000  # one Windows folder alone is well past 100,000 files
WEBCACHE_MAX_RECORDS_PER_CONTAINER = 10_000

_SCAN_SKIP_DIR_NAMES = {'RECOVERED_FILES'}
_SCAN_SKIP_DIR_SUFFIXES = ('_photorec', '_foremost', '_scalpel', '_triagescan')

_CONTAINER_KINDS = (('history', 'history'), ('mshist', 'history'), ('cookies', 'cookie'), ('domstore', 'site storage'),
                    ('iedownload', 'download'))
_ENTRY_COLUMNS = {'Url', 'AccessedTime', 'ModifiedTime', 'CreationTime', 'ExpiryTime', 'AccessCount', 'Filename',
                  'ResponseHeaders'}

# 'Visited: user@https://...', ':2014051220140513: user@https://...',
# 'Cookie:user@site/', 'DOMStore:https://...', 'iedownload:{guid}'
_URL_TAG = re.compile(r'(?:visited|cookie|domstore|downloaded|iedownload|:\d{16}):\s*(?:([^@/:?]*)@)?', re.IGNORECASE)


def find_webcache_files(root_dir):
    """Recursively finds real WebCacheV01.dat/WebCacheV24.dat files
    (matched by exact basename, case-insensitive) anywhere under
    root_dir. Returns (paths, truncated)."""
    found = []
    walked = 0
    for root, dirs, files in walk_evidence(root_dir):
        dirs[:] = [d for d in dirs if d not in _SCAN_SKIP_DIR_NAMES and not d.endswith(_SCAN_SKIP_DIR_SUFFIXES)]
        for fname in files:
            walked += 1
            if walked > WEBCACHE_SCAN_MAX_WALKED:
                return found, True
            if fname.lower() in WEBCACHE_FILENAMES:
                found.append(os.path.join(root, fname))
                if len(found) >= WEBCACHE_SCAN_MAX_CANDIDATES:
                    return found, True
    return found, False


def _split_url_tag(raw_url):
    """(address, Windows user name or None) from a WebCache Url value."""
    tag = _URL_TAG.match(raw_url)
    return (raw_url[tag.end():].strip(), tag.group(1)) if tag else (raw_url, None)


def _download_strings(raw):
    """The address and saved path an iedownload entry keeps, as UTF-16 text
    after a binary header, inside its ResponseHeaders."""
    text = (raw or b'').decode('utf-16-le', errors='replace')
    address = re.search(r'(?:https?|ftp)://[^\x00\ufffd]+', text)
    saved = re.search(r'[A-Za-z]:\\[^\x00\ufffd]+', text)
    return address and address.group(), saved and saved.group()


def _entry(kind, container, row):
    raw_url = row.get('Url')
    if not raw_url:
        return None
    address, user = _split_url_tag(raw_url)
    saved = None
    if kind == 'download':
        address, saved = _download_strings(row.get('ResponseHeaders'))
        address = address or raw_url
    if not address:
        return None
    accessed, modified = filetime_to_unix(row.get('AccessedTime')), filetime_to_unix(row.get('ModifiedTime'))
    label = {'history': 'Visited', 'cookie': 'Cookie', 'site storage': 'Site storage', 'download': 'Downloaded'}[kind]
    count = row.get('AccessCount')
    detail = f"saved as {saved}" if saved else f"{count} access{'' if count == 1 else 'es'}" if count else ''
    return {
        "artifact_type": "webcache_entry", "title": f"{label}: {address}", "url": address,
        "value": f"{address} ({detail})" if detail else address,
        # The daily and weekly history lists hold ModifiedTime in local time;
        # AccessedTime is UTC everywhere.
        "timestamp": accessed if accessed is not None else modified,
        "extra": {
            "kind": kind, "container": container, "raw_url": raw_url, "windows_user": user, "saved_as": saved,
            "accessed_timestamp": accessed, "modified_timestamp": modified,
            "expiry_timestamp": filetime_to_unix(row.get('ExpiryTime')), "access_count": count,
        },
    }


def _cookie_entry(table, row):
    """Windows 10's own cookie tables, where the domain is stored reversed."""
    def text(value):
        return value.rstrip(b'\x00').decode('utf-8', errors='replace') if isinstance(value, bytes) else value or ''
    domain = '.'.join(reversed((row.get('RDomain') or '').split('.')))
    name, value = text(row.get('Name')), text(row.get('Value'))
    if not domain:
        return None
    modified = filetime_to_unix(row.get('LastModified'))
    return {
        "artifact_type": "webcache_entry", "title": f"Cookie: {domain}", "url": domain + (row.get('Path') or ''),
        "value": f"{name}={value}", "timestamp": modified,
        "extra": {"kind": "cookie", "container": table, "cookie_name": name, "modified_timestamp": modified,
                  "expiry_timestamp": filetime_to_unix(row.get('Expires'))},
    }


def parse_webcache_file(path, filename=None):
    """History, download, cookie and site-storage entries. The page cache
    itself (Content containers) is not listed. [] when the file is not a
    readable database."""
    db = open_ese(path)
    if db is None:
        return []
    try:
        records = []
        for container in ese_rows(db, 'Containers', {'ContainerId', 'Name', 'PartitionId'}):
            name, number = container.get('Name') or '', container.get('ContainerId')
            kind = next((k for prefix, k in _CONTAINER_KINDS if prefix in name.lower()), None)
            if kind is None or number is None:
                continue
            rows = ese_rows(db, f'Container_{number}', _ENTRY_COLUMNS, newest=WEBCACHE_MAX_RECORDS_PER_CONTAINER)
            records.extend(r for r in (_entry(kind, name, row) for row in rows) if r)
            table = f'CookieEntryEx_{number}'
            rows = ese_rows(db, table, newest=WEBCACHE_MAX_RECORDS_PER_CONTAINER)
            records.extend(r for r in (_cookie_entry(table, row) for row in rows) if r)
        # The same visit is repeated in the overall and the per-day list.
        seen, unique = set(), []
        for r in records:
            key = (r['extra']['kind'], r['url'], r['timestamp'], r['extra'].get('windows_user'), r['extra'].get('cookie_name'))
            if key not in seen:
                seen.add(key)
                unique.append(r)
        return unique
    finally:
        db.close()
