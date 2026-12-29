"""Windows Search Index (Windows.edb) -
%PROGRAMDATA%\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.edb -
a per-machine index of indexed files' content/metadata, maintained by the
Windows Search service. Vista through Windows 10 only - Windows 11 moved
this same data to a SQLite pair (Windows.db + Windows-gather.db, the same
table names carried over per real research) - explicitly out of scope
here, a genuinely separate follow-up, not silently assumed covered.

**A prior write-up in this codebase declined this artifact outright,
calling the internal document-ID-to-real-file-path correlation "too
fuzzy/heuristic" - re-examined via real, dedicated research (2026-09-01)
and found to be WRONG.** Two independent real sources (a SpiderLabs/
Aon writeup and a CyberEngage deep-dive on WinSearchDbAnalyzer/SIDR)
plus a third corroborating source, and a real SQL query file on GitHub
(kacos2000/Queries) confirming the exact join, all describe the SAME
deterministic foreign-key chain, not a heuristic:
`SystemIndex_PropertyStore.WorkID` == `SystemIndex_Gthr.DocumentID`
(a plain 1:1 join) - the identical shape as SRUM's own AppId/UserId ->
SruDbIdMapTable.IdIndex -> IdBlob resolution (core/srum_utils.py),
which is exactly why SRUM got built while this was originally declined
on a since-corrected assumption.

**Scoped to `SystemIndex_PropertyStore` as the primary/only table read**,
deliberately NOT attempting `SystemIndex_Gthr`/`SystemIndex_GthrPth`'s
own recursive parent-folder path reconstruction - research confirmed
PropertyStore itself commonly carries a pre-assembled resolved path
property directly (no manual tree-walk needed for the common case),
matching this app's own established "don't build the harder recursive
path when a simpler, already-documented one exists" precedent (e.g.
ShellBags' deliberately one-level, not fully recursive, breadcrumb). A
record whose PropertyStore row lacks a resolved path property is shown
with a disclosed "(path unavailable)" placeholder rather than attempting
the more complex Gthr/GthrPth walk - a real, deliberate scope boundary.

Checked 2026-12-29 against a real Windows 7 Windows.edb (322 indexed items),
which the first version read as empty: Vista and 7 call the table
`SystemIndex_0A`, not `SystemIndex_PropertyStore`. On Windows 8 and later the
columns carry a number in front ("4447-System_ItemPathDisplay"), so a column
matches on its whole name after that number, never on a part of it. Dates and
sizes are 8 raw bytes, high byte first on Windows 7 and low byte first since;
the order that gives a believable date is the one used. Windows 7 also
scrambles the content preview, which is then left out.
"""
import os

from core.ese_utils import ese_columns, ese_rows, ese_table, open_ese
from core.registry_utils import filetime_to_unix
from core.evidence_walk import walk_evidence

WINSEARCH_FILENAME = 'Windows.edb'
WINSEARCH_SCAN_MAX_CANDIDATES = 10
WINSEARCH_SCAN_MAX_WALKED = 1_000_000  # one Windows folder alone is well past 100,000 files
WINSEARCH_MAX_RECORDS = 50_000  # a case stores up to 60,000 records per file
WINSEARCH_MAX_SUMMARY_LEN = 300

_SCAN_SKIP_DIR_NAMES = {'RECOVERED_FILES'}
_SCAN_SKIP_DIR_SUFFIXES = ('_photorec', '_foremost', '_scalpel', '_triagescan')

_TABLE_NAMES = ('SystemIndex_PropertyStore', 'SystemIndex_0A')

_PROPERTIES = {
    'System_ItemPathDisplay', 'System_ItemUrl', 'System_ItemNameDisplay', 'System_DateModified', 'System_DateCreated',
    'System_DateAccessed', 'System_Size', 'System_Author', 'System_Title', 'System_Subject', 'System_Search_AutoSummary',
    'System_Search_GatherTime', 'System_IsFolder', 'System_ItemTypeText',
}


def find_winsearch_files(root_dir):
    """Recursively finds real Windows.edb files (matched by exact
    basename, case-insensitive - mirrors core/srum_utils.py's
    find_srum_files()) anywhere under root_dir. Returns
    (paths, truncated)."""
    found = []
    walked = 0
    for root, dirs, files in walk_evidence(root_dir):
        dirs[:] = [d for d in dirs if d not in _SCAN_SKIP_DIR_NAMES and not d.endswith(_SCAN_SKIP_DIR_SUFFIXES)]
        for fname in files:
            walked += 1
            if walked > WINSEARCH_SCAN_MAX_WALKED:
                return found, True
            if fname.lower() == WINSEARCH_FILENAME.lower():
                found.append(os.path.join(root, fname))
                if len(found) >= WINSEARCH_SCAN_MAX_CANDIDATES:
                    return found, True
    return found, False


def _property(column):
    """'4447-System_ItemPathDisplay' -> 'System_ItemPathDisplay'"""
    number, dash, name = column.partition('-')
    return name if dash and number.isdigit() else column


def _number(raw, order):
    return int.from_bytes(raw, order) if isinstance(raw, bytes) and len(raw) == 8 else raw if isinstance(raw, int) else None


def _byte_order(rows):
    """See the module docstring: whichever order puts most dates between 1980
    and 2100."""
    def believable(order):
        dates = (filetime_to_unix(_number(r.get(k), order)) for r in rows[:200]
                 for k in ('System_DateModified', 'System_DateCreated', 'System_Search_GatherTime'))
        return sum(1 for d in dates if d is not None and 315532800 < d < 4102444800)
    return 'big' if believable('big') > believable('little') else 'little'


def _text(value):
    return value if isinstance(value, str) else None


def parse_winsearch_file(path, filename=None):
    """One record per indexed item. [] when the file is not a readable
    database or holds neither known table."""
    db = open_ese(path)
    if db is None:
        return []
    try:
        table_name = next((n for n in _TABLE_NAMES if ese_table(db, n) is not None), None)
        if table_name is None:
            return []
        wanted = {c for c in ese_columns(ese_table(db, table_name)) if c and _property(c) in _PROPERTIES}
        rows = [{_property(c): v for c, v in row.items()}
                for row in ese_rows(db, table_name, wanted, newest=WINSEARCH_MAX_RECORDS)]
    finally:
        db.close()

    order = _byte_order(rows)
    records = []
    for row in rows:
        def date(name):
            return filetime_to_unix(_number(row.get(name), order))
        item_path = _text(row.get('System_ItemPathDisplay')) or _text(row.get('System_ItemUrl'))
        name = _text(row.get('System_ItemNameDisplay'))
        if not item_path and not name:
            continue
        summary = _text(row.get('System_Search_AutoSummary'))
        if summary and len(summary) > WINSEARCH_MAX_SUMMARY_LEN:
            summary = summary[:WINSEARCH_MAX_SUMMARY_LEN] + '...'
        display_path = item_path or "(path unavailable)"
        modified, created = date('System_DateModified'), date('System_DateCreated')
        records.append({
            "artifact_type": "winsearch_indexed_item",
            "title": name or item_path.replace('/', '\\').rstrip('\\').rsplit('\\', 1)[-1], "url": "",
            "value": f"{display_path} - {summary}" if summary else display_path,
            "timestamp": modified if modified is not None else created,
            "extra": {
                "path": item_path, "item_type": _text(row.get('System_ItemTypeText')),
                "size": _number(row.get('System_Size'), order),
                "author": _text(row.get('System_Author')), "title_property": _text(row.get('System_Title')),
                "subject": _text(row.get('System_Subject')), "date_created": created,
                "date_accessed": date('System_DateAccessed'), "indexed_time": date('System_Search_GatherTime'),
                "content_summary": summary,
            },
        })
    return records
