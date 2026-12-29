"""Reads rows from an ESE database (SRUDB.dat, WebCacheV01.dat, Windows.edb)
as plain dictionaries.

Each value is decoded by the type its own column declares. Asking the library
for "an integer" or "a string" and treating a refusal as "no value" is what
once left every SRUM record without a time: that column is a DATE_TIME, which
is neither an integer nor a floating point number to pyesedb.
"""
import struct

import pyesedb

_FIXED = {2: '<B', 3: '<h', 4: '<i', 5: '<q', 6: '<f', 7: '<d', 8: '<d', 14: '<I', 15: '<q', 17: '<H'}
_TEXT = (10, 12)


def open_ese(path):
    """An open database, or None if the file is not one."""
    db = pyesedb.file()
    try:
        db.open(path)
    except Exception:
        return None
    return db


def _value(record, i):
    raw = record.get_value_data(i)
    if raw is None:
        return None
    kind = record.get_column_type(i)
    if kind in _TEXT:
        text = record.get_value_data_as_string(i)
        return text.rstrip('\x00') if text else text
    if raw.strip(b'*') == b'' and len(raw) in (2, 4, 8):
        return None  # how ESE fills a fixed column that was never set
    if kind == 1:
        return raw[:1] not in (b'', b'\x00')
    fmt = _FIXED.get(kind)
    if fmt:
        return struct.unpack(fmt, raw)[0] if len(raw) == struct.calcsize(fmt) else None
    return raw


def ese_table(db, name):
    try:
        return db.get_table_by_name(name)
    except Exception:
        return None


def ese_columns(table):
    names = []
    for i in range(table.get_number_of_columns()):
        try:
            names.append(table.get_column(i).get_name())
        except Exception:
            names.append(None)
    return names


def ese_rows(db, table_name, columns=None, newest=None):
    """Yields each row of a table as {column: value}, nothing when the table
    is absent. `columns` limits which ones are decoded. `newest` keeps only
    that many rows from the end of the table, where the latest are. A damaged
    row or value is skipped without losing the others."""
    table = ese_table(db, table_name)
    if table is None:
        return
    try:
        total = table.get_number_of_records()
        wanted = [(i, n) for i, n in enumerate(ese_columns(table)) if n and (columns is None or n in columns)]
    except Exception:
        return
    for number in range(max(0, total - newest) if newest else 0, total):
        try:
            record = table.get_record(number)
        except Exception:
            continue
        row = {}
        for i, name in wanted:
            try:
                row[name] = _value(record, i)
            except Exception:
                row[name] = None
        yield row
