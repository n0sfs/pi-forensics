"""Stands in for pyesedb in the SRUM, WebCache and Windows Search tests, since
nothing can write a real ESE database here.

It behaves the way the real library was seen to behave on real files: every
column has a type, get_value_data() returns raw bytes, the string getter
refuses anything but a text column, and an absent table is None. The earlier
stand-ins returned whatever the caller asked for, which hid that the parsers
read nothing from a real database.
"""
import struct

TEXT, LARGE_TEXT, BINARY, LARGE_BINARY, DATE, INT32, UINT32, INT64 = 10, 12, 9, 11, 8, 4, 14, 15
_FORMATS = {DATE: '<d', INT32: '<i', UINT32: '<I', INT64: '<q'}


class _Column:
    def __init__(self, name):
        self.name = name

    def get_name(self):
        return self.name


class _Record:
    def __init__(self, columns, row):
        self.columns, self.row = columns, row

    def _at(self, i):
        name, kind = self.columns[i]
        return kind, self.row.get(name)

    def get_column_type(self, i):
        return self.columns[i][1]

    def get_value_data(self, i):
        kind, value = self._at(i)
        if value is None or isinstance(value, bytes):
            return value
        return value.encode('utf-16-le') if kind in (TEXT, LARGE_TEXT) else struct.pack(_FORMATS[kind], value)

    def get_value_data_as_string(self, i):
        kind, value = self._at(i)
        if kind not in (TEXT, LARGE_TEXT):
            raise OSError(f'value: {i} is not a string type.')
        return value


class FakeTable:
    def __init__(self, columns, rows):
        """columns: {name: type}"""
        self.columns, self.rows = list(columns.items()), rows

    def get_number_of_columns(self):
        return len(self.columns)

    def get_column(self, i):
        return _Column(self.columns[i][0])

    def get_number_of_records(self):
        return len(self.rows)

    def get_record(self, i):
        return _Record(self.columns, self.rows[i])


class FakeDatabase:
    def __init__(self, tables=None):
        self.tables, self.path, self.closed = tables or {}, None, False

    def open(self, path):
        if self.tables is None or path.endswith('.broken'):
            raise OSError('not an ESE database')
        self.path = path

    def close(self):
        self.closed = True

    def get_table_by_name(self, name):
        return self.tables.get(name)
