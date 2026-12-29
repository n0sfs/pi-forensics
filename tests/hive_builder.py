"""Builds real REGF hives for tests from a nested dict, so a fixture reads like
the registry it stands for:

    build_hive(path, {'Root': {'File': {'@name': value, 'Subkey': {...}}}})

A key starting with '@' is a value; everything else is a subkey. Values may be
str (REG_SZ), int (REG_DWORD), bytes (REG_BINARY), or (reg_type, bytes).
"""
import struct

NOW = 134316864000000000  # 2026-08-20 12:00:00 UTC as a FILETIME


class _Cells:
    def __init__(self):
        self.buf = bytearray()

    def alloc(self, payload):
        body = payload + b'\x00' * (-(4 + len(payload)) % 8)
        offset = 0x20 + len(self.buf)
        self.buf += struct.pack('<i', -(4 + len(body))) + body
        return offset


def _value(cells, name, value):
    if isinstance(value, tuple):
        kind, data = value
    elif isinstance(value, int):
        kind, data = 4, struct.pack('<I', value)
    elif isinstance(value, str):
        kind, data = 1, (value + '\x00').encode('utf-16-le')
    else:
        kind, data = 3, bytes(value)
    if len(data) <= 4:
        size, where = 0x80000000 | len(data), struct.unpack('<I', data.ljust(4, b'\x00'))[0]
    else:
        size, where = len(data), cells.alloc(data)
    raw = name.encode('ascii')
    return cells.alloc(b'vk' + struct.pack('<HIIIHH', len(raw), size, where, kind, 1, 0) + raw)


def _key(cells, name, tree, written, is_root=False):
    values = {k[1:]: v for k, v in tree.items() if k.startswith('@')}
    subkeys = {k: v for k, v in tree.items() if not k.startswith('@')}
    children = [_key(cells, k, v, written) for k, v in subkeys.items()]
    subkey_list = 0xFFFFFFFF
    if children:
        subkey_list = cells.alloc(b'lf' + struct.pack('<H', len(children))
                                  + b''.join(struct.pack('<I', c) + b'\x00' * 4 for c in children))
    value_offsets = [_value(cells, k, v) for k, v in values.items()]
    value_list = cells.alloc(b''.join(struct.pack('<I', o) for o in value_offsets)) if value_offsets else 0xFFFFFFFF
    raw = name.encode('ascii')
    nk = b'nk' + struct.pack('<HQII', 0x2C if is_root else 0x20, written, 0, 0xFFFFFFFF)
    nk += struct.pack('<IIII', len(children), 0, subkey_list, 0xFFFFFFFF)
    nk += struct.pack('<IIII', len(value_offsets), value_list, 0xFFFFFFFF, 0xFFFFFFFF)
    nk += b'\x00' * 20 + struct.pack('<HH', len(raw), 0) + raw
    offset = cells.alloc(nk)
    for child in children:
        at = child - 0x20 + 4 + 16
        cells.buf[at:at + 4] = struct.pack('<I', offset)
    return offset


def hive_bytes(tree, written=NOW, sequences=(1, 1)):
    cells = _Cells()
    root = _key(cells, 'ROOT', tree, written, is_root=True)
    size = (0x20 + len(cells.buf) + 0xFFF) // 0x1000 * 0x1000
    free = size - 0x20 - len(cells.buf)
    if 0 < free:
        cells.buf += struct.pack('<i', free) + b'\x00' * (free - 4)
    header = b'regf' + struct.pack('<2IQ6I', *sequences, written, 1, 5, 0, 1, root, size) + struct.pack('<I', 1)
    header = header.ljust(0x1000, b'\x00')
    hbin = b'hbin' + struct.pack('<II', 0, size) + b'\x00' * 20
    return header + hbin + bytes(cells.buf)


def nest(path, tree):
    """{'A': {'B': tree}} for the path A\\B."""
    for part in reversed(path.split('\\')):
        tree = {part: tree}
    return tree


def build_hive(path, tree, **kwargs):
    data = hive_bytes(tree, **kwargs)
    with open(path, 'wb') as f:
        f.write(data)
    return str(path)
