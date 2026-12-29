"""Registry hives that were not closed cleanly.

Windows 8.1 and later write registry changes to <hive>.LOG1/.LOG2 first and to
the hive itself up to an hour later. A seized PC, or one that lost power, has
its last changes only in those logs. load_hive_bytes() reads the logs beside a
hive and applies them to a copy in memory; the evidence is never written to.

Follows the published regf format specification (github.com/msuhanov/regf,
"Transaction log files", new format). An entry is applied only when both of its
Marvin32 hashes verify, it is not older than the hive, and it follows the entry
before it. The first entry is often numbered well past the hive's own last write:
Windows counts every log write, but writes the count to the hive only when it
merges the logs in.
Not supported: the older DIRT log format (Windows 8 and earlier).
"""
import os
import struct

_BASE_BLOCK_SIZE = 4096
_LOG_HEADER_SIZE = 512
_ENTRY_HEADER_SIZE = 40
_MAX_LOG_BYTES = 64 * 1024 * 1024
_MASK = 0xFFFFFFFF


def _marvin32(data):
    """Marvin32 with the registry's fixed seed (82 EF 4D 88 7A 4E 55 C5)."""
    lo, hi = 0x7A4E55C5, 0x82EF4D88
    padded = data + b'\x80' + b'\x00' * (-(len(data) + 1) % 4)
    for word in struct.unpack(f'<{len(padded) // 4}I', padded) + (0,):
        lo = (lo + word) & _MASK
        hi ^= lo
        lo = ((lo << 20 | lo >> 12) + hi) & _MASK
        hi = (hi << 9 | hi >> 23) & _MASK ^ lo
        lo = ((lo << 27 | lo >> 5) + hi) & _MASK
        hi = (hi << 19 | hi >> 13) & _MASK
    return hi << 32 | lo


def _log_entries(log):
    """[(sequence, hive bins size, [(offset, page bytes)])] for every valid
    entry of one log, stopping at the first one that does not verify."""
    entries, pos = [], _LOG_HEADER_SIZE
    while log[pos:pos + 4] == b'HvLE' and pos + _ENTRY_HEADER_SIZE <= len(log):
        size, _flags, sequence, bins_size, page_count = struct.unpack_from('<5I', log, pos + 4)
        hash1, hash2 = struct.unpack_from('<2Q', log, pos + 24)
        end = pos + size
        if size < _ENTRY_HEADER_SIZE or size % 512 or end > len(log) or bins_size % 4096:
            break
        if _marvin32(log[pos:pos + 32]) != hash2 or _marvin32(log[pos + _ENTRY_HEADER_SIZE:end]) != hash1:
            break
        data_pos = pos + _ENTRY_HEADER_SIZE + 8 * page_count
        if data_pos > end:
            break
        pages = []
        for i in range(page_count):
            offset, length = struct.unpack_from('<2I', log, pos + _ENTRY_HEADER_SIZE + 8 * i)
            if data_pos + length > end or offset + length > bins_size:
                return entries
            pages.append((offset, log[data_pos:data_pos + length]))
            data_pos += length
        entries.append((sequence, bins_size, pages))
        pos = end
    return entries


def is_dirty_hive(header):
    """True when a hive's own header says its last write was not completed."""
    if len(header) < 512 or header[:4] != b'regf':
        return False
    primary, secondary = struct.unpack_from('<2I', header, 4)
    return primary != secondary


def find_log_files(hive_path):
    """The .LOG1/.LOG2 files beside a hive, whatever their letter case."""
    folder, name = os.path.split(hive_path)
    wanted = {f'{name}.log1'.lower(), f'{name}.log2'.lower()}
    try:
        return sorted(os.path.join(folder, n) for n in os.listdir(folder or '.')
                      if n.lower() in wanted and not os.path.islink(os.path.join(folder, n)))
    except OSError:
        return []


def load_hive_bytes(hive_path):
    """(hive contents, note). The note is None for a cleanly closed hive,
    otherwise one sentence on what the logs added or why they could not."""
    with open(hive_path, 'rb') as f:
        hive = f.read()
    if not is_dirty_hive(hive[:512]):
        return hive, None

    secondary = struct.unpack_from('<I', hive, 8)[0]
    entries, saw_old_format = {}, False
    for log_path in find_log_files(hive_path):
        try:
            if os.path.getsize(log_path) > _MAX_LOG_BYTES:
                continue
            with open(log_path, 'rb') as f:
                log = f.read()
        except OSError:
            continue
        saw_old_format |= log[_LOG_HEADER_SIZE:_LOG_HEADER_SIZE + 4] == b'DIRT'
        for sequence, bins_size, pages in _log_entries(log):
            if sequence >= secondary:
                entries[sequence] = (bins_size, pages)

    missing = "Hive was not closed cleanly; its most recent changes may be missing"
    if not entries:
        return hive, f"{missing} ({'older log format, not supported' if saw_old_format else 'no usable .LOG1/.LOG2 beside it'})."
    restored = bytearray(hive)
    first = sequence = min(entries)
    while sequence in entries:
        bins_size, pages = entries[sequence]
        needed = _BASE_BLOCK_SIZE + bins_size
        if needed > len(restored):
            restored.extend(b'\x00' * (needed - len(restored)))
        for offset, data in pages:
            start = _BASE_BLOCK_SIZE + offset
            restored[start:start + len(data)] = data
        struct.pack_into('<I', restored, 40, bins_size)
        sequence += 1
    applied = sequence - first
    return bytes(restored), (f"Includes {applied} change set{'s' if applied != 1 else ''} recovered from the hive's "
                             f"transaction logs (hive was not closed cleanly).")
