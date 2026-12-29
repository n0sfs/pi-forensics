"""Windows shell items - the binary path components in ShellBags.

One item is one path component: a drive, a folder, a network share, a known
folder. Layouts follow libyal's "Windows Shell Item format" reference and were
checked against real Windows 7 and Windows 10 hives. Unknown items come back
with an empty name rather than a guess from stray bytes.
"""
import re
import struct
import uuid
from datetime import datetime, timezone

KNOWN_FOLDERS = {
    '20d04fe0-3aea-1069-a2d8-08002b30309d': 'This PC',
    '59031a47-3f72-44a7-89c5-5595fe6b30ee': 'User Folder',
    '208d2c60-3aea-1069-a2d7-08002b30309d': 'Network',
    'f02c1a0d-be21-4350-88b0-7367fc96ef3c': 'Network',
    '645ff040-5081-101b-9f08-00aa002f954e': 'Recycle Bin',
    '679f85cb-0220-4080-b29b-5540cc05aab6': 'Quick Access',
    'b4bfcc3a-db2c-424c-b029-7fe99a87c641': 'Desktop',
    '088e3905-0323-4b02-9826-5d99428e115f': 'Downloads',
    '374de290-123f-4565-9164-39c4925e467b': 'Downloads',
    'a8cdff1c-4878-43be-b5fd-f8091c1c60d0': 'Documents',
    'd3162b92-9365-467a-956b-92703aca08af': 'Documents',
    'fdd39ad0-238f-46af-adb4-6c85480369c7': 'Documents',
    '3add1653-eb32-4cb0-bbd7-dfa0abb5acca': 'Pictures',
    '24ad3ad4-a569-4530-98e1-ab02f9417aa8': 'Pictures',
    '1cf1260c-4dd0-4ebb-811f-33c572699fde': 'Music',
    '3dfdf296-dbec-4fb4-81d1-6a3438bcf4de': 'Music',
    'a0953c92-50dc-43bf-be83-3742fed03c9c': 'Videos',
    'f86fa3ab-70d2-4fc7-9c99-fcbf05467f3a': 'Videos',
    '0db7e03f-fc29-4dc6-9020-ff41b59e513a': '3D Objects',
    '018d5c66-4533-4307-9b53-224de2ed1fe6': 'OneDrive',
    '031e4825-7b94-4dc3-b131-e946b44c8dd5': 'Libraries',
    '4336a54d-038b-4685-ab02-99bb52d3fb8b': 'Public',
    '26ee0668-a00a-44d7-9371-beb064c98683': 'Control Panel',
    '21ec2020-3aea-1069-a2dd-08002b30309d': 'Control Panel (all items)',
    '5399e694-6ce5-4d6c-8fce-1d8870fdcba0': 'Control Panel',
    '871c5380-42a0-1069-a2ea-08002b30309d': 'Internet Explorer',
    'ed7ba470-8e54-465e-825c-99712043e01c': 'All Tasks',
    'b98a2bea-7d42-4558-8bd1-832f41bac6fd': 'Backup and Restore',
    'bb06c0e4-d293-4f75-8a90-cb05b6477eee': 'System',
    '7b81be6a-ce2b-4676-a29e-eb907a5126c5': 'Programs and Features',
    '8e908fc9-becc-40f6-915b-f4ca0e70d03d': 'Network and Sharing Center',
    '7007acc7-3202-11d1-aad2-00805fc1270e': 'Network Connections',
    'a8a91a66-3a7d-4424-8d24-04e180695c7a': 'Devices and Printers',
    '05d7b0f4-2121-4eff-bf6b-ed3f69b894d9': 'Notification Area Icons',
    'e31ea727-12ed-4702-820c-4b6445f28e1a': 'Dropbox',
    '4a8fcd9f-623c-4283-96f0-10f41846a98a': 'Box Sync',
    '4234d49b-0245-4df3-b780-3893943456e1': 'Applications',
}
_USERS_PROPERTY_VIEW = 0x23FEBBEE
_EXTENSION_BEEF0004 = 0xBEEF0004
_CONTROL_PANEL_CATEGORIES = {
    0: 'All Control Panel Items', 1: 'Appearance and Personalization', 2: 'Hardware and Sound',
    3: 'Network and Internet', 4: 'Sounds, Speech and Audio Devices', 5: 'System and Security',
    6: 'Clock, Language and Region', 7: 'Ease of Access', 8: 'Programs', 9: 'User Accounts',
    10: 'Security Center', 11: 'Mobile PC',
}


def guid_name(raw):
    guid = str(uuid.UUID(bytes_le=raw[:16]))
    return KNOWN_FOLDERS.get(guid, '{' + guid.upper() + '}')


def _root_folder_name(data):
    """Name of a 0x1F item: normally a known-folder id, but a drive opened
    from an AutoPlay window and a search window use this type too, with no id."""
    if data[3] or len(data) == 20:
        return guid_name(data[4:20])
    drive = re.search(rb'\x2f([A-Za-z]:)\\', data[4:32])
    if drive:
        return drive.group(1).decode()
    search = re.search(r'Search Results(?: in [^\x00]{1,200})?', data[4:].decode('utf-16-le', errors='replace'))
    return search.group() if search else 'Search Results' if len(data) > 100 else ''


def fat_time_to_unix(date, time):
    """FAT date/time as stored in shell items, which hold it in UTC."""
    if not date:
        return None
    try:
        return datetime(1980 + (date >> 9), date >> 5 & 15, date & 31, time >> 11, time >> 5 & 63,
                        min((time & 31) * 2, 59), tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def _ascii_at(data, offset):
    return data[offset:].split(b'\x00', 1)[0].decode('cp1252', errors='replace').strip()


def _utf16_at(data, offset):
    for i in range(offset, len(data) - 1, 2):
        if data[i:i + 2] == b'\x00\x00':
            return data[offset:i].decode('utf-16-le', errors='replace')
    return data[offset:].decode('utf-16-le', errors='replace') if offset < len(data) else ''


def _longest_utf16(data, minimum=3):
    """Longest printable UTF-16 run, for items (phones and cameras over USB)
    whose layout varies but which always carry a display name."""
    best = ''
    for m in re.finditer(rb'(?:[\x20-\x7e]\x00){%d,}' % minimum, data):
        text = m.group().decode('utf-16-le').strip()
        if len(text) > len(best) and not text.startswith('{'):
            best = text
    return best


def _beef0004(data):
    """The extension block that carries the long name and FAT times."""
    pos = data.find(struct.pack('<I', _EXTENSION_BEEF0004))
    if pos < 4 or pos + 14 > len(data):
        return {}
    start = pos - 4
    size, version = struct.unpack_from('<2H', data, start)
    block = data[start:start + size] if size else data[start:]
    if len(block) < 18:
        return {}
    c_date, c_time, a_date, a_time = struct.unpack_from('<4H', block, 8)
    out = {'created': fat_time_to_unix(c_date, c_time), 'accessed': fat_time_to_unix(a_date, a_time)}
    offset = 18
    if version >= 7:
        reference = struct.unpack_from('<Q', block, 20)[0] if len(block) >= 28 else 0
        if reference:
            out['mft_entry'] = reference & 0xFFFFFFFFFFFF
        offset += 18
    if version >= 3:
        offset += 2
    if version >= 9:
        offset += 4
    if version >= 8:
        offset += 4
    out['name'] = _utf16_at(block, offset)
    return out


def parse_shell_item(data):
    """{name, kind[, modified, created, accessed, mft_entry]} for one item.
    name is '' when the item isn't one this module understands."""
    if not data or len(data) < 4:
        return {'name': '', 'kind': 'unknown'}
    kind = data[2]
    if kind == 0x1F and len(data) >= 20:
        name = _root_folder_name(data)
        return {'name': name, 'kind': 'drive' if name.endswith(':') else 'folder'}
    if kind == 0x2E and len(data) >= 20:
        return {'name': guid_name(data[4:20]), 'kind': 'folder'}
    if kind & 0x70 == 0x20:
        name = _ascii_at(data, 3)
        if re.match(r'^[A-Za-z]:', name):
            return {'name': name.rstrip('\\'), 'kind': 'drive'}
    if kind & 0x70 == 0x30 and len(data) >= 16:
        ext = _beef0004(data)
        m_date, m_time = struct.unpack_from('<2H', data, 8)
        short = _utf16_at(data, 14) if kind & 0x04 else _ascii_at(data, 14)
        out = {'name': ext.pop('name', '') or short, 'kind': 'file' if kind & 0x02 and not kind & 0x01 else 'folder',
               'modified': fat_time_to_unix(m_date, m_time), **ext}
        return {k: v for k, v in out.items() if v is not None}
    if kind & 0x70 == 0x40 and len(data) > 5:
        return {'name': _ascii_at(data, 5), 'kind': 'network'}
    if kind == 0x61 and len(data) > 8:
        name = _utf16_at(data, 8) if data[3] & 0x80 else _ascii_at(data, 8)
        return {'name': name if name.isprintable() else '', 'kind': 'uri'}
    if kind == 0x71 and len(data) >= 30:
        return {'name': guid_name(data[14:30]), 'kind': 'control_panel'}
    if kind == 0x01 and len(data) >= 12:
        category = struct.unpack_from('<I', data, 8)[0]
        return {'name': _CONTROL_PANEL_CATEGORIES.get(category, f'Control Panel category {category}'),
                'kind': 'control_panel'}
    if len(data) >= 14:
        signature = struct.unpack_from('<I', data, 6)[0]
        if signature == _USERS_PROPERTY_VIEW and len(data) >= 30:
            return {'name': guid_name(data[14:30]), 'kind': 'folder'}
        ext = _beef0004(data)
        if ext.get('name') and ext['name'].isprintable():
            return {**{k: v for k, v in ext.items() if v is not None}, 'kind': 'folder'}
        name = _longest_utf16(data)
        if name:
            return {'name': name, 'kind': 'device_or_other'}
    return {'name': '', 'kind': 'unknown'}
