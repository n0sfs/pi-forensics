"""Registry parsing against hives shaped the way Windows leaves them on disk.

Earlier fixtures were built to match the parsers instead: a CurrentControlSet
key (it only exists while Windows runs), an Amcache without its Root key, a
ShellBags item stored in the wrong key. Every one of those parsers passed its
tests and read nothing from a real PC. The shapes here were taken from real
Windows 7, 8 and 10 hives (not committed).
"""
import os
import shutil
import struct
import subprocess
import tempfile

import pytest

pytest.importorskip("Registry.Registry", reason="python-registry not installed")

import core.registry_log_utils as rl
import core.registry_utils as ru
from core.shell_item_utils import parse_shell_item
from tests.hive_builder import NOW, build_hive, hive_bytes, nest

EPOCH = ru.filetime_to_unix(NOW)
SECOND = 10_000_000


def _parse(tmp_path, name, tree, kind=None, **kwargs):
    records = ru.parse_registry_hive_file(build_hive(tmp_path / name, tree, **kwargs), name)
    return [r for r in records if kind is None or r["artifact_type"] == kind]


def _system(tree, current=1):
    return {'Select': {'@Current': current}, f'ControlSet{current:03d}': tree}


def _mru(*indexes):
    return struct.pack(f'<{len(indexes) + 1}I', *indexes, 0xFFFFFFFF)


# --- control sets ---

def test_the_control_set_in_use_is_read_not_the_first_one(tmp_path):
    service = lambda p: nest(r'Services\evil', {'@ImagePath': p, '@Start': 2, '@Type': 16})
    tree = {'Select': {'@Current': 2}, 'ControlSet001': service('old.exe'), 'ControlSet002': service('new.exe')}
    (r,) = _parse(tmp_path, 'SYSTEM', tree, 'registry_service')
    assert (r['title'], r['value'], r['extra']['start'], r['extra']['kind']) == ('evil', 'new.exe', 'automatic', 'service')


def test_bam_is_read_from_an_offline_hive_and_both_lists_are_merged(tmp_path):
    used = lambda seconds: struct.pack('<Q', NOW + seconds * SECOND) + b'\x00' * 16
    sid = 'S-1-5-21-1-2-3-1001'
    tree = _system(nest(r'Services\bam', {
        'State': {'UserSettings': {sid: {'@\\Device\\HarddiskVolume2\\a.exe': used(5), '@Version': 1}}},
        'UserSettings': {sid: {'@\\Device\\HarddiskVolume2\\a.exe': used(0), '@\\Device\\HarddiskVolume2\\b.exe': used(1)}}}))
    got = {r['title']: (r['timestamp'], r['extra']['path_generation']) for r in _parse(tmp_path, 'SYSTEM', tree, 'registry_bam_dam')}
    assert got == {'a.exe': (EPOCH + 5, 'state'), 'b.exe': (EPOCH + 1, 'legacy')}


# --- Shimcache ---

def _shimcache(raw):
    return _system(nest(r'Control\Session Manager\AppCompatCache', {'@AppCompatCache': raw}))


@pytest.mark.parametrize('header_size', [0x30, 0x34])
def test_shimcache_windows_10(tmp_path, header_size):
    body = struct.pack('<I', header_size).ljust(header_size, b'\x00')
    for i, path in enumerate((r'C:\Users\x\evil.exe', r'C:\Windows\cmd.exe')):
        text = path.encode('utf-16-le')
        entry = struct.pack('<H', len(text)) + text + struct.pack('<QI', NOW + i * SECOND, 4) + b'DATA'
        body += b'10ts' + struct.pack('<II', 0, len(entry)) + entry
    got = _parse(tmp_path, 'SYSTEM', _shimcache(body), 'registry_shimcache')
    assert [(r['title'], r['timestamp']) for r in got] == [(r'C:\Users\x\evil.exe', EPOCH), (r'C:\Windows\cmd.exe', EPOCH + 1)]
    assert 'execution_flag' not in got[0]['extra']  # Windows 10 does not record one


@pytest.mark.parametrize('signature', [b'00ts', b'10ts'])
def test_shimcache_windows_8(tmp_path, signature):
    text = r'SYSVOL\Windows\a.exe'.encode('utf-16-le')
    entry = struct.pack('<H', len(text)) + text + struct.pack('<H', 2) + b'PK' + struct.pack('<IIQI', 2, 0, NOW, 0)
    raw = b'\x00' * 128 + signature + struct.pack('<II', 0, len(entry)) + entry
    (r,) = _parse(tmp_path, 'SYSTEM', _shimcache(raw), 'registry_shimcache')
    assert (r['title'], r['timestamp'], r['extra']['execution_flag']) == (r'SYSVOL\Windows\a.exe', EPOCH, True)


@pytest.mark.parametrize('bits', [32, 64])
def test_shimcache_windows_7(tmp_path, bits):
    text = r'\??\C:\a.exe'.encode('utf-16-le')
    size = 48 if bits == 64 else 32
    at = 128 + size
    head = struct.pack('<2H', len(text), len(text) + 2)
    entry = head + (struct.pack('<4xQQ2I2Q', at, NOW, 2, 0, 0, 0) if bits == 64
                    else struct.pack('<IQ2I2I', at, NOW, 2, 0, 0, 0))
    raw = struct.pack('<2I', 0xBADC0FEE, 1).ljust(128, b'\x00') + entry + text
    (r,) = _parse(tmp_path, 'SYSTEM', _shimcache(raw), 'registry_shimcache')
    assert (r['title'], r['timestamp'], r['extra']['execution_flag']) == (r'\??\C:\a.exe', EPOCH, True)


def test_shimcache_truncated_or_unknown_data_is_not_a_crash(tmp_path):
    text = r'C:\a.exe'.encode('utf-16-le')
    entry = struct.pack('<H', len(text)) + text + b'\x00' * 3
    cut = struct.pack('<I', 0x34).ljust(0x34, b'\x00') + b'10ts' + struct.pack('<II', 0, 500) + entry
    for raw in (cut.ljust(140, b'\x00')[:140], b'\xef\xbe\xad\xde'.ljust(400, b'\x00')):
        assert isinstance(_parse(tmp_path, 'SYSTEM', _shimcache(raw), 'registry_shimcache'), list)


# --- Amcache ---

def test_amcache_reads_both_generations_under_root(tmp_path):
    sha = 'ab' * 20
    tree = {'Root': {
        'InventoryApplicationFile': {'x|1': {'@LowerCaseLongPath': r'c:\new.exe', '@FileId': '0000' + sha, '@Publisher': 'Acme'}},
        'File': {'vol-guid': {'100001': {'@15': r'c:\old.exe', '@101': '0000' + sha, '@17': (11, struct.pack('<Q', NOW))}}}}}
    new, old = _parse(tmp_path, 'Amcache.hve', tree, 'registry_amcache')
    assert (new['title'], new['value'], new['extra']['publisher'], new['timestamp']) == (r'c:\new.exe', sha, 'Acme', EPOCH)
    assert (old['title'], old['value'], old['extra']['file_modified']) == (r'c:\old.exe', sha, EPOCH)


# --- ShellBags ---

def _folder_item(name, date=0x5510):
    long_name = name.encode('utf-16-le') + b'\x00\x00'
    ext = struct.pack('<HI4H', 9, 0xBEEF0004, date, 0x6000, date, 0x6000) + b'\x00\x00' + b'\x00' * 2
    ext += struct.pack('<QQ', 5 << 48 | 1234, 0) + b'\x00' * 2 + b'\x00' * 8 + long_name + b'\x00\x00'
    ext = struct.pack('<H', len(ext) + 2) + ext
    body = b'\x31\x00' + struct.pack('<IHHH', 0, date, 0x6000, 0x10) + b'SHORT~1\x00' + ext
    return struct.pack('<H', len(body) + 2) + body


def test_shellbags_use_the_parent_value_and_the_long_name(tmp_path):
    drive = b'\x19\x00\x2fE:\\'.ljust(25, b'\x00')
    this_pc = bytes.fromhex('14001f50e04fd020ea3a6910a2d808002b30309d')
    tree = nest(r'Local Settings\Software\Microsoft\Windows\Shell\BagMRU', {
        '@0': this_pc, '@MRUListEx': _mru(0), '0': {
            '@0': drive, '@MRUListEx': _mru(0), '0': {
                '@0': _folder_item('Stolen Plans'), '@1': _folder_item('Older'), '@MRUListEx': _mru(0, 1), '0': {}, '1': {}}}})
    got = _parse(tmp_path, 'UsrClass.dat', tree, 'registry_shellbag')
    assert [r['title'] for r in got] == ['This PC', 'E:', r'E:\Stolen Plans', r'E:\Older']
    assert got[2]['timestamp'] == EPOCH and got[3]['timestamp'] is None
    assert got[2]['extra']['mft_entry'] == 1234
    assert got[2]['extra']['folder_modified'] == 1660651200.0  # 2022-08-16 12:00 UTC


def test_shell_items_cover_network_and_unknown_shapes():
    assert parse_shell_item(b'\x20\x00\x42\x00\x00' + b'\\\\nas\\private\x00\x00')['name'] == r'\\nas\private'
    assert parse_shell_item(b'\x05\x00\x99\x00\x00') == {'name': '', 'kind': 'unknown'}
    assert parse_shell_item(b'') == {'name': '', 'kind': 'unknown'}


# --- recent lists share one time ---

def test_only_the_newest_entry_of_a_recent_list_gets_the_lists_time(tmp_path):
    doc = lambda n: n.encode('utf-16-le') + b'\x00\x00'
    explorer = r'Software\Microsoft\Windows\CurrentVersion\Explorer'
    tree = nest(explorer, {
        'RecentDocs': {'@0': doc('old.docx'), '@1': doc('new.docx'), '@MRUListEx': _mru(1, 0)},
        'RunMRU': {'@a': 'cmd\\1', '@b': 'regedit\\1', '@MRUList': 'ba'},
        'TypedPaths': {'@url1': r'C:\new', '@url2': r'C:\old'}})
    got = {r['value']: r['timestamp'] for r in _parse(tmp_path, 'NTUSER.DAT', tree)}
    assert got == {'new.docx': EPOCH, 'old.docx': None, 'regedit': EPOCH, 'cmd': None, r'C:\new': EPOCH, r'C:\old': None}


# --- transaction logs ---

def _log(entries):
    out = b'regf'.ljust(512, b'\x00')
    for sequence, bins_size, pages in entries:
        body = b''.join(struct.pack('<2I', o, len(d)) for o, d in pages) + b''.join(d for _, d in pages)
        body = body.ljust((40 + len(body) + 511) // 512 * 512 - 40, b'\x00')
        head = b'HvLE' + struct.pack('<5I', 40 + len(body), 0, sequence, bins_size, len(pages))
        head += struct.pack('<Q', rl._marvin32(body))
        out += head + struct.pack('<Q', rl._marvin32(head)) + body
    return out


def test_marvin32_value_is_pinned():
    # Pinned after this implementation verified every entry of five real
    # .LOG1/.LOG2 files; the log fixtures here only prove it agrees with itself.
    assert rl._marvin32(b'pi-forensics') == 0xd36d37bcff288134


def _dirty_pair(tmp_path, sequence=8, corrupt=False):
    run = lambda command: nest(r'Software\Microsoft\Windows\CurrentVersion\Run', {'@x': command})
    old, new = hive_bytes(run('before.exe'), sequences=(8, 7)), hive_bytes(run('after!.exe'))
    assert len(old) == len(new)
    path = tmp_path / 'NTUSER.DAT'
    path.write_bytes(old)
    log = bytearray(_log([(sequence, len(new) - 4096, [(0, new[4096:])])]))
    if corrupt:
        log[700] ^= 0xFF
    (tmp_path / 'ntuser.dat.LOG1').write_bytes(bytes(log))
    before = path.read_bytes()
    (r,) = [r for r in ru.parse_registry_hive_file(str(path), 'NTUSER.DAT') if r['artifact_type'] == 'registry_autorun']
    assert path.read_bytes() == before  # evidence untouched
    return r


def test_changes_waiting_in_a_transaction_log_are_recovered(tmp_path):
    r = _dirty_pair(tmp_path)
    assert r['value'] == 'after!.exe' and 'recovered from the hive' in r['extra']['hive_state']


def test_a_log_older_than_the_hive_is_not_applied(tmp_path):
    r = _dirty_pair(tmp_path, sequence=3)
    assert r['value'] == 'before.exe' and 'may be missing' in r['extra']['hive_state']


def test_a_damaged_log_entry_is_not_applied(tmp_path):
    r = _dirty_pair(tmp_path, corrupt=True)
    assert r['value'] == 'before.exe' and 'may be missing' in r['extra']['hive_state']


def test_a_cleanly_closed_hive_says_nothing_about_logs(tmp_path):
    (r,) = _parse(tmp_path, 'NTUSER.DAT', nest(r'Software\Microsoft\Windows\CurrentVersion\Run', {'@x': 'a.exe'}))
    assert 'hive_state' not in r['extra']


# --- the PC, its accounts and what it starts ---

def test_system_identity(tmp_path):
    tree = _system({
        'Control': {'ComputerName': {'ComputerName': {'@ComputerName': 'DESK-1'}},
                    'TimeZoneInformation': {'@TimeZoneKeyName': 'Eastern Standard Time', '@ActiveTimeBias': 240},
                    'Windows': {'@ShutdownTime': struct.pack('<Q', NOW)}},
        'Services': {'Tcpip': {'Parameters': {'Interfaces': {
            '{a}': {'@DhcpIPAddress': '192.168.1.7', '@DhcpServer': '192.168.1.1', '@LeaseObtainedTime': 1700000000},
            '{b}': {'@EnableDHCP': 1}}}}}})
    got = {r['title']: r for r in _parse(tmp_path, 'SYSTEM', tree, 'registry_system_info')}
    assert got['Computer name']['value'] == 'DESK-1'
    assert got['Time zone']['value'] == 'Eastern Standard Time (UTC-04:00 when last running)'
    assert got['Last clean shutdown']['timestamp'] == EPOCH
    assert (got['Network address']['value'], got['Network address']['timestamp']) == ('192.168.1.7', 1700000000)


def test_usb_connect_times_come_from_the_device_properties(tmp_path):
    prop = lambda s: {'@(default)': struct.pack('<Q', NOW + s * SECOND)}
    tree = _system(nest(r'Enum\USBSTOR\Disk&Ven_X', {'SERIAL1&0': {
        '@FriendlyName': 'X Stick', 'Properties': {'{83da6326-97a6-4088-9453-a1923f573b29}': {
            '0064': prop(1), '0066': prop(2), '0067': prop(3)}}}}))
    (r,) = _parse(tmp_path, 'SYSTEM', tree, 'registry_usb_history')
    assert (r['timestamp'], r['extra']['first_connected'], r['extra']['last_removed']) == (EPOCH + 2, EPOCH + 1, EPOCH + 3)


def test_autoruns_report_changed_winlogon_values_and_debuggers_only(tmp_path):
    tree = {'Microsoft': {'Windows': {'CurrentVersion': {'Run': {'@Updater': r'C:\u.exe'}}}, 'Windows NT': {'CurrentVersion': {
        'Winlogon': {'@Shell': 'explorer.exe', '@Userinit': r'C:\Windows\system32\userinit.exe,C:\evil.exe'},
        'Image File Execution Options': {'sethc.exe': {'@Debugger': 'cmd.exe'}, 'ok.exe': {'@GlobalFlag': 1}}}}}}
    got = {r['title']: r['value'] for r in _parse(tmp_path, 'SOFTWARE', tree, 'registry_autorun')}
    assert got == {'Updater': r'C:\u.exe', 'Userinit': r'C:\Windows\system32\userinit.exe,C:\evil.exe', 'sethc.exe': 'cmd.exe'}


def test_windows_11_is_named_by_its_build(tmp_path):
    tree = nest(r'Microsoft\Windows NT\CurrentVersion', {
        '@ProductName': 'Windows 10 Pro', '@CurrentBuild': '22631', '@DisplayVersion': '23H2', '@InstallDate': 1700000000})
    (r,) = _parse(tmp_path, 'SOFTWARE', tree, 'registry_system_info')
    assert (r['value'], r['timestamp']) == ('Windows 11 Pro 23H2 (build 22631)', 1700000000)


def test_network_dates_are_shown_as_local_time(tmp_path):
    when = struct.pack('<8H', 2026, 3, 1, 9, 8, 7, 6, 0)
    tree = nest(r'Microsoft\Windows NT\CurrentVersion\NetworkList', {
        'Profiles': {'{P}': {'@ProfileName': 'CafeWifi', '@NameType': 71, '@DateCreated': when, '@DateLastConnected': when}},
        'Signatures': {'Unmanaged': {'01': {'@ProfileGuid': '{P}', '@DefaultGatewayMac': bytes(range(6))}}}})
    (r,) = _parse(tmp_path, 'SOFTWARE', tree, 'registry_network_profile')
    assert r['value'].startswith('Wireless, first joined 2026-03-09 08:07:06 (PC local time)')
    assert r['extra']['gateway_mac'] == '00:01:02:03:04:05'


def _task_cache(with_sd):
    string = lambda s: struct.pack('<I', len(s) * 2) + s.encode('utf-16-le')
    actions = struct.pack('<H', 3) + string('Author') + struct.pack('<H', 0x6666) + string('') + string('cmd.exe') + string('/c x') + string('') + b'\x00\x00'
    info = struct.pack('<I3Q', 3, NOW, NOW + SECOND, 0)[:28]
    entry = {'@Actions': actions, '@DynamicInfo': info}
    return nest(r'Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache', {
        'Tree': {'Normal': {'@Id': '{1}', **({'@SD': b'12345'} if with_sd else {})}, 'Hidden': {'@Id': '{2}'}},
        'Tasks': {'{1}': entry, '{2}': entry, '{3}': {**entry, '@Path': r'\Orphan'}}})


def test_task_cache_times_commands_and_hidden_tasks(tmp_path):
    got = {r['title']: r for r in _parse(tmp_path, 'SOFTWARE', _task_cache(True), 'registry_scheduled_task')}
    assert got['\\Normal']['value'] == 'cmd.exe /c x' and got['\\Normal']['timestamp'] == EPOCH + 1
    assert 'note' not in got['\\Normal']['extra']
    assert 'hidden from Task Scheduler' in got['\\Hidden']['extra']['note']
    assert 'visible tree' in got['\\Orphan']['extra']['note']


def test_windows_7_tasks_are_not_called_hidden(tmp_path):
    # Windows 7 stores no SD values in the tree, so none missing means nothing.
    got = _parse(tmp_path, 'SOFTWARE', _task_cache(False), 'registry_scheduled_task')
    assert not any('hidden' in r['extra'].get('note', '') for r in got)


def _sam_user(rid, name, flags=0x10, logon=NOW):
    fixed = bytearray(80)
    struct.pack_into('<Q', fixed, 8, logon)
    struct.pack_into('<2I', fixed, 48, rid, 0)
    struct.pack_into('<I', fixed, 56, flags)
    struct.pack_into('<2H', fixed, 64, 2, 9)
    text = name.encode('utf-16-le')
    return {'@F': bytes(fixed), '@V': (b'\x00' * 12 + struct.pack('<2I', 0, len(text))).ljust(0xCC, b'\x00') + text}


def test_local_accounts_with_group_and_logon_history(tmp_path):
    sid = lambda rid: struct.pack('<BB6s5I', 1, 5, b'\x00' * 5 + b'\x05', 21, 1, 2, 3, rid)
    group = b'\x00' * 40 + struct.pack('<3I', 0, 28, 1) + sid(1001)
    tree = {'SAM': {'Domains': {
        'Account': {'Users': {'000003E9': _sam_user(1001, 'mallory'), '000001F5': _sam_user(501, 'Guest', 0x11, 0),
                              'Names': {'mallory': {}, 'Guest': {}}}},
        'Builtin': {'Aliases': {'00000220': {'@C': group}}}}}}
    got = {r['title']: r for r in _parse(tmp_path, 'SAM', tree, 'registry_user_account')}
    assert got['mallory']['value'] == 'RID 1001, administrator, 9 logons' and got['mallory']['timestamp'] == EPOCH
    assert got['Guest']['extra']['last_logon'] == 'never' and got['Guest']['timestamp'] is None
    assert got['Guest']['extra']['administrator'] is False


def test_saved_sessions_never_include_the_password(tmp_path):
    tree = nest(r'Software\Martin Prikryl\WinSCP 2\Sessions', {
        'work%20box': {'@HostName': 'h.example', '@UserName': 'bob', '@Password': 'A35C4B'}})
    (r,) = _parse(tmp_path, 'NTUSER.DAT', tree, 'registry_saved_session')
    assert (r['title'], r['value'], r['extra']['password_saved']) == ('work box', 'bob@h.example', True)
    assert 'A35C4B' not in str(r)


def test_one_damaged_area_does_not_cost_the_rest_of_the_hive(tmp_path, monkeypatch):
    def _boom(root):
        raise ValueError("damaged")
    monkeypatch.setattr(ru, '_parse_shimcache', _boom)
    tree = _system(nest(r'Services\s', {'@ImagePath': 'a.exe'}))
    assert _parse(tmp_path, 'SYSTEM', tree, 'registry_service')


def test_a_hive_inside_an_image_is_read_with_its_transaction_log(tmp_path, monkeypatch):
    pytest.importorskip("pytsk3")
    pytest.importorskip("core.jobs", reason="core.jobs imports POSIX-only pwd/fcntl")
    if not shutil.which("mke2fs"):
        pytest.skip("mke2fs is needed to build the image")
    import routes.image_browser as ib
    profile = tmp_path / 'root' / 'Users' / 'bob'
    profile.mkdir(parents=True)
    _dirty_pair(profile)
    image = tmp_path / 'disk.dd'
    with open(image, 'wb') as f:
        f.truncate(16 * 1024 * 1024)
    subprocess.run(['mke2fs', '-q', '-F', '-t', 'ext4', '-d', str(tmp_path / 'root'), str(image)],
                   check=True, capture_output=True)
    monkeypatch.setattr(ib, 'log_chain_of_custody', lambda *a, **k: None)
    recorded = []
    monkeypatch.setattr(ib, '_record_parsed_artifacts',
                        lambda case, identity, records: recorded.extend((identity['path'], r) for r in records))
    before = set(os.listdir(tempfile.gettempdir()))
    ib._auto_analyze_step_registry(str(image), 'case')
    runs = [(p, r['value']) for p, r in recorded if r['artifact_type'] == 'registry_autorun']
    assert runs == [('/Users/bob/NTUSER.DAT', 'after!.exe')]
    assert not [n for n in set(os.listdir(tempfile.gettempdir())) - before if 'LOG' in n]
