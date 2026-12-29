"""What a Windows PC is, who used it, and what it starts on its own: the parts
of the SYSTEM, SOFTWARE, SAM and NTUSER.DAT hives beyond recent-items lists
(those are in core/registry_utils.py, which calls these per hive).

Checked against real Windows 7 and Windows 10 hives. Password hashes and stored
session passwords are never read out.
"""
import struct
from datetime import datetime, timedelta, timezone

from Registry import Registry

MAX_SERVICES = 5_000
MAX_TASKS = 5_000

_SERVICE_START = {0: 'boot', 1: 'system', 2: 'automatic', 3: 'on demand', 4: 'disabled'}
_ACCOUNT_FLAGS = (
    (0x0001, 'disabled'), (0x0004, 'password not required'), (0x0200, 'password never expires'),
    (0x0400, 'locked out'), (0x0002, 'home directory required'), (0x20000, 'password expired'),
)
_NETWORK_KINDS = {6: 'wired', 23: 'VPN', 53: 'VPN', 71: 'wireless', 243: 'mobile broadband'}
_NETWORK_CATEGORIES = {0: 'public', 1: 'private', 2: 'domain'}
_FILETIME_NEVER = 0x7FFFFFFFFFFFFFFF


def _find(root, path):
    try:
        return root.find_key(path)
    except Registry.RegistryKeyNotFoundException:
        return None


def _values(key):
    """{lower-case value name: value} for a key, skipping unreadable ones."""
    out = {}
    for v in (key.values() if key is not None else ()):
        try:
            out[v.name().lower()] = v.value()
        except Exception:
            continue
    return out


def _written(key):
    from core.registry_utils import _dt_to_epoch
    return _dt_to_epoch(key.timestamp())


def _filetime(raw):
    from core.registry_utils import filetime_to_unix
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) < 8:
            return None
        raw = struct.unpack_from('<Q', raw, 0)[0]
    return filetime_to_unix(raw) if raw and raw != _FILETIME_NEVER else None


def _record(artifact_type, title, value, timestamp, extra=None, url=''):
    return {
        "artifact_type": artifact_type, "title": str(title), "url": url, "value": str(value)[:2000],
        "timestamp": timestamp,
        "extra": {k: v for k, v in (extra or {}).items() if v not in (None, '', [], {})},
    }


def _text(value):
    if isinstance(value, (list, tuple)):
        return ' '.join(str(v) for v in value if v)
    return '' if value is None or isinstance(value, (bytes, bytearray)) else str(value).strip('\x00').strip()


def _utc_text(epoch):
    if epoch is None:
        return None
    try:
        return (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=epoch)).strftime('%Y-%m-%d %H:%M:%S UTC')
    except OverflowError:
        return None


# --- SYSTEM ---

def parse_system_identity(root):
    """Computer name, time zone, last shutdown and the addresses it was given."""
    from core.registry_utils import current_control_set
    cs = current_control_set(root)
    records = []

    key = _find(root, cs + r'\Control\ComputerName\ComputerName')
    name = _text(_values(key).get('computername'))
    params = _values(_find(root, cs + r'\Services\Tcpip\Parameters'))
    if name:
        records.append(_record("registry_system_info", "Computer name", name, _written(key), {
            "host_name": _text(params.get('hostname')), "domain": _text(params.get('domain')),
            "timestamp_is": "when the name was last set"}))

    key = _find(root, cs + r'\Control\TimeZoneInformation')
    zone = _values(key)
    if zone:
        bias = zone.get('activetimebias', zone.get('bias'))
        offset = ''
        if isinstance(bias, int):
            minutes = -(bias - (1 << 32) if bias > 0x7FFFFFFF else bias)
            offset = f"UTC{'-' if minutes < 0 else '+'}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}"
        zone_name = _text(zone.get('timezonekeyname')).split('\x00')[0] or _text(zone.get('standardname'))
        records.append(_record("registry_system_info", "Time zone", f"{zone_name} ({offset} when last running)"
                               if offset else zone_name, _written(key), {"timestamp_is": "when the setting last changed"}))

    shutdown = _filetime(_values(_find(root, cs + r'\Control\Windows')).get('shutdowntime'))
    if shutdown:
        records.append(_record("registry_system_info", "Last clean shutdown", _utc_text(shutdown), shutdown))

    interfaces = _find(root, cs + r'\Services\Tcpip\Parameters\Interfaces')
    for interface in (interfaces.subkeys() if interfaces is not None else ()):
        v = _values(interface)
        static = _text(v.get('ipaddress'))
        address = _text(v.get('dhcpipaddress')) or (static if static != '0.0.0.0' else '')
        if not address or address == '0.0.0.0':
            continue
        lease = v.get('leaseobtainedtime')
        # A PC whose clock had not been set yet can hold a lease "from" 1970.
        lease = lease if isinstance(lease, int) and lease > 946_684_800 else None
        records.append(_record("registry_system_info", "Network address", address, lease or _written(interface), {
            "assigned_by": _text(v.get('dhcpserver')) if v.get('dhcpipaddress') else 'set by hand',
            "subnet_mask": _text(v.get('dhcpsubnetmask') or v.get('subnetmask')),
            "dns_servers": _text(v.get('dhcpnameserver') or v.get('nameserver')),
            "domain": _text(v.get('dhcpdomain') or v.get('domain')), "interface": interface.name(),
            "timestamp_is": "DHCP lease obtained" if lease else "interface settings last written"}))
    return records


def parse_services(root):
    """Installed services and drivers, a common way to survive a reboot."""
    from core.registry_utils import current_control_set
    services = _find(root, current_control_set(root) + r'\Services')
    records = []
    for service in (services.subkeys() if services is not None else ()):
        if len(records) >= MAX_SERVICES:
            break
        v = _values(service)
        image, kind = _text(v.get('imagepath')), v.get('type')
        dll = _text(_values(_find(service, 'Parameters')).get('servicedll')) or _text(v.get('servicedll'))
        if not image and not dll:
            continue
        is_driver = isinstance(kind, int) and bool(kind & 0x0B)
        start = _SERVICE_START.get(v.get('start'), '')
        display = _text(v.get('displayname'))
        records.append(_record("registry_service", service.name(), dll or image, _written(service), {
            "kind": "driver" if is_driver else "service", "start": start,
            "display_name": '' if display.startswith('@') else display,
            "command": image if dll else '', "runs_as": _text(v.get('objectname')),
            "timestamp_is": "service key last written"}))
    return records


def parse_mounted_devices(root):
    """Which device each drive letter last pointed to."""
    records = []
    key = _find(root, 'MountedDevices')
    for v in (key.values() if key is not None else ()):
        if not v.name().lower().startswith('\\dosdevices\\'):
            continue
        raw = v.raw_data()
        extra = {"timestamp_is": "none recorded for a single drive letter"}
        if len(raw) == 12:
            signature, offset = struct.unpack('<IQ', raw)
            value = f"Disk signature {signature:08X}, partition at byte {offset}"
        elif raw[:8] == b'DMIO:ID:':
            import uuid
            value = f"GPT partition {str(uuid.UUID(bytes_le=raw[8:24])).upper()}"
        else:
            value = raw.decode('utf-16-le', errors='replace').rstrip('\x00')
            parts = value.split('#')
            if len(parts) >= 3:
                extra.update({"device": parts[1], "serial": parts[2]})
        records.append(_record("registry_mounted_device", v.name().rsplit('\\', 1)[-1], value, None, extra))
    return records


# --- SOFTWARE ---

def parse_windows_version(root):
    key = _find(root, r'Microsoft\Windows NT\CurrentVersion')
    v = _values(key)
    records = []
    if v.get('productname'):
        build = _text(v.get('currentbuild') or v.get('currentbuildnumber'))
        product = _text(v['productname'])
        # Windows 11 still writes "Windows 10" here; the build number tells them apart.
        if build.isdigit() and int(build) >= 22000:
            product = product.replace('Windows 10', 'Windows 11')
        revision = v.get('ubr')
        release = _text(v.get('displayversion') or v.get('releaseid') or v.get('csdversion'))
        installed = v.get('installdate') if isinstance(v.get('installdate'), int) else None
        records.append(_record(
            "registry_system_info", "Windows version",
            f"{product}{' ' + release if release else ''} (build {build}{'.' + str(revision) if revision else ''})",
            installed, {"edition": _text(v.get('editionid')), "registered_owner": _text(v.get('registeredowner')),
                        "registered_organization": _text(v.get('registeredorganization')),
                        "product_id": _text(v.get('productid')), "installed": _utc_text(installed),
                        "timestamp_is": "install date, or that of the last feature update"}))
    key = _find(root, r'Microsoft\Windows\CurrentVersion\Authentication\LogonUI')
    v = _values(key)
    user = _text(v.get('lastloggedonsamuser') or v.get('lastloggedonuser'))
    if user:
        records.append(_record("registry_system_info", "Last logged-on user", user, _written(key), {
            "display_name": _text(v.get('lastloggedondisplayname')), "sid": _text(v.get('lastloggedonusersid')),
            "timestamp_is": "logon screen settings last written"}))
    return records


def _autorun_values(root, path, location):
    key = _find(root, path)
    if key is None:
        return []
    return [_record("registry_autorun", name or '(default)', command, _written(key),
                    {"location": location, "timestamp_is": "key last written, not necessarily this entry"})
            for name, command in ((v.name(), _text(v.value())) for v in key.values()) if command]


def _single_autorun(root, path, value_name, location, usual=()):
    """A value that starts a program and has one normal setting: recorded only
    when it differs from that."""
    key = _find(root, path)
    command = _text(_values(key).get(value_name.lower()))
    if not command or command.lower().rstrip(', ') in usual:
        return []
    return [_record("registry_autorun", value_name, command, _written(key),
                    {"location": location, "timestamp_is": "key last written, not necessarily this entry",
                     "note": "differs from the Windows default" if usual else ''})]


def parse_machine_autoruns(root):
    records = []
    for prefix, view in (('', ''), ('Wow6432Node\\', ' (32-bit)')):
        base = prefix + r'Microsoft\Windows\CurrentVersion'
        for name in ('Run', 'RunOnce', 'RunOnceEx', 'RunServices', r'Policies\Explorer\Run'):
            records += _autorun_values(root, f'{base}\\{name}', f'HKLM {name}{view}')
        records += _single_autorun(root, prefix + r'Microsoft\Windows NT\CurrentVersion\Windows', 'AppInit_DLLs',
                                   f'HKLM AppInit_DLLs{view}')
        options = _find(root, prefix + r'Microsoft\Windows NT\CurrentVersion\Image File Execution Options')
        for program in (options.subkeys() if options is not None else ()):
            debugger = _text(_values(program).get('debugger'))
            if debugger:
                records.append(_record("registry_autorun", program.name(), debugger, _written(program), {
                    "location": f'Image File Execution Options debugger{view}',
                    "note": "this command runs whenever the named program is started"}))
    winlogon = r'Microsoft\Windows NT\CurrentVersion\Winlogon'
    records += _single_autorun(root, winlogon, 'Shell', 'Winlogon Shell', ('explorer.exe',))
    records += _single_autorun(root, winlogon, 'Userinit', 'Winlogon Userinit',
                               (r'c:\windows\system32\userinit.exe', 'userinit.exe', r'%systemroot%\system32\userinit.exe'))
    return records


def _system_time(raw):
    """A 16-byte SYSTEMTIME as text. Windows stores these network dates in the
    PC's own local time, so they are shown as such and never as UTC."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 16:
        return ''
    year, month, _weekday, day, hour, minute, second, _ms = struct.unpack_from('<8H', raw)
    return f"{year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{second:02d} (PC local time)" if year > 1601 else ''


def parse_network_profiles(root):
    """Networks this PC joined, with the Wi-Fi name and the router's address."""
    base = r'Microsoft\Windows NT\CurrentVersion\NetworkList'
    gateways = {}
    for group in ('Managed', 'Unmanaged'):
        signatures = _find(root, f'{base}\\Signatures\\{group}')
        for signature in (signatures.subkeys() if signatures is not None else ()):
            v = _values(signature)
            mac = v.get('defaultgatewaymac')
            gateways.setdefault(_text(v.get('profileguid')).upper(), []).append(
                (':'.join(f'{b:02X}' for b in mac) if isinstance(mac, (bytes, bytearray)) else '',
                 _text(v.get('dnssuffix')).replace('<none>', '')))
    records = []
    profiles = _find(root, base + r'\Profiles')
    for profile in (profiles.subkeys() if profiles is not None else ()):
        v = _values(profile)
        name = _text(v.get('profilename'))
        if not name:
            continue
        kind = _NETWORK_KINDS.get(v.get('nametype'), '')
        first, last = _system_time(v.get('datecreated')), _system_time(v.get('datelastconnected'))
        gateway = gateways.get(profile.name().upper(), [])
        parts = [kind.capitalize() if kind != 'VPN' else kind, f"first joined {first}" if first else '',
                 f"last joined {last}" if last else '']
        records.append(_record("registry_network_profile", name, ', '.join(p for p in parts if p), _written(profile), {
            "category": _NETWORK_CATEGORIES.get(v.get('category')), "kind": kind,
            "first_connected": first, "last_connected": last,
            "gateway_mac": ', '.join(sorted({m for m, _ in gateway if m})),
            "dns_suffix": ', '.join(sorted({d for _, d in gateway if d})),
            "timestamp_is": "profile last written, usually its last connection"}))
    return records


def parse_user_profiles(root):
    """Which account each user SID belongs to, from its profile folder."""
    records = []
    profiles = _find(root, r'Microsoft\Windows NT\CurrentVersion\ProfileList')
    for profile in (profiles.subkeys() if profiles is not None else ()):
        v = _values(profile)
        path = _text(v.get('profileimagepath'))
        if not path or not profile.name().startswith('S-1-5-21-') and not profile.name().startswith('S-1-12-'):
            continue
        def _pair(name):
            high, low = v.get(f'local{name}timehigh'), v.get(f'local{name}timelow')
            return _filetime(high << 32 | low) if isinstance(high, int) and isinstance(low, int) else None
        loaded, unloaded = _pair('profileload'), _pair('profileunload')
        records.append(_record("registry_user_profile", path.replace('/', '\\').rsplit('\\', 1)[-1], path,
                               loaded or _written(profile), {
            "sid": profile.name(), "last_logon": _utc_text(loaded), "last_logoff": _utc_text(unloaded),
            "timestamp_is": "profile last loaded (logon)" if loaded else "profile key last written"}))
    return records


def _task_actions(raw):
    """Readable commands from a TaskCache Actions value: a version, the run-as
    account (version 2 on), then one tagged block per action."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 2:
        return []

    def _string(at):
        size = struct.unpack_from('<I', raw, at)[0]
        return raw[at + 4:at + 4 + size].decode('utf-16-le', errors='replace'), at + 4 + size

    commands = []
    try:
        version, at = struct.unpack_from('<H', raw, 0)[0], 2
        if version >= 2:
            _account, at = _string(at)
        while at + 6 <= len(raw):
            magic = struct.unpack_from('<H', raw, at)[0]
            _action_id, at = _string(at + 2)
            if magic == 0x6666:
                command, at = _string(at)
                arguments, at = _string(at)
                _folder, at = _string(at)
                at += 2 if version >= 3 else 0
                commands.append(f'{command} {arguments}'.strip())
            elif magic == 0x7777:
                import uuid
                class_id = str(uuid.UUID(bytes_le=bytes(raw[at:at + 16]))).upper()
                _data, at = _string(at + 16)
                commands.append(f'COM handler {{{class_id}}}')
            else:
                break
    except (struct.error, ValueError):
        pass
    return commands


def parse_task_cache(root):
    """The scheduler's own list of tasks (SOFTWARE ...\\Schedule\\TaskCache). It
    holds the created and last-run times that the task files lack, and keeps a
    task whose file was deleted. A task whose Tree entry has lost its security
    descriptor (SD) is invisible in Task Scheduler: a known hiding method."""
    base = r'Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache'
    tree = {}

    def _walk(key, path, depth=0):
        for sub in key.subkeys():
            v = _values(sub)
            if v.get('id'):
                tree[_text(v['id']).upper()] = (f'{path}\\{sub.name()}', 'sd' in v)
            if depth < 20:
                _walk(sub, f'{path}\\{sub.name()}', depth + 1)

    top = _find(root, base + r'\Tree')
    if top is not None:
        _walk(top, '')
    # Windows 7 keeps no SD values here at all, so a missing one means nothing there.
    descriptors_used = any(has for _, has in tree.values())
    records = []
    tasks = _find(root, base + r'\Tasks')
    for task in (tasks.subkeys() if tasks is not None else ()):
        if len(records) >= MAX_TASKS:
            break
        v = _values(task)
        name, has_descriptor = tree.get(task.name().upper(), (None, None))
        info = v.get('dynamicinfo') if isinstance(v.get('dynamicinfo'), (bytes, bytearray)) else b''
        created = _filetime(info[4:12])
        last_run = _filetime(info[12:20])
        finished = _filetime(info[28:36]) if len(info) >= 36 else None
        title = name or _text(v.get('path') or v.get('uri')) or task.name()
        note = ''
        if name is None:
            note = "not in the scheduler's visible tree"
        elif descriptors_used and not has_descriptor:
            note = "hidden from Task Scheduler (its security descriptor was removed)"
        commands = _task_actions(v.get('actions'))
        records.append(_record("registry_scheduled_task", title, '; '.join(commands) or '(no command recorded)',
                               last_run or created or _written(task), {
            "created": _utc_text(created), "last_run": _utc_text(last_run), "last_finished": _utc_text(finished),
            "author": _text(v.get('author')), "task_id": task.name(), "note": note,
            "timestamp_is": "last run" if last_run else "task created" if created else "key last written"}))
    return records


# --- SAM ---

def _sid_text(raw):
    count = raw[1]
    authority = int.from_bytes(raw[2:8], 'big')
    return '-'.join(['S', str(raw[0]), str(authority)] + [str(s) for s in struct.unpack_from(f'<{count}I', raw, 8)])


def _administrator_rids(root):
    """RIDs of the local accounts in the built-in Administrators group."""
    raw = _values(_find(root, r'SAM\Domains\Builtin\Aliases\00000220')).get('c')
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 52:
        return None
    offset, _length, count = struct.unpack_from('<3I', raw, 40)
    at, sids = 52 + offset, []
    for _ in range(min(count, 1000)):
        if at + 8 > len(raw) or at + 8 + 4 * raw[at + 1] > len(raw):
            break
        sids.append(_sid_text(raw[at:at + 8 + 4 * raw[at + 1]]))
        at += 8 + 4 * raw[at + 1]
    return {int(s.rsplit('-', 1)[-1]) for s in sids if s.startswith('S-1-5-21-')}


def parse_local_accounts(root):
    """Local accounts with their logon history. Password hashes are not read."""
    admins = _administrator_rids(root)
    records = []
    users = _find(root, r'SAM\Domains\Account\Users')
    names = {k.name().lower(): _written(k) for k in (users.find_key('Names').subkeys() if _find(root, r'SAM\Domains\Account\Users\Names') else ())}
    for user in (users.subkeys() if users is not None else ()):
        try:
            rid = int(user.name(), 16)
        except ValueError:
            continue
        v = _values(user)
        fixed, variable = v.get('f') or b'', v.get('v') or b''

        def _field(index):
            if len(variable) < 0xCC:
                return ''
            offset, length = struct.unpack_from('<2I', variable, index)
            return variable[0xCC + offset:0xCC + offset + length].decode('utf-16-le', errors='replace')

        name = _field(0x0C) or f'RID {rid}'
        last_logon = password_set = last_failed = None
        flags, failed, logons = 0, None, None
        if len(fixed) >= 68:
            last_logon, password_set, last_failed = (_filetime(fixed[o:o + 8]) for o in (8, 24, 40))
            flags = struct.unpack_from('<I', fixed, 56)[0]
            failed, logons = struct.unpack_from('<2H', fixed, 64)
        states = [label for bit, label in _ACCOUNT_FLAGS if flags & bit]
        if admins is not None and rid in admins:
            states.insert(0, 'administrator')
        summary = [f"RID {rid}"] + states + ([f"{logons} logons"] if logons is not None else [])
        records.append(_record("registry_user_account", name, ', '.join(summary), last_logon, {
            "rid": rid, "full_name": _field(0x18), "comment": _field(0x24),
            "administrator": rid in admins if admins is not None else None,
            "disabled": bool(flags & 1) if fixed else None,
            "last_logon": _utc_text(last_logon) or 'never', "password_set": _utc_text(password_set),
            "last_failed_logon": _utc_text(last_failed), "failed_logons": failed, "logon_count": logons,
            "created": _utc_text(names.get(name.lower())), "timestamp_is": "last logon"}))
    return records


# --- NTUSER.DAT ---

def parse_user_autoruns(root):
    records = []
    for name in ('Run', 'RunOnce', r'Policies\Explorer\Run'):
        records += _autorun_values(root, f'Software\\Microsoft\\Windows\\CurrentVersion\\{name}', f'HKCU {name}')
    windows = r'Software\Microsoft\Windows NT\CurrentVersion\Windows'
    records += _single_autorun(root, windows, 'Load', 'HKCU Windows Load')
    records += _single_autorun(root, windows, 'Run', 'HKCU Windows Run')
    records += _single_autorun(root, r'Software\Microsoft\Windows NT\CurrentVersion\Winlogon', 'Shell',
                               'HKCU Winlogon Shell', ('explorer.exe',))
    records += _single_autorun(root, r'Environment', 'UserInitMprLogonScript', 'HKCU logon script')
    return records


def parse_network_drives(root):
    """Drive letters mapped to a share, and shares opened without a letter."""
    records, seen = [], set()
    drives = _find(root, 'Network')
    for drive in (drives.subkeys() if drives is not None else ()):
        v = _values(drive)
        path = _text(v.get('remotepath'))
        if path:
            seen.add(path.lower())
            records.append(_record("registry_network_drive", f'{drive.name().upper()}: {path}', path, _written(drive),
                                   {"drive_letter": drive.name().upper(),
                                    "user_name": _text(v.get('username') or '')}))
    mounts = _find(root, r'Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2')
    for mount in (mounts.subkeys() if mounts is not None else ()):
        if mount.name().startswith('##'):
            path = mount.name().replace('#', '\\')
            if path.lower() not in seen:
                records.append(_record("registry_network_drive", path, path, _written(mount),
                                       {"source": "opened in Explorer"}))
    return records


def parse_saved_sessions(root):
    """Remote servers saved in PuTTY and WinSCP. Saved passwords are not read."""
    from urllib.parse import unquote
    records = []
    for program, path in (('PuTTY', r'Software\SimonTatham\PuTTY\Sessions'),
                          ('WinSCP', r'Software\Martin Prikryl\WinSCP 2\Sessions')):
        sessions = _find(root, path)
        for session in (sessions.subkeys() if sessions is not None else ()):
            v = _values(session)
            host = _text(v.get('hostname'))
            if not host:
                continue
            user = _text(v.get('username'))
            port = v.get('portnumber')
            records.append(_record("registry_saved_session", unquote(session.name()),
                                   f"{user + '@' if user else ''}{host}{f':{port}' if port else ''}", _written(session),
                                   {"program": program, "host": host, "user_name": user, "port": port,
                                    "password_saved": True if v.get('password') else None}))
    keys = _values(_find(root, r'Software\SimonTatham\PuTTY\SshHostKeys'))
    for name in keys:
        kind, _, target = name.partition('@')
        port, _, host = target.partition(':')
        if host:
            records.append(_record("registry_saved_session", host, f'{host}:{port}', None,
                                   {"program": "PuTTY", "source": "host key accepted (this user connected to it)",
                                    "key_type": kind}))
    return records
