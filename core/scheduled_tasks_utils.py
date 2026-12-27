"""Windows Task Scheduler definitions - C:\\Windows\\System32\\Tasks\\** (and
SysWOW64\\Tasks). One of the most used ways to survive a reboot on Windows,
and until now only visible here through a Live Collection of a running PC.

Each file is one task: XML in the documented Task Scheduler schema ([MS-TSCH]
2.5, namespace http://schemas.microsoft.com/windows/2004/02/mit/task), no file
extension, normally UTF-16LE with a byte-order mark. The path under Tasks\\ is
the task's own name.

Record time is the file's modified time (when the definition was last written).
RegistrationInfo/Date is kept separately as registration_date and never used as
the record time: it is plain text the task's creator chooses, usually has no
time zone, and on Microsoft's own tasks is often years older than the install.

Not read: legacy XP/2003 binary .job files (C:\\Windows\\Tasks), and the
TaskCache registry keys, which can list a task whose file has been deleted.
"""
import os

from defusedxml import ElementTree as DefusedET

from core.evidence_walk import walk_evidence

_SCAN_SKIP_DIR_NAMES = {'RECOVERED_FILES'}
_SCAN_SKIP_DIR_SUFFIXES = ('_photorec', '_foremost', '_scalpel', '_triagescan')

SCHEDULED_TASKS_MAX_CANDIDATES = 2_000  # a stock Windows 11 has about 200
SCHEDULED_TASKS_MAX_WALKED = 1_000_000
SCHEDULED_TASK_MAX_BYTES = 1024 * 1024
_SYSTEM_DIR_NAMES = {'system32', 'syswow64'}
_TRIGGER_LABELS = {
    'BootTrigger': 'at startup', 'LogonTrigger': 'at logon', 'IdleTrigger': 'when idle',
    'TimeTrigger': 'once', 'CalendarTrigger': 'on a calendar schedule', 'EventTrigger': 'on an event',
    'RegistrationTrigger': 'when created or changed', 'SessionStateChangeTrigger': 'on session lock/unlock/connect',
    'WnfStateChangeTrigger': 'on a system state change',
}


def _task_name(path):
    """'\\\\Microsoft\\\\Windows\\\\Defrag\\\\ScheduledDefrag' for a file under
    System32/Tasks, or None when the path isn't in a task store."""
    parts = [p for p in (path or '').replace('\\', '/').split('/') if p]
    for i in range(len(parts) - 2):
        if parts[i].lower() in _SYSTEM_DIR_NAMES and parts[i + 1].lower() == 'tasks':
            return '\\' + '\\'.join(parts[i + 2:])
    return None


def is_scheduled_task_candidate(name, path):
    return _task_name(path) is not None


def find_scheduled_task_files(root_dir):
    """Returns (paths, truncated)."""
    found, walked = [], 0
    for root, dirs, files in walk_evidence(root_dir):
        dirs[:] = [d for d in dirs if d not in _SCAN_SKIP_DIR_NAMES and not d.endswith(_SCAN_SKIP_DIR_SUFFIXES)]
        walked += len(files)
        for fname in files:
            path = os.path.join(root, fname)
            if is_scheduled_task_candidate(fname, path):
                found.append(path)
                if len(found) >= SCHEDULED_TASKS_MAX_CANDIDATES:
                    return found, True
        if walked > SCHEDULED_TASKS_MAX_WALKED:
            return found, True
    return found, False


def _local(tag):
    return tag.rsplit('}', 1)[-1] if isinstance(tag, str) else ''


def _child(element, name):
    if element is None:
        return None
    return next((c for c in element if _local(c.tag) == name), None)


def _text(element, *names):
    for name in names:
        element = _child(element, name)
    return (element.text or '').strip() if element is not None else ''


def _parse_xml(data):
    """The declared encoding and the real one can disagree (a UTF-16 task
    exported and re-saved as UTF-8 keeps encoding="UTF-16"), so decode by the
    byte-order mark and drop the declaration."""
    if data[:2] in (b'\xff\xfe', b'\xfe\xff'):
        text = data.decode('utf-16', errors='replace')
    elif data[1:2] == b'\x00':
        text = data.decode('utf-16-le', errors='replace')
    else:
        text = data.decode('utf-8-sig', errors='replace')
    text = text.lstrip('\ufeff \r\n\t').rstrip('\x00 \r\n\t')
    if text.startswith('<?xml'):
        text = text.split('?>', 1)[-1]
    return DefusedET.fromstring(text)


def _describe_trigger(trigger):
    kind = _local(trigger.tag)
    label = _TRIGGER_LABELS.get(kind, kind)
    details = []
    if kind == 'CalendarTrigger':
        schedule = next((_local(c.tag) for c in trigger if _local(c.tag).startswith('ScheduleBy')), '')
        if schedule:
            label = {'ScheduleByDay': 'daily', 'ScheduleByWeek': 'weekly', 'ScheduleByMonth': 'monthly',
                     'ScheduleByMonthDayOfWeek': 'monthly'}.get(schedule, label)
    user = _text(trigger, 'UserId')
    if user:
        details.append(f"for {user}")
    start = _text(trigger, 'StartBoundary')
    if start:
        details.append(f"from {start}")
    interval = _text(trigger, 'Repetition', 'Interval')
    if interval:
        details.append(f"repeating every {interval}")
    if _text(trigger, 'Enabled').lower() == 'false':
        details.append('(trigger disabled)')
    return ' '.join([label] + details)


def parse_scheduled_task_file(path, filename=None, evidence_path=None):
    """One record for one task file, or [] when it isn't a task definition.
    evidence_path is where the file sits in the evidence (path is a temp file
    for an in-image caller); the task's name comes from it."""
    display_name = filename or os.path.basename(path)
    try:
        with open(path, 'rb') as f:
            data = f.read(SCHEDULED_TASK_MAX_BYTES + 1)
        if len(data) > SCHEDULED_TASK_MAX_BYTES:
            return []
        root = _parse_xml(data)
    except Exception as e:
        print(f"Warning: could not parse scheduled task {evidence_path or path}: {e}")
        return []
    if _local(root.tag) != 'Task':
        return []

    info, settings = _child(root, 'RegistrationInfo'), _child(root, 'Settings')
    principal = _child(_child(root, 'Principals'), 'Principal')
    commands = []
    for action in (_child(root, 'Actions') if _child(root, 'Actions') is not None else ()):
        kind = _local(action.tag)
        if kind == 'Exec':
            commands.append(' '.join(p for p in (_text(action, 'Command'), _text(action, 'Arguments')) if p))
        elif kind == 'ComHandler':
            commands.append(f"COM handler {_text(action, 'ClassId')} {_text(action, 'Data')}".strip())
        elif kind:
            commands.append(kind)  # SendEmail / ShowMessage: retired, but a real action
    triggers = [_describe_trigger(t) for t in (_child(root, 'Triggers') if _child(root, 'Triggers') is not None else ())]

    name = _task_name(evidence_path or path) or _text(info, 'URI') or display_name
    try:
        mtime = os.path.getmtime(path) or None
    except OSError:
        mtime = None
    enabled = _text(settings, 'Enabled').lower() != 'false'
    hidden = _text(settings, 'Hidden').lower() == 'true'
    value = '; '.join(c for c in commands if c) or '(no action)'
    if triggers:
        value += f" - runs {', '.join(triggers[:4])}" + (' ...' if len(triggers) > 4 else '')
    if not enabled:
        value += ' [disabled]'
    if hidden:
        value += ' [hidden]'
    extra = {
        "task_name": name, "commands": commands, "triggers": triggers, "enabled": enabled, "hidden": hidden,
        "author": _text(info, 'Author'), "description": _text(info, 'Description')[:1000],
        "registration_date": _text(info, 'Date'), "uri": _text(info, 'URI'),
        "run_as": _text(principal, 'UserId') or _text(principal, 'GroupId'),
        "run_level": _text(principal, 'RunLevel'), "logon_type": _text(principal, 'LogonType'),
        "in_microsoft_folder": name.lower().startswith('\\microsoft\\'), "timestamp_is_file_mtime": True,
    }
    return [{
        "artifact_type": "windows_scheduled_task", "title": name, "url": "", "value": value[:1000],
        "timestamp": mtime, "extra": {k: v for k, v in extra.items() if v not in ('', [])},
    }]
