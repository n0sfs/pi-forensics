"""Windows Event Log (.evtx) parsing - a curated Event ID allowlist, not
exhaustive coverage, matching this app's own established "curated
allowlist" philosophy (Volatility3's plugin list, MVT). Mirrors
core/browser_artifacts.py's exact shape ({artifact_type, title, url,
value, timestamp, extra} records) so the shared, already-generic
_record_parsed_artifacts()/parsed_artifacts table and File Views'
"Parsed Artifacts" rendering need zero changes to support this new source.

Verified end-to-end (2026-08-25) against two real, legitimate .evtx test
fixtures from python-evtx's own upstream GitHub test suite (tests/data/
security.evtx, tests/data/system.evtx) - confirmed real 4624/4720/7045
events parse with correct fields and timestamps before this module's
per-event-ID field extraction was finalized.

No filetime_to_unix()-style helper is needed here either (see
core/registry_utils.py's own note on the same point) -
Evtx record.timestamp() already returns a native, tz-aware Python
datetime internally, confirmed via direct testing against real records,
not assumed from documentation.
"""
import os
import re
import xml.etree.ElementTree as ET

import Evtx.Evtx as evtx
from Evtx.Views import evtx_template_readable_view

from core.evidence_walk import walk_evidence

EVTX_EXTENSION = '.evtx'

_SCAN_SKIP_DIR_NAMES = {'RECOVERED_FILES'}
_SCAN_SKIP_DIR_SUFFIXES = ('_photorec', '_foremost', '_scalpel', '_triagescan')

EVTX_SCAN_MAX_CANDIDATES = 200
EVTX_SCAN_MAX_WALKED = 1_000_000  # one Windows folder alone is well past 100,000 files
EVTX_MAX_RECORDS_PER_FILE = 400_000  # backstop against a pathologically large log, not the normal case
EVTX_MAX_MATCHES_PER_TYPE = 5_000  # the newest ones; Windows overwrites a log from its oldest end

_NS = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}
_EVENT_ID_RE = re.compile(r'<EventID[^>]*>(\d+)</EventID>')
_EVENT_ID_TEMPLATE_RE = re.compile(r'<EventID[^>]*>(?:(\d+)|\[\w+ Substitution\(index=(\d+),[^<]*)</EventID>')

# Provider -> Event ID -> (artifact_type, label, the field that completes the
# title). An Event ID means something only together with its provider: a Wi-Fi
# driver on a real PC was found using 7036, the Service Control Manager's
# "service changed state", for something else entirely.
#
# 1102 ("the audit log was cleared") is written by Microsoft-Windows-Eventlog
# with its fields under UserData, although it lands in the Security log. It
# used to be looked for under the Security provider, where it never is.
_ACCOUNT, _TASK = 'evtx_account_change', 'evtx_scheduled_task_change'
_RDP, _DEFENDER, _POWER = 'evtx_remote_desktop_session', 'evtx_defender', 'evtx_power_event'
EVENTS = {
    'Microsoft-Windows-Security-Auditing': {
        '4616': ('evtx_time_changed', 'System Time Changed', 'SubjectUserName'),
        '4624': ('evtx_logon_success', 'Successful Logon', 'TargetUserName'),
        '4625': ('evtx_logon_failure', 'Failed Logon', 'TargetUserName'),
        '4648': ('evtx_explicit_credentials', 'Logon With Other Credentials', 'TargetUserName'),
        '4688': ('evtx_process_creation', 'Process Created', 'NewProcessName'),
        '4697': ('evtx_service_installed', 'Service Installed', 'ServiceName'),
        '4698': (_TASK, 'Scheduled Task Created', 'TaskName'),
        '4699': (_TASK, 'Scheduled Task Deleted', 'TaskName'),
        '4702': (_TASK, 'Scheduled Task Updated', 'TaskName'),
        '4719': ('evtx_audit_policy_changed', 'Audit Policy Changed', 'SubjectUserName'),
        '4720': ('evtx_account_created', 'User Account Created', 'TargetUserName'),
        '4722': (_ACCOUNT, 'User Account Enabled', 'TargetUserName'),
        '4723': (_ACCOUNT, 'Password Change Attempted', 'TargetUserName'),
        '4724': (_ACCOUNT, 'Password Reset Attempted', 'TargetUserName'),
        '4725': (_ACCOUNT, 'User Account Disabled', 'TargetUserName'),
        '4726': (_ACCOUNT, 'User Account Deleted', 'TargetUserName'),
        '4728': (_ACCOUNT, 'Member Added to Global Group', 'TargetUserName'),
        '4732': (_ACCOUNT, 'Member Added to Local Group', 'TargetUserName'),
        '4740': (_ACCOUNT, 'User Account Locked Out', 'TargetUserName'),
        '4756': (_ACCOUNT, 'Member Added to Universal Group', 'TargetUserName'),
        '4778': (_RDP, 'Remote Desktop Session Reconnected', 'AccountName'),
        '4779': (_RDP, 'Remote Desktop Session Disconnected', 'AccountName'),
        '4800': ('evtx_workstation_locked', 'Workstation Locked', 'TargetUserName'),
        '4801': ('evtx_workstation_unlocked', 'Workstation Unlocked', 'TargetUserName'),
    },
    'Service Control Manager': {
        '7036': ('evtx_service_state_change', 'Service State Changed', 'param1'),
        '7045': ('evtx_service_installed', 'Service Installed', 'ServiceName'),
    },
    'Microsoft-Windows-Eventlog': {
        '104': ('evtx_audit_log_cleared', 'Event Log Cleared', 'Channel'),
        '1102': ('evtx_audit_log_cleared', 'Audit Log Cleared', 'SubjectUserName'),
    },
    'EventLog': {
        '6005': (_POWER, 'Windows Started', None),
        '6006': (_POWER, 'Windows Shut Down', None),
        '6008': (_POWER, 'Unexpected Shutdown Recorded', None),
    },
    'Microsoft-Windows-Kernel-Power': {
        '41': (_POWER, 'Restarted Without a Clean Shutdown', None),
        '42': (_POWER, 'Entered Sleep', None),
    },
    'Microsoft-Windows-Power-Troubleshooter': {'1': (_POWER, 'Resumed From Sleep', None)},
    'User32': {'1074': (_POWER, 'Shutdown or Restart Requested', 'param7')},
    'Microsoft-Windows-TerminalServices-LocalSessionManager': {
        '21': (_RDP, 'Session Logon', 'User'),
        '23': (_RDP, 'Session Logoff', 'User'),
        '24': (_RDP, 'Session Disconnected', 'User'),
        '25': (_RDP, 'Session Reconnected', 'User'),
    },
    'Microsoft-Windows-TerminalServices-RemoteConnectionManager': {
        '1149': (_RDP, 'Remote Desktop Connection Accepted', 'Param1'),
    },
    'Microsoft-Windows-TaskScheduler': {
        '106': (_TASK, 'Scheduled Task Registered', 'TaskName'),
        '140': (_TASK, 'Scheduled Task Updated', 'TaskName'),
        '141': (_TASK, 'Scheduled Task Deleted', 'TaskName'),
    },
    'Microsoft-Windows-PowerShell': {'4104': ('evtx_powershell_script', 'PowerShell Script Run', 'Path')},
    'Microsoft-Windows-Windows Defender': {
        '1013': (_DEFENDER, 'Defender History Deleted', None),
        '1116': (_DEFENDER, 'Defender Found Malware', 'Threat Name'),
        '1117': (_DEFENDER, 'Defender Acted on Malware', 'Threat Name'),
        '5001': (_DEFENDER, 'Defender Real-Time Protection Turned Off', None),
        '5010': (_DEFENDER, 'Defender Scanning Turned Off', None),
    },
}
EVENT_IDS = {event_id for ids in EVENTS.values() for event_id in ids}

_LOGON_TYPES = {
    '2': 'at the keyboard', '3': 'network', '4': 'batch', '5': 'service', '7': 'unlock', '8': 'network, clear text',
    '9': 'new credentials', '10': 'Remote Desktop', '11': 'at the keyboard, cached',
}
# Fields that identify things only to Windows; all of them stay in `extra`.
_INTERNAL_FIELD = re.compile(r'(?:Sid|LogonId|Guid|GUID|ProcessId|KeyLength|Binary)$|^(?:LmPackageName|TransmittedServices)$')
_MAX_VALUE_FIELDS, _MAX_FIELD_LENGTH = 12, 2_000


# Windows keeps some 400 "Microsoft-Windows-..." logs. Only these can hold an
# event of EVENTS; every other file name (a renamed export too) is read.
_CHANNEL_WORDS = ('defender', 'kernel-power', 'power-troubleshooter', 'powershell', 'security-auditing',
                  'taskscheduler', 'terminalservices')


def is_event_log_candidate(name):
    name = name.lower()
    return name.endswith(EVTX_EXTENSION) and (
        not name.startswith('microsoft-windows-') or any(word in name for word in _CHANNEL_WORDS))


def find_evtx_files(root_dir):
    """Every event log under root_dir that can hold a listed event.
    Returns (paths, truncated)."""
    found = []
    walked = 0
    for root, dirs, files in walk_evidence(root_dir):
        dirs[:] = [d for d in dirs if d not in _SCAN_SKIP_DIR_NAMES and not d.endswith(_SCAN_SKIP_DIR_SUFFIXES)]
        for fname in files:
            walked += 1
            if walked > EVTX_SCAN_MAX_WALKED:
                return found, True
            if is_event_log_candidate(fname):
                found.append(os.path.join(root, fname))
                if len(found) >= EVTX_SCAN_MAX_CANDIDATES:
                    return found, True
    return found, False


def _event_data_dict(root_el):
    """The event's own fields as {name: value}: the <Data Name="X"> list of
    EventData, or the custom elements some providers put under UserData."""
    data = {}
    event_data = root_el.find('e:EventData', _NS)
    if event_data is not None:
        for number, d in enumerate(event_data.findall('e:Data', _NS), 1):
            # Older providers put their unnamed strings in one element, as markup.
            text = ' '.join(re.sub(r'</?string>', ' ', d.text or '').replace('\u200e', '').split())
            if d.get('Name') or text:
                data[d.get('Name') or f'param{number}'] = text
    user_data = root_el.find('e:UserData', _NS)
    if user_data is not None:
        for el in user_data.iter():
            if len(el) == 0 and (el.text or '').strip():
                data[el.tag.rsplit('}', 1)[-1]] = el.text.strip()
    return data


def _event_id(record, templates):
    """The record's Event ID without rendering it as XML, which takes about
    twenty times as long. Events are stored as a template plus values; where
    a template keeps its ID is worked out once and remembered in `templates`."""
    root = record.root()
    template = root.template_instance().template_offset()
    key = (record._chunk.offset(), template)
    if key not in templates:
        found = _EVENT_ID_TEMPLATE_RE.search(evtx_template_readable_view(root))
        templates[key] = (found.group(1), found.group(2)) if found else (None, None)
    fixed, index = templates[key]
    if fixed:
        return fixed
    if index is None:
        return _EVENT_ID_RE.search(record.xml()).group(1)
    return root.substitutions()[int(index)].string()


def _describe(event_data):
    shown = {k: v for k, v in event_data.items() if v and v != '-' and not v.startswith('%%') and not _INTERNAL_FIELD.search(k)}
    if 'LogonType' in shown:
        shown = {'LogonType': shown.pop('LogonType'), **shown}
        shown['LogonType'] += f" ({_LOGON_TYPES[shown['LogonType']]})" if shown['LogonType'] in _LOGON_TYPES else ''
    return ", ".join(f"{k}={v[:_MAX_FIELD_LENGTH]}" for k, v in list(shown.items())[:_MAX_VALUE_FIELDS])


def _parse_event(record, event_id):
    """The record for one event, or None when its provider gives this ID
    another meaning."""
    root = ET.fromstring(record.xml())
    provider = root.find('e:System/e:Provider', _NS)
    names = (provider.get('Name'), provider.get('EventSourceName')) if provider is not None else ()
    known = next((EVENTS[n][event_id] for n in names if event_id in EVENTS.get(n, ())), None)
    if known is None:
        return None
    artifact_type, label, title_field = known
    data = _event_data_dict(root)
    subject = data.get(title_field) or ''
    channel, computer = (root.findtext(f'e:System/e:{n}', '', _NS) for n in ('Channel', 'Computer'))
    try:
        timestamp = record.timestamp().timestamp()
    except Exception:
        timestamp = None
    return {
        "artifact_type": artifact_type, "title": f"{label}: {subject}" if subject else label, "url": "",
        "value": _describe(data) or channel, "timestamp": timestamp,
        "extra": {"event_id": event_id, "record_id": record.record_num(), "log": channel, "computer": computer,
                  **{k: v[:_MAX_FIELD_LENGTH] for k, v in data.items() if v and v != '-'}},
    }


def parse_evtx_file(path):
    """Every event of `path` listed in EVENTS, the newest
    EVTX_MAX_MATCHES_PER_TYPE of each type, oldest first. A damaged event is
    skipped without losing the others."""
    found, templates = [], {}
    try:
        with evtx.Evtx(path) as log:
            for i, record in enumerate(log.records()):
                if i >= EVTX_MAX_RECORDS_PER_FILE:
                    print(f"Warning: only the first {i:,} events of {path} were read")
                    break
                try:
                    event_id = _event_id(record, templates)
                except Exception:
                    continue
                if event_id in EVENT_IDS:
                    found.append((record.record_num(), event_id, record))
            # Newest first, so that a flood of one type drops its oldest.
            found.sort(key=lambda f: f[0], reverse=True)
            records, counts = [], {}
            full = set()
            for _number, event_id, record in found:
                if event_id in full:
                    continue
                try:
                    parsed = _parse_event(record, event_id)
                except Exception:
                    continue
                if parsed is None:
                    continue
                artifact_type = parsed["artifact_type"]
                counts[artifact_type] = counts.get(artifact_type, 0) + 1
                if counts[artifact_type] > EVTX_MAX_MATCHES_PER_TYPE:
                    full.add(event_id)
                    continue
                records.append(parsed)
    except Exception as e:
        print(f"Warning: could not parse event log {path}: {e}")
        return []
    records.reverse()
    return records
