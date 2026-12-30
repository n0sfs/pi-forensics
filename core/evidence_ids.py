"""Which Evidence ID a job records when the examiner leaves the field blank.

Every start route used to fall back to a fixed 'ITEM-01'. The page offered
"ITEM-02 (next free)" as the blank field's hint, but Start still sent ITEM-01:
the second acquisition of every case was refused, and a phone or a recovery
run from ITEM-02's image was filed under ITEM-01 - the wrong exhibit."""
import json
import os
import re

from core.paths import sanitize_case_slug, case_consolidated_path


def _case_events(dest_path):
    """This case's recorded events, [] when there is no readable case file -
    only used to choose a default, so a damaged file must not stop a job here."""
    try:
        with open(case_consolidated_path(dest_path)) as f:
            events = json.load(f).get('events')
    except (OSError, ValueError, TypeError, AttributeError):
        return []
    return [e for e in events if isinstance(e, dict)] if isinstance(events, list) else []


def _event_evidence_id(event):
    return sanitize_case_slug(str((event.get('case_metadata') or {}).get('evidence_id') or ''))


def next_evidence_id(dest_path, case_num, label='ITEM'):
    """One past the highest `label` number used in this folder's file names or in
    the case's recorded events."""
    numbered = re.compile(rf'^{re.escape(label)}-(\d+)', re.IGNORECASE)
    used = 0
    prefix = f"{case_num}_"
    try:
        names = os.listdir(dest_path)
    except OSError:
        names = []
    candidates = [n[len(prefix):] for n in names if n.startswith(prefix)]
    candidates += [_event_evidence_id(e) or '' for e in _case_events(dest_path)]
    for candidate in candidates:
        m = numbered.match(candidate)
        if m:
            used = max(used, int(m.group(1)))
    return f"{label}-{used + 1:02d}"


def _id_of_source_image(dest_path, source):
    """The Evidence ID already recorded for this image file, if any."""
    real = os.path.realpath(source)
    for event in _case_events(dest_path):
        output = (event.get('acquisition_parameters') or {}).get('output_image_path')
        if output and os.path.realpath(str(output)) == real:
            return _event_evidence_id(event)
    return None


def _id_of_device(dest_path, device_id):
    """The Evidence ID an earlier job in this case recorded for the same phone
    or drive, by serial number / UDID."""
    for event in reversed(_case_events(dest_path)):
        known = (event.get('device_serial'), event.get('device_udid'),
                 (event.get('source_drive_telemetry') or {}).get('serial_number'))
        if device_id in known:
            return _event_evidence_id(event)
    return None


def resolve_evidence_id(metadata, dest_path, case_num, source=None, device_id=None):
    """The examiner's own Evidence ID, or the right default: the ID already
    recorded for the image or device being worked on, else the next free one.
    Written back into `metadata`, which is what the case record stores."""
    evidence_id = sanitize_case_slug(metadata.get('evidence_id'))
    if not evidence_id and source and os.path.isfile(source):
        evidence_id = _id_of_source_image(dest_path, source)
    if not evidence_id and device_id and device_id != 'N/A':
        evidence_id = _id_of_device(dest_path, device_id)
    if not evidence_id:
        evidence_id = next_evidence_id(dest_path, case_num)
    metadata['evidence_id'] = evidence_id
    return evidence_id
