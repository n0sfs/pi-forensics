"""What identifies a source drive, and what its SMART data says.

The drive panel and the case record both come from here, so the record can
never disagree with what the examiner saw. Most USB sticks and many USB
adapters answer no SMART query at all: their maker, model and serial number
come from the kernel instead (the same values the drive list shows, and the
serial Windows records under USBSTOR). They used to be recorded as "Generic
Storage Media, serial N/A", with 0 reallocated and 0 pending sectors that
nobody had measured."""
import json
import subprocess

from core.priv import priv_argv


def _kernel_identity(device):
    try:
        res = subprocess.run(['lsblk', '-J', '-b', '-d', '-o', 'VENDOR,MODEL,SERIAL', device],
                             capture_output=True, text=True, timeout=10)
        dev = (json.loads(res.stdout)['blockdevices'] or [{}])[0] if res.returncode == 0 else {}
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        dev = {}
    vendor, model, serial = ((dev.get(k) or '').strip() for k in ('vendor', 'model', 'serial'))
    if vendor and vendor.upper() != 'ATA' and vendor.lower() not in model.lower():
        model = f"{vendor} {model}".strip()
    return model, serial


def _smart_report(device):
    try:
        # A timeout, because smartctl can hang on some USB-SATA bridges while
        # the station's one job slot is already claimed.
        res = subprocess.run(priv_argv("smart", device, legacy=["sudo", "/usr/sbin/smartctl", "-a", "-j", device]),
                             capture_output=True, text=True, timeout=15)
        data = json.loads(res.stdout) if res.stdout else {}
    except (OSError, subprocess.SubprocessError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _smart_counter(data, attr_id):
    """The raw value of one ATA SMART attribute, None when not reported."""
    for attr in (data.get('ata_smart_attributes') or {}).get('table') or []:
        if attr.get('id') == attr_id:
            return (attr.get('raw') or {}).get('value')
    return None


def read_drive_telemetry(device):
    """Identity and health of a whole-disk device. Anything the drive did not
    report is None (serial_number: 'N/A', as the reports print it)."""
    data = _smart_report(device)
    kernel_model, kernel_serial = _kernel_identity(device)
    model = data.get('model_name') or kernel_model or "Unknown model"
    family = data.get('model_family') or data.get('family_name')
    hours = (data.get('power_on_time') or {}).get('hours')
    return {
        "vendor_model": f"{family} ({model})" if family and family.lower() not in model.lower() else model,
        "serial_number": data.get('serial_number') or kernel_serial or 'N/A',
        "smart_healthy": (data.get('smart_status') or {}).get('passed'),
        "temperature_celsius": (data.get('temperature') or {}).get('current'),
        "power_on_hours": hours if hours is not None else _smart_counter(data, 9),
        "reallocated_sectors": _smart_counter(data, 5),
        "pending_sectors": _smart_counter(data, 197),
        "protocol": (data.get('device') or {}).get('protocol') or '',
        "device_type": (data.get('device') or {}).get('type') or '',
    }
