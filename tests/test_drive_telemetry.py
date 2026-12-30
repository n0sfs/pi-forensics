"""core/drive_telemetry.py: a drive that answers no SMART query is still
identified, and what it did not report is not recorded as zero."""
import json
from unittest import mock

from core import drive_telemetry


def _run(lsblk, smart):
    def fake(argv, **kw):
        text = lsblk if argv[0] == "lsblk" else smart
        return mock.Mock(returncode=0, stdout=text, stderr="")
    return mock.patch.object(drive_telemetry.subprocess, "run", side_effect=fake)


def _lsblk(**dev):
    return json.dumps({"blockdevices": [dev]})


def test_a_usb_stick_without_smart_is_identified_by_the_kernel():
    with _run(_lsblk(vendor="SanDisk ", model="Ultra Fit", serial="4C5300"), "{}"):
        t = drive_telemetry.read_drive_telemetry("/dev/sdz")
    assert (t["vendor_model"], t["serial_number"]) == ("SanDisk Ultra Fit", "4C5300")
    assert t["reallocated_sectors"] is None and t["pending_sectors"] is None and t["smart_healthy"] is None


def test_smart_values_win_and_a_measured_zero_stays_zero():
    smart = json.dumps({
        "model_name": "WDC WD10", "serial_number": "WD-1", "smart_status": {"passed": True},
        "power_on_time": {"hours": 0},
        "ata_smart_attributes": {"table": [{"id": 5, "raw": {"value": 0}}, {"id": 197, "raw": {"value": 3}}]}})
    with _run(_lsblk(vendor="ATA", model="WDC WD10", serial="adapter"), smart):
        t = drive_telemetry.read_drive_telemetry("/dev/sda")
    assert (t["vendor_model"], t["serial_number"], t["power_on_hours"]) == ("WDC WD10", "WD-1", 0)
    assert (t["reallocated_sectors"], t["pending_sectors"]) == (0, 3)


def test_unusable_tool_output_is_not_an_error():
    for text in ("", "not json", "1000000", "[]"):
        with _run(text, text):
            assert drive_telemetry.read_drive_telemetry("/dev/sda")["serial_number"] == "N/A"
