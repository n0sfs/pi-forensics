"""What a case's recorded jobs are called and what they say about themselves,
for the report and the case Overview.

A case file records every job as an "event". Copying a drive or a phone makes
evidence. Running PhotoRec on that copy does not: it reads evidence that is
already listed. The report used to count and list both as evidence items, so a
USB stick with four recovery runs read as five items, four of them with "No
hash recorded" (2026-12-30)."""
import datetime
import os

RECOVERY_TOOLS = {
    "photorec": "PhotoRec file recovery",
    "extundelete": "extundelete file recovery",
    "foremost": "Foremost file recovery",
    "scalpel": "Scalpel file recovery",
    "recover_deleted": "Deleted file recovery (from the file system)",
    "triage_scan": "Triage scan (emails, links, numbers)",
}
TOOL_LABELS = {
    **RECOVERY_TOOLS,
    "dd": "Disk image, raw (dc3dd)", "raw": "Disk image, raw (dc3dd)", "dcfldd": "Disk image, raw (dcfldd)", "plain_dd": "Disk image, raw (dd)",
    "e01": "Disk image, E01", "aff": "Disk image, AFF", "ddrescue": "Disk image, raw (ddrescue)",
    "logical_acquisition": "Folder copy (logical)", "image_conversion": "Image conversion",
    "live_collection_import": "Live collection",
    "ios_backup": "iPhone or iPad backup",
    "android_pull": "Android file copy (adb pull)", "android_backup": "Android backup (adb backup)",
    "android_bugreport": "Android bug report", "android_physical": "Android disk image",
    "android_companion_extraction": "Android companion app extraction", "mtp_pull": "Phone file copy (MTP)",
}
DDRESCUE_PASSES = {"stage1_fast": "pass 1, fast copy", "stage2_trim": "pass 2, edge trimming",
                   "stage3_intensive": "pass 3, bad areas", "reverse": "reverse pass"}


def tool_label(event):
    """Plain name of the job. An unknown tool keeps its own name."""
    tool = str(event.get("tool") or "N/A")
    return TOOL_LABELS.get(tool, tool)


def continued_passes(events):
    """ddrescue passes whose image a later pass went on writing. The image on
    disk is the last pass's, so an earlier one has nothing left to check."""
    last = {output_path(e): e for e in events or [] if e.get("tool") == "ddrescue"}
    return [e for e in events or [] if e.get("tool") == "ddrescue" and last[output_path(e)] is not e]


def split_events(events):
    """(jobs that made evidence, the runs that did not), in order: recovery
    and scan runs, and ddrescue passes that a later pass continued."""
    events = events or []
    continued = {id(e) for e in continued_passes(events)}
    is_run = [e.get("tool") in RECOVERY_TOOLS or id(e) in continued for e in events]
    return [e for e, run in zip(events, is_run) if not run], [e for e, run in zip(events, is_run) if run]


def evidence_item_count(events):
    """How many different things were acquired: two copies of one phone under
    one Evidence ID are one item. A job with no ID counts on its own."""
    ids, unnamed = set(), 0
    for event in split_events(events)[0]:
        evidence_id = str((event.get("case_metadata") or {}).get("evidence_id") or "").strip().lower()
        if evidence_id:
            ids.add(evidence_id)
        else:
            unnamed += 1
    return len(ids) + unnamed


def _known(value):
    return "" if value in (None, "", "Unknown", "N/A") else str(value)


def _device_name(info):
    """'Google Pixel 8a', without the maker twice."""
    maker, model = _known(info.get("manufacturer")), _known(info.get("model")).replace("_", " ")
    return model if model.lower().startswith(maker.lower()) else f"{maker} {model}".strip()


def source_summary(event):
    """(what it was, model, serial, capacity) for the inventory table, with
    '' for what was not recorded."""
    drive = event.get("source_drive_telemetry") or {}
    if drive:
        size = drive.get("capacity_gb")
        return (_known(drive.get("device_path")), _known(drive.get("vendor_model")),
                _known(drive.get("serial_number")), f"{size} GiB" if size not in (None, "", "N/A") else "")
    params = event.get("acquisition_parameters") or {}
    serial = _known(event.get("device_serial")) or _known(event.get("device_udid"))
    info = event.get("device_info") or {}
    if serial or params.get("platform") in ("Android", "iOS"):
        kind = "Android device" if params.get("platform") == "Android" else "iPhone or iPad" if params.get("platform") == "iOS" else "Phone"
        size = _known(info.get("storage_capacity_gb"))
        return kind, _device_name(info), serial, f"{size} GiB" if size else ""
    hosts = [str(r.get("hostname")) for r in params.get("collected_from") or [] if isinstance(r, dict) and r.get("hostname")]
    kind = {"logical_acquisition": "Folders", "image_conversion": "Image file",
            "live_collection_import": "Running computer" + ("s" if len(hosts) > 1 else "")}.get(event.get("tool"), "")
    return kind, ", ".join(hosts), "", ""


def source_facts(event, smart_text):
    """[(label, value)] describing what was copied, or [] when nothing about
    it was recorded. `smart_text` turns the drive's own health flag into words."""
    drive = event.get("source_drive_telemetry") or {}
    if drive:
        size = drive.get("capacity_bytes")
        capacity = f"{drive.get('capacity_gb')} GiB" if drive.get("capacity_gb") not in (None, "", "N/A") else "N/A"
        if isinstance(size, int) and size:
            capacity += f" ({size:,} bytes)"
        return [("Device", str(drive.get("device_path"))), ("Capacity", capacity),
                ("Model", str(drive.get("vendor_model"))), ("Serial", str(drive.get("serial_number"))),
                ("SMART status", smart_text(drive.get("smart_healthy")))]
    kind, model, serial, capacity = source_summary(event)
    info = event.get("device_info") or {}
    params = event.get("acquisition_parameters") or {}
    facts = []
    if serial or model or capacity:
        is_live = event.get("tool") == "live_collection_import"
        version = _known(info.get("android_version")) or _known(info.get("ios_version"))
        system = f"{'Android' if _known(info.get('android_version')) else 'iOS'} {version}" if version else ""
        build = _known(info.get("build_id")) or _known(info.get("build_version"))
        facts = [("Device", kind), ("Computer" if is_live else "Model", model), ("Serial or UDID", serial), ("Capacity", capacity),
                 ("System", f"{system} (build {build})" if system and build else system),
                 ("Name", _known(info.get("name"))), ("IMEI", _known(info.get("imei")))]
        for run in params.get("collected_from") or []:
            if isinstance(run, dict) and run.get("collected_at"):
                facts.append((f"Collected, {run.get('hostname')}", f"{run['collected_at']} (that computer's clock)"))
    for folder in (params.get("selected_folders") or [])[:20]:
        facts.append(("Folder copied", str(folder)))
    if params.get("source_image_path"):
        facts.append(("Converted from", str(params["source_image_path"])))
    return [(k, v) for k, v in facts if v]


def format_duration(seconds):
    if not isinstance(seconds, (int, float)) or seconds < 0:
        return ""
    if seconds < 60:
        return f"{int(seconds)} s" if seconds >= 1 else "under 1 s"
    minutes, secs = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min" if hours else f"{minutes} min {secs} s"


def finished_at(event):
    """Start plus the recorded run time, as the case file writes times."""
    seconds = event.get("execution_time_seconds")
    try:
        start = datetime.datetime.strptime(str(event.get("timestamp_start")), "%Y-%m-%d %H:%M:%S")
        return (start + datetime.timedelta(seconds=float(seconds))).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OverflowError):
        return ""


def output_path(event):
    params = event.get("acquisition_parameters") or {}
    return str(params.get("output_image_path") or params.get("output_container_path") or params.get("output_destination") or "")


def _unread_text(params):
    """What ddrescue could not read. 0 is worth stating: it means all of it."""
    unread = params.get("unread_bytes")
    if not isinstance(unread, int):
        return ""
    if not unread:
        return "nothing, every area was read"
    areas = params.get("unread_areas")
    return f"{unread:,} bytes" + (f" in {areas:,} area{'s' if areas != 1 else ''}" if areas else "") + ", left as zeros in the image"


def method_facts(event):
    """[(label, value)] for how the copy was made. Values that were not
    recorded are left out rather than printed as N/A."""
    params = event.get("acquisition_parameters") or {}
    size = event.get("output_size_bytes") or params.get("total_bytes")
    ended = finished_at(event)
    took = format_duration(event.get("execution_time_seconds"))
    count = params.get("file_count")
    facts = [
        ("Method", tool_label(event)),
        ("Status", str(event.get("acquisition_status") or "UNKNOWN")),
        ("Started", str(event.get("timestamp_start") or "")),
        ("Finished", f"{ended} ({took})" if ended and took else ended),
        ("Examiner", _known((event.get("case_metadata") or {}).get("examiner"))),
        ("Files", f"{count:,}" if isinstance(count, int) else ""),
        ("Size", f"{size:,} bytes" if isinstance(size, int) and size else ""),
        ("Not read", _unread_text(params)),
        ("Saved as", os.path.basename(output_path(event).rstrip("/"))),
        ("File list", os.path.basename(str(params.get("manifest_path") or ""))),
        ("Command", str(params.get("execution_command") or "")),
        ("BitLocker recovery key or password", str(params.get("bitlocker_key") or "")),
    ]
    return [(k, v) for k, v in facts if v]


# What re-checking a run's recovered files found, in the words of the run line.
RUN_CHECK_TEXT = {"match": "files unchanged when checked", "match_manifest": "file list unchanged when checked",
                  "mismatch": "RECOVERED FILES CHANGED OR MISSING when checked", "missing_file": "FILE LIST MISSING when checked",
                  "read_error": "files could not be read when checked"}


def run_line(event, check=None, checked_at=None):
    """One line for a recovery or scan run. `check` is the result of Verify
    All Evidence for it, if there is one."""
    params = event.get("acquisition_parameters") or {}
    source = os.path.basename(str(params.get("source") or ""))
    parts = [str(event.get("timestamp_start") or "no date"), tool_label(event)]
    if source:
        parts.append(f"on {source}")
    elif params.get("strategy"):
        parts.append(DDRESCUE_PASSES.get(params["strategy"], str(params["strategy"])))
    parts.append(str(event.get("acquisition_status") or "UNKNOWN"))
    size = event.get("output_size_bytes")
    if isinstance(size, int) and size:
        parts.append(f"{size:,} bytes written")
    if isinstance(params.get("file_count"), int):
        parts.append(f"{params['file_count']:,} file{'s' if params['file_count'] != 1 else ''}")
    summary = event.get("triage_summary")
    if isinstance(summary, dict):
        found = [f"{n:,} {name.replace('_', ' ').removesuffix('s') if n == 1 else name.replace('_', ' ')}" for name, n in summary.items() if n]
        parts.append("found " + ", ".join(found) if found else "found nothing")
    folder = os.path.basename(output_path(event).rstrip("/"))
    if folder:
        parts.append(f"in {folder}")
    list_hash = (event.get("computed_verification_hashes") or {}).get("sha256")
    if params.get("manifest_path") and list_hash:
        parts.append(f"every file hashed in {os.path.basename(str(params['manifest_path']))} (SHA-256 {list_hash})")
    if check in RUN_CHECK_TEXT:
        parts.append(RUN_CHECK_TEXT[check] + (f" {checked_at}" if checked_at else ""))
    return ", ".join(parts)
