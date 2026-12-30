"""The Auto Analyze steps: their names, and which ones run by default, for a
disk image and for a folder or single file.

One list for the two workers that run them (routes/image_browser.py and
routes/file_explorer.py), the automatic run after an acquisition
(routes/acquisition.py) and the Analysis Coverage screen (routes/case_index.py).
"""
import os

from core.evidence_profile import classify_evidence_folder
from core.tsk_utils import classify_image_profile

IMAGE_STEP_LABELS = {
    "hash_manifest": "Hash Manifest (SHA256)",
    "file_types": "Files Whose Type Does Not Match Their Name",
    "registry": "Registry Hives (incl. Amcache)",
    "evtx": "Event Logs",
    "prefetch": "Prefetch Files",
    "recyclebin": "Recycle Bin",
    "browser_artifacts": "Browser Artifacts (Chrome/Firefox/Safari)",
    "jumplists": "Jump Lists (Automatic + Custom Destinations)",
    "scheduled_tasks": "Scheduled Tasks",
    "srum": "SRUM (Application/Network Usage History)",
    "webcache": "Legacy IE/Edge WebCache (WebCacheV01/V24.dat)",
    "winsearch": "Windows Search Index (Windows.edb)",
    "windows_activity": "Windows Notifications & Timeline",
    "powershell_history": "PowerShell Console History (PSReadLine)",
    "linux_artifacts": "Linux Artifacts (logins, shell history, packages, cron, systemd, SSH keys, accounts)",
    "macos_artifacts": "macOS Artifacts (launch items, downloads, app usage, permissions, installs)",
    "yara_sweep": "YARA Rule Sweep (Whole Image)",
    "keyword_scan": "Structured-Data Keyword Scan (emails/URLs/IPs/card numbers/phone numbers)",
    "recover_deleted": "Recover Deleted Files (Filesystem-Aware)",
    "android_artifacts": "Android SMS/Contacts/Call Log (rooted physical images only)",
    "firewall_log": "Windows Firewall Log (pfirewall.log, off by default)",
    "bits": "BITS Job Queue (qmgr.db)",
    "rdp_bitmap_cache": "RDP Bitmap Cache (metadata only, off by default)",
}

_WINDOWS_PARSERS = ["registry", "evtx", "prefetch", "recyclebin", "browser_artifacts", "jumplists", "scheduled_tasks",
                    "srum", "webcache", "winsearch", "windows_activity", "powershell_history"]
_WINDOWS_EXTRA_PARSERS = ["firewall_log", "bits", "rdp_bitmap_cache"]

# yara_sweep and keyword_scan suit every system. yara_sweep reports a plain
# "no rulesets configured" on a station that has none.
IMAGE_DEFAULT_STEPS = {
    "windows": ["hash_manifest", "file_types", *_WINDOWS_PARSERS, "yara_sweep", "keyword_scan"],
    "linux": ["hash_manifest", "file_types", "linux_artifacts", "browser_artifacts", "yara_sweep", "keyword_scan"],
    "macos": ["hash_manifest", "file_types", "macos_artifacts", "browser_artifacts", "yara_sweep", "keyword_scan"],
    # A stick, card or external drive: no operating system to parse, and the
    # deleted files are usually the question.
    "storage": ["hash_manifest", "file_types", "recover_deleted", "recyclebin", "yara_sweep", "keyword_scan"],
}
# Opt-in: recover_deleted writes files in bulk; android_artifacts cannot be
# told from any other ext4 image; firewall_log and rdp_bitmap_cache find
# nothing on most computers; bits has not been checked on a real file.
IMAGE_EXTRA_STEPS = {
    "windows": ["recover_deleted", *_WINDOWS_EXTRA_PARSERS],
    "linux": ["recover_deleted", "android_artifacts"],
    "macos": ["recover_deleted"],
    "storage": ["evtx", "browser_artifacts", "powershell_history"],
}

FOLDER_STEP_LABELS = {
    **{key: label for key, label in IMAGE_STEP_LABELS.items()
       if key not in ("yara_sweep", "keyword_scan", "recover_deleted")},
    "hash_manifest": "Hash Manifest (Integrity)",
    "android_artifacts": "Messages, Contacts & Calls (built-in parser)",
    "aleapp_scan": "ALEAPP Artifact Scan",
    "mvt_scan": "MVT Spyware/IOC Scan",
    "whatsapp_decrypt_parse": "WhatsApp Decrypt & Parse (opt-in, needs a previously-pulled key)",
    "geolocation_export": "Geolocation Export (EXIF, Photos/Videos)",
    "android_backup_extract": "Extract All Files (Android Backup)",
    "android_backup_parse": "Parse SMS/MMS (Android Backup)",
    "bugreport_parse": "Parse adb bugreport",
}

# target kind -> (steps that run by default, optional steps)
FOLDER_STEPS = {
    # aleapp_scan is slow but is the main source of Android records, and photos
    # are the main source of locations. whatsapp_decrypt_parse searches the
    # whole tree for a key that may not be there.
    "pull_folder": (["hash_manifest", "file_types", "android_artifacts", "geolocation_export", "aleapp_scan", "mvt_scan"],
                    ["whatsapp_decrypt_parse"]),
    "backup_file": (["android_backup_extract", "android_backup_parse", "mvt_scan"], []),
    "bugreport_file": (["bugreport_parse"], []),
    "windows_folder": (["hash_manifest", "file_types", *_WINDOWS_PARSERS], [*_WINDOWS_EXTRA_PARSERS, "geolocation_export"]),
    "linux_folder": (["hash_manifest", "file_types", "linux_artifacts", "browser_artifacts"], ["geolocation_export"]),
    "macos_folder": (["hash_manifest", "file_types", "macos_artifacts", "browser_artifacts"], ["geolocation_export"]),
    # No file_types: an iPhone backup names its files by hash, without extensions.
    "ios_folder": (["hash_manifest", "android_artifacts", "mvt_scan"], ["geolocation_export"]),
    "unknown": ([], []),
}


def folder_target_kind(path, profile=None):
    """The FOLDER_STEPS key for a folder or single file. `profile` is the
    examiner's own choice, which wins over what the folder looks like."""
    if not os.path.isdir(path):
        extension = os.path.splitext(path)[1].lower()
        return {'.ab': "backup_file", '.zip': "bugreport_file"}.get(extension, "unknown")
    profile = (profile or '').removeprefix('mobile_') or classify_evidence_folder(path)
    return {'windows': "windows_folder", 'linux': "linux_folder", 'macos': "macos_folder",
            'ios': "ios_folder"}.get(profile, "pull_folder")


_image_profiles = {}


def _image_profile(path):
    """classify_image_profile(), remembered until the file changes: the
    coverage list asks for every image of a case each time it opens."""
    try:
        stat = os.stat(path)
    except OSError:
        return "unknown"
    key = (path, stat.st_size, stat.st_mtime_ns)
    if key not in _image_profiles:
        if len(_image_profiles) > 500:
            _image_profiles.clear()
        _image_profiles[key] = classify_image_profile(path)["profile"]
    return _image_profiles[key]


def steps_for_evidence(path, kind, tool=''):
    """{"profile", "step_labels", "default_steps", "optional_steps"} for one
    acquired item. An item whose system is not known gets only the steps that
    suit any system by default."""
    if kind == 'disk_image':
        profile = _image_profile(path)
        labels = IMAGE_STEP_LABELS
        if profile == 'mixed':
            default = list(dict.fromkeys(s for system in ('windows', 'linux') for s in IMAGE_DEFAULT_STEPS[system]))
            optional = [s for s in labels if s not in default]
        elif profile in IMAGE_DEFAULT_STEPS:
            default, optional = IMAGE_DEFAULT_STEPS[profile], IMAGE_EXTRA_STEPS[profile]
        else:
            default = ["hash_manifest", "file_types", "yara_sweep", "keyword_scan"]
            optional = [s for s in labels if s not in default]
    else:
        labels = FOLDER_STEP_LABELS
        tool = tool or ''
        if tool == 'ios_backup':
            profile = 'ios'
        elif tool.startswith('android_'):
            profile = 'android'
        else:
            profile = classify_evidence_folder(path) if os.path.isdir(path) else None
        if profile or not os.path.isdir(path):
            default, optional = FOLDER_STEPS[folder_target_kind(path, profile)]
        else:
            default, optional = ["hash_manifest", "file_types"], ["geolocation_export"]
        if profile == 'ios':
            labels = {**labels, "aleapp_scan": "iLEAPP Artifact Scan"}
            default = [*default, "aleapp_scan"]
    return {"profile": profile or "unknown", "step_labels": labels,
            "default_steps": list(default), "optional_steps": list(optional)}


# what a step counted -> (one, several)
_COUNTED = {
    "records": ("record", "records"),
    "hashed": ("file hashed", "files hashed"),
    "hits": ("search hit", "search hits"),
    "recovered": ("deleted file recovered", "deleted files recovered"),
    "located": ("photo or video with a location", "photos or videos with a location"),
}


def _step_numbers(result):
    counts = result.get("counts")
    return {"records": sum(v for v in counts.values() if isinstance(v, int)) if isinstance(counts, dict) else 0,
            "hashed": result.get("files_hashed") or result.get("file_count") or 0,
            "hits": result.get("total_hits") or 0,
            "recovered": result.get("files_recovered") or 0,
            "located": result.get("points_found") or 0}


def _phrases(numbers):
    return ", ".join(f"{n:,} {_COUNTED[k][n != 1]}" for k, n in numbers.items() if n)


def describe_step_result(result):
    """' 1,204 records.' for one finished step's log line; a parser that ran and
    found nothing says so, since "complete" alone reads as if it found something."""
    found = _phrases(_step_numbers(result))
    if found:
        return f" {found}."
    known = ("counts", "files_hashed", "file_count", "total_hits", "files_recovered", "points_found")
    return " Nothing found." if any(k in result for k in known) else ""


def summarize_run(step_results):
    """One line for the finish message: what the whole run produced."""
    totals = dict.fromkeys(_COUNTED, 0)
    for r in step_results:
        if r["status"] == "ok" and isinstance(r.get("detail"), dict):
            for k, v in _step_numbers(r["detail"]).items():
                totals[k] += v
    found = _phrases(totals)
    failed = [r["step"].replace("_", " ") for r in step_results if r["status"] == "error"]
    line = f"{sum(1 for r in step_results if r['status'] == 'ok')} of {len(step_results)} steps ran"
    line += f": {found}." if found else "; nothing was found."
    return line + (f" Did not run: {', '.join(failed)} (see the log)." if failed else "")


def finished_status(step_results):
    """The job status for a run that reached its last step."""
    failed = sum(1 for r in step_results if r["status"] == "error")
    if failed:
        return f"Completed with warnings - {failed} step{'s' if failed != 1 else ''} did not run (see the log)"
    if any(r.get("incomplete") for r in step_results):
        return "Completed - not everything was searched (see the log)"
    return "Completed Successfully"
