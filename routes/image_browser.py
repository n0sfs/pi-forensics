"""Sleuth Kit (pytsk3) Image Browser: browse/search/timeline/preview/hex/
extract inside an acquired disk image, plus the whole-image analysis
actions that operate directly on an unmounted image (Geolocation KML
export, Hash Manifest, filesystem-aware Triage Scan, Binwalk, Strings,
ExifTool, and filesystem-aware deleted-file recovery). Everything here
only ever reads the image file - nothing writes to evidence except a
file the examiner explicitly extracts/recovers.

/api/case_index/* (a separate, closely-related but functionally distinct
concern - the per-case SQLite tag/analysis index, not image browsing
itself) lives in routes/case_index.py, not here - see that file's own
docstring for why it's split out despite sitting physically interleaved
with this block in the original app.py.

Part of the app.py -> core/ + routes/ split. See the dated CLAUDE.md
entry for this refactor.
"""
import contextlib
import os
import io
import re
import glob
import time
import json
import base64
import hashlib
import shutil
import sqlite3
import tempfile
import subprocess
import threading
import uuid

import pytsk3
from flask import Blueprint, jsonify, request, g

from core.auth import requires_auth, requires_permission, _effective_client_ip
from core.file_type_check import HEADER_BYTES, Tally, check_file, expected_type
from core.folder_manifest import write_folder_manifest
from core.image_io import open_tsk_image, pyewf
from core.paths import (closed_case_refusal, 
    safe_path, log_chain_of_custody, case_consolidated_path, classify_extension,
    is_valid_block_device_or_partition, path_is_within,
)
from core.config import EVIDENCE_ROOT, ALLOWED_HASH_ALGOS, load_hash_list_sets, get_hash_lists, load_yara_ruleset_sources, get_yara_rulesets, get_url_lists, load_url_list_sets, IMPORT_CHECK_ONLY
import yara
from core.jobs import (mark_job_slot_claimed, 
    job_lock, current_job, update_job, snapshot_job, _SERVICE_ACCOUNT_NAME,
    begin_suppress_active_false, end_suppress_active_false, job_stop_requested, _case_upsert_event,
)
from core.report_events import RECOVERY_TOOLS
from core.tsk_utils import (FAT_TIME_IS, fat_volume_type,
    _tsk_walk, _tsk_resolve_filesystems, _tsk_entry_dict, _FAT_FS_TYPES,
    _tsk_open_fs, _tsk_list_dir, _tsk_stream_file, _tsk_parse_inode,
    TSK_MAX_TIMELINE_ENTRIES, ImageUnreadable, TskShortRead, walk_incomplete_notes,
)
from core.geo_utils import GEO_IMAGE_EXTENSIONS, EXIF_GEO_TAGS, _geo_points_from_exiftool_entries, _build_geo_kml
from core.decrypted_sources import get_decrypted_source_kind
from core.case_file import _read_case_file, refuses_closed_case_work
from core.strings_utils import strings_first_lines, format_strings_output, run_capped
from core.case_index_db import (
    build_scan_patterns, resolve_scan_category_label, scan_match_is_reportable,
    case_index_db_path, _case_index_connect, _record_analysis_result, _auto_tag_case_artifact,
    _record_parsed_artifacts, carry_over_image_tags_to_extracted_file,
)
from core.browser_artifacts import (
    BROWSER_ARTIFACT_FILENAMES, BROWSER_ARTIFACT_SCAN_MAX_CANDIDATES, parse_browser_profile_file,
    _open_sqlite_readonly,
)
from core.registry_log_utils import is_dirty_hive
from core.registry_utils import REGISTRY_HIVE_FILENAMES, REGISTRY_SCAN_MAX_CANDIDATES, parse_registry_hive_file
from core.crypto_artifacts import (
    CRYPTO_WALLET_MAX_CANDIDATES, parse_crypto_wallet_file, is_crypto_wallet_candidate,
)
from core.mobile_artifacts import find_mobile_backup_manifest, parse_mobile_backup_manifest
from core.evtx_utils import EVTX_SCAN_MAX_CANDIDATES, is_event_log_candidate, parse_evtx_file
from core.prefetch_utils import PREFETCH_SCAN_MAX_CANDIDATES, is_program_run_candidate, parse_prefetch_file
from core.thumbcache_utils import (
    THUMBCACHE_FILENAME_RE, THUMBCACHE_IDX_FILENAME, THUMBCACHE_SCAN_MAX_CANDIDATES,
    extract_thumbcache_entries, parse_thumbcache_container_header,
)
from core.stickynotes_utils import (
    STICKY_NOTES_FILENAME, STICKY_NOTES_SCAN_MAX_CANDIDATES,
    parse_sticky_notes_directory, sticky_notes_canonical_filename,
)
from core.windows_activity_utils import (
    WINDOWS_ACTIVITY_SCAN_MAX_CANDIDATES,
    parse_windows_activity_file, windows_activity_canonical_filename, windows_activity_base_name,
)
from core.auto_analyze_steps import (IMAGE_DEFAULT_STEPS, IMAGE_EXTRA_STEPS, IMAGE_STEP_LABELS,
                                     describe_step_result, finished_status, summarize_run)
from core.srum_utils import SRUM_FILENAME, SRUM_SCAN_MAX_CANDIDATES, parse_srum_file
from core.winsearch_utils import WINSEARCH_FILENAME, WINSEARCH_SCAN_MAX_CANDIDATES, parse_winsearch_file
from core.webcache_utils import WEBCACHE_FILENAMES, WEBCACHE_SCAN_MAX_CANDIDATES, parse_webcache_file
from core.bits_utils import BITS_FILENAME, BITS_SCAN_MAX_CANDIDATES, parse_bits_file
from core.rdp_bitmap_cache_utils import (
    RDP_BITMAP_CACHE_SCAN_MAX_CANDIDATES, parse_rdp_bitmap_cache_file,
    RDP_BITMAP_CACHE_FILENAME_RE, RDP_BITMAP_CACHE_PARENT_DIR_HINT,
)
from core.ocr_utils import run_ocr_on_image
from core.video_keyframe_utils import generate_video_contact_sheet
from core.powershell_history_utils import (
    POWERSHELL_HISTORY_PARENT_DIR_NAME, POWERSHELL_HISTORY_FILENAME_SUFFIX,
    POWERSHELL_HISTORY_SCAN_MAX_CANDIDATES, parse_powershell_history_file,
)
from core.firewall_log_utils import FIREWALL_LOG_FILENAMES, FIREWALL_LOG_SCAN_MAX_CANDIDATES, parse_firewall_log_file
from core.macos_launchd_utils import (
    LAUNCHD_SCAN_MAX_CANDIDATES, is_macos_artifact_candidate, parse_macos_artifact_file,
)
from core.scheduled_tasks_utils import (
    SCHEDULED_TASKS_MAX_CANDIDATES, is_scheduled_task_candidate, parse_scheduled_task_file,
)
from core.jumplist_utils import (
    JUMPLIST_AUTOMATIC_EXTENSION, JUMPLIST_CUSTOM_EXTENSION, JUMPLIST_SCAN_MAX_CANDIDATES, parse_jumplist_file,
)
from core.recyclebin_utils import RECYCLEBIN_SCAN_MAX_CANDIDATES, is_recyclebin_metadata, parse_recyclebin_file
from core.mft_utils import analyze_mft_file
from core.usnjrnl_utils import parse_usnjrnl_stream
from core.email_utils import parse_email_file
from core.fuzzy_hash_utils import compute_tlsh_hash
from core.vshadow_utils import list_shadow_copies, materialize_shadow_copy
from core.linux_artifacts import (
    LINUX_ARTIFACT_IMAGE_MATCHERS, LINUX_ARTIFACT_DEFAULT_TYPES, LinuxArtifactSelector, parse_linux_artifact,
)
from core.android_artifacts import (
    ANDROID_ARTIFACT_DB_FILENAMES, ANDROID_SCAN_MAX_CANDIDATES, parse_android_artifact_file,
)

LINUX_ARTIFACT_IMAGE_MAX_CANDIDATES = 3_000  # all types together; each type also has its own cap
from core.lnk_utils import parse_lnk_file
from core.android_backup_utils import (
    extract_parsed_artifact_records_from_backup, AndroidBackupError, AndroidBackupPasswordError,
)

image_browser_bp = Blueprint('image_browser', __name__)


# One app-wide answer for an image the Sleuth Kit could not open at all
# (core/tsk_utils.py ImageUnreadable, 2026-10-02) rather than a try/except in
# each of the ~40 routes that resolve an image's filesystems - registered
# app-wide from here because this blueprint owns the in-image layer. "No
# recognized filesystem found" is a different answer, about an image that WAS
# read; until this existed, an unreadable image got that answer too.
@image_browser_bp.app_errorhandler(ImageUnreadable)
def _handle_unreadable_image(e):
    return jsonify({"success": False, "image_unreadable": True,
                    "error": f"{e} Nothing in it was searched or changed."}), 422

# --- Live Device Preview: browse a raw block device read-only, before it's
# ever acquired (FTK Imager's "Preview" feature). The unprivileged gunicorn
# worker this app runs as has no reliable read access to a block device
# node today - confirmed there's no existing privilege-bridging mechanism
# for it (the BitLocker dislocker mount does NOT solve this: its decrypted
# file is only ever read by another *sudo'd* tool, never by this
# unprivileged process itself). The bridge here is deliberately the
# smallest possible one: a temporary, reversible ACL read grant on exactly
# one device node (`sudo setfacl -m u:<service_user>:r <device>`), revoked
# again on exit or by the idle-sweep below - never a write grant, and the
# device is already hardware read-only via the existing udev
# `blockdev --setro` rule regardless, so even a bug here can't result in a
# write to evidence.
device_previews_lock = threading.Lock()
active_device_previews = {}  # device_path -> {granted_at, last_activity}
DEVICE_PREVIEW_IDLE_SECONDS = 20 * 60

def _grant_device_preview_acl(device_path):
    try:
        res = subprocess.run(
            ["sudo", "/usr/bin/setfacl", "-m", f"u:{_SERVICE_ACCOUNT_NAME}:r", device_path],
            capture_output=True, text=True, timeout=15,
        )
    except subprocess.TimeoutExpired:
        return False, "setfacl timed out - the device may be unresponsive."
    except FileNotFoundError:
        return False, "setfacl is not installed on this station. Run 'sudo apt-get install acl' first."
    if res.returncode != 0:
        return False, (res.stderr or res.stdout or "Unknown setfacl error.").strip()[:300]
    return True, None

def _revoke_device_preview_acl(device_path):
    """Removes the service account's read ACL from device_path. Returns
    (revoked, error). A device that is no longer present has nothing left to
    revoke - the ACL dies with the node - so that counts as revoked. Any other
    failure is returned, never assumed done: the result used to be ignored,
    so a failed revoke read as a clean exit (2026-10-02). `setfacl -x` of an
    entry that is not there exits 0 (checked on the station), so this is
    safe to call for a device that may or may not still carry the grant."""
    if not os.path.exists(device_path):
        return True, None
    try:
        res = subprocess.run(
            ["sudo", "/usr/bin/setfacl", "-x", f"u:{_SERVICE_ACCOUNT_NAME}", device_path],
            capture_output=True, text=True, timeout=15,
        )
    except Exception as e:
        return False, str(e)[:300]
    if res.returncode != 0:
        if not os.path.exists(device_path):
            return True, None  # unplugged between the check and the call
        return False, (res.stderr or res.stdout or f"setfacl exited {res.returncode}").strip()[:300]
    return True, None

def _service_account_acl_present(device_path):
    """True when device_path carries a read-ACL entry for this app's own
    service account. Plain unprivileged getfacl - see
    _device_preview_startup_reconciliation()'s docstring for why that works
    on a root:disk device node."""
    try:
        res = subprocess.run(['getfacl', '-p', device_path], capture_output=True, text=True, timeout=5)
    except Exception:
        return False
    return res.returncode == 0 and any(
        line.startswith(f'user:{_SERVICE_ACCOUNT_NAME}:') for line in res.stdout.splitlines())

def _device_preview_sweep_loop():
    while True:
        time.sleep(60)
        now = time.time()
        stale = []
        with device_previews_lock:
            for device_path, info in active_device_previews.items():
                if now - info["last_activity"] > DEVICE_PREVIEW_IDLE_SECONDS:
                    stale.append(device_path)
            for device_path in stale:
                del active_device_previews[device_path]
        for device_path in stale:
            revoked, error = _revoke_device_preview_acl(device_path)
            log_chain_of_custody("device_preview_auto_revoked" if revoked else "device_preview_revoke_failed",
                                  {"device": device_path, "reason": "idle_timeout", "error": error},
                                  source_ip=None, user="system-idle-sweep")

if not IMPORT_CHECK_ONLY:  # see core/config.py
    threading.Thread(target=_device_preview_sweep_loop, daemon=True).start()

def _device_preview_startup_reconciliation():
    """One-shot check at process start (not a recurring sweep - a leaked ACL
    grant only ever happens via a process crash/restart, which this only
    needs to check for once per process lifetime), found missing during the
    2026-08-22 security audit and mirroring LUKS's own startup loop-device
    reconciliation (routes/acquisition.py). active_device_previews is always
    empty at a fresh start, so any read-ACL grant for this app's own service
    account found on a candidate device at this point cannot be explained by
    this process's own state. It is revoked, and both the finding and the
    revoke's result are logged (2026-10-02 - it used to be logged only, which
    left the unprivileged service account able to read that raw device until
    someone noticed the log line). Revoking is safe here in a way it is not
    for LUKS's loop devices: this specific ACL entry can ONLY ever have been
    created by this app's own code - no other legitimate reason exists for
    the service account to hold an explicit read grant on a raw block device.

    Enumerates every /dev/sd*, /dev/nvme*, /dev/mmcblk* node, filtered to
    exactly the whole-disk-or-partition whitelist
    is_valid_block_device_or_partition() already enforces everywhere else in
    this app, and runs plain UNPRIVILEGED `getfacl -p` against each - no sudo
    grant needed at all, confirmed live: Unix metadata visibility (which
    covers ACL/xattr reads) is governed separately from data-access
    permission, so this succeeds even against a root:disk-owned device node
    with no `other` access."""
    try:
        candidates = sorted(set(glob.glob('/dev/sd*') + glob.glob('/dev/nvme*') + glob.glob('/dev/mmcblk*')))
    except Exception:
        return
    for device_path in candidates:
        if not is_valid_block_device_or_partition(device_path):
            continue
        if not _service_account_acl_present(device_path):
            continue
        revoked, error = _revoke_device_preview_acl(device_path)
        log_chain_of_custody(
            "device_preview_orphan_acl_revoked" if revoked else "device_preview_orphan_acl_revoke_failed",
            {"device": device_path, "error": error,
             "note": ("Found a read-ACL grant for this app's own service account at process startup, not "
                      "explained by this process's own state - likely leaked by a prior crash/restart. "
                      + ("Revoked." if revoked else "The revoke FAILED - the grant is still in place."))},
            source_ip=None, user="system-startup",
        )

if not IMPORT_CHECK_ONLY:  # see core/config.py
    threading.Thread(target=_device_preview_startup_reconciliation, daemon=True).start()

def _touch_device_preview(device_path):
    """Bumps last_activity for an active preview grant - called by every
    /api/image/* route below once it resolves a request against a live
    device, so a genuinely in-use preview session is never swept as idle."""
    with device_previews_lock:
        if device_path in active_device_previews:
            active_device_previews[device_path]["last_activity"] = time.time()

def _resolve_browsable_source(raw_path):
    """Single point of truth for 'is this thing browsable via Sleuth Kit' -
    replaces the old safe_path()+os.path.isfile() two-liner every /api/image/*
    route used to repeat independently. Returns the real path to use, or
    None. Three cases: (a) an acquired image FILE under the evidence root
    (today's existing, unchanged behavior), (b) a raw device/partition path
    that exactly matches a currently-active Live Device Preview grant - only
    a device this app's own /api/image/preview/enter just ACL-granted can
    ever match, the same 'only a path we ourselves just created can be
    trusted' pattern _resolve_acquisition_source() already uses for
    BitLocker's dislocker mounts - or (c) a path currently registered in the
    shared core/decrypted_sources.py registry (a BitLocker dislocker-file or
    a LUKS dm-mapper device that routes/acquisition.py's own unlock
    machinery just created and registered).

    Case (c) fixes a real, previously-latent bug: a dislocker-file's path
    lives under DISLOCKER_MOUNT_ROOT (INSTALL_DIR/.bitlocker_mounts/...),
    outside EVIDENCE_ROOT entirely, so safe_path() has always rejected it
    (confirmed against both this refactored code and the original
    pre-refactor code via git history) - meaning "Unlock BitLocker &
    Browse..." could never actually reach a successful browse, even before
    today. Every existing acquired-image-file caller (case a) and every
    Live Device Preview caller (case b) is unaffected by this addition."""
    if not raw_path:
        return None
    validated_file = safe_path(raw_path)
    if validated_file and os.path.isfile(validated_file):
        return validated_file
    with device_previews_lock:
        is_active_preview = raw_path in active_device_previews
    if is_active_preview and is_valid_block_device_or_partition(raw_path):
        _touch_device_preview(raw_path)
        return raw_path
    if get_decrypted_source_kind(raw_path) is not None:
        return raw_path
    return None

@image_browser_bp.route('/api/image/preview/enter', methods=['POST'])
@requires_auth
@requires_permission('acquisition')
def image_preview_enter():
    req = request.get_json() or {}
    device_path = req.get('device_path', '')
    if not is_valid_block_device_or_partition(device_path):
        return jsonify({"success": False, "error": "Invalid or unrecognized device/partition path."}), 400

    granted, error = _grant_device_preview_acl(device_path)
    if not granted:
        return jsonify({"success": False, "error": f"Could not grant preview access: {error}"}), 500

    with device_previews_lock:
        active_device_previews[device_path] = {"granted_at": time.time(), "last_activity": time.time()}

    # Prove the grant actually works and the device holds a real,
    # recognizable filesystem before handing it back as "ready to browse" -
    # a bad/garbage/unsupported device should revoke the ACL immediately
    # rather than leaving a dangling grant the examiner then discovers is
    # useless only once they try to browse it.
    try:
        partitions = _tsk_resolve_filesystems(device_path)
        problem = None if partitions else "Could not read a recognized filesystem on this device"
    except ImageUnreadable as e:
        partitions, problem = [], f"Could not read this device ({e})"
    if not partitions:
        with device_previews_lock:
            active_device_previews.pop(device_path, None)
        revoked, error = _revoke_device_preview_acl(device_path)
        if not revoked:
            log_chain_of_custody("device_preview_revoke_failed", {"device": device_path, "error": error})
            return jsonify({"success": False, "error": f"{problem} - and the read grant could NOT be removed: "
                                                       f"{error}. It will be removed when the app next restarts."}), 500
        return jsonify({"success": False, "error": f"{problem} - the ACL grant was reverted."}), 400

    log_chain_of_custody("device_preview_entered", {"device": device_path})
    return jsonify({"success": True, "device_path": device_path, "filesystem_count": len(partitions)})

@image_browser_bp.route('/api/image/preview/exit', methods=['POST'])
@requires_auth
@requires_permission('acquisition')
def image_preview_exit():
    req = request.get_json() or {}
    device_path = req.get('device_path', '')
    with device_previews_lock:
        was_active = active_device_previews.pop(device_path, None) is not None
    if not was_active:
        # Idempotent on an unknown/already-exited device, matching
        # _dislocker_lock()'s existing convention - a second exit call (or one
        # racing the idle-sweep) is a harmless no-op, not an error. But a grant
        # this process never made can still be on the node - the app restarted
        # while the page was previewing, and the page's Exit is the examiner's
        # only handle on it - so one that is there is removed (2026-10-02).
        if not (is_valid_block_device_or_partition(device_path) and _service_account_acl_present(device_path)):
            return jsonify({"success": True})
    revoked, error = _revoke_device_preview_acl(device_path)
    if not revoked:
        log_chain_of_custody("device_preview_revoke_failed", {"device": device_path, "error": error})
        return jsonify({"success": False, "error": f"The preview's read grant on {device_path} could not be "
                                                   f"removed: {error}. It will be removed when the app next "
                                                   f"restarts."}), 500
    log_chain_of_custody("device_preview_exited", {"device": device_path, "tracked": was_active})
    return jsonify({"success": True})

class _SearchCoverage:
    """What an in-image search did NOT cover, collected while it runs so the
    answer can say so (2026-10-02). "None found" is only true of the parts
    that were searched - and a walk cap that bit, a directory that could not
    be read, or a filesystem that would not open used to vanish from every
    result, which then read as a clean "none found".

    gaps               - real incompleteness, as readable sentences.
    partitions_skipped - allocated partitions holding no filesystem this tool
                         can read. Often expected (reserved/swap space), but
                         an encrypted volume is evidence too, so they are
                         listed for the examiner - not counted as gaps."""

    PARTITION_ERROR_MAX_CHARS = 200

    def __init__(self):
        self.gaps = []
        self.partitions_skipped = []

    def resolve(self, image_path):
        """_tsk_resolve_filesystems(), remembering the partitions it skips.
        ImageUnreadable propagates - an image never opened is an error, not a
        gap."""
        return _tsk_resolve_filesystems(image_path, skipped=self.partitions_skipped)

    @staticmethod
    def _where(fsinfo):
        if not fsinfo:
            return None
        return f"{fsinfo.get('label') or 'filesystem'} (sector {fsinfo.get('offset', 0)})"

    def note(self, text):
        if text not in self.gaps:
            self.gaps.append(text)

    def note_open_failure(self, fsinfo, error):
        self.note(f"{self._where(fsinfo)}: the filesystem could not be opened, so it was not searched ({error}).")

    def note_walk(self, walk_stats, fsinfo=None):
        for text in walk_incomplete_notes(walk_stats, where=self._where(fsinfo)):
            self.note(text)

    @property
    def incomplete(self):
        return bool(self.gaps)

    def as_dict(self):
        return {
            "search_gaps": list(self.gaps),
            "partitions_skipped": [{"label": p["label"], "offset": p["offset"],
                                    "error": str(p["error"])[:self.PARTITION_ERROR_MAX_CHARS]}
                                   for p in self.partitions_skipped],
        }


def _merge_search_coverage(into, more):
    """Folds one coverage dict (as_dict()) into another, for a route that runs
    several scans over the same image and reports once."""
    for gap in more.get("search_gaps", []):
        if gap not in into["search_gaps"]:
            into["search_gaps"].append(gap)
    for part in more.get("partitions_skipped", []):
        if part not in into["partitions_skipped"]:
            into["partitions_skipped"].append(part)
    return into


# --- Sleuth Kit (pytsk3): Browse/Search/Timeline Filesystems Inside Acquired Images ---
# Everything here only ever reads the image file - nothing writes to evidence.
# Uses pytsk3 (Python bindings for libtsk) instead of shelling out to
# mmls/fls/icat: one in-process filesystem walk yields name + full MACB
# timestamps + size together, and lets recursive search / timeline / an
# in-memory preview work without spawning a subprocess per file or per
# directory the way the old CLI-wrapped version needed to. Verified against
# Debian trixie/aarch64 before adding - PyPI ships a prebuilt manylinux
# aarch64 wheel (no compile step, installs in ~10s) that was functionally
# tested against a real acquired image on the deployed Pi. See CLAUDE.md.
# TSK_DEFAULT_SECTOR_SIZE/TSK_READ_CHUNK_BYTES/TSK_MAX_WALK_DIRS/
# TSK_MAX_WALK_DEPTH/TSK_MAX_TIMELINE_ENTRIES now live in core/tsk_utils.py
# (imported at the top of this file) - see the Step 0 core/ extraction.
# TSK_MAX_SEARCH_RESULTS and everything below stays here - single-consumer,
# only this file's own image-browser routes use them.
TSK_MAX_SEARCH_RESULTS = 500
TSK_PREVIEW_TEXT_MAX_BYTES = 200_000
TSK_PREVIEW_IMAGE_MAX_BYTES = 8_000_000
TSK_PREVIEW_IMAGE_EXT = {'.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp'}
TSK_HEX_PREVIEW_MAX_BYTES = 64 * 1024  # matches _HEX_PREVIEW_MAX_BYTES's rationale for the real-fs route
TSK_PREVIEW_MIME = {'.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png',
                     '.gif': 'image/gif', '.bmp': 'image/bmp', '.webp': 'image/webp'}
# Same base64-embed technique already used for TSK_PREVIEW_IMAGE_EXT above -
# there's no real on-disk path for a still-in-image file to hand a browser's
# native PDF viewer via a plain URL (unlike the real-filesystem preview
# route, which just points an iframe at /api/files/raw), so the whole file
# has to be loaded and embedded as a data: URI instead. Same 8MB cap as
# images for the same reason: base64 + an in-memory JSON payload doesn't
# scale to an arbitrarily large file the way send_file()'s streaming does.
TSK_PREVIEW_PDF_MAX_BYTES = 8_000_000

def detect_image_format_support():
    # E01 is read by libewf-python (core/image_io.py): pytsk3's own wheels
    # carry neither libewf nor afflib.
    return {"raw": True, "ewf": pyewf is not None, "aff": False}

@image_browser_bp.route('/api/image/format_support', methods=['GET'])
@requires_auth
def image_format_support():
    return jsonify({"success": True, "support": detect_image_format_support()})

# _tsk_parse_inode/_tsk_open_fs/_tsk_entry_dict/_tsk_list_dir/_tsk_walk/
# _tsk_stream_file now live in core/tsk_utils.py (imported at the top of
# this file) - see the Step 0 core/ extraction.

@image_browser_bp.route('/api/image/mmls', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def image_mmls():
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    try:
        img = open_tsk_image(image_path)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not open image: {e}"}), 500

    partitions = []
    try:
        vol = pytsk3.Volume_Info(img)
        for part in vol:
            partitions.append({
                "slot": str(part.addr),
                "start_sector": part.start,
                "end_sector": part.start + part.len - 1,
                "length_sectors": part.len,
                "description": part.desc.decode('utf-8', errors='replace'),
                # Same TSK_VS_PART_FLAG_ALLOC check _tsk_resolve_filesystems()
                # already uses to decide which Volume_Info entries are real,
                # openable filesystems vs. unallocated/meta placeholder
                # regions - exposed here too so the File Explorer tree can
                # show unallocated gaps as informational (non-browsable)
                # entries instead of trying to open them as a filesystem.
                "is_allocated": int(part.flags) == pytsk3.TSK_VS_PART_FLAG_ALLOC,
            })
    except IOError:
        pass  # no partition table - normal for a single-filesystem image (phone/media card dd)

    return jsonify({"success": True, "partitions": partitions})

@image_browser_bp.route('/api/image/fls', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def image_fls():
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')  # empty = root of the filesystem at this offset

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(offset)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "offset must be a sector number."}), 400

    inode_num = None
    if inode:
        try:
            inode_num = _tsk_parse_inode(inode)
        except ValueError:
            return jsonify({"success": False, "error": "Invalid inode reference."}), 400

    try:
        fs = _tsk_open_fs(image_path, offset)
        entries = _tsk_list_dir(fs, inode_num)
        return jsonify({"success": True, "entries": entries, "fat_times": fs.info.ftype in _FAT_FS_TYPES})
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not list directory: {e}"}), 500

EXTRACT_NAME_MAX_BYTES = 255  # NAME_MAX on every filesystem the evidence root can sit on


def _safe_extract_name(raw_name, fallback):
    """A bare, writable filename for a file copied out of evidence. The name
    comes from an untrusted evidence filesystem (or a crafted request), so:
    only its last path component is kept; control characters (NUL included)
    are dropped; '', '.' and '..' fall back to `fallback`; a name longer than
    EXTRACT_NAME_MAX_BYTES is cut to fit, keeping its extension. Each of
    those used to fail the extraction outright - or, for '..', aim it at the
    parent folder (2026-10-02)."""
    name = raw_name if isinstance(raw_name, str) else ''
    name = os.path.basename(name)
    # Lone surrogates (only a crafted request can carry them) cannot be encoded.
    name = name.encode('utf-8', 'replace').decode('utf-8')
    name = ''.join(ch for ch in name if ch >= ' ' and ch != '\x7f').strip()
    if name in ('', '.', '..'):
        return fallback
    if len(name.encode('utf-8')) > EXTRACT_NAME_MAX_BYTES:
        stem, ext = os.path.splitext(name)
        if len(ext.encode('utf-8')) > 32:
            stem, ext = name, ''
        budget = EXTRACT_NAME_MAX_BYTES - len(ext.encode('utf-8'))
        stem = stem.encode('utf-8')[:budget].decode('utf-8', 'ignore')
        name = (stem + ext) if stem else fallback
    return name


@image_browser_bp.route('/api/image/extract', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def image_extract():
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')
    out_name = req.get('output_name', '')
    dest_dir = safe_path((req.get('destination_dir') or EVIDENCE_ROOT))

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    if not dest_dir or not os.path.isdir(dest_dir):
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400
    # Closed/Archived cases take no new work (2026-10-02 review) - the one
    # extraction route left ungated, so "Extract & Attach" on a finished case
    # wrote the file into it and only the attach step was then refused.
    _closed = closed_case_refusal(dest_dir)
    if _closed:
        return jsonify({"success": False, "closed_case": _closed,
                        "error": f"The destination is in a case marked {_closed}. Re-open it from the "
                                 f"Case Manager before adding new work to it."}), 409
    try:
        offset = int(offset)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "offset must be a sector number."}), 400
    if not inode:
        return jsonify({"success": False, "error": "Invalid inode reference."}), 400
    try:
        inode_num = _tsk_parse_inode(inode)
    except ValueError:
        return jsonify({"success": False, "error": "Invalid inode reference."}), 400

    # Sanitize the requested filename (from an untrusted evidence filesystem)
    # to a bare basename before using it to build a destination path.
    safe_name = _safe_extract_name(out_name, f"extracted_{inode_num}")
    dest_file = os.path.join(dest_dir, safe_name)
    if not safe_path(dest_file):
        return jsonify({"success": False, "error": "Resulting destination path is outside the permitted evidence directory."}), 400

    # Never overwrite, never delete what this call didn't create (2026-10-02
    # review). A truncating open() silently replaced a same-named file - an
    # attached exhibit whose recorded hash then no longer matched - and the
    # error path removed dest_file even when the failure came before anything
    # was written, deleting a pre-existing file of that name. O_EXCL makes the
    # no-overwrite rule race-free; the lexists() check just gives the clear
    # message first, the same wording /api/files/copy uses.
    exists_msg = (f"{safe_name} already exists in {dest_dir} - nothing was extracted, nothing was "
                  f"overwritten. Rename or move the existing file first.")
    if os.path.lexists(dest_file):
        return jsonify({"success": False, "error": exists_msg}), 409
    created = False
    try:
        fs = _tsk_open_fs(image_path, offset)
        tsk_file = fs.open_meta(inode=inode_num)
        fd = os.open(dest_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o666)
        created = True
        with os.fdopen(fd, 'wb') as out:
            _tsk_stream_file(tsk_file, out.write)
    except FileExistsError:
        return jsonify({"success": False, "error": exists_msg}), 409
    except Exception as e:
        if created:
            try:
                os.remove(dest_file)
            except OSError:
                pass
        return jsonify({"success": False, "error": f"Extraction failed: {e}"}), 500

    log_chain_of_custody("image_file_extract", {"image_path": image_path, "inode": str(inode), "extracted_to": dest_file})
    # Tag-to-exhibit bridge (2026-09-09): if this exact in-image identity was
    # already tagged Notable/Critical, carry those tags over to the newly-
    # extracted real-fs file - closing the gap where tagging something still
    # inside an image had no path to a report exhibit. dest_dir is the
    # examiner's own currently-active case folder in every real flow (both
    # extractExplorerImageSelected() and extractAndAttachExplorerImageSelected()
    # extract into activeCase.case_folder) - a silent no-op if it isn't
    # actually a valid case folder (e.g. no case active, extracting to /mnt).
    carry_over_image_tags_to_extracted_file(dest_dir, image_path, offset, inode_num, dest_file)
    return jsonify({"success": True, "message": f"Extracted to {dest_file}", "path": dest_file})

@image_browser_bp.route('/api/image/preview', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def image_preview():
    """In-memory preview of a file still inside the image - no extract-to-
    disk step first, unlike the old icat-then-browse-in-File-Explorer flow."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')
    name_hint = req.get('name', '')

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(offset)
        inode_num = _tsk_parse_inode(inode)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset or inode."}), 400

    try:
        fs = _tsk_open_fs(image_path, offset)
        tsk_file = fs.open_meta(inode=inode_num)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not open file: {e}"}), 500

    size = tsk_file.info.meta.size if tsk_file.info.meta else 0
    ext = os.path.splitext(name_hint)[1].lower()

    # A preview may show what could be read of a damaged file - but says so
    # (incomplete_read), rather than presenting a partial read as the file.
    try:
        if ext in TSK_PREVIEW_IMAGE_EXT:
            if size > TSK_PREVIEW_IMAGE_MAX_BYTES:
                return jsonify({"success": True, "kind": "too_large", "size": size})
            buf = io.BytesIO()
            got = _tsk_stream_file(tsk_file, buf.write, max_bytes=TSK_PREVIEW_IMAGE_MAX_BYTES, allow_short=True)
            mime = TSK_PREVIEW_MIME.get(ext, 'application/octet-stream')
            return jsonify({"success": True, "kind": "image", "size": size, "mime": mime,
                             "incomplete_read": got < size,
                             "data": base64.b64encode(buf.getvalue()).decode('ascii')})
        elif ext == '.pdf':
            if size > TSK_PREVIEW_PDF_MAX_BYTES:
                return jsonify({"success": True, "kind": "too_large", "size": size})
            buf = io.BytesIO()
            got = _tsk_stream_file(tsk_file, buf.write, max_bytes=TSK_PREVIEW_PDF_MAX_BYTES, allow_short=True)
            return jsonify({"success": True, "kind": "pdf", "size": size, "incomplete_read": got < size,
                             "data": base64.b64encode(buf.getvalue()).decode('ascii')})
        else:
            buf = io.BytesIO()
            truncated = size > TSK_PREVIEW_TEXT_MAX_BYTES
            got = _tsk_stream_file(tsk_file, buf.write, max_bytes=TSK_PREVIEW_TEXT_MAX_BYTES, allow_short=True)
            return jsonify({"success": True, "kind": "text", "size": size, "truncated": truncated,
                             "incomplete_read": got < min(size, TSK_PREVIEW_TEXT_MAX_BYTES),
                             "text": buf.getvalue().decode('utf-8', errors='replace')})
    except Exception as e:
        return jsonify({"success": False, "error": f"Preview failed: {e}"}), 500

@image_browser_bp.route('/api/image/hex', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def image_hex():
    """Capped raw-byte read of a single in-image file for the Hex tab -
    counterpart to get_file_hex() above. Streams directly via
    _tsk_stream_file(max_bytes=...), no temp-file extraction needed since
    this doesn't shell out to anything (unlike Binwalk/Strings/ExifTool)."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(offset)
        inode_num = _tsk_parse_inode(inode)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset or inode."}), 400

    try:
        fs = _tsk_open_fs(image_path, offset)
        tsk_file = fs.open_meta(inode=inode_num)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not open file: {e}"}), 500

    size = tsk_file.info.meta.size if tsk_file.info.meta else 0
    try:
        buf = io.BytesIO()
        _tsk_stream_file(tsk_file, buf.write, max_bytes=TSK_HEX_PREVIEW_MAX_BYTES, allow_short=True)
        raw = buf.getvalue()
        return jsonify({
            "success": True, "data": base64.b64encode(raw).decode('ascii'),
            "bytes_read": len(raw), "total_size": size, "truncated": size > len(raw),
            "incomplete_read": len(raw) < min(size, TSK_HEX_PREVIEW_MAX_BYTES),
        })
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not read file: {e}"}), 500

@image_browser_bp.route('/api/image/search', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def image_search():
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    query = (req.get('query') or '').strip().lower()
    start_inode = req.get('start_inode', '')

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    if not query:
        return jsonify({"success": False, "error": "A search query is required."}), 400
    try:
        offset = int(offset)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "offset must be a sector number."}), 400

    start_inode_num = None
    if start_inode:
        try:
            start_inode_num = _tsk_parse_inode(start_inode)
        except ValueError:
            return jsonify({"success": False, "error": "Invalid inode reference."}), 400

    try:
        fs = _tsk_open_fs(image_path, offset)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not open filesystem: {e}"}), 500

    results = []
    truncated = False
    coverage = _SearchCoverage()
    walk_stats = {}
    for entry, path in _tsk_walk(fs, start_inode_num, stats=walk_stats):
        if query in entry['name'].lower():
            results.append({**entry, "path": path})
            if len(results) >= TSK_MAX_SEARCH_RESULTS:
                truncated = True
                break
    coverage.note_walk(walk_stats)

    return jsonify({"success": True, "results": results, "truncated": truncated or coverage.incomplete,
                    **coverage.as_dict()})

@image_browser_bp.route('/api/image/timeline', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def image_timeline():
    """MACB timeline built directly from a pytsk3 walk - no dependency on
    the external mactime perl script fls -m output traditionally needs."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    start_inode = req.get('start_inode', '')

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(offset)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "offset must be a sector number."}), 400

    start_inode_num = None
    if start_inode:
        try:
            start_inode_num = _tsk_parse_inode(start_inode)
        except ValueError:
            return jsonify({"success": False, "error": "Invalid inode reference."}), 400

    try:
        fs = _tsk_open_fs(image_path, offset)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not open filesystem: {e}"}), 500

    events = []
    truncated = False
    coverage = _SearchCoverage()
    walk_stats = {}
    for entry, path in _tsk_walk(fs, start_inode_num, stats=walk_stats):
        if entry['is_virtual']:
            continue  # TSK's own $MBR/$FAT1/$FAT2/$OrphanFiles pseudo-entries, not real evidence
        for ts_field, label in (('mtime', 'M'), ('atime', 'A'), ('ctime', 'C'), ('crtime', 'B')):
            ts = entry.get(ts_field)
            if ts:
                events.append({"timestamp": ts, "activity": label, "path": path,
                                "name": entry['name'], "is_dir": entry['is_dir'], "deleted": entry['deleted']})
        if len(events) >= TSK_MAX_TIMELINE_ENTRIES:
            truncated = True
            break
    coverage.note_walk(walk_stats)

    events.sort(key=lambda e: e['timestamp'], reverse=True)
    return jsonify({"success": True, "events": events[:TSK_MAX_TIMELINE_ENTRIES],
                    "truncated": truncated or coverage.incomplete, **coverage.as_dict()})

# --- Geolocation KML export, scanned directly inside an acquired image ---
# Same GEO_IMAGE_EXTENSIONS/_geo_points_from_exiftool_entries()/_build_geo_kml()
# helpers the real-directory /api/files/geolocation_kml route above uses - only
# how each candidate photo's bytes reach exiftool differs. Unlike that route
# (one batch `exiftool -r` call for the whole directory), each candidate here
# needs its own subprocess call, since exiftool can't be pointed at a path
# inside an unmounted image.
#
# Originally a synchronous route (like every other File Explorer in-image
# tool), converted to a real background job for the same reason Triage Scan
# was: up to IMAGE_GEO_MAX_FILES candidates each cost a real exiftool
# subprocess spawn, which can genuinely take a while, and a silent multi-
# minute browser hang is worse than a trackable job with a Stop button. Same
# shared current_job system, same one-global-slot-at-a-time rule.
IMAGE_GEO_MAX_FILES = 300
IMAGE_GEO_MAX_FILE_BYTES = 32 * 1024 * 1024  # generous for JPEG/HEIC, skips oversized RAW/DNG

def execution_worker_image_geolocation_kml(image_path, dest_dir, source_ip=None, user=None):
    """Deliberately excludes deleted files, extending _tsk_walk()'s own
    deleted-directory precedent: a deleted file's data blocks may already be
    partially overwritten by something unrelated on a live evidence
    filesystem, and presenting whatever garbage EXIF happens to parse out of
    that as real GPS evidence would be a forensic-accuracy problem, not just
    a missed opportunity."""
    global current_job
    log_history = []

    def append_log(msg):
        if msg:
            log_history.append(msg)
            update_job(log="\n".join(log_history[-100:]))

    try:
        update_job(summary="")  # the previous job's, until this one has its own
        coverage = _SearchCoverage()
        filesystems = coverage.resolve(image_path)
        if not filesystems:
            append_log("[-] No recognized filesystem found in this image.")
            update_job(status="Failed")
            return

        update_job(format="image_geolocation_kml", status="Finding candidate photos...", progress_percent=0.0,
                   transferred_bytes=0, total_bytes=0)
        append_log(f"[*] Scanning {image_path} for GPS-tagged photos...")

        # Collect candidates first (cheap - just directory-entry metadata),
        # which also gives a real total for progress tracking below, so the
        # per-file cap applies before any actual file reads/subprocess calls
        # happen.
        candidates = []
        for fsinfo in filesystems:
            if snapshot_job()["status"] == "Stopped":
                break
            try:
                fs = _tsk_open_fs(image_path, fsinfo['offset'])
            except Exception as e:
                coverage.note_open_failure(fsinfo, e)
                continue
            walk_stats = {}
            for entry, path in _tsk_walk(fs, stats=walk_stats):
                if entry['is_dir'] or entry['deleted']:
                    continue
                ext = os.path.splitext(entry['name'])[1].lower().lstrip('.')
                if ext not in GEO_IMAGE_EXTENSIONS:
                    continue
                candidates.append((fs, entry, path))
                if len(candidates) >= IMAGE_GEO_MAX_FILES:
                    break
            coverage.note_walk(walk_stats, fsinfo)
            if len(candidates) >= IMAGE_GEO_MAX_FILES:
                coverage.note(f"the search stopped at its limit of {IMAGE_GEO_MAX_FILES} candidate photos, so "
                              f"later ones were not checked.")
                break
        truncated = coverage.incomplete

        update_job(status="Reading EXIF from candidate photos...", total_bytes=len(candidates))
        append_log(f"[*] Found {len(candidates)} candidate photo(s) to check (capped at {IMAGE_GEO_MAX_FILES}).")

        exif_entries = []
        skipped_too_large = 0
        files_unreadable = 0
        files_checked = 0
        last_update_time = time.time()
        for fs, entry, path in candidates:
            if snapshot_job()["status"] == "Stopped":
                append_log("[!] Scan stopped by user.")
                break
            if entry['size'] and entry['size'] > IMAGE_GEO_MAX_FILE_BYTES:
                skipped_too_large += 1
                files_checked += 1
                continue
            suffix = os.path.splitext(entry['name'])[1]
            tmp_fd, tmp_path = tempfile.mkstemp(suffix=suffix)
            os.close(tmp_fd)
            try:
                tsk_file = fs.open_meta(inode=_tsk_parse_inode(entry['inode']))
                with open(tmp_path, 'wb') as out:
                    _tsk_stream_file(tsk_file, out.write, max_bytes=IMAGE_GEO_MAX_FILE_BYTES)
                res = subprocess.run(
                    ['exiftool', '-j', '-n', *EXIF_GEO_TAGS, tmp_path],
                    capture_output=True, text=True, timeout=15
                )
                parsed = json.loads(res.stdout) if res.stdout.strip() else []
                if parsed:
                    exif_entry = parsed[0]
                    exif_entry['FileName'] = entry['name']
                    exif_entry['Directory'] = path  # in-image path, for the KML description text
                    exif_entries.append(exif_entry)
                elif res.returncode != 0:
                    files_unreadable += 1
            except FileNotFoundError as e:
                if e.filename != 'exiftool':
                    files_unreadable += 1
                else:
                    # Used to be swallowed per photo and end as "none of them has GPS".
                    message = "exiftool is not installed on this station, so no photo could be checked for GPS data."
                    append_log(f"[-] {message}")
                    update_job(status="Failed", summary=message)
                    return
            except Exception:
                # One corrupt candidate shouldn't fail the whole scan, but it is
                # counted and reported below - it is not a photo with no GPS.
                files_unreadable += 1
            finally:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

            files_checked += 1
            if time.time() - last_update_time > 0.5:
                updates = {"transferred_bytes": files_checked}
                if len(candidates) > 0:
                    updates["progress_percent"] = round((files_checked / len(candidates)) * 100, 1)
                update_job(**updates)
                last_update_time = time.time()

        update_job(transferred_bytes=files_checked)

        files_read = files_checked - skipped_too_large - files_unreadable
        points = _geo_points_from_exiftool_entries(exif_entries)
        image_base = os.path.splitext(os.path.basename(image_path))[0]
        kml_doc = _build_geo_kml(points, f"{image_base} - Geolocation Export")

        kml_path = None
        if kml_doc:
            kml_path = os.path.join(dest_dir, f"{image_base}_geolocation_export.kml")
            with open(kml_path, 'w', encoding='utf-8') as f:
                f.write(kml_doc)
            _auto_tag_case_artifact(dest_dir, kml_path)
            summary = f"{len(points)} of {files_read} photo(s) checked have GPS. Saved as {kml_path}"
            append_log(f"[+] {len(points)} GPS-tagged point(s) found -> {kml_path}")
        else:
            summary = f"None of the {files_read} photo(s) checked has GPS data, so no KML file was written."
            append_log("[*] No GPS-tagged photos found - no KML file was written.")
        update_job(summary=summary)
        if files_unreadable:
            append_log(f"[!] {files_unreadable} candidate photo(s) could not be read and were not checked.")
        if skipped_too_large:
            append_log(f"[!] {skipped_too_large} photo(s) over {IMAGE_GEO_MAX_FILE_BYTES // (1024 * 1024)} MB were "
                       f"not checked.")
        for gap in coverage.gaps:
            append_log(f"[!] Not searched: {gap}")
        for part in coverage.partitions_skipped:
            append_log(f"[*] Partition '{part['label']}' (sector {part['offset']}) has no filesystem this tool can "
                       f"read - not searched.")

        if snapshot_job()["status"] == "Stopped":
            pass  # already logged above
        elif coverage.incomplete or files_unreadable or skipped_too_large:
            update_job(status="Completed - not everything was checked (see the log)", progress_percent=100.0)
        else:
            update_job(status="Completed Successfully", progress_percent=100.0)

        log_chain_of_custody("geolocation_kml_export_image", {
            "image_path": image_path, "files_scanned": len(candidates), "points_found": len(points),
            "files_skipped_too_large": skipped_too_large, "files_unreadable": files_unreadable,
            "truncated": truncated, **coverage.as_dict(),
        }, source_ip=source_ip, user=user)
    except Exception as e:
        update_job(status="Failed")
        append_log(f"[-] Execution Exception: {str(e)}")
    finally:
        update_job(active=False)

@image_browser_bp.route('/api/image/start_geolocation_kml', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir')
def start_image_geolocation_kml():
    global current_job
    with job_lock:
        if current_job["active"]:
            return jsonify({"success": False, "error": "Another job is already running station-wide - wait for it to finish or stop it first."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    dest_dir = safe_path((req.get('destination_dir') or EVIDENCE_ROOT))

    if not image_path:
        update_job(active=False)
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    if not dest_dir or not os.path.isdir(dest_dir):
        update_job(active=False)
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400

    update_job(
        format="image_geolocation_kml", progress_percent=0.0, speed_mbps=0.0,
        transferred_bytes=0, total_bytes=0, status="Initializing...",
        log=f"[*] Initializing geolocation scan of {image_path}..."
    )

    # Captured now, in the real request thread - execution_worker_image_geolocation_kml()
    # runs in a background daemon thread with no Flask request context, where
    # request/g would raise RuntimeError if touched directly (the same
    # gotcha the image triage scan job's own log_chain_of_custody() call hit
    # once already, before it was fixed the same way as network config's
    # delayed-revert thread).
    requester_ip = _effective_client_ip()
    requester_user = getattr(g, 'forensic_user', None)

    thread = threading.Thread(
        target=execution_worker_image_geolocation_kml,
        args=(image_path, dest_dir, requester_ip, requester_user)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("geolocation_kml_export_image_start", {"image_path": image_path, "destination": dest_dir})
    return jsonify({"success": True, "message": "Geolocation scan started."})

# --- Recursive hash manifest, computed directly inside an acquired image ---
# Unlike the geolocation route above (which needs a real file for exiftool to
# open), hashing needs nothing but bytes - _tsk_stream_file() can feed a
# hashlib object's .update() directly as its write_fn, so this needs no
# subprocess calls and no temp files at all, and isn't limited to a specific
# file extension the way geolocation is (matches the real-directory hashdeep
# route's own unrestricted scope - every file gets hashed, not just photos).
IMAGE_HASH_MAX_FILES = 5000
IMAGE_HASH_MAX_SECONDS = 300

def _count_image_files(image_path, filesystems, want, cap, should_stop=None):
    """Metadata-only first pass (no file content read) so a background job
    can show a real percentage - same approach as the Triage Scan worker.
    want(entry) picks the entries the real pass will process."""
    total = 0
    for fsinfo in filesystems:
        try:
            fs = _tsk_open_fs(image_path, fsinfo['offset'])
        except Exception:
            continue
        for entry, _ in _tsk_walk(fs):
            if want(entry):
                total += 1
                if total >= cap:
                    return total
            if should_stop and total % 500 == 0 and should_stop():
                return total
    return total


IMAGE_TOOL_STOPPED_NOTE = "the examiner pressed Stop, so the rest of the image was not processed."


def _run_hash_manifest_body(image_path, dest_dir, algo, hash_sets, progress=None, should_stop=None,
                            max_seconds=IMAGE_HASH_MAX_SECONDS, max_files=IMAGE_HASH_MAX_FILES):
    """The actual walk-and-hash work, extracted verbatim out of
    image_hash_manifest() (Phase 2 of Linux Artifacts + Auto Analyze,
    2026-08-25) so Auto Analyze can call it directly, in-process, as one
    step of a sequenced run - this function has zero current_job/job_lock
    involvement either way (unlike the async whole-image tools, this one
    never touched job state at all even before this extraction), so no
    suppress-flag wrapping is needed to call it safely from an orchestrator.
    Request-parsing/validation and log_chain_of_custody() stay in the
    route below, unchanged - only the core loop and manifest-writing moved
    here. Returns a plain dict; the route builds its jsonify() response
    from it, Auto Analyze reads the same dict directly."""
    coverage = _SearchCoverage()
    filesystems = coverage.resolve(image_path)
    if not filesystems:
        return {"success": False, "error": "No recognized filesystem found in this image."}

    want = lambda e: not (e['is_dir'] or e['deleted'] or e['is_virtual'])
    total_estimate = _count_image_files(image_path, filesystems, want, max_files, should_stop) if progress else 0
    stopped = False
    start_time = time.time()
    # Manifest rows go to a scratch file as they are hashed, not a list - a
    # background run may hash hundreds of thousands of files on a 1 GB Pi.
    try:
        rows_file = tempfile.TemporaryFile(mode='w+', encoding='utf-8', dir=dest_dir)
    except OSError as e:
        return {"success": False, "error": f"Failed to write manifest file: {e}"}
    matches = []  # (hash_hex, path, [list_name, ...])
    files_hashed = 0
    files_errored = 0
    truncated = False
    for fsinfo in filesystems:
        try:
            fs = _tsk_open_fs(image_path, fsinfo['offset'])
        except Exception as e:
            coverage.note_open_failure(fsinfo, e)
            continue
        walk_stats = {}
        for entry, path in _tsk_walk(fs, stats=walk_stats):
            if entry['is_dir'] or entry['deleted'] or entry['is_virtual']:
                continue
            if should_stop and should_stop():
                coverage.note(IMAGE_TOOL_STOPPED_NOTE)
                stopped = truncated = True
                break
            if files_hashed >= max_files or (max_seconds and (time.time() - start_time) > max_seconds):
                coverage.note(f"hashing stopped at its limit ({max_files} files"
                              + (f" or {max_seconds} seconds" if max_seconds else "") + "), so later files are not in the manifest.")
                truncated = True
                break
            if progress:
                progress(files_hashed + files_errored, total_estimate)
            try:
                tsk_file = fs.open_meta(inode=_tsk_parse_inode(entry['inode']))
                h = hashlib.new(algo)
                size = _tsk_stream_file(tsk_file, h.update)
                digest = h.hexdigest()
                rows_file.write(f"{digest}  {size}  {path}\n")
                files_hashed += 1
                if hash_sets:
                    hit_lists = [s["name"] for s in hash_sets.values() if digest in s["hashes"]]
                    if hit_lists:
                        matches.append((digest, path, hit_lists))
            except Exception:
                # A short read lands here too (TskShortRead): a hash of part
                # of a file is not that file's hash, so it is skipped and
                # counted, never written into the manifest.
                files_errored += 1
                continue  # one unreadable/corrupt file shouldn't fail the whole manifest
        coverage.note_walk(walk_stats, fsinfo)
        if truncated:
            break
    truncated = truncated or coverage.incomplete

    image_base = os.path.splitext(os.path.basename(image_path))[0]
    manifest_path = os.path.join(dest_dir, f"{image_base}_hash_manifest_{algo}.txt")
    lines = [
        "# Pi Forensics Suite - In-Image File Hash Manifest",
        f"# Image: {image_path}",
        f"# Algorithm: {algo.upper()}",
        f"# Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"# Files hashed: {files_hashed}" + (f" (INCOMPLETE - see 'Not covered' below)" if truncated else ""),
        f"# Files skipped (unreadable): {files_errored}",
        "# Deleted files are excluded - see route documentation for why.",
    ]
    for gap in coverage.gaps:
        lines.append(f"# Not covered: {gap}")
    for part in coverage.partitions_skipped:
        lines.append(f"# Not covered: partition '{part['label']}' (sector {part['offset']}) has no filesystem "
                     f"this tool can read.")
    if hash_sets:
        checked_names = ', '.join(s["name"] for s in hash_sets.values())
        lines.append(f"# Checked against hash set(s): {checked_names} ({len(matches)} match(es))")
    lines += [
        "#",
        f"# {'hash'.ljust(hashlib.new(algo).digest_size * 2)}  size(bytes)  path",
    ]
    tail = []
    if matches:
        tail.append("")
        tail.append("# --- HASH LIST MATCHES ---")
        for digest, path, hit_lists in matches:
            tail.append(f"# MATCH  {digest}  {path}  <- {', '.join(hit_lists)}")
    try:
        with rows_file, open(manifest_path, 'w', encoding='utf-8') as f:
            f.write("\n".join(lines) + "\n")
            rows_file.seek(0)
            shutil.copyfileobj(rows_file, f)
            if tail:
                f.write("\n".join(tail) + "\n")
    except Exception as e:
        return {"success": False, "error": f"Failed to write manifest file: {e}"}
    _auto_tag_case_artifact(dest_dir, manifest_path)

    return {
        "success": True, "manifest_path": manifest_path, "files_hashed": files_hashed,
        "files_errored": files_errored, "truncated": truncated, "stopped": stopped, **coverage.as_dict(),
        "hash_list_match_count": len(matches),
        "hash_list_matches": [{"hash": d, "path": p, "lists": ls} for d, p, ls in matches[:50]],
    }

# --- Hash Manifest / YARA Sweep / Recover Deleted as background jobs ---
# (Maintainer decision 2026-11-20, 10-09 item 7.) Each used to be one request
# that walked the whole image for up to 5-10 minutes with no progress, no
# Stop and no job slot - a second tap or another job could run beside it,
# and a proxy timeout left the examiner guessing. They now claim the shared
# job slot like Triage Scan, report files-done/total, and stop between files.
# The wall-clock caps and 5,000-file counts only existed to bound a request;
# Stop replaces them here (job caps below). Auto Analyze still calls the same
# bodies in-process with their request-sized caps, unchanged.

# Background runs: no clock, larger file counts (rows stream to disk, matches
# are small). Recover Deleted keeps its 2 GiB total-bytes budget - that one is
# about the destination's free space, not the request.
IMAGE_HASH_JOB_MAX_FILES = 1_000_000
IMAGE_YARA_JOB_MAX_FILES = 1_000_000
IMAGE_RECOVER_JOB_MAX_FILES = 50_000


def _claim_image_tool_job(fmt, status):
    with job_lock:
        if current_job["active"]:
            return False
        current_job["active"] = True
        mark_job_slot_claimed()
    update_job(format=fmt, progress_percent=0.0, speed_mbps=0.0, transferred_bytes=0, total_bytes=0,
               status=status, log=f"[*] {status}", summary="")
    return True


def execution_worker_image_tool(label, run, summarize, custody_event, custody_fields, source_ip=None, user=None):
    """Runs one of the three bodies as the station's job. run(progress,
    should_stop) -> the body's result dict; summarize(result) -> list of
    log lines; custody_fields(result) -> the custody record's fields."""
    log_history = []

    def append_log(msg):
        log_history.append(msg)
        update_job(log="\n".join(log_history[-100:]))

    last = [0.0]

    def progress(done, total):
        now = time.time()
        if now - last[0] < 0.5:
            return
        last[0] = now
        upd = {"transferred_bytes": done, "total_bytes": total,
               "status": f"{label}: {done:,} of {total:,} files" if total else f"{label}: {done:,} files"}
        if total:
            upd["progress_percent"] = round(min(done / total, 1.0) * 100, 1)
        update_job(**upd)

    try:
        update_job(status=f"{label}: counting files in the image...")
        append_log(f"[*] {label} started.")
        result = run(progress, job_stop_requested)
        if not result.get("success"):
            update_job(status="Failed", summary=result.get("error", ""))
            append_log(f"[-] {result.get('error')}")
            return
        lines = summarize(result)
        for line in lines:
            append_log(line)
        for gap in result.get("search_gaps", []):
            append_log(f"[!] Not covered: {gap}")
        if result.get("stopped"):
            status = "Stopped"
        elif result.get("truncated"):
            status = "Completed - not everything was covered (see the log)"
        else:
            status = "Completed Successfully"
        update_job(status=status, progress_percent=100.0 if status != "Stopped" else snapshot_job()["progress_percent"],
                   summary="\n".join(l.lstrip("[+!*-] ").strip() for l in lines))
        log_chain_of_custody(custody_event, {**custody_fields(result), "stopped": bool(result.get("stopped"))},
                             source_ip=source_ip, user=user)
    except ImageUnreadable as e:
        update_job(status="Failed", summary=str(e))
        append_log(f"[-] {e}")
    except Exception as e:
        update_job(status="Failed", summary=str(e))
        append_log(f"[-] Execution Exception: {e}")
    finally:
        update_job(active=False)


def _start_image_tool_job(fmt, label, run, summarize, custody_event, custody_fields, custody_start):
    if not _claim_image_tool_job(fmt, f"Starting {label}..."):
        return jsonify({"success": False, "error": "Another job is already running station-wide - wait for it to finish or stop it first."}), 400
    # Captured in the request thread - the worker has no request context.
    requester_ip = _effective_client_ip()
    requester_user = getattr(g, 'forensic_user', None)
    thread = threading.Thread(target=execution_worker_image_tool,
                              args=(label, run, summarize, custody_event, custody_fields, requester_ip, requester_user))
    thread.daemon = True
    thread.start()
    log_chain_of_custody(f"{custody_event}_start", custody_start)
    return jsonify({"success": True, "message": f"{label} started.", "job": True})


def _summarize_hash_manifest(r, list_count):
    lines = [f"[+] Hashed {r['files_hashed']} file(s). Manifest: {r['manifest_path']}"]
    if r["files_errored"]:
        lines.append(f"[!] {r['files_errored']} file(s) could not be read and were skipped.")
    if list_count:
        lines.append(f"[!] {r['hash_list_match_count']} file(s) matched a saved hash list - see the manifest."
                     if r["hash_list_match_count"] else f"[+] Checked against {list_count} saved hash list(s) - no matches.")
    return lines


def _summarize_yara_sweep(r, ruleset_count):
    lines = [f"[+] Scanned {r['files_scanned']} file(s) against {ruleset_count} ruleset(s). Report: {r['report_path']}"]
    if r["files_skipped_too_large"]:
        lines.append(f"[!] {r['files_skipped_too_large']} file(s) over {IMAGE_YARA_MAX_FILE_BYTES // (1024 * 1024)} MiB were skipped.")
    if r["files_errored"]:
        lines.append(f"[!] {r['files_errored']} file(s) could not be read and were skipped.")
    lines.append(f"[!] {r['matched_file_count']} file(s) matched a rule - see the report." if r["matched_file_count"]
                 else "[+] No matches.")
    return lines


def _recovered_list_fields(r):
    return {k: r[k] for k in ("manifest_path", "manifest_sha256", "record_problem") if r.get(k)}


def _summarize_recover_deleted(r):
    if r["files_recovered"]:
        lines = [f"[+] Recovered {r['files_recovered']} file(s), {r['total_bytes'] / (1024 * 1024):.1f} MiB, "
                 f"under {r['output_dir']}"]
        if r.get("manifest_path"):
            lines.append(f"[+] Every file is hashed in {os.path.basename(r['manifest_path'])} (SHA-256 of the list: {r['manifest_sha256']})")
        if r.get("record_problem"):
            lines.append(f"[!] The recovery was not fully recorded in the case: {r['record_problem']}")
    else:
        lines = ["[+] No recoverable deleted files (with an intact directory entry) were found"
                 + (" in the part of the image that was searched." if r["truncated"] else ".")]
    if r["files_skipped_too_large"]:
        lines.append(f"[!] {r['files_skipped_too_large']} file(s) skipped for size or the total-size budget.")
    if r["files_skipped_empty"]:
        lines.append(f"[!] {r['files_skipped_empty']} file(s) skipped as empty/unrecoverable.")
    if r["files_errored"]:
        lines.append(f"[!] {r['files_errored']} file(s) could not be read and were skipped.")
    if r["files_incomplete"]:
        lines.append(f"[!] {r['files_incomplete']} file(s) could only be read in part and were NOT kept.")
    return lines


@image_browser_bp.route('/api/image/hash_manifest', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir')
def image_hash_manifest():
    """Recursively hashes every real, non-deleted file inside an acquired
    image without extracting anything to disk first. Deleted files are
    excluded for the same reason the geolocation/timeline routes exclude
    them - a deleted file's data blocks may already be partially overwritten
    on a live evidence filesystem, and a hash computed over that isn't a
    trustworthy fingerprint of the original file, so including it in a
    manifest meant to prove integrity would be actively misleading rather
    than just incomplete. Request-parsing here, real work in
    _run_hash_manifest_body() above."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    dest_dir = safe_path((req.get('destination_dir') or EVIDENCE_ROOT))
    algo = req.get('algorithm', 'sha256').lower()
    hash_list_ids = req.get('hash_list_ids') or []

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    if not dest_dir or not os.path.isdir(dest_dir):
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400
    if algo not in ALLOWED_HASH_ALGOS:
        return jsonify({"success": False, "error": f"Unsupported algorithm '{algo}'. Use one of {sorted(ALLOWED_HASH_ALGOS)}."}), 400

    # D2 (hash-set filtering) - only a hash list whose OWN algorithm
    # matches this manifest's algorithm can meaningfully cross-reference
    # against it (a saved sha256 list can never match an md5 manifest) -
    # a mismatched list is silently skipped here rather than surfaced as
    # an error, since "check whichever of my selected lists actually
    # apply" is a more forgiving default than forcing the examiner to
    # re-select per algorithm.
    hash_sets = {lid: s for lid, s in load_hash_list_sets(hash_list_ids).items() if s["algorithm"] == algo}

    return _start_image_tool_job(
        "image_hash_manifest", "Hash Manifest",
        lambda progress, should_stop: _run_hash_manifest_body(image_path, dest_dir, algo, hash_sets, progress=progress,
                                                              should_stop=should_stop, max_seconds=None,
                                                              max_files=IMAGE_HASH_JOB_MAX_FILES),
        lambda r: _summarize_hash_manifest(r, len(hash_sets)),
        "hash_manifest_export_image",
        lambda r: {"image_path": image_path, "algorithm": algo, "files_hashed": r["files_hashed"],
                   "files_errored": r["files_errored"], "truncated": r["truncated"],
                   "search_gaps": r["search_gaps"], "partitions_skipped": r["partitions_skipped"],
                   "hash_list_matches": r["hash_list_match_count"], "manifest_path": r["manifest_path"]},
        {"image_path": image_path, "algorithm": algo, "destination": dest_dir})

# --- Recursive YARA rule sweep, computed directly inside an acquired image ---
# The whole-image counterpart to routes/file_explorer.py's/this file's own
# image_yara_scan() (single-file only) - mirrors _run_hash_manifest_body()'s
# exact shape immediately above (synchronous, no current_job/job_lock
# involvement, callable both from its own standalone route and as one Auto
# Analyze step) rather than the heavier async-job pattern the whole-image
# Triage Scan uses, since per-file YARA matching against a compiled ruleset
# is the same rough cost order as per-file hashing, not a genuinely
# open-ended text search over potentially huge amounts of raw data.
IMAGE_YARA_MAX_FILES = 5000
IMAGE_YARA_MAX_SECONDS = 300
IMAGE_YARA_MAX_FILE_BYTES = 64 * 1024 * 1024  # a file larger than this is skipped, not truncated-and-scanned - a partial scan of a huge file risks a false sense of "checked" for content past the cut point

def _run_yara_sweep_body(image_path, dest_dir, ruleset_ids, case_folder=None, progress=None, should_stop=None,
                         max_seconds=IMAGE_YARA_MAX_SECONDS, max_files=IMAGE_YARA_MAX_FILES):
    """The actual walk-and-scan work for a whole-image YARA sweep. Returns
    a plain dict; the route builds its jsonify() response from it, Auto
    Analyze's own step function reads the same dict directly - the exact
    same split _run_hash_manifest_body()/image_hash_manifest() already
    establish. case_folder (optional) is only used to record each matched
    file's own per-file analysis-result entry via _record_analysis_result(),
    mirroring image_yara_scan()'s identical single-file "YARA" tool tag -
    so a file already flagged by this sweep shows the same already-run
    indicator File Explorer's context menu gives any other analysis tool."""
    sources = load_yara_ruleset_sources(ruleset_ids)
    if not sources:
        return {"success": False, "error": "No YARA rulesets selected, or none of the selected rulesets could be loaded."}
    try:
        compiled = yara.compile(sources={rid: s['rule_text'] for rid, s in sources.items()})
    except yara.Error as e:
        return {"success": False, "error": f"Failed to compile the selected YARA ruleset(s): {e}"}

    coverage = _SearchCoverage()
    filesystems = coverage.resolve(image_path)
    if not filesystems:
        return {"success": False, "error": "No recognized filesystem found in this image."}

    want = lambda e: not (e['is_dir'] or e['deleted'] or e['is_virtual'])
    total_estimate = _count_image_files(image_path, filesystems, want, max_files, should_stop) if progress else 0
    stopped = False
    start_time = time.time()
    files_scanned = 0
    files_skipped_too_large = 0
    files_errored = 0
    truncated = False
    match_rows = []  # (path, [{"ruleset_name", "rule", "tags"}, ...])
    for fsinfo in filesystems:
        try:
            fs = _tsk_open_fs(image_path, fsinfo['offset'])
        except Exception as e:
            coverage.note_open_failure(fsinfo, e)
            continue
        walk_stats = {}
        for entry, path in _tsk_walk(fs, stats=walk_stats):
            if entry['is_dir'] or entry['deleted'] or entry['is_virtual']:
                continue
            if should_stop and should_stop():
                coverage.note(IMAGE_TOOL_STOPPED_NOTE)
                stopped = truncated = True
                break
            if files_scanned >= max_files or (max_seconds and (time.time() - start_time) > max_seconds):
                coverage.note(f"the sweep stopped at its limit ({max_files} files"
                              + (f" or {max_seconds} seconds" if max_seconds else "") + "), so later files were not scanned.")
                truncated = True
                break
            if progress:
                progress(files_scanned + files_skipped_too_large + files_errored, total_estimate)
            if entry['size'] and entry['size'] > IMAGE_YARA_MAX_FILE_BYTES:
                files_skipped_too_large += 1
                continue
            tmp_path = None
            try:
                tmp_path = _tsk_extract_to_temp(fs, _tsk_parse_inode(entry['inode']), suffix=os.path.splitext(entry['name'])[1])
                raw_matches = compiled.match(filepath=tmp_path, timeout=30)
                files_scanned += 1
                if raw_matches:
                    matches = [{"ruleset_name": sources[m.namespace]["name"], "rule": m.rule, "tags": list(m.tags)} for m in raw_matches]
                    match_rows.append((path, matches))
                    summary = f"{len(matches)} match(es)"
                    output = "\n".join(f"[{m['ruleset_name']}] {m['rule']}" + (f" (tags: {', '.join(m['tags'])})" if m['tags'] else "") for m in matches)
                    _record_analysis_result(case_folder, {"source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                                                           "inode": entry['inode'], "path": path, "name": entry['name']},
                                             "YARA", summary, output)
            except Exception:
                files_errored += 1  # incl. a file that could not be read in full (TskShortRead) - never scanned partially
            finally:
                if tmp_path:
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass
        coverage.note_walk(walk_stats, fsinfo)
        if truncated:
            break
    truncated = truncated or coverage.incomplete

    image_base = os.path.splitext(os.path.basename(image_path))[0]
    report_path = os.path.join(dest_dir, f"{image_base}_yara_sweep.txt")
    ruleset_names = ', '.join(s["name"] for s in sources.values())
    lines = [
        "# Pi Forensics Suite - In-Image YARA Rule Sweep",
        f"# Image: {image_path}",
        f"# Ruleset(s) checked: {ruleset_names}",
        f"# Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"# Files scanned: {files_scanned}" + (" (INCOMPLETE - see 'Not covered' below)" if truncated else ""),
        f"# Files skipped (too large, over {IMAGE_YARA_MAX_FILE_BYTES // (1024*1024)} MiB): {files_skipped_too_large}",
        f"# Files skipped (unreadable/errored): {files_errored}",
        f"# Total matches: {len(match_rows)} file(s)",
        "# Deleted files are excluded - their data may already be partially overwritten on a live evidence filesystem.",
    ]
    for gap in coverage.gaps:
        lines.append(f"# Not covered: {gap}")
    for part in coverage.partitions_skipped:
        lines.append(f"# Not covered: partition '{part['label']}' (sector {part['offset']}) has no filesystem "
                     f"this tool can read.")
    lines.append("#")
    for path, matches in match_rows:
        for m in matches:
            tag_text = f" (tags: {', '.join(m['tags'])})" if m['tags'] else ""
            lines.append(f"MATCH  {path}  <- [{m['ruleset_name']}] {m['rule']}{tag_text}")
    if not match_rows:
        lines.append("# No matches found" + (" in the part of the image that was scanned." if truncated else "."))
    try:
        with open(report_path, 'w', encoding='utf-8') as f:
            f.write("\n".join(lines) + "\n")
    except Exception as e:
        return {"success": False, "error": f"Failed to write report file: {e}"}
    _auto_tag_case_artifact(dest_dir, report_path)

    return {
        "success": True, "report_path": report_path, "files_scanned": files_scanned,
        "files_skipped_too_large": files_skipped_too_large, "files_errored": files_errored,
        "truncated": truncated, "stopped": stopped, **coverage.as_dict(), "matched_file_count": len(match_rows),
        "matches": [{"path": p, "rules": m} for p, m in match_rows[:50]],
    }

@image_browser_bp.route('/api/image/yara_sweep', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir', 'case_folder')
def image_yara_sweep():
    """Recursively scans every real, non-deleted file inside an acquired
    image against the selected YARA ruleset(s), without extracting
    anything to disk permanently (each file is extracted to a short-lived
    temp file just long enough to scan, then removed). Closes the gap
    where YARA scanning only ever worked one file at a time - the exact
    same whole-image treatment Hash Manifest already has. Request-parsing
    here, real work in _run_yara_sweep_body() above."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    dest_dir = safe_path((req.get('destination_dir') or EVIDENCE_ROOT))
    ruleset_ids = req.get('ruleset_ids') or []
    case_folder = req.get('case_folder')

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    if not dest_dir or not os.path.isdir(dest_dir):
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400
    if not ruleset_ids:
        return jsonify({"success": False, "error": "No YARA rulesets selected."}), 400

    if not load_yara_ruleset_sources(ruleset_ids):
        return jsonify({"success": False, "error": "None of the selected YARA rulesets could be loaded."}), 400
    return _start_image_tool_job(
        "image_yara_sweep", "YARA Rule Sweep",
        lambda progress, should_stop: _run_yara_sweep_body(image_path, dest_dir, ruleset_ids, case_folder=case_folder,
                                                           progress=progress, should_stop=should_stop, max_seconds=None,
                                                           max_files=IMAGE_YARA_JOB_MAX_FILES),
        lambda r: _summarize_yara_sweep(r, len(ruleset_ids)),
        "yara_sweep_image",
        lambda r: {"image_path": image_path, "files_scanned": r["files_scanned"],
                   "files_errored": r["files_errored"], "truncated": r["truncated"],
                   "search_gaps": r["search_gaps"], "partitions_skipped": r["partitions_skipped"],
                   "matched_file_count": r["matched_file_count"], "report_path": r["report_path"]},
        {"image_path": image_path, "ruleset_ids": ruleset_ids, "destination": dest_dir})

# --- Lightweight keyword/structured-data screening, built specifically for
# Auto Analyze - NOT a third scanning implementation. Reuses the exact same
# build_scan_patterns()/per-file-read-then-regex technique execution_worker_
# image_triage_scan() (the async, Stop-button-driven whole-image Triage Scan
# job just above) already uses, and populates the same indexed_files/
# triage_hits tables so a hit found this way is just as File-Views-browsable
# as one found through a manual Triage Scan run. Deliberately NOT a refactor
# of that existing async worker into a shared body function the way Hash
# Manifest's was - that worker is tightly coupled to current_job/update_job()
# for its own live per-file progress and Stop button; calling it directly
# from inside an Auto Analyze step would fight the orchestrator's own
# "Step N/M" progress reporting over the same current_job state. This is a
# genuinely separate, simpler entry point into the same underlying
# regex-matching technique - time-capped instead of Stop-button-
# interruptible, since it runs synchronously inside the orchestrator's own
# already-async job (Stop still works at the NEXT step boundary, the same
# latency every other Auto Analyze step already has).
#
# Deliberately NEVER exposed as its own standalone whole-image button/route
# the way Hash Manifest/YARA sweep are - Triage Scan's own existing
# "Whole-Image Analysis" toolbar entry already covers this exact capability
# more capably (higher caps, real live progress, a real Stop button); adding
# a second, more limited "run a structured-data scan" button here would be
# confusing, redundant UI, not a genuinely new capability.
IMAGE_AUTOANALYZE_KEYWORD_MAX_FILES = 5000  # matches IMAGE_TRIAGE_MAX_FILES's precedent
IMAGE_AUTOANALYZE_KEYWORD_MAX_FILE_BYTES = 4 * 1024 * 1024  # matches IMAGE_TRIAGE_MAX_FILE_BYTES
IMAGE_AUTOANALYZE_KEYWORD_MAX_MATCHES_PER_CATEGORY = 2000  # matches IMAGE_TRIAGE_MAX_MATCHES_PER_CATEGORY
IMAGE_AUTOANALYZE_KEYWORD_MAX_SECONDS = 300  # a real time cap - this step has no live Stop button of its own

def _run_keyword_scan_body(image_path, dest_dir, case_folder=None):
    """Scans against the 5 built-in TRIAGE_PATTERNS categories only
    (build_scan_patterns(None)) - deliberately NEVER auto-includes a
    station's own custom keyword lists the way Hash Sets/YARA rulesets are
    auto-selected for their own Auto Analyze steps. That auto-select-
    everything-configured precedent doesn't apply here: build_scan_
    patterns()'s own docstring already states its established, existing
    principle plainly - "a keyword list is never force-included just
    because it exists" (it's opt-in per scan, chosen by an examiner for a
    specific reason that may not apply to every image) - so this step
    respects that existing rule rather than introducing a new exception to
    it. The 5 built-ins (emails/URLs/IPs/card-like numbers/phone numbers)
    are always safe to run against anything, which is exactly why they're
    the ones with no selection step at all anywhere else in this app."""
    patterns = build_scan_patterns(None)
    coverage = _SearchCoverage()
    filesystems = coverage.resolve(image_path)
    if not filesystems:
        return {"success": False, "error": "No recognized filesystem found in this image."}

    results = {name: [] for name in patterns}
    seen = {name: set() for name in patterns}
    cat_truncated = {name: False for name in patterns}
    files_scanned = 0
    files_errored = 0
    walk_truncated = False
    start_time = time.time()

    index_conn = None
    index_rows_buf = []
    hit_rows_buf = []
    indexed_at = time.strftime("%Y-%m-%d %H:%M:%S")
    if case_consolidated_path(dest_dir):
        index_db_path = case_index_db_path(dest_dir)
        if index_db_path:
            index_conn = _case_index_connect(index_db_path)
            # Re-scan safety, matching execution_worker_image_triage_scan()'s
            # own identical convention - replaces this image's prior rows
            # rather than duplicating them.
            index_conn.execute("DELETE FROM indexed_files WHERE image_path=?", (image_path,))
            index_conn.execute("DELETE FROM triage_hits WHERE image_path=?", (image_path,))
            index_conn.commit()

    try:
        for fsinfo in filesystems:
            try:
                fs = _tsk_open_fs(image_path, fsinfo['offset'])
            except Exception as e:
                coverage.note_open_failure(fsinfo, e)
                continue
            walk_stats = {}
            for entry, path in _tsk_walk(fs, stats=walk_stats):
                if entry['is_dir'] or entry['is_virtual']:
                    continue
                if files_scanned >= IMAGE_AUTOANALYZE_KEYWORD_MAX_FILES or (time.time() - start_time) > IMAGE_AUTOANALYZE_KEYWORD_MAX_SECONDS:
                    coverage.note(f"the scan stopped at its limit ({IMAGE_AUTOANALYZE_KEYWORD_MAX_FILES} files or "
                                  f"{IMAGE_AUTOANALYZE_KEYWORD_MAX_SECONDS} seconds), so later files were not scanned.")
                    walk_truncated = True
                    break
                if index_conn is not None:
                    category, ext = classify_extension(entry['name'])
                    index_rows_buf.append((
                        image_path, fsinfo['offset'], entry['inode'], path, entry['name'],
                        ext, category, entry['size'], int(entry['deleted']), int(entry['is_virtual']),
                        entry['mtime'], entry['atime'], entry['ctime'], entry['crtime'], indexed_at,
                    ))
                if entry['deleted']:
                    files_scanned += 1
                else:
                    try:
                        tsk_file = fs.open_meta(inode=_tsk_parse_inode(entry['inode']))
                        buf = io.BytesIO()
                        _tsk_stream_file(tsk_file, buf.write, max_bytes=IMAGE_AUTOANALYZE_KEYWORD_MAX_FILE_BYTES)
                        data = buf.getvalue()
                        for name, pattern in patterns.items():
                            if cat_truncated[name]:
                                continue
                            for m in pattern.finditer(data):
                                val = m.group(0)
                                # Per-category - see scan_match_is_reportable().
                                if not scan_match_is_reportable(name, val):
                                    continue
                                key = (path, val)
                                if key in seen[name]:
                                    continue
                                seen[name].add(key)
                                results[name].append((path, val))
                                if index_conn is not None:
                                    hit_rows_buf.append((
                                        'image', image_path, fsinfo['offset'], entry['inode'], path,
                                        name, val.decode('utf-8', errors='replace'), indexed_at,
                                    ))
                                if len(results[name]) >= IMAGE_AUTOANALYZE_KEYWORD_MAX_MATCHES_PER_CATEGORY:
                                    cat_truncated[name] = True
                                    break
                        files_scanned += 1
                    except Exception:
                        files_errored += 1
                if index_conn is not None and (len(index_rows_buf) >= 200 or len(hit_rows_buf) >= 200):
                    if index_rows_buf:
                        index_conn.executemany(
                            "INSERT INTO indexed_files (image_path, fs_offset, inode, path, name, extension, category, size, deleted, is_virtual, mtime, atime, ctime, crtime, indexed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            index_rows_buf)
                        index_rows_buf = []
                    if hit_rows_buf:
                        index_conn.executemany(
                            "INSERT INTO triage_hits (source_type, image_path, fs_offset, inode, path, category, value, found_at) VALUES (?,?,?,?,?,?,?,?)",
                            hit_rows_buf)
                        hit_rows_buf = []
                    index_conn.commit()
            coverage.note_walk(walk_stats, fsinfo)
            if walk_truncated:
                break
        walk_truncated = walk_truncated or coverage.incomplete

        if index_conn is not None:
            if index_rows_buf:
                index_conn.executemany(
                    "INSERT INTO indexed_files (image_path, fs_offset, inode, path, name, extension, category, size, deleted, is_virtual, mtime, atime, ctime, crtime, indexed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    index_rows_buf)
            if hit_rows_buf:
                index_conn.executemany(
                    "INSERT INTO triage_hits (source_type, image_path, fs_offset, inode, path, category, value, found_at) VALUES (?,?,?,?,?,?,?,?)",
                    hit_rows_buf)
            index_conn.commit()
    finally:
        if index_conn is not None:
            index_conn.close()

    image_base = os.path.splitext(os.path.basename(image_path))[0]
    report_path = os.path.join(dest_dir, f"{image_base}_autoanalyze_keyword_scan.txt")
    total_hits = sum(len(v) for v in results.values())
    lines = [
        "# Pi Forensics Suite - Auto Analyze Keyword/Structured-Data Scan",
        f"# Image: {image_path}",
        f"# Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"# Files scanned: {files_scanned}" + (" (INCOMPLETE - see 'Not covered' below)" if walk_truncated else ""),
        f"# Files skipped (unreadable): {files_errored}",
        f"# Total hits: {total_hits}",
        "# Built-in categories only (emails/URLs/IPs/card-like numbers/phone numbers) - custom",
        "# keyword lists are never auto-included here; run Triage Scan manually to include one.",
    ]
    for gap in coverage.gaps:
        lines.append(f"# Not covered: {gap}")
    for part in coverage.partitions_skipped:
        lines.append(f"# Not covered: partition '{part['label']}' (sector {part['offset']}) has no filesystem "
                     f"this tool can read.")
    lines.append("#")
    for name, rows in results.items():
        if not rows:
            continue
        label = resolve_scan_category_label(name)
        lines.append(f"# --- {label} ({len(rows)}{'+' if cat_truncated[name] else ''}) ---")
        for path, val in rows:
            lines.append(f"{path}\t{val.decode('utf-8', errors='replace')}")
    if total_hits == 0:
        lines.append("# No matches found" + (" in the part of the image that was scanned." if walk_truncated else "."))
    try:
        with open(report_path, 'w', encoding='utf-8') as f:
            f.write("\n".join(lines) + "\n")
    except Exception as e:
        return {"success": False, "error": f"Failed to write report file: {e}"}
    _auto_tag_case_artifact(dest_dir, report_path)

    return {
        "success": True, "report_path": report_path, "files_scanned": files_scanned,
        "files_errored": files_errored, "truncated": walk_truncated, **coverage.as_dict(),
        "total_hits": total_hits,
    }

@image_browser_bp.route('/api/image/check_hash_lists', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def image_check_hash_lists():
    """In-image counterpart to routes/file_explorer.py's check_hash_lists()
    - one selected in-image file, hashed in memory (no temp-file extraction
    needed, unlike Binwalk/Strings/EXIF - hashlib can stream straight off
    the pytsk3 read the same way image_hash_manifest() above already does
    per-file) and checked against the requested lists' loaded sets."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')
    hash_list_ids = req.get('hash_list_ids') or []
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    if not hash_list_ids:
        return jsonify({"success": False, "error": "No hash sets selected."}), 400
    try:
        offset = int(offset)
        inode_num = _tsk_parse_inode(inode)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset or inode."}), 400

    hash_sets = load_hash_list_sets(hash_list_ids)
    if not hash_sets:
        return jsonify({"success": False, "error": "None of the selected hash sets could be loaded."}), 400
    needed_algos = {s["algorithm"] for s in hash_sets.values()}

    try:
        fs = _tsk_open_fs(image_path, offset)
        tsk_file = fs.open_meta(inode=inode_num)
        computed = {}
        for algo in needed_algos:
            h = hashlib.new(algo)
            _tsk_stream_file(tsk_file, h.update)
            computed[algo] = h.hexdigest()
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not read file: {e}"}), 500

    matches = []
    for list_id, s in hash_sets.items():
        digest = computed.get(s["algorithm"])
        if digest and digest in s["hashes"]:
            matches.append({"list_id": list_id, "list_name": s["name"], "label": s.get("label", "known_bad"),
                             "algorithm": s["algorithm"], "hash": digest})

    log_chain_of_custody("hash_list_check_image", {"image_path": image_path, "inode": str(inode),
                                                     "lists_checked": len(hash_sets), "matches": len(matches)})
    return jsonify({"success": True, "computed_hashes": computed, "matches": matches})

@image_browser_bp.route('/api/image/fuzzy_hash', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def image_fuzzy_hash():
    """In-image counterpart to routes/file_explorer.py's fuzzy_hash() -
    TLSH needs the whole file's bytes at once (unlike hashlib, which can
    stream chunk-by-chunk), so this extracts to a short-lived temp file
    first, same as Binwalk/Strings/EXIF already do for this exact reason."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(offset)
        inode_num = _tsk_parse_inode(inode)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset or inode."}), 400

    tmp_path = None
    try:
        fs = _tsk_open_fs(image_path, offset)
        tmp_path = _tsk_extract_to_temp(fs, inode_num)
        result = compute_tlsh_hash(tmp_path)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not read file: {e}"}), 500
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    if result["success"]:
        log_chain_of_custody("fuzzy_hash_computed_image", {"image_path": image_path, "inode": str(inode), "hash": result["hash"]})
    return jsonify({**result, "file_name": req.get('name', '')})

# --- Browser Artifacts (in-image): real per-app parsing (Chrome/Chromium
# family + Firefox), directly against an acquired image's filesystem ---
# Same core/browser_artifacts.py parsing as the real-directory route in
# routes/file_explorer.py - only candidate discovery differs (a pytsk3 walk
# here, matching by entry name, instead of os.walk over real files) and
# each match needs extracting to a short-lived temp file first (parsing
# needs a real path on disk - same reasoning image_binwalk()/image_strings()
# already established for this exact extract-to-temp-then-parse pattern).
IMAGE_BROWSER_ARTIFACT_MAX_WALKED_SECONDS = 300  # the walk itself is cheap (a name comparison per entry) - this is a backstop against a pathologically large/looping filesystem, not the normal case

@image_browser_bp.route('/api/image/parse_browser_artifacts', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_browser_artifacts():
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    # Automatic, not per-scan-selectable - see routes/file_explorer.py's
    # own parse_browser_artifacts() for the identical reasoning.
    url_list_sets = load_url_list_sets([r['id'] for r in get_url_lists()])

    coverage = _SearchCoverage()
    filesystems = coverage.resolve(image_path)
    if not filesystems:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    start_time = time.time()
    candidates = []  # (fs, fsinfo, entry, in-image path)
    truncated = False
    for fsinfo in filesystems:
        try:
            fs = _tsk_open_fs(image_path, fsinfo['offset'])
        except Exception as e:
            coverage.note_open_failure(fsinfo, e)
            continue
        walk_stats = {}
        for entry, path in _tsk_walk(fs, stats=walk_stats):
            if entry['is_dir'] or entry['deleted'] or entry['is_virtual'] or entry.get('is_special'):
                continue  # deleted-file data may already be partially overwritten - same exclusion every other in-image analysis tool in this app already applies
            if time.time() - start_time > IMAGE_BROWSER_ARTIFACT_MAX_WALKED_SECONDS:
                coverage.note(f"the search stopped at its {IMAGE_BROWSER_ARTIFACT_MAX_WALKED_SECONDS}-second time "
                              f"limit, so later files were not checked.")
                truncated = True
                break
            if entry['name'] in BROWSER_ARTIFACT_FILENAMES:
                candidates.append((fs, fsinfo, entry, path))
                if len(candidates) >= BROWSER_ARTIFACT_SCAN_MAX_CANDIDATES:
                    coverage.note(f"the search stopped at its limit of {BROWSER_ARTIFACT_SCAN_MAX_CANDIDATES} "
                                  f"candidate files, so later ones were not checked.")
                    truncated = True
                    break
        coverage.note_walk(walk_stats, fsinfo)
        if truncated:
            break
    truncated = truncated or coverage.incomplete
    coverage = coverage.as_dict()

    counts = {}
    files_parsed = 0
    for fs, fsinfo, entry, path in candidates:
        try:
            with _extracted_candidate(fs, entry, path) as tmp_path:
                records = parse_browser_profile_file(tmp_path, entry['name'], url_list_sets=url_list_sets)
        except Exception:
            records = []
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)

    log_chain_of_custody("browser_artifacts_parsed_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

IMAGE_REGISTRY_EVTX_MAX_WALKED_SECONDS = 300  # same backstop image_parse_browser_artifacts() above already uses

def _image_scan_candidate_files(image_path, matcher, max_candidates):
    """Shared whole-image walk for Registry/EVTX/Prefetch/Recycle Bin
    in-image scans - matcher(entry_name, in_image_path) -> bool decides
    what counts as a candidate (exact hive basename match for Registry,
    extension match for EVTX/Prefetch, basename+parent-directory-name
    match for Recycle Bin - the second argument exists specifically for
    that last case, unused by every other matcher). Returns
    (candidates, truncated, coverage) where each candidate is
    (fs, fsinfo, entry, in-image path) and coverage is
    _SearchCoverage.as_dict() - what the walk did not reach, which every
    caller passes through to its response so "none found" is never claimed
    for a part of the image that was not searched (2026-10-02). truncated is
    True whenever coverage has a gap. candidates is None when the image holds
    no filesystem at all; an image that cannot be opened raises
    ImageUnreadable."""
    coverage = _SearchCoverage()
    filesystems = coverage.resolve(image_path)
    if not filesystems:
        return None, False, coverage.as_dict()
    start_time = time.time()
    candidates = []
    stopped = False
    for fsinfo in filesystems:
        try:
            fs = _tsk_open_fs(image_path, fsinfo['offset'])
        except Exception as e:
            coverage.note_open_failure(fsinfo, e)
            continue
        walk_stats = {}
        for entry, path in _tsk_walk(fs, stats=walk_stats):
            if entry['is_dir'] or entry['deleted'] or entry['is_virtual'] or entry.get('is_special'):
                continue
            if time.time() - start_time > IMAGE_REGISTRY_EVTX_MAX_WALKED_SECONDS:
                coverage.note(f"the search stopped at its {IMAGE_REGISTRY_EVTX_MAX_WALKED_SECONDS}-second time "
                              f"limit, so later files were not checked.")
                stopped = True
                break
            if matcher(entry['name'], path):
                candidates.append((fs, fsinfo, entry, path))
                if len(candidates) >= max_candidates:
                    coverage.note(f"the search stopped at its limit of {max_candidates} candidate files, so "
                                  f"later ones were not checked.")
                    stopped = True
                    break
        coverage.note_walk(walk_stats, fsinfo)
        if stopped:
            break
    return candidates, coverage.incomplete, coverage.as_dict()

@image_browser_bp.route('/api/image/parse_registry', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_registry():
    """In-image counterpart to parse_registry() (routes/file_explorer.py)."""
    upper_names = {n.upper() for n in REGISTRY_HIVE_FILENAMES}
    return _image_artifact_scan_response(
        lambda name, path: name.upper() in upper_names, parse_registry_hive_file, REGISTRY_SCAN_MAX_CANDIDATES,
        "registry_hives_parsed_image", pass_evidence_path=False)

@image_browser_bp.route('/api/image/parse_android_artifacts', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_android_artifacts():
    """In-image only, by design - see core/android_artifacts.py's own
    module docstring for why (mmssms.db/contacts2.db live under
    /data/data/, unreachable by this app's non-rooted `pull` acquisition
    mode; only reachable inside a rooted `physical` acquisition's raw
    image). Same extract-to-temp-then-parse pattern image_parse_registry()
    above already established."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    lower_names = {n.lower() for n in ANDROID_ARTIFACT_DB_FILENAMES}
    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, lambda name, path: name.lower() in lower_names, ANDROID_SCAN_MAX_CANDIDATES)
    if candidates is None:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    counts = {}
    files_parsed = 0
    for fs, fsinfo, entry, path in candidates:
        try:
            with _extracted_candidate(fs, entry, path) as tmp_path:
                records = parse_android_artifact_file(tmp_path, entry['name'])
        except Exception:
            records = []
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)

    log_chain_of_custody("android_artifacts_parsed_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

@image_browser_bp.route('/api/image/parse_crypto_wallets', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_crypto_wallets():
    """In-image counterpart to parse_crypto_wallets() (routes/
    file_explorer.py) - same extract-to-temp-then-parse pattern
    image_parse_registry() above already established."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    def _is_wallet_candidate(name, path):
        # path is the full in-image pytsk3 path (always '/'-separated,
        # includes the filename itself) - the containing directory is
        # everything before the last segment, mirroring
        # _is_recyclebin_candidate's own path.split('/') idiom above.
        containing_dir = path.rsplit('/', 1)[0] if '/' in path else ''
        return is_crypto_wallet_candidate(name, containing_dir)

    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, _is_wallet_candidate, CRYPTO_WALLET_MAX_CANDIDATES)
    if candidates is None:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    counts = {}
    files_parsed = 0
    for fs, fsinfo, entry, path in candidates:
        tmp_path = None
        try:
            tmp_path = _tsk_extract_to_temp(fs, _tsk_parse_inode(entry['inode']))
            records = parse_crypto_wallet_file(tmp_path, entry['name'])
        except Exception:
            records = []
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)

    log_chain_of_custody("crypto_wallets_scanned_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

MOBILE_BACKUP_IMAGE_MAX_FILES = 5  # Manifest.db/Info.plist/Manifest.plist + the (at most 3) resolved content files below
MOBILE_BACKUP_IMAGE_MAX_CONTENT_BYTES = 500 * 1024 * 1024  # generous per-content-file cap - sms.db/AddressBook/CallHistory are never remotely this large in practice

def _find_ios_backup_dir_in_image(fs, root_inode=None, walk_stats=None):
    """Walks a filesystem looking for a directory whose NAME is UDID-shaped
    and whose immediate children include both Manifest.db and Info.plist -
    the in-image counterpart to core/mobile_artifacts.py's
    find_mobile_backup_manifest() real-fs walk. Returns (dir_inode,
    in_image_path) or (None, None). Deliberately only checks directories
    (not every file, unlike _image_scan_candidate_files's matcher shape) -
    a full os.walk-equivalent over every directory in a large image is
    already what _tsk_walk provides, this just filters its output down to
    directory entries and probes each UDID-shaped one."""
    from core.mobile_artifacts import _udid_like
    for entry, path in _tsk_walk(fs, root_inode, stats=walk_stats):
        if not entry['is_dir'] or entry['deleted'] or entry['is_virtual']:
            continue
        if not _udid_like(entry['name']):
            continue
        try:
            children = {c['name'] for c in _tsk_list_dir(fs, int(entry['inode']))}
        except Exception:
            continue
        if 'Manifest.db' in children and 'Info.plist' in children:
            return int(entry['inode']), path
    return None, None


def _extract_ios_backup_essentials_to_temp(fs, backup_dir_inode):
    """Extracts just Manifest.db/Info.plist/Manifest.plist (never the whole
    backup - photos/app data under a real backup can be many GB, and
    core/mobile_artifacts.py's parsers only ever need these 3 files plus
    whichever specific content files Manifest.db's own Files table resolves
    to for the target apps) into a fresh temp directory mirroring the
    backup folder's own top level, queries the extracted Manifest.db for
    the 3 target apps' fileIDs, then extracts exactly those resolved
    content files (if found) into the same temp dir at their real
    <fileID[0:2]>/<fileID> relative layout - so
    parse_mobile_backup_manifest() can run against this temp copy exactly
    as it would against a real-fs backup, zero parsing-logic duplication.

    Returns (temp_dir, problems). temp_dir is None if Manifest.db itself
    couldn't be extracted (the caller must shutil.rmtree() it otherwise);
    problems maps an artifact type to why its database could not be copied
    out (2026-10-02 - each used to be skipped silently, and the parse then
    reported that app as "not in this backup"). Every fileID is validated
    (core/mobile_artifacts.py) before it is used as a path, and every write
    is checked to land inside temp_dir: a fileID straight from the evidence's
    Manifest.db once decided where this function wrote."""
    from core.mobile_artifacts import (_resolve_manifest_files_query_only, MOBILE_ARTIFACT_TARGET_PATHS,
                                       MobileArtifactUnreadable)
    problems = {}
    temp_dir = tempfile.mkdtemp(prefix="pif_ios_backup_")
    real_temp = os.path.realpath(temp_dir)
    try:
        children = {c['name']: c for c in _tsk_list_dir(fs, backup_dir_inode)}
        for fname in ('Manifest.db', 'Info.plist', 'Manifest.plist'):
            entry = children.get(fname)
            if not entry or entry['is_dir']:
                continue
            try:
                tsk_file = fs.open_meta(inode=int(entry['inode']))
                with open(os.path.join(temp_dir, fname), 'wb') as out:
                    _tsk_stream_file(tsk_file, out.write, max_bytes=MOBILE_BACKUP_IMAGE_MAX_CONTENT_BYTES)
            except Exception:
                try:
                    os.remove(os.path.join(temp_dir, fname))  # never leave a partial copy to be parsed
                except OSError:
                    pass
                continue
        if not os.path.isfile(os.path.join(temp_dir, 'Manifest.db')):
            shutil.rmtree(temp_dir, ignore_errors=True)
            return None, problems

        for artifact_type, (domain, relative_path) in MOBILE_ARTIFACT_TARGET_PATHS.items():
            try:
                file_id = _resolve_manifest_files_query_only(temp_dir, domain, relative_path)
            except MobileArtifactUnreadable:
                continue  # the parse below hits the same refusal and reports it
            if not file_id:
                continue
            out_subdir = os.path.join(temp_dir, file_id[0:2])
            out_path = os.path.join(out_subdir, file_id)
            if not path_is_within(os.path.realpath(out_path), real_temp):
                problems[artifact_type] = "its fileID does not resolve inside the extraction folder - not copied."
                continue
            try:
                subdir_entry = children.get(file_id[0:2])
                if not subdir_entry or not subdir_entry['is_dir']:
                    continue  # named in Manifest.db but not in the backup: the parse reports it as not found
                target_entry = None
                for c in _tsk_list_dir(fs, int(subdir_entry['inode'])):
                    if c['name'] == file_id and not c['is_dir']:
                        target_entry = c
                        break
                if not target_entry:
                    continue
                tsk_file = fs.open_meta(inode=int(target_entry['inode']))
                declared_size = tsk_file.info.meta.size if tsk_file.info.meta else 0
                if declared_size > MOBILE_BACKUP_IMAGE_MAX_CONTENT_BYTES:
                    problems[artifact_type] = (f"its database is larger than the "
                                               f"{MOBILE_BACKUP_IMAGE_MAX_CONTENT_BYTES // (1024 * 1024)} MiB copy "
                                               f"limit - not parsed.")
                    continue
                os.makedirs(out_subdir, exist_ok=True)
                with open(out_path, 'wb') as out:
                    _tsk_stream_file(tsk_file, out.write, max_bytes=MOBILE_BACKUP_IMAGE_MAX_CONTENT_BYTES)
            except Exception as e:
                try:
                    os.remove(out_path)
                except OSError:
                    pass
                problems[artifact_type] = f"its database could not be copied out of the image ({e})."
        return temp_dir, problems
    except Exception:
        shutil.rmtree(temp_dir, ignore_errors=True)
        return None, problems


@image_browser_bp.route('/api/image/parse_mobile_artifacts', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_mobile_artifacts():
    """In-image counterpart to parse_mobile_artifacts() (routes/
    file_explorer.py) - genuinely low relative value (an examiner virtually
    never has a mobile backup embedded inside a disk image rather than
    sitting as a real folder from this app's own mobile-acquisition
    output), implemented for consistency with the real-fs+in-image pair
    convention every other parser follows, not over-invested in. Extracts
    only the 3 target apps' essential files (never the whole backup - see
    _extract_ios_backup_essentials_to_temp()'s own docstring) into a
    short-lived temp dir, then reuses core/mobile_artifacts.py's real-fs
    parsing functions unmodified against that temp copy."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None
    requested_types = req.get('types') or None

    coverage = _SearchCoverage()
    filesystems = coverage.resolve(image_path)
    if not filesystems:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    counts = {}
    files_parsed = 0
    candidates_found = 0
    any_encrypted = False
    unreadable = []
    for fsinfo in filesystems:
        try:
            fs = _tsk_open_fs(image_path, fsinfo['offset'])
        except Exception as e:
            coverage.note_open_failure(fsinfo, e)
            continue
        walk_stats = {}
        backup_inode, backup_path = _find_ios_backup_dir_in_image(fs, walk_stats=walk_stats)
        if backup_inode is None:
            # Only a walk that found nothing can have missed a backup.
            coverage.note_walk(walk_stats, fsinfo)
            continue
        candidates_found += 1
        # One temp copy per filesystem, removed before the next - the single
        # variable this used to share leaked every copy but the last.
        temp_dir, problems = _extract_ios_backup_essentials_to_temp(fs, backup_inode)
        if not temp_dir:
            unreadable.append({"backup": backup_path, "artifact_type": "",
                               "reason": "Manifest.db could not be copied out of the image."})
            continue
        try:
            records, summary = parse_mobile_backup_manifest(temp_dir, requested_types)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)
        if summary.get("encrypted"):
            any_encrypted = True
        # An extraction failure explains the parse's "not found" for that type.
        for artifact_type, reason in {**summary.get("unreadable", {}), **problems}.items():
            unreadable.append({"backup": backup_path, "artifact_type": artifact_type, "reason": reason})
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": str(backup_inode), "path": backup_path,
            }, records)
    coverage = coverage.as_dict()

    log_chain_of_custody("mobile_artifacts_parsed_image", {
        "image_path": image_path, "candidates_found": candidates_found,
        "files_parsed": files_parsed, "counts": counts, "any_encrypted": any_encrypted,
        "unreadable": unreadable, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": candidates_found, "files_parsed": files_parsed,
        "counts": counts, "truncated": bool(coverage["search_gaps"]), **coverage, "unreadable": unreadable,
        "indexed": bool(case_folder), "any_encrypted": any_encrypted,
    })

@image_browser_bp.route('/api/image/parse_evtx', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_evtx():
    """In-image counterpart to parse_evtx() (routes/file_explorer.py)."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, lambda name, path: is_event_log_candidate(name), EVTX_SCAN_MAX_CANDIDATES)
    if candidates is None:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    counts = {}
    files_parsed = 0
    for fs, fsinfo, entry, path in candidates:
        tmp_path = None
        try:
            tmp_path = _tsk_extract_to_temp(fs, _tsk_parse_inode(entry['inode']), suffix='.evtx')
            records = parse_evtx_file(tmp_path)
        except Exception:
            records = []
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)

    log_chain_of_custody("evtx_files_parsed_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

@image_browser_bp.route('/api/image/parse_prefetch', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_prefetch():
    """In-image counterpart to parse_prefetch() (routes/file_explorer.py)."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, lambda name, path: is_program_run_candidate(name), PREFETCH_SCAN_MAX_CANDIDATES)
    if candidates is None:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    counts = {}
    files_parsed = 0
    for fs, fsinfo, entry, path in candidates:
        tmp_path = None
        try:
            tmp_path = _tsk_extract_to_temp(fs, _tsk_parse_inode(entry['inode']), suffix='.pf')
            records = parse_prefetch_file(tmp_path, entry['name'])
        except Exception:
            records = []
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)

    log_chain_of_custody("prefetch_files_parsed_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

@image_browser_bp.route('/api/image/parse_jumplists', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_jumplists():
    """In-image counterpart to parse_jumplists() (routes/file_explorer.py)."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    def _is_jumplist_candidate(name, path):
        lower = name.lower()
        return lower.endswith(JUMPLIST_AUTOMATIC_EXTENSION) or lower.endswith(JUMPLIST_CUSTOM_EXTENSION)

    candidates, truncated, coverage = _image_scan_candidate_files(image_path, _is_jumplist_candidate, JUMPLIST_SCAN_MAX_CANDIDATES)
    if candidates is None:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    counts = {}
    files_parsed = 0
    for fs, fsinfo, entry, path in candidates:
        tmp_path = None
        try:
            # AutomaticDestinations is a real OLE2 container - olefile
            # needs a real path on disk to open (unlike LnkParse3, which
            # accepts any file-like object), so this still has to go
            # through the extract-to-temp step every in-image parser here
            # already uses. filename=entry['name'] (not tmp_path's own
            # meaningless temp suffix) is what makes the dispatcher pick
            # the right one of the two Jump List formats.
            tmp_path = _tsk_extract_to_temp(fs, _tsk_parse_inode(entry['inode']))
            records = parse_jumplist_file(tmp_path, filename=entry['name'])
        except Exception:
            records = []
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)

    log_chain_of_custody("jumplists_parsed_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

def _run_thumbcache_extract_body(image_path, dest_dir, case_folder):
    """The real walk-extract-write work for the in-image Thumbcache route,
    factored out the same way _run_hash_manifest_body()/
    _run_recover_deleted_body() already are - both so Auto Analyze could
    call it directly in a future pass (not wired in yet; extraction writes
    a real, potentially large number of image files per db, matching
    recover_deleted's own "opt-in, not a default step" treatment for the
    identical cost/risk reason) and so the route below stays pure
    request-parsing. Unlike every metadata-only in-image parser, this one
    can't reuse _image_scan_candidate_files' + extract-to-temp-then-delete
    pattern verbatim - the whole point here is a PERSISTENT output, so
    each candidate's temp extraction is only the intermediate step before
    core.thumbcache_utils writes the real files into dest_dir itself."""
    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, lambda name, path: bool(THUMBCACHE_FILENAME_RE.match(name)) and name.lower() != THUMBCACHE_IDX_FILENAME,
        THUMBCACHE_SCAN_MAX_CANDIDATES)
    if candidates is None:
        return {"success": False, "error": "No recognized filesystem found in this image."}

    counts = {}
    files_parsed = 0
    thumbnails_extracted = 0
    unsupported_versions = []
    for fs, fsinfo, entry, path in candidates:
        tmp_path = None
        try:
            tmp_path = _tsk_extract_to_temp(fs, _tsk_parse_inode(entry['inode']))
            header_info = parse_thumbcache_container_header(tmp_path)
            if header_info and not header_info["supported"]:
                unsupported_versions.append({"file": entry['name'], "version_label": header_info["version_label"]})
                continue
            records = extract_thumbcache_entries(tmp_path, entry['name'], dest_dir)
        except Exception:
            records = []
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        if not records:
            continue
        files_parsed += 1
        thumbnails_extracted += len(records)
        counts["thumbcache_thumbnail"] = counts.get("thumbcache_thumbnail", 0) + len(records)
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)
        _auto_tag_case_artifact(dest_dir, os.path.join(dest_dir, f"{os.path.splitext(entry['name'])[0]}_thumbcache_extracted"))

    return {
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "thumbnails_extracted": thumbnails_extracted, "counts": counts,
        "unsupported_versions": unsupported_versions, "truncated": truncated, **coverage,
    }

@image_browser_bp.route('/api/image/parse_thumbcache', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir', 'case_folder')
def image_parse_thumbcache():
    """In-image counterpart to parse_thumbcache() (routes/file_explorer.py) -
    needs an explicit destination_dir the same way image_hash_manifest()
    does, since (unlike every other in-image parser here) this one writes
    real, persistent extracted thumbnail files, not just metadata rows."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    dest_dir = safe_path((req.get('destination_dir') or EVIDENCE_ROOT))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    if not dest_dir or not os.path.isdir(dest_dir):
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    result = _run_thumbcache_extract_body(image_path, dest_dir, case_folder)
    if not result["success"]:
        return jsonify(result), 500

    log_chain_of_custody("thumbcache_parsed_image", {
        "image_path": image_path, "destination_dir": dest_dir, "candidates_found": result["candidates_found"],
        "files_parsed": result["files_parsed"], "thumbnails_extracted": result["thumbnails_extracted"],
        "unsupported_versions": result["unsupported_versions"], "truncated": result["truncated"],
        "search_gaps": result["search_gaps"], "partitions_skipped": result["partitions_skipped"],
    })
    return jsonify(dict(result, destination_dir=dest_dir, indexed=bool(case_folder)))

@image_browser_bp.route('/api/image/parse_sticky_notes', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_sticky_notes():
    """In-image counterpart to parse_sticky_notes() (routes/file_explorer.py) -
    a genuinely different extraction shape from every metadata-only in-
    image parser above: SQLite's own WAL mechanism requires the main
    plum.sqlite file and its -wal/-shm sidecars to sit together, correctly
    named, in one directory to be checkpointed correctly on open - so this
    can't reuse _image_scan_candidate_files' own single-file extract-to-
    a-random-temp-name pattern. Instead, one matcher catches all three
    possible filenames in a single walk, results are grouped by their
    common in-image parent directory (each group is one real plum.sqlite
    'family' - main file plus whichever sidecars happen to exist alongside
    it), and each group's members are extracted together into one shared
    temp directory, canonically renamed (sticky_notes_canonical_filename())
    so the real on-disk casing can never matter, before
    parse_sticky_notes_directory() is called against that directory."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    def _is_sticky_notes_candidate(name, path):
        return sticky_notes_canonical_filename(name) is not None

    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, _is_sticky_notes_candidate, STICKY_NOTES_SCAN_MAX_CANDIDATES * 3)
    if candidates is None:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    groups = {}
    for fs, fsinfo, entry, path in candidates:
        parent_dir = path.rsplit('/', 1)[0] if '/' in path else ''
        groups.setdefault((fsinfo['offset'], parent_dir), []).append((fs, fsinfo, entry, path))

    counts = {}
    families_parsed = 0
    for (_fs_offset, _parent_dir), members in groups.items():
        main_member = next((m for m in members if sticky_notes_canonical_filename(m[2]['name']) == STICKY_NOTES_FILENAME), None)
        if main_member is None:
            continue
        tmp_dir = tempfile.mkdtemp(prefix='pif_stickynotes_img_')
        try:
            for fs_m, fsinfo_m, entry_m, path_m in members:
                canonical_name = sticky_notes_canonical_filename(entry_m['name'])
                if not canonical_name:
                    continue
                out_path = os.path.join(tmp_dir, canonical_name)
                try:
                    tsk_file = fs_m.open_meta(inode=_tsk_parse_inode(entry_m['inode']))
                    with open(out_path, 'wb') as out_f:
                        _tsk_stream_file(tsk_file, out_f.write)
                except Exception:
                    try:
                        os.remove(out_path)  # never parse a partial copy as the file
                    except OSError:
                        pass
                    continue
            records = parse_sticky_notes_directory(tmp_dir)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

        if not records:
            continue
        families_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": main_member[1]['offset'],
                "inode": main_member[2]['inode'], "path": main_member[3],
            }, records)

    log_chain_of_custody("sticky_notes_parsed_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "families_parsed": families_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": families_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

@image_browser_bp.route('/api/image/parse_windows_activity', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_windows_activity():
    """In-image counterpart to parse_windows_activity()
    (routes/file_explorer.py) - same grouping-by-in-image-parent-directory
    extraction shape image_parse_sticky_notes() above already established
    (both wpndatabase.db and ActivitiesCache.db can have their own -wal/
    -shm sidecars that must sit together, correctly named, in one real
    directory for SQLite to checkpoint them correctly on open), generalized
    to cover TWO independent artifact families in one pass via
    windows_activity_base_name() rather than assuming every group found is
    the same family."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    def _is_windows_activity_candidate(name, path):
        return windows_activity_canonical_filename(name) is not None

    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, _is_windows_activity_candidate, WINDOWS_ACTIVITY_SCAN_MAX_CANDIDATES * 3)
    if candidates is None:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    groups = {}
    for fs, fsinfo, entry, path in candidates:
        canonical = windows_activity_canonical_filename(entry['name'])
        base_name = windows_activity_base_name(canonical)
        if not base_name:
            continue
        parent_dir = path.rsplit('/', 1)[0] if '/' in path else ''
        groups.setdefault((fsinfo['offset'], parent_dir, base_name), []).append((fs, fsinfo, entry, path))

    counts = {}
    families_parsed = 0
    for (_fs_offset, _parent_dir, base_name), members in groups.items():
        main_member = next((m for m in members if windows_activity_canonical_filename(m[2]['name']) == base_name), None)
        if main_member is None:
            continue
        tmp_dir = tempfile.mkdtemp(prefix='pif_winactivity_img_')
        try:
            for fs_m, fsinfo_m, entry_m, path_m in members:
                canonical_name = windows_activity_canonical_filename(entry_m['name'])
                if not canonical_name:
                    continue
                out_path = os.path.join(tmp_dir, canonical_name)
                try:
                    tsk_file = fs_m.open_meta(inode=_tsk_parse_inode(entry_m['inode']))
                    with open(out_path, 'wb') as out_f:
                        _tsk_stream_file(tsk_file, out_f.write)
                except Exception:
                    try:
                        os.remove(out_path)  # never parse a partial copy as the file
                    except OSError:
                        pass
                    continue
            records = parse_windows_activity_file(os.path.join(tmp_dir, base_name), base_name)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

        if not records:
            continue
        families_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": main_member[1]['offset'],
                "inode": main_member[2]['inode'], "path": main_member[3],
            }, records)

    log_chain_of_custody("windows_activity_files_parsed_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "families_parsed": families_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": families_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

@image_browser_bp.route('/api/image/parse_srum', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_srum():
    """In-image counterpart to parse_srum() (routes/file_explorer.py) -
    same single-file extract-to-temp-then-parse shape image_parse_
    prefetch() already established (SRUM's SRUDB.dat has no -wal/-shm
    sidecar concept, unlike Sticky Notes/wpndatabase.db/ActivitiesCache.db,
    so it doesn't need their grouping-by-directory extraction shape)."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, lambda name, path: name.lower() == SRUM_FILENAME.lower(), SRUM_SCAN_MAX_CANDIDATES)
    if candidates is None:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    counts = {}
    files_parsed = 0
    for fs, fsinfo, entry, path in candidates:
        tmp_path = None
        try:
            tmp_path = _tsk_extract_to_temp(fs, _tsk_parse_inode(entry['inode']), suffix='.dat')
            records = parse_srum_file(tmp_path)
        except Exception:
            records = []
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)

    log_chain_of_custody("srum_files_parsed_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

@image_browser_bp.route('/api/image/parse_winsearch', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_winsearch():
    """In-image counterpart to parse_winsearch() (routes/file_explorer.py)
    - same single-file extract-to-temp-then-parse shape image_parse_srum()
    already established."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, lambda name, path: name.lower() == WINSEARCH_FILENAME.lower(), WINSEARCH_SCAN_MAX_CANDIDATES)
    if candidates is None:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    counts = {}
    files_parsed = 0
    for fs, fsinfo, entry, path in candidates:
        tmp_path = None
        try:
            tmp_path = _tsk_extract_to_temp(fs, _tsk_parse_inode(entry['inode']), suffix='.edb')
            records = parse_winsearch_file(tmp_path)
        except Exception:
            records = []
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)

    log_chain_of_custody("winsearch_parsed_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

@image_browser_bp.route('/api/image/parse_webcache', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_webcache():
    """In-image counterpart to parse_webcache() (routes/file_explorer.py)
    - same single-file extract-to-temp-then-parse shape image_parse_srum()
    already established. WEBCACHE_FILENAMES has two real variants
    (WebCacheV01.dat/WebCacheV24.dat) - matched via membership, not a
    single exact-name comparison."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, lambda name, path: name.lower() in WEBCACHE_FILENAMES, WEBCACHE_SCAN_MAX_CANDIDATES)
    if candidates is None:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    counts = {}
    files_parsed = 0
    for fs, fsinfo, entry, path in candidates:
        tmp_path = None
        try:
            tmp_path = _tsk_extract_to_temp(fs, _tsk_parse_inode(entry['inode']), suffix='.dat')
            records = parse_webcache_file(tmp_path)
        except Exception:
            records = []
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)

    log_chain_of_custody("webcache_parsed_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

@image_browser_bp.route('/api/image/parse_bits', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_bits():
    """In-image counterpart to parse_bits() (routes/file_explorer.py) -
    same single-file extract-to-temp-then-parse shape image_parse_srum()
    already established."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, lambda name, path: name.lower() == BITS_FILENAME.lower(), BITS_SCAN_MAX_CANDIDATES)
    if candidates is None:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    counts = {}
    files_parsed = 0
    for fs, fsinfo, entry, path in candidates:
        tmp_path = None
        try:
            tmp_path = _tsk_extract_to_temp(fs, _tsk_parse_inode(entry['inode']), suffix='.db')
            records = parse_bits_file(tmp_path)
        except Exception:
            records = []
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)

    log_chain_of_custody("bits_parsed_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

def _is_rdp_bitmap_cache_candidate(name, path):
    return bool(RDP_BITMAP_CACHE_FILENAME_RE.match(name)) and RDP_BITMAP_CACHE_PARENT_DIR_HINT in path.lower()

@image_browser_bp.route('/api/image/parse_rdp_bitmap_cache', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_rdp_bitmap_cache():
    """In-image counterpart to parse_rdp_bitmap_cache() (routes/
    file_explorer.py) - same single-file extract-to-temp-then-parse shape
    image_parse_srum() already established."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, _is_rdp_bitmap_cache_candidate, RDP_BITMAP_CACHE_SCAN_MAX_CANDIDATES)
    if candidates is None:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    counts = {}
    files_parsed = 0
    for fs, fsinfo, entry, path in candidates:
        tmp_path = None
        try:
            tmp_path = _tsk_extract_to_temp(fs, _tsk_parse_inode(entry['inode']))
            records = parse_rdp_bitmap_cache_file(tmp_path, entry['name'])
        except Exception:
            records = []
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)

    log_chain_of_custody("rdp_bitmap_cache_parsed_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

@image_browser_bp.route('/api/image/parse_powershell_history', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_powershell_history():
    """In-image counterpart to parse_powershell_history()
    (routes/file_explorer.py) - the matcher checks both the filename
    suffix and that the entry's IMMEDIATE in-image parent directory is
    named 'PSReadLine' (case-insensitive), mirroring core/powershell_
    history_utils.py's own find_powershell_history_files() real-fs check
    but expressed against an in-image path string."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    def _is_powershell_history_candidate(name, path):
        if not name.lower().endswith(POWERSHELL_HISTORY_FILENAME_SUFFIX.lower()):
            return False
        parts = path.split('/')
        return len(parts) >= 2 and parts[-2].lower() == POWERSHELL_HISTORY_PARENT_DIR_NAME.lower()

    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, _is_powershell_history_candidate, POWERSHELL_HISTORY_SCAN_MAX_CANDIDATES)
    if candidates is None:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    counts = {}
    files_parsed = 0
    for fs, fsinfo, entry, path in candidates:
        tmp_path = None
        try:
            tmp_path = _tsk_extract_to_temp(fs, _tsk_parse_inode(entry['inode']), suffix='.txt')
            records = parse_powershell_history_file(tmp_path, entry['name'])
        except Exception:
            records = []
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)

    log_chain_of_custody("powershell_history_parsed_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

@image_browser_bp.route('/api/image/parse_firewall_log', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_firewall_log():
    """In-image counterpart to parse_firewall_log() (routes/file_explorer.py)."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    lower_names = {n.lower() for n in FIREWALL_LOG_FILENAMES}
    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, lambda name, path: name.lower() in lower_names, FIREWALL_LOG_SCAN_MAX_CANDIDATES)
    if candidates is None:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    counts = {}
    files_parsed = 0
    for fs, fsinfo, entry, path in candidates:
        tmp_path = None
        try:
            tmp_path = _tsk_extract_to_temp(fs, _tsk_parse_inode(entry['inode']), suffix='.log')
            records = parse_firewall_log_file(tmp_path, entry['name'])
        except Exception:
            records = []
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)

    log_chain_of_custody("firewall_log_parsed_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

def _image_artifact_scan_response(matcher_fn, parse_fn, max_candidates, coc_action, pass_evidence_path=True):
    """The whole request for a one-parser in-image scan: validate, scan with
    the same loop Auto Analyze uses, answer."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None
    result = _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, matcher_fn, parse_fn, max_candidates, coc_action,
        pass_evidence_path=pass_evidence_path)
    if not result["success"]:
        return jsonify(result), 500
    return jsonify({**result, "indexed": bool(case_folder)})

@image_browser_bp.route('/api/image/parse_macos_launchd', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_macos_launchd():
    """In-image counterpart to parse_macos_launchd() (routes/file_explorer.py)."""
    return _image_artifact_scan_response(
        lambda name, path: is_macos_artifact_candidate(name, path.rsplit('/', 1)[0]),
        parse_macos_artifact_file, LAUNCHD_SCAN_MAX_CANDIDATES, "macos_launchd_parsed_image")

@image_browser_bp.route('/api/image/parse_scheduled_tasks', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_scheduled_tasks():
    """In-image counterpart to parse_scheduled_tasks() (routes/file_explorer.py)."""
    return _image_artifact_scan_response(
        is_scheduled_task_candidate, parse_scheduled_task_file, SCHEDULED_TASKS_MAX_CANDIDATES,
        "scheduled_tasks_parsed_image")

@image_browser_bp.route('/api/image/parse_recyclebin', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_recyclebin():
    """In-image counterpart to parse_recyclebin() (routes/file_explorer.py) -
    the matcher checks both the entry's own name (starts with '$I') and
    whether '$Recycle.Bin' appears anywhere in its in-image ancestor path
    (a real $I file's immediate parent is always a per-SID subfolder, e.g.
    '$Recycle.Bin/S-1-5-21-.../$IABCDEF.txt', never '$Recycle.Bin' itself -
    the same real bug core/recyclebin_utils.py's find_recyclebin_files()
    was caught and fixed for before either was exercised against real
    data), which is exactly why _image_scan_candidate_files()'s matcher
    signature carries the full in-image path alongside the bare filename."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    def _is_recyclebin_candidate(name, path):
        return is_recyclebin_metadata(os.path.dirname(path), name)

    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, _is_recyclebin_candidate, RECYCLEBIN_SCAN_MAX_CANDIDATES)
    if candidates is None:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    counts = {}
    files_parsed = 0
    for fs, fsinfo, entry, path in candidates:
        tmp_path = None
        try:
            tmp_path = _tsk_extract_to_temp(fs, _tsk_parse_inode(entry['inode']))
            records = parse_recyclebin_file(tmp_path)
        except Exception:
            records = []
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)

    log_chain_of_custody("recyclebin_files_parsed_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

def _in_image_source_path(req, inode):
    """The in-image path a single selected file's parsed records are filed
    under. The page sends it; a request that does not (an older page) gets
    the entry named by inode rather than left null - parsed_artifacts.
    source_path is NOT NULL, and a null here made every INSERT fail while the
    route still reported "indexed" (2026-10-02)."""
    path = req.get('path')
    if isinstance(path, str) and path.strip():
        return path
    name = req.get('name') if isinstance(req.get('name'), str) else ''
    return f"<inode {inode}>/{name}" if name else f"<inode {inode}>"


@image_browser_bp.route('/api/image/analyze_mft', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir', 'case_folder')
def image_analyze_mft():
    """In-image counterpart to analyze_mft() (routes/file_explorer.py) - one
    selected in-image '$MFT' file, same specific-inode extract-to-temp-then-
    parse pattern image_parse_lnk() already uses for a single selected
    file, rather than a whole-image scan (the examiner has already found
    and right-clicked the exact $MFT entry via normal Browse-as-Image)."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')
    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None
    destination_dir = safe_path(req.get('destination_dir')) or case_folder
    if not destination_dir or not os.path.isdir(destination_dir):
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400
    compute_hashes = bool(req.get('compute_hashes'))

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(offset)
        inode_num = _tsk_parse_inode(inode)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset or inode."}), 400

    tmp_path = None
    try:
        fs = _tsk_open_fs(image_path, offset)
        tmp_path = _tsk_extract_to_temp(fs, inode_num)
        result = analyze_mft_file(tmp_path, compute_hashes=compute_hashes)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not read file: {e}"}), 500
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
    if not result["success"]:
        return jsonify(result), 500

    image_base = os.path.splitext(os.path.basename(image_path))[0]
    output_path = os.path.join(destination_dir, f"{image_base}_mft_analysis.json")
    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(result["records"], f, indent=2, default=str)
    except OSError as e:
        return jsonify({"success": False, "error": f"Analyzed successfully but could not write output: {e}"}), 500

    identity = {"source_type": "image", "image_path": image_path, "fs_offset": offset, "inode": str(inode),
                "path": _in_image_source_path(req, inode)}
    indexed = False
    if case_folder:
        indexed = _record_parsed_artifacts(case_folder, identity, result["records"]) > 0 or not result["records"]
        _auto_tag_case_artifact(case_folder, output_path)
    else:
        _auto_tag_case_artifact(destination_dir, output_path)

    summary = f"{result['total_records']} MFT record(s) parsed"
    if result["timestomp_count"]:
        summary += f" - {result['timestomp_count']} record(s) with suspected timestomping"
    log_chain_of_custody("mft_file_analyzed_image", {
        "image_path": image_path, "inode": str(inode), "output_path": output_path,
        "total_records": result["total_records"], "timestomp_count": result["timestomp_count"],
    })
    return jsonify({
        "success": True, "output_path": output_path, "total_records": result["total_records"],
        "timestomp_count": result["timestomp_count"], "summary": summary, "indexed": indexed,
    })

@image_browser_bp.route('/api/image/parse_usnjrnl', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir', 'case_folder')
def image_parse_usnjrnl():
    """In-image counterpart to parse_usnjrnl() (routes/file_explorer.py) -
    one selected in-image '$Extend/$UsnJrnl:$J' entry, same specific-inode
    extract-to-temp-then-parse pattern image_parse_lnk() already uses.

    Known, disclosed limitation: whether TSK/pytsk3's own directory walk
    actually surfaces '$UsnJrnl:$J' as a separate, directly-selectable
    'streamfile:streamname' entry the examiner can browse to and right-click
    (the documented convention its own `fls` CLI has always used for named/
    alternate data streams) has not been verified against a real NTFS image
    with an active change journal, since none exists in this project's own
    test fixtures as of this writing (see core/usnjrnl_utils.py's own
    docstring). The underlying byte-parser (core/usnjrnl_utils.py) is
    independently, fully verified against a hand-built synthetic
    USN_RECORD_V2 stream; only whether this stream is reachable/selectable
    at all via normal in-image browsing is unverified pending real data."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')
    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None
    destination_dir = safe_path(req.get('destination_dir')) or case_folder
    if not destination_dir or not os.path.isdir(destination_dir):
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(offset)
        inode_num = _tsk_parse_inode(inode)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset or inode."}), 400

    tmp_path = None
    try:
        fs = _tsk_open_fs(image_path, offset)
        tmp_path = _tsk_extract_to_temp(fs, inode_num)
        with open(tmp_path, 'rb') as f:
            data = f.read()
        records = parse_usnjrnl_stream(data)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not read file: {e}"}), 500
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    image_base = os.path.splitext(os.path.basename(image_path))[0]
    output_path = os.path.join(destination_dir, f"{image_base}_usnjrnl_parsed.json")
    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(records, f, indent=2, default=str)
    except OSError as e:
        return jsonify({"success": False, "error": f"Parsed successfully but could not write output: {e}"}), 500

    identity = {"source_type": "image", "image_path": image_path, "fs_offset": offset, "inode": str(inode),
                "path": _in_image_source_path(req, inode)}
    indexed = False
    if case_folder:
        indexed = _record_parsed_artifacts(case_folder, identity, records) > 0 or not records
        _auto_tag_case_artifact(case_folder, output_path)
    else:
        _auto_tag_case_artifact(destination_dir, output_path)

    log_chain_of_custody("usnjrnl_file_parsed_image", {"image_path": image_path, "inode": str(inode), "output_path": output_path, "record_count": len(records)})
    return jsonify({"success": True, "output_path": output_path, "record_count": len(records), "indexed": indexed})

@image_browser_bp.route('/api/image/parse_email', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_email():
    """In-image counterpart to parse_email() (routes/file_explorer.py) -
    same whole-image extract-to-temp-then-parse pattern image_parse_
    prefetch()/image_parse_recyclebin() already use. The extracted temp
    file is given the SAME extension as the real in-image entry (via
    _tsk_extract_to_temp's suffix param) since parse_email_file() dispatches
    purely by filename extension."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    email_exts = ('.eml', '.mbox', '.pst', '.ost')
    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, lambda name, path: name.lower().endswith(email_exts), 200)
    if candidates is None:
        return jsonify({"success": False, "error": "No recognized filesystem found in this image."}), 500

    counts = {}
    files_parsed = 0
    for fs, fsinfo, entry, path in candidates:
        tmp_path = None
        try:
            suffix = os.path.splitext(entry['name'])[1] or ''
            tmp_path = _tsk_extract_to_temp(fs, _tsk_parse_inode(entry['inode']), suffix=suffix)
            records = parse_email_file(tmp_path)
        except Exception:
            records = []
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)

    log_chain_of_custody("email_files_parsed_image", {
        "image_path": image_path, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, **coverage, "indexed": bool(case_folder),
    })

def _run_linux_artifacts_scan(image_path, case_folder, types, source_ip=None, user=None):
    """The in-image Linux artifact scan, shared by its route and by Auto
    Analyze (which passes source_ip/user, having no request context)."""
    selector = LinuxArtifactSelector(types)
    picked_types = []

    def _matcher(name, path):
        key = selector.pick(name, path)
        if key:
            picked_types.append(key)
        return bool(key)

    candidates, truncated, coverage = _image_scan_candidate_files(
        image_path, _matcher, LINUX_ARTIFACT_IMAGE_MAX_CANDIDATES)
    if candidates is None:
        return {"success": False, "error": "No recognized filesystem found in this image."}
    coverage["search_gaps"] = list(coverage.get("search_gaps") or []) + selector.gaps()
    truncated = truncated or bool(selector.capped)

    counts = {}
    files_parsed = 0
    # The matcher accepts candidates in the order they are returned.
    for artifact_key, (fs, fsinfo, entry, path) in zip(picked_types, candidates):
        try:
            with _extracted_candidate(fs, entry, path) as tmp_path:
                records = parse_linux_artifact(artifact_key, tmp_path, entry['name'], evidence_path=path)
        except Exception:
            records = []
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)

    log_chain_of_custody("linux_artifacts_parsed_image", {
        "image_path": image_path, "types": types, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    }, source_ip=source_ip, user=user)
    return {"success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
            "counts": counts, "truncated": truncated, **coverage}


@image_browser_bp.route('/api/image/parse_linux_artifacts', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_linux_artifacts():
    """In-image counterpart to parse_linux_artifacts() (routes/
    file_explorer.py)."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    requested_types = req.get('types') or LINUX_ARTIFACT_DEFAULT_TYPES
    requested_types = [t for t in requested_types if t in LINUX_ARTIFACT_IMAGE_MATCHERS]

    result = _run_linux_artifacts_scan(image_path, case_folder, requested_types)
    if not result["success"]:
        return jsonify(result), 500
    return jsonify({**result, "indexed": bool(case_folder)})

@image_browser_bp.route('/api/image/parse_lnk', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_lnk():
    """In-image counterpart to parse_lnk() (routes/file_explorer.py) - one
    selected in-image .lnk file, same extract-to-temp-then-parse pattern
    image_strings() below already uses for a single selected file."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')
    name_hint = req.get('name', '') or 'selected_file.lnk'
    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(offset)
        inode_num = _tsk_parse_inode(inode)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset or inode."}), 400

    tmp_path = None
    try:
        fs = _tsk_open_fs(image_path, offset)
        tmp_path = _tsk_extract_to_temp(fs, inode_num, suffix='.lnk')
        records = parse_lnk_file(tmp_path, name_hint=name_hint)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not read file: {e}"}), 500
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    indexed = False
    if case_folder and records:
        indexed = _record_parsed_artifacts(case_folder, {
            "source_type": "image", "image_path": image_path, "fs_offset": offset,
            "inode": str(inode), "path": _in_image_source_path(req, inode),
        }, records) > 0

    log_chain_of_custody("lnk_file_parsed_image", {"image_path": image_path, "inode": str(inode), "name": name_hint, "parsed": bool(records)})
    return jsonify({
        "success": bool(records), "record": records[0] if records else None,
        "indexed": indexed,
        "error": None if records else "Could not parse this file as a valid .lnk shortcut.",
    })

SQLITE_QUERY_MAX_ROWS = 500  # matches routes/file_explorer.py's own real-fs cap

def _sqlite_list_tables(conn):
    """Local copy of routes/file_explorer.py's own helper - no cross-
    blueprint import exists anywhere in this app (confirmed before writing
    this), so a small duplicate here is lower-risk than introducing the
    first one for two small functions."""
    tables = []
    for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"):
        try:
            count = conn.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
        except sqlite3.DatabaseError:
            count = None
        tables.append({"name": name, "row_count": count})
    return tables

@image_browser_bp.route('/api/image/sqlite/tables', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def image_sqlite_list_tables():
    """In-image counterpart to sqlite_list_tables() (routes/file_explorer.py)
    - one selected in-image .db/.sqlite/.sqlite3 file, extract-to-temp-then-
    open, together with its write-ahead log. `path` (the file's in-image path)
    is what finds the log; wal_status says whether it was read."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(offset)
        inode_num = _tsk_parse_inode(inode)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset or inode."}), 400

    try:
        fs = _tsk_open_fs(image_path, offset)
        with _extracted_with_wal(fs, inode_num, req.get('path')) as (tmp_path, wal_status):
            conn, _sqlite_cleanup = _open_sqlite_readonly(tmp_path)
            try:
                tables = _sqlite_list_tables(conn)
            finally:
                conn.close()
                _sqlite_cleanup()
    except sqlite3.DatabaseError as e:
        return jsonify({"success": False, "error": f"Not a readable SQLite database: {e}"}), 400
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not read file: {e}"}), 500

    return jsonify({"success": True, "tables": tables, "wal_status": wal_status})

@image_browser_bp.route('/api/image/sqlite/query', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def image_sqlite_query_table():
    """In-image counterpart to sqlite_query_table() (routes/file_explorer.py)
    - same table-name-validated-against-a-live-listing safety, re-extracted
    fresh per call (matching every other in-image single-file tool's
    stateless extract-use-remove pattern - no session-held temp file)."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')
    table = req.get('table', '')
    try:
        row_offset = max(0, int(req.get('row_offset', 0)))
    except (TypeError, ValueError):
        row_offset = 0
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    if not table:
        return jsonify({"success": False, "error": "No table specified."}), 400
    try:
        offset = int(offset)
        inode_num = _tsk_parse_inode(inode)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset or inode."}), 400

    try:
        fs = _tsk_open_fs(image_path, offset)
        with _extracted_with_wal(fs, inode_num, req.get('path')) as (tmp_path, wal_status):
            conn, _sqlite_cleanup = _open_sqlite_readonly(tmp_path)
            try:
                real_tables = {t["name"] for t in _sqlite_list_tables(conn)}
                if table not in real_tables:
                    return jsonify({"success": False, "error": "Not a real table in this database."}), 400
                cur = conn.execute(f'SELECT * FROM "{table}" LIMIT ? OFFSET ?', (SQLITE_QUERY_MAX_ROWS, row_offset))
                columns = [d[0] for d in cur.description]
                rows = [list(r) for r in cur.fetchall()]
                total_rows = conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
            finally:
                conn.close()
                _sqlite_cleanup()
    except sqlite3.DatabaseError as e:
        return jsonify({"success": False, "error": f"Query failed: {e}"}), 400
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not read file: {e}"}), 500

    return jsonify({
        "success": True, "columns": columns, "rows": rows, "total_rows": total_rows,
        "offset": row_offset, "returned": len(rows), "page_size": SQLITE_QUERY_MAX_ROWS,
        "wal_status": wal_status,
    })

# --- Filesystem-aware triage scan, directly against an acquired image ---
# Unlike quick_triage_scan() above (a single-file, 32MB-capped preview) and
# execution_worker_triage_scan() (the background device/file-level job that
# scans one continuous byte stream with no filesystem awareness at all),
# this walks the image's real directory structure and scans each file's own
# content, so results come back tied to real in-image paths. Same
# TRIAGE_PATTERNS, same regex-matching logic - not a third scanning
# implementation, just a third entry point into it. Long-running (walks
# potentially thousands of files), so unlike every other File Explorer
# in-image tool (which are synchronous, capped by a time/count budget) this
# one goes through the app's single shared current_job system for real
# progress tracking and a Stop button, the same way Acquisition/Recovery/
# Mobile jobs already do - it competes for that same one global job slot,
# which is correct: only one long-running operation should run at a time
# station-wide, regardless of which tab started it.
IMAGE_TRIAGE_MAX_FILES = 1_000_000  # 2026-11-21: was 5,000 (a request-era cap); a stoppable job, same as Hash Manifest/YARA job runs - matches per category stay capped below, index rows flush every 200
IMAGE_TRIAGE_MAX_FILE_BYTES = 4 * 1024 * 1024  # 4 MB per file - smaller than quick_triage_scan()'s single-file 32MB cap, since this walks many files
IMAGE_TRIAGE_MAX_MATCHES_PER_CATEGORY = 2000  # between quick_triage_scan()'s 500 (one file) and the background job's 50000 (one whole device)

def execution_worker_image_triage_scan(image_path, dest_dir, source_ip=None, user=None, keyword_list_ids=None):
    global current_job
    log_history = []

    def append_log(msg):
        if msg:
            log_history.append(msg)
            update_job(log="\n".join(log_history[-100:]))

    patterns = build_scan_patterns(keyword_list_ids)
    results = {name: [] for name in patterns}       # list of (path, value) tuples, in match order
    seen = {name: set() for name in patterns}       # dedupe by (path, value)
    truncated = {name: False for name in patterns}
    files_scanned = 0
    files_errored = 0
    indexed_files_count = 0
    walk_truncated = False

    # Per-case analysis index (SQLite) - only populated if dest_dir is a real
    # active case folder, matching this app's "case selection optional,
    # nothing breaks if none is active" convention elsewhere. index_conn
    # stays None otherwise, and every index_conn-gated block below is a
    # no-op in that case - the flat .txt report (below) is written either way.
    index_conn = None
    index_rows_buf = []
    hit_rows_buf = []
    indexed_at = time.strftime("%Y-%m-%d %H:%M:%S")

    try:
        if case_consolidated_path(dest_dir):
            index_db_path = case_index_db_path(dest_dir)
            if index_db_path:
                index_conn = _case_index_connect(index_db_path)
                # Re-scan safety: replace this image's prior rows rather than
                # duplicating them - other images' rows in the same case DB
                # (a case-wide index) are untouched.
                index_conn.execute("DELETE FROM indexed_files WHERE image_path=?", (image_path,))
                index_conn.execute("DELETE FROM triage_hits WHERE image_path=?", (image_path,))
                index_conn.commit()
        coverage = _SearchCoverage()
        filesystems = coverage.resolve(image_path)
        if not filesystems:
            append_log("[-] No recognized filesystem found in this image.")
            update_job(status="Failed")
            return

        update_job(format="image_triage_scan", status="Counting files...", progress_percent=0.0,
                   transferred_bytes=0, total_bytes=0)
        append_log(f"[*] Scanning {image_path} for structured data (emails, URLs, IPs, card-like numbers, phone numbers), file by file...")

        # A cheap first pass (directory-entry metadata only, no file content
        # read) so the real scanning pass below can report a true
        # percentage instead of an indeterminate spinner.
        total_files_estimate = 0
        for fsinfo in filesystems:
            try:
                fs = _tsk_open_fs(image_path, fsinfo['offset'])
            except Exception:
                continue
            for entry, _ in _tsk_walk(fs):
                # Deleted (but not virtual) entries are now counted too - they
                # get indexed for the Deleted Files category even though their
                # content is never read/regex-scanned below.
                if not entry['is_dir'] and not entry['is_virtual']:
                    total_files_estimate += 1
                if total_files_estimate >= IMAGE_TRIAGE_MAX_FILES:
                    break
            if total_files_estimate >= IMAGE_TRIAGE_MAX_FILES:
                break

        update_job(status="Scanning files for structured data...", total_bytes=total_files_estimate)
        append_log(f"[*] Found {total_files_estimate} file(s) to scan (capped at {IMAGE_TRIAGE_MAX_FILES}).")

        last_update_time = time.time()
        stopped = False
        for fsinfo in filesystems:
            if stopped:
                break
            try:
                fs = _tsk_open_fs(image_path, fsinfo['offset'])
            except Exception as e:
                coverage.note_open_failure(fsinfo, e)
                continue
            walk_stats = {}
            for entry, path in _tsk_walk(fs, stats=walk_stats):
                # job_stop_requested() also sees a newer job taking the slot -
                # "Stopped" alone is overwritten by that job's own status.
                if job_stop_requested():
                    append_log("[!] Scan stopped by user.")
                    coverage.note(IMAGE_TOOL_STOPPED_NOTE)
                    stopped = True
                    break
                if entry['is_dir'] or entry['is_virtual']:
                    continue
                if files_scanned >= IMAGE_TRIAGE_MAX_FILES:
                    coverage.note(f"the scan stopped at its limit of {IMAGE_TRIAGE_MAX_FILES} files, so later "
                                  f"files were not scanned.")
                    walk_truncated = True
                    break

                # Index this entry's metadata regardless of deletion status -
                # "Deleted Files" needs real data too. Only content-scanning
                # (below) still skips deleted entries - their data blocks may
                # already be partially overwritten, same reasoning as before.
                if index_conn is not None:
                    category, ext = classify_extension(entry['name'])
                    index_rows_buf.append((
                        image_path, fsinfo['offset'], entry['inode'], path, entry['name'],
                        ext, category, entry['size'], int(entry['deleted']), int(entry['is_virtual']),
                        entry['mtime'], entry['atime'], entry['ctime'], entry['crtime'], indexed_at,
                    ))
                    indexed_files_count += 1

                if entry['deleted']:
                    files_scanned += 1
                else:
                    try:
                        tsk_file = fs.open_meta(inode=_tsk_parse_inode(entry['inode']))
                        buf = io.BytesIO()
                        _tsk_stream_file(tsk_file, buf.write, max_bytes=IMAGE_TRIAGE_MAX_FILE_BYTES)
                        data = buf.getvalue()
                        for name, pattern in patterns.items():
                            if truncated[name]:
                                continue
                            for m in pattern.finditer(data):
                                val = m.group(0)
                                # Per-category - see scan_match_is_reportable().
                                if not scan_match_is_reportable(name, val):
                                    continue
                                key = (path, val)
                                if key in seen[name]:
                                    continue
                                seen[name].add(key)
                                results[name].append((path, val))
                                if index_conn is not None:
                                    hit_rows_buf.append((
                                        'image', image_path, fsinfo['offset'], entry['inode'], path,
                                        name, val.decode('utf-8', errors='replace'), indexed_at,
                                    ))
                                if len(results[name]) >= IMAGE_TRIAGE_MAX_MATCHES_PER_CATEGORY:
                                    truncated[name] = True
                                    append_log(f"[!] {resolve_scan_category_label(name)}: hit the {IMAGE_TRIAGE_MAX_MATCHES_PER_CATEGORY}-match cap, no longer collecting new ones.")
                                    break
                        files_scanned += 1
                    except Exception:
                        files_errored += 1

                if index_conn is not None and (len(index_rows_buf) >= 200 or len(hit_rows_buf) >= 200):
                    if index_rows_buf:
                        index_conn.executemany(
                            "INSERT INTO indexed_files (image_path, fs_offset, inode, path, name, extension, category, size, deleted, is_virtual, mtime, atime, ctime, crtime, indexed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            index_rows_buf)
                        index_rows_buf = []
                    if hit_rows_buf:
                        index_conn.executemany(
                            "INSERT INTO triage_hits (source_type, image_path, fs_offset, inode, path, category, value, found_at) VALUES (?,?,?,?,?,?,?,?)",
                            hit_rows_buf)
                        hit_rows_buf = []
                    index_conn.commit()

                if time.time() - last_update_time > 0.5:
                    updates = {"transferred_bytes": files_scanned}
                    if total_files_estimate > 0:
                        updates["progress_percent"] = round((files_scanned / total_files_estimate) * 100, 1)
                    update_job(**updates)
                    last_update_time = time.time()
            coverage.note_walk(walk_stats, fsinfo)
            if walk_truncated or stopped:
                break
        walk_truncated = walk_truncated or coverage.incomplete

        if index_conn is not None:
            if index_rows_buf:
                index_conn.executemany(
                    "INSERT INTO indexed_files (image_path, fs_offset, inode, path, name, extension, category, size, deleted, is_virtual, mtime, atime, ctime, crtime, indexed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    index_rows_buf)
            if hit_rows_buf:
                index_conn.executemany(
                    "INSERT INTO triage_hits (source_type, image_path, fs_offset, inode, path, category, value, found_at) VALUES (?,?,?,?,?,?,?,?)",
                    hit_rows_buf)
            index_conn.commit()

        update_job(transferred_bytes=files_scanned)

        image_base = os.path.splitext(os.path.basename(image_path))[0]
        report_path = os.path.join(dest_dir, f"{image_base}_triage_scan_report.txt")
        lines = [
            "# Pi Forensics Suite - Filesystem-Aware Triage Scan Report",
            f"# Image: {image_path}",
            f"# Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
            f"# Files scanned: {files_scanned}" + (" (INCOMPLETE - see 'Not covered' below)" if walk_truncated else ""),
            f"# Files skipped (unreadable): {files_errored}",
            "# Deleted files are excluded - their data blocks may already be partially overwritten.",
        ]
        for gap in coverage.gaps:
            lines.append(f"# Not covered: {gap}")
        for part in coverage.partitions_skipped:
            lines.append(f"# Not covered: partition '{part['label']}' (sector {part['offset']}) has no "
                         f"filesystem this tool can read.")
        lines.append("")
        total_hits = 0
        for name in patterns:
            label = resolve_scan_category_label(name)
            matches = results[name]
            total_hits += len(matches)
            cap_note = " (capped)" if truncated[name] else ""
            lines.append(f"## {label} ({len(matches)} found{cap_note})")
            for path, val in matches:
                lines.append(f"{path}\t{val.decode('utf-8', errors='replace')}")
            lines.append("")

        with open(report_path, 'w', encoding='utf-8') as f:
            f.write("\n".join(lines).strip() + "\n")

        for gap in coverage.gaps:
            append_log(f"[!] Not scanned: {gap}")
        if stopped:
            pass  # already logged above
        else:
            update_job(status=("Completed - not everything was scanned (see the log)" if walk_truncated
                               else "Completed Successfully"), progress_percent=100.0)
            append_log(f"[+] Triage scan completed. {total_hits} total match(es) across {files_scanned} file(s) -> {report_path}")

        log_chain_of_custody("image_triage_scan_complete", {
            "image_path": image_path, "files_scanned": files_scanned,
            "files_errored": files_errored, "total_hits": total_hits, "report_path": report_path,
            "indexed_files_count": indexed_files_count, "truncated": walk_truncated, **coverage.as_dict(),
        }, source_ip=source_ip, user=user)
    except Exception as e:
        update_job(status="Failed")
        append_log(f"[-] Execution Exception: {str(e)}")
    finally:
        if index_conn is not None:
            try:
                index_conn.close()
            except Exception:
                pass
        update_job(active=False)

@image_browser_bp.route('/api/image/start_triage_scan', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir')
def start_image_triage_scan():
    global current_job
    with job_lock:
        if current_job["active"]:
            return jsonify({"success": False, "error": "Another job is already running station-wide - wait for it to finish or stop it first."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    dest_dir = safe_path((req.get('destination_dir') or EVIDENCE_ROOT))
    keyword_list_ids = req.get('keyword_list_ids') or []

    if not image_path:
        update_job(active=False)
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    if not dest_dir or not os.path.isdir(dest_dir):
        update_job(active=False)
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400

    update_job(
        format="image_triage_scan", progress_percent=0.0, speed_mbps=0.0,
        transferred_bytes=0, total_bytes=0, status="Initializing...",
        log=f"[*] Initializing filesystem-aware triage scan of {image_path}..."
    )

    # Captured now, in the real request thread - the worker runs in a
    # background daemon thread with no Flask request context, where
    # request/g would raise RuntimeError if touched directly (the same
    # gotcha network config's delayed-revert thread already hit once).
    requester_ip = _effective_client_ip()
    requester_user = getattr(g, 'forensic_user', None)

    thread = threading.Thread(
        target=execution_worker_image_triage_scan,
        args=(image_path, dest_dir, requester_ip, requester_user, keyword_list_ids)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("image_triage_scan_start", {"image_path": image_path, "destination": dest_dir})
    return jsonify({"success": True, "message": "Filesystem-aware triage scan started."})

# --- Volume Shadow Copies (core/vshadow_utils.py) ---
# list_shadow_copies() is a fast, synchronous metadata-only enumeration
# (no data copied); materializing one out to a real browsable image file
# is a potentially-large write, so it goes through the same shared
# job_lock/background-thread/Stop-button pattern every other long-running
# in-image tool in this file already uses.

@image_browser_bp.route('/api/image/list_shadow_copies', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def list_shadow_copies_route():
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(req.get('offset', 0))
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset."}), 400

    result = list_shadow_copies(image_path, offset)
    if result["success"]:
        log_chain_of_custody("vss_shadow_copies_listed", {"image_path": image_path, "offset": offset, "count": len(result["stores"])})
    return jsonify(result)

def execution_worker_materialize_shadow_copy(image_path, offset, store_index, output_path, source_ip=None, user=None):
    try:
        def _progress(written, total):
            pct = (written / total * 100.0) if total else 0.0
            update_job(progress_percent=pct, transferred_bytes=written, total_bytes=total,
                       status=f"Copying shadow copy... {written:,} / {total:,} bytes")

        def _should_stop():
            return snapshot_job()["status"] == "Stopped"

        result = materialize_shadow_copy(image_path, offset, store_index, output_path,
                                          progress_callback=_progress, should_stop=_should_stop)
        if result["success"]:
            update_job(status="Completed Successfully", progress_percent=100.0,
                       log=f"[+] Shadow copy materialized to {output_path} ({result['bytes_written']:,} bytes). Browse it via File Explorer's normal 'Browse as Image' action.")
            log_chain_of_custody("vss_shadow_copy_materialized", {
                "image_path": image_path, "store_index": store_index, "output_path": output_path,
                "bytes_written": result["bytes_written"],
            }, source_ip=source_ip, user=user)
        else:
            status = "Stopped" if "stopped" in (result["error"] or "").lower() else "Failed"
            update_job(status=status, log=f"[-] Shadow copy materialization {status.lower()}: {result['error']}")
    finally:
        update_job(active=False)

@image_browser_bp.route('/api/image/start_materialize_shadow_copy', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir')
def start_materialize_shadow_copy():
    global current_job
    with job_lock:
        if current_job["active"]:
            return jsonify({"success": False, "error": "Another job is already running station-wide - wait for it to finish or stop it first."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    dest_dir = safe_path((req.get('destination_dir') or EVIDENCE_ROOT))
    try:
        offset = int(req.get('offset', 0))
        store_index = int(req.get('store_index'))
    except (TypeError, ValueError):
        update_job(active=False)
        return jsonify({"success": False, "error": "Invalid offset or store_index."}), 400

    if not image_path:
        update_job(active=False)
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    if not dest_dir or not os.path.isdir(dest_dir):
        update_job(active=False)
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400

    image_base = os.path.splitext(os.path.basename(image_path))[0]
    output_path = os.path.join(dest_dir, f"{image_base}_shadowcopy{store_index}.dd")
    if os.path.exists(output_path):
        update_job(active=False)
        return jsonify({"success": False, "error": f"{os.path.basename(output_path)} already exists at the destination - evidence must never be silently overwritten."}), 409

    update_job(
        format="vss_materialize", progress_percent=0.0, speed_mbps=0.0,
        transferred_bytes=0, total_bytes=0, status="Initializing...",
        log=f"[*] Materializing shadow copy {store_index} of {image_path}..."
    )

    requester_ip = _effective_client_ip()
    requester_user = getattr(g, 'forensic_user', None)

    thread = threading.Thread(
        target=execution_worker_materialize_shadow_copy,
        args=(image_path, offset, store_index, output_path, requester_ip, requester_user)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("vss_shadow_copy_materialize_start", {"image_path": image_path, "store_index": store_index, "output_path": output_path})
    return jsonify({"success": True, "message": "Shadow copy materialization started.", "output_path": output_path})

# --- Binwalk / Strings, run directly against a single selected in-image file ---
# Unlike the whole-image geolocation/hash-manifest routes above, these operate on
# one already-selected file (matching how they already work in the real-filesystem
# context menu) - no walk needed, just read that one file out of the image.

def _tsk_extract_to_temp(fs, inode_num, suffix=''):
    """Reads a file out of an image into a short-lived temp file - binwalk/
    strings (like exiftool for geolocation) need a real file path on disk,
    not raw bytes. Caller must remove the returned path when done. A read
    that fails - including a short one (TskShortRead) - removes the temp
    file before raising: no caller ever saw its path to remove it.

    The temp file gets the evidence file's own modified time. Several parsers
    (cron, /etc/passwd, launchd, ...) date their records by it, and without
    this they were dated to the moment of the scan. 0 when the image holds no
    time, which those parsers read as unknown."""
    tsk_file = fs.open_meta(inode=inode_num)
    tmp_fd, tmp_path = tempfile.mkstemp(suffix=suffix)
    os.close(tmp_fd)
    try:
        with open(tmp_path, 'wb') as out:
            _tsk_stream_file(tsk_file, out.write)
        meta = tsk_file.info.meta
        mtime = max(0, (getattr(meta, 'mtime', None) or 0) if meta else 0)
        os.utime(tmp_path, (mtime, mtime))
    except BaseException:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise
    return tmp_path

def _tsk_live_siblings(fs, inode_num, path):
    """(file name, live files in its folder by name) for a file listed at
    `path`, or None when that path does not lead back to this same live file.
    A deleted file is the usual case: its name may since have been reused, and
    another file's log must never be mixed into it."""
    *folders, name = [p for p in (path or '').split('/') if p] or ['']
    entries = _tsk_list_dir(fs, None)
    for folder in folders:
        inode = next((e['inode'] for e in entries if e['name'] == folder and e['is_dir'] and not e['deleted']), None)
        if inode is None:
            return None
        entries = _tsk_list_dir(fs, _tsk_parse_inode(inode))
    files = {e['name']: e for e in entries if not e['deleted'] and not e['is_dir']}
    if name not in files or _tsk_parse_inode(files[name]['inode']) != inode_num:
        return None
    return name, files

def _tsk_add_registry_logs(fs, inode_num, path, tmp_path):
    """The .LOG1/.LOG2 beside a registry hive that was not closed cleanly,
    extracted where core/registry_log_utils.py looks for them."""
    with open(tmp_path, 'rb') as f:
        if not is_dirty_hive(f.read(512)):
            return
    found = _tsk_live_siblings(fs, inode_num, path)
    if not found:
        return
    name, files = found
    for suffix in ('.LOG1', '.LOG2'):
        log = next((e for n, e in files.items() if n.lower() == (name + suffix).lower()), None)
        if log and log['size']:
            os.replace(_tsk_extract_to_temp(fs, _tsk_parse_inode(log['inode'])), tmp_path + suffix)

def _tsk_add_sqlite_wal(fs, inode_num, path, tmp_path):
    """If the file just extracted (`inode_num`, listed at `path`) is a SQLite
    database with a write-ahead log beside it, extracts that too, as
    <tmp_path>-wal where the parsers look for it. A phone or PC that lost power
    has its newest rows only there. The -shm index is left out: SQLite rebuilds
    it from the log, and the one on disk may not match.

    Returns "included", None when there is no log to add, or "unchecked" when
    the database expects one but `path` does not lead back to this same live
    file."""
    with open(tmp_path, 'rb') as f:
        header = f.read(20)
    if header[:16] != b'SQLite format 3\x00':
        return None
    unchecked = "unchecked" if header[18:20] == b'\x02\x02' else None  # 2 = write-ahead-log mode
    found = _tsk_live_siblings(fs, inode_num, path)
    if not found:
        return unchecked
    name, files = found
    wal = files.get(name + '-wal')
    if not wal or not wal['size']:
        return None
    wal_tmp = _tsk_extract_to_temp(fs, _tsk_parse_inode(wal['inode']))
    os.replace(wal_tmp, tmp_path + '-wal')
    return "included"


@contextlib.contextmanager
def _extracted_with_wal(fs, inode_num, path):
    """An in-image file as a real file for a parser to open, removed
    afterwards together with its write-ahead log. Yields (temp path, log
    status): the status is _tsk_add_sqlite_wal()'s, or "unreadable" when there
    is a log that could not be extracted."""
    tmp_path = _tsk_extract_to_temp(fs, inode_num)
    try:
        try:
            wal_status = _tsk_add_sqlite_wal(fs, inode_num, path, tmp_path)
        except Exception as e:
            wal_status = "unreadable"
            print(f"Warning: {path} is read without its write-ahead log, which could not be extracted: {e}")
        try:
            _tsk_add_registry_logs(fs, inode_num, path, tmp_path)
        except Exception as e:
            print(f"Warning: {path} is read without its transaction logs, which could not be extracted: {e}")
        yield tmp_path, wal_status
    finally:
        for leftover in (tmp_path, tmp_path + '-wal', tmp_path + '.LOG1', tmp_path + '.LOG2'):
            try:
                os.remove(leftover)
            except OSError:
                pass


@contextlib.contextmanager
def _extracted_candidate(fs, entry, path):
    """An in-image scan candidate as a real file, see _extracted_with_wal()."""
    with _extracted_with_wal(fs, _tsk_parse_inode(entry['inode']), path) as (tmp_path, _wal_status):
        yield tmp_path

@image_browser_bp.route('/api/image/binwalk', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def image_binwalk():
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')
    name_hint = req.get('name', '') or 'selected_file'
    case_folder = req.get('case_folder')  # optional, best-effort - see quick_triage_scan()

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(offset)
        inode_num = _tsk_parse_inode(inode)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset or inode."}), 400

    tmp_path = None
    try:
        fs = _tsk_open_fs(image_path, offset)
        tmp_path = _tsk_extract_to_temp(fs, inode_num, suffix=os.path.splitext(name_hint)[1])
        output, rc, _cut, timed_out = run_capped(['binwalk', tmp_path], timeout=120)
        if timed_out and not output.strip():
            return jsonify({"success": False, "error": "binwalk timed out."}), 500
        if rc and not timed_out:
            return jsonify({"success": False, "error": f"binwalk failed (exit {rc}): {output.strip()[-300:]}"}), 500
        output = (output or "[no output]").replace(tmp_path, name_hint)  # don't leak the temp path to the examiner
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not scan file: {e}"}), 500
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    sig_count = len(re.findall(r'^\d+\s', output, re.MULTILINE))
    summary = f"{sig_count} signature(s) found" if sig_count else "No signatures found"
    log_chain_of_custody("binwalk_scan_image", {"image_path": image_path, "inode": str(inode), "name": name_hint})
    _record_analysis_result(case_folder, {"source_type": "image", "image_path": image_path, "fs_offset": offset,
                                           "inode": str(inode), "path": req.get('path'), "name": name_hint},
                             "Binwalk", summary, output)
    return jsonify({"success": True, "file_name": name_hint, "output": output})

@image_browser_bp.route('/api/image/parse_android_backup', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def image_parse_android_backup():
    """In-image counterpart of routes/file_explorer.py's parse_android_backup()
    - for the rare case a real .ab Android Backup file is sitting inside an
    already-acquired disk image rather than as a real-fs file (the primary,
    much more common case, since this app's own Mobile Forensics "Backup"
    mode already writes one straight to the case folder). Same single-
    selected-entry shape as image_binwalk()/image_strings() above -
    extract-to-temp, parse, clean up."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')
    name_hint = req.get('name', '') or 'selected_file'
    password = req.get('password') or None
    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None  # optional, best-effort

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(offset)
        inode_num = _tsk_parse_inode(inode)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset or inode."}), 400

    tmp_path = None
    try:
        fs = _tsk_open_fs(image_path, offset)
        tmp_path = _tsk_extract_to_temp(fs, inode_num, suffix='.ab')
        result = extract_parsed_artifact_records_from_backup(tmp_path, password=password)
    except AndroidBackupPasswordError as e:
        return jsonify({"success": False, "error": str(e), "password_required": True}), 400
    except AndroidBackupError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not parse Android backup: {e}"}), 500
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    indexed = False
    if case_folder and case_consolidated_path(case_folder) and result["records"]:
        indexed = _record_parsed_artifacts(case_folder, {
            "source_type": "image", "image_path": image_path, "fs_offset": offset,
            "inode": str(inode), "path": _in_image_source_path(req, inode), "name": name_hint,
        }, result["records"]) > 0

    counts = {}
    for r in result["records"]:
        counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1

    log_chain_of_custody("android_backup_parsed_image", {
        "image_path": image_path, "name": name_hint, "encrypted": result["header"]["encryption"] != "none",
        "sms_files": len(result["sms_files"]), "mms_files": len(result["mms_files"]), "counts": counts,
    })
    return jsonify({
        "success": True, "file_name": name_hint, "header": result["header"],
        "total_files_in_backup": len(result["files"]), "sms_files_found": len(result["sms_files"]),
        "mms_files_found": len(result["mms_files"]), "counts": counts, "indexed": indexed,
    })

@image_browser_bp.route('/api/image/strings', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def image_strings():
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')
    name_hint = req.get('name', '') or 'selected_file'
    case_folder = req.get('case_folder')  # optional, best-effort - see quick_triage_scan()

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(offset)
        inode_num = _tsk_parse_inode(inode)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset or inode."}), 400

    tmp_path = None
    try:
        fs = _tsk_open_fs(image_path, offset)
        tmp_path = _tsk_extract_to_temp(fs, inode_num, suffix=os.path.splitext(name_hint)[1])
        lines, more, timed_out = strings_first_lines(tmp_path)
        output = format_strings_output(lines, more, timed_out)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not scan file: {e}"}), 500
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    summary = f"{len(lines)} line(s) extracted" + (" (capped)" if more or timed_out else "")
    _record_analysis_result(case_folder, {"source_type": "image", "image_path": image_path, "fs_offset": offset,
                                           "inode": str(inode), "path": req.get('path'), "name": name_hint},
                             "Strings", summary, output)
    log_chain_of_custody("strings_scan_image", {"image_path": image_path, "inode": str(inode), "name": name_hint})
    return jsonify({"success": True, "file_name": name_hint, "output": output})

@image_browser_bp.route('/api/image/ocr', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def image_ocr():
    """In-image counterpart to run_ocr() (routes/file_explorer.py) - same
    extract-to-temp-then-run shape image_strings() above already
    established."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')
    name_hint = req.get('name', '') or 'selected_file'
    case_folder = req.get('case_folder')  # optional, best-effort - see quick_triage_scan()

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(offset)
        inode_num = _tsk_parse_inode(inode)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset or inode."}), 400

    tmp_path = None
    try:
        fs = _tsk_open_fs(image_path, offset)
        tmp_path = _tsk_extract_to_temp(fs, inode_num, suffix=os.path.splitext(name_hint)[1])
        text, error = run_ocr_on_image(tmp_path)
    except Exception as e:
        text, error = None, f"Could not extract file: {e}"
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    if error:
        return jsonify({"success": False, "error": error}), 500

    summary = f"{len(text)} character(s) recognized" if text else "no recognizable text found"
    _record_analysis_result(case_folder, {"source_type": "image", "image_path": image_path, "fs_offset": offset,
                                           "inode": str(inode), "path": req.get('path'), "name": name_hint},
                             "OCR", summary, text)
    log_chain_of_custody("ocr_scan_image", {"image_path": image_path, "inode": str(inode), "name": name_hint})
    return jsonify({"success": True, "file_name": name_hint, "output": text or "[no recognizable text found]"})

@image_browser_bp.route('/api/image/video_contact_sheet', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir', 'case_folder')
def image_video_contact_sheet():
    """In-image counterpart to run_video_contact_sheet() (routes/
    file_explorer.py) - needs an explicit destination_dir the same way
    image_parse_thumbcache()/image_hash_manifest() already do, since this
    also writes a real, persistent output file, not just metadata."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')
    name_hint = req.get('name', '') or 'selected_file'
    dest_dir = safe_path((req.get('destination_dir') or EVIDENCE_ROOT))
    case_folder = req.get('case_folder')  # optional, best-effort - see quick_triage_scan()

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    if not dest_dir or not os.path.isdir(dest_dir):
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(offset)
        inode_num = _tsk_parse_inode(inode)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset or inode."}), 400

    tmp_path = None
    try:
        fs = _tsk_open_fs(image_path, offset)
        tmp_path = _tsk_extract_to_temp(fs, inode_num, suffix=os.path.splitext(name_hint)[1])
        base = re.sub(r'[^A-Za-z0-9_.-]', '_', os.path.splitext(name_hint)[0])
        out_path = os.path.join(dest_dir, f"{base}_contact_sheet.jpg")
        frame_count, error = generate_video_contact_sheet(tmp_path, out_path)
    except Exception as e:
        frame_count, error = None, f"Could not extract file: {e}"
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    if error:
        return jsonify({"success": False, "error": error}), 500

    summary = f"{frame_count}-frame contact sheet generated"
    _record_analysis_result(case_folder, {"source_type": "image", "image_path": image_path, "fs_offset": offset,
                                           "inode": str(inode), "path": req.get('path'), "name": name_hint},
                             "Video Contact Sheet", summary, out_path)
    log_chain_of_custody("video_contact_sheet_generated_image", {"image_path": image_path, "inode": str(inode),
                                                                   "name": name_hint, "output_path": out_path})
    return jsonify({"success": True, "file_name": name_hint, "frame_count": frame_count, "output_path": out_path})

@image_browser_bp.route('/api/image/exif', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def image_exif():
    """Embedded metadata (EXIF/GPS/camera make-model, etc.) for a single
    selected in-image file - the counterpart to /api/files/exif for the
    real filesystem. Same extract-to-temp-then-run pattern as image_binwalk/
    image_strings above, since exiftool needs a real path on disk."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')
    name_hint = req.get('name', '') or 'selected_file'

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(offset)
        inode_num = _tsk_parse_inode(inode)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset or inode."}), 400

    tmp_path = None
    try:
        fs = _tsk_open_fs(image_path, offset)
        tmp_path = _tsk_extract_to_temp(fs, inode_num, suffix=os.path.splitext(name_hint)[1])
        res = subprocess.run(['exiftool', '-j', '-a', '-G', tmp_path], capture_output=True, text=True, timeout=30)
        if res.returncode != 0 and not res.stdout.strip():
            return jsonify({"success": False, "error": res.stderr.strip() or "exiftool failed with no output."}), 500
        parsed = json.loads(res.stdout)
        metadata = parsed[0] if parsed else {}
        # exiftool reports the temp file's own name/path back as separate
        # File:FileName / File:Directory fields (not just embedded in
        # SourceFile) - correct both to the real in-image name so the
        # examiner never sees a meaningless tmp_xxxxx.jpg / /tmp instead of
        # the evidence file's actual identity.
        metadata.pop('SourceFile', None)
        if 'File:FileName' in metadata:
            metadata['File:FileName'] = name_hint
        metadata.pop('File:Directory', None)
    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "error": "exiftool timed out."}), 500
    except json.JSONDecodeError:
        return jsonify({"success": False, "error": "Could not parse exiftool output."}), 500
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not read metadata: {e}"}), 500
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    log_chain_of_custody("exif_scan_image", {"image_path": image_path, "inode": str(inode), "name": name_hint})
    return jsonify({"success": True, "file_name": name_hint, "metadata": metadata})

@image_browser_bp.route('/api/image/yara_scan', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def image_yara_scan():
    """In-image counterpart to routes/file_explorer.py's yara_scan() - same
    extract-to-temp-then-run pattern image_binwalk()/image_strings()/
    image_exif() above already use, since yara's match(filepath=) needs a
    real path on disk just like those tools' own subprocess calls do."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    offset = req.get('offset', 0)
    inode = req.get('inode', '')
    name_hint = req.get('name', '') or 'selected_file'
    ruleset_ids = req.get('ruleset_ids') or []
    case_folder = req.get('case_folder')  # optional, best-effort - see quick_triage_scan()

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    if not ruleset_ids:
        return jsonify({"success": False, "error": "No YARA rulesets selected."}), 400
    try:
        offset = int(offset)
        inode_num = _tsk_parse_inode(inode)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset or inode."}), 400

    sources = load_yara_ruleset_sources(ruleset_ids)
    if not sources:
        return jsonify({"success": False, "error": "None of the selected YARA rulesets could be loaded."}), 400

    tmp_path = None
    try:
        compiled = yara.compile(sources={rid: s['rule_text'] for rid, s in sources.items()})
        fs = _tsk_open_fs(image_path, offset)
        tmp_path = _tsk_extract_to_temp(fs, inode_num, suffix=os.path.splitext(name_hint)[1])
        raw_matches = compiled.match(filepath=tmp_path, timeout=60)
    except yara.Error as e:
        return jsonify({"success": False, "error": f"YARA scan failed: {e}"}), 500
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not scan file: {e}"}), 500
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    matches = [{"ruleset_id": m.namespace, "ruleset_name": sources[m.namespace]["name"],
                "rule": m.rule, "tags": list(m.tags), "meta": dict(m.meta)} for m in raw_matches]
    summary = f"{len(matches)} match(es)" if matches else "No matches"
    output = "\n".join(f"[{m['ruleset_name']}] {m['rule']}" + (f" (tags: {', '.join(m['tags'])})" if m['tags'] else "")
                        for m in matches) or "No matches against the selected ruleset(s)."
    log_chain_of_custody("yara_scan_image", {"image_path": image_path, "inode": str(inode),
                                              "rulesets_checked": len(sources), "matches": len(matches)})
    _record_analysis_result(case_folder, {"source_type": "image", "image_path": image_path, "fs_offset": offset,
                                           "inode": str(inode), "path": req.get('path'), "name": name_hint},
                             "YARA", summary, output)
    return jsonify({"success": True, "file_name": name_hint, "matches": matches})

# --- Filesystem-aware deleted file recovery, directly inside an acquired image ---
# Unlike PhotoRec/foremost/scalpel/extundelete (raw signature-based carving, no
# filesystem awareness - recovered files get generic renamed filenames with zero
# path context), this walks the filesystem's own directory structure the same way
# every other in-image tool above does, and recovers files that are still
# referenced by an intact (non-deleted) directory entry - preserving the file's
# real original name and path. Same concept as Sleuth Kit's own tsk_recover
# utility, built from the exact walk infrastructure the other four in-image
# tools already proved out.
#
# Recovery odds are NOT uniform across filesystem types - disclosed here and in
# the UI rather than oversold: NTFS keeps a deleted file's MFT entry (name,
# size, data runs) largely intact until that MFT slot is reused, so recovery is
# often good. FAT similarly retains the directory entry and starting cluster for
# a recently-deleted file. ext-family filesystems are the weak case - the kernel
# typically clears the inode's block pointers on deletion, so even though
# _tsk_walk can still see the directory entry and filename, the actual file
# data is very often already gone by the time an examiner gets to it. This tool
# surfaces whatever TSK can read regardless of filesystem type; it doesn't and
# can't claim recovery will succeed evenly across all of them.
#
# This is also the first in-image tool that writes real, potentially large file
# data to disk rather than a small text/manifest artifact, so it's capped more
# conservatively than the others: a hard file-count ceiling, a per-file size
# ceiling, and a running total-bytes budget checked *before* each write starts
# (a single oversized declared-size entry is skipped outright rather than
# writing a truncated, misleading partial file).
IMAGE_RECOVER_MAX_FILES = 1000
IMAGE_RECOVER_MAX_FILE_BYTES = 500 * 1024 * 1024
IMAGE_RECOVER_MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
IMAGE_RECOVER_MAX_SECONDS = 600

def _recovered_file_destination(output_root, fs_subdir, in_image_path, inode):
    """Where a recovered file goes: under output_root, mirroring its in-image
    path - with every component of that path passed through
    _safe_extract_name(), since each one comes from the evidence. '..' and
    '.' components are dropped rather than followed, so nothing an image's
    directory entries say can place a file outside output_root (it used to be
    checked against the evidence root only, which a crafted '..' name passed
    - landing the write in another case's folder). Returns None if the
    result would still fall outside output_root."""
    parts = [p for p in in_image_path.split('/') if p not in ('', '.', '..')]
    if not parts:
        return None
    safe_parts = [_safe_extract_name(p, f"unnamed_{inode}") for p in parts]
    base = os.path.join(output_root, fs_subdir) if fs_subdir else output_root
    dest = os.path.join(base, *safe_parts)
    if not path_is_within(os.path.normpath(dest), os.path.normpath(output_root)):
        return None
    return dest


def _create_new_file(dest_file, inode):
    """Opens dest_file for writing only if nothing exists there. Two deleted
    entries routinely share a path (each old version of the same temp file),
    and the second used to overwrite the first: on a collision this tries
    "<name>__inode<N><ext>", then numbered variants. Returns (fd, path)."""
    folder, name = os.path.split(dest_file)
    stem, ext = os.path.splitext(name)

    def _fit(tag):
        # A name already cut to EXTRACT_NAME_MAX_BYTES has no room for a tag;
        # shorten its stem rather than fail with "File name too long".
        budget = EXTRACT_NAME_MAX_BYTES - len(f"{tag}{ext}".encode('utf-8'))
        return os.path.join(folder, stem.encode('utf-8')[:budget].decode('utf-8', 'ignore') + tag + ext)

    candidates = [dest_file, _fit(f"__inode{inode}")] + [_fit(f"__inode{inode}_{n}") for n in range(2, 10)]
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    for candidate in candidates:
        try:
            return os.open(candidate, flags, 0o666), candidate
        except FileExistsError:
            continue
    raise FileExistsError(f"no free name for {dest_file}")


def _record_recovered_files(image_path, dest_dir, output_root, started, total_bytes, user):
    """Lists every recovered file with its SHA-256 and records the run in the
    case (2026-12-30), as a carving run is: Verify All Evidence can then tell a
    recovered file that was altered afterwards. Returns what the job log and
    the custody entry say. Raises nothing: the files are already saved."""
    case_file = case_consolidated_path(dest_dir)
    done = {}
    try:
        events = _read_case_file(case_file).get('events') or [] if case_file else []
        source = next((e for e in reversed(events) if e.get('tool') not in RECOVERY_TOOLS
                       and (e.get('acquisition_parameters') or {}).get('output_image_path') == image_path), {})
        meta = {k: v for k, v in (source.get('case_metadata') or {}).items() if k in ('case_number', 'evidence_id')}
        meta["examiner"] = user or (source.get('case_metadata') or {}).get('examiner')
        made = write_folder_manifest(output_root, meta)
        done.update(manifest_path=made["manifest_path"], manifest_sha256=made["manifest_sha256"])
        if case_file:
            _case_upsert_event(case_file, uuid.uuid4().hex, {
                "tool": "recover_deleted", "case_metadata": meta, "acquisition_status": "COMPLETED",
                "acquisition_parameters": {
                    "method": "deleted files read through the file system's own records", "source": image_path,
                    "output_destination": output_root, "manifest_path": made["manifest_path"], "file_count": made["file_count"],
                    **({"files_not_hashed": made["unreadable"]} if made["unreadable"] else {})},
                "timestamp_start": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(started)),
                "execution_time_seconds": round(time.time() - started, 2), "output_size_bytes": total_bytes,
                "computed_verification_hashes": {"sha256": made["manifest_sha256"]}})
    except Exception as e:
        done["record_problem"] = str(e)
    return done


def _run_recover_deleted_body(image_path, dest_dir, progress=None, should_stop=None, max_seconds=IMAGE_RECOVER_MAX_SECONDS,
                              max_files=IMAGE_RECOVER_MAX_FILES, user=None):
    """The actual walk-and-recover work, extracted verbatim out of
    image_recover_deleted() (Phase 2 of Linux Artifacts + Auto Analyze,
    2026-08-25) so Auto Analyze can call it directly as one sequenced step
    - same reasoning/shape as _run_hash_manifest_body() above (this
    function never touched current_job/job_lock either, so no
    suppress-flag wrapping is needed). Request-parsing and
    log_chain_of_custody() stay in the route below, unchanged. Returns a
    plain dict; the route builds its jsonify() response from it.

    Never overwrites (2026-10-02): a re-run gets its own timestamped output
    folder instead of writing over the last one, and same-path deleted
    entries get distinct names (_create_new_file()). A file that could not be
    read in full is removed and counted in files_incomplete - a partial file
    under its original name reads as the recovered file."""
    coverage = _SearchCoverage()
    filesystems = coverage.resolve(image_path)
    if not filesystems:
        return {"success": False, "error": "No recognized filesystem found in this image."}

    image_base = os.path.splitext(os.path.basename(image_path))[0]
    output_root = os.path.join(dest_dir, f"{image_base}_recovered_deleted")
    if os.path.lexists(output_root):
        output_root = f"{output_root}_{time.strftime('%Y%m%d_%H%M%S')}"
        if os.path.lexists(output_root):
            return {"success": False, "error": f"{output_root} already exists - nothing was recovered, nothing "
                                               f"was overwritten. Try again in a moment."}
    multi_fs = len(filesystems) > 1
    want = lambda e: e['deleted'] and not (e['is_dir'] or e['is_virtual'])
    total_estimate = _count_image_files(image_path, filesystems, want, max_files, should_stop) if progress else 0
    stopped = False
    processed = 0

    start_time = time.time()
    files_recovered = 0
    files_skipped_too_large = 0
    files_skipped_empty = 0
    files_errored = 0
    files_incomplete = 0
    total_bytes = 0
    truncated = False

    for fsinfo in filesystems:
        try:
            fs = _tsk_open_fs(image_path, fsinfo['offset'])
        except Exception as e:
            coverage.note_open_failure(fsinfo, e)
            continue
        # Only used to keep multiple filesystems' recovered output from colliding -
        # sanitized the same conservative way sanitize_case_slug() treats untrusted
        # strings elsewhere in this file, since the label comes from the volume
        # table, not something this app generated itself.
        fs_subdir = re.sub(r'[^A-Za-z0-9 ._-]+', '_', fsinfo['label']).strip() or 'filesystem' if multi_fs else None

        walk_stats = {}
        for entry, path in _tsk_walk(fs, stats=walk_stats):
            if entry['is_dir'] or not entry['deleted'] or entry['is_virtual']:
                continue
            if should_stop and should_stop():
                coverage.note(IMAGE_TOOL_STOPPED_NOTE)
                stopped = truncated = True
                break
            if files_recovered >= max_files or (max_seconds and (time.time() - start_time) > max_seconds):
                coverage.note(f"recovery stopped at its limit ({max_files} files"
                              + (f" or {max_seconds} seconds" if max_seconds else "") + "), so later deleted files were not recovered.")
                truncated = True
                break
            if progress:
                progress(processed, total_estimate)
            processed += 1
            size = entry['size'] or 0
            if size <= 0:
                files_skipped_empty += 1
                continue
            if size > IMAGE_RECOVER_MAX_FILE_BYTES or total_bytes + size > IMAGE_RECOVER_MAX_TOTAL_BYTES:
                files_skipped_too_large += 1
                continue

            dest_file = _recovered_file_destination(output_root, fs_subdir, path, entry['inode'])
            if not dest_file or not safe_path(dest_file):
                files_errored += 1
                continue

            created_path = None
            try:
                os.makedirs(os.path.dirname(dest_file), exist_ok=True)
                # makedirs follows links, so the folder actually reached is
                # checked too - a link planted in an existing output folder
                # must not carry the write outside it.
                if not path_is_within(os.path.realpath(os.path.dirname(dest_file)), os.path.realpath(output_root)):
                    files_errored += 1
                    continue
                tsk_file = fs.open_meta(inode=_tsk_parse_inode(entry['inode']))
                fd, created_path = _create_new_file(dest_file, entry['inode'])
                with os.fdopen(fd, 'wb') as out:
                    written = _tsk_stream_file(tsk_file, out.write, max_bytes=IMAGE_RECOVER_MAX_FILE_BYTES)
                if written == 0:
                    os.remove(created_path)
                    files_skipped_empty += 1
                    continue
                total_bytes += written
                files_recovered += 1
            except Exception as e:
                if isinstance(e, TskShortRead):
                    files_incomplete += 1
                else:
                    files_errored += 1
                if created_path:
                    try:
                        os.remove(created_path)
                    except OSError:
                        pass
                continue
        coverage.note_walk(walk_stats, fsinfo)
        if truncated:
            break
    truncated = truncated or coverage.incomplete
    recorded = _record_recovered_files(image_path, dest_dir, output_root, start_time, total_bytes, user) if files_recovered else {}

    return {
        "success": True, "output_dir": output_root if files_recovered else None, **recorded,
        "files_recovered": files_recovered, "total_bytes": total_bytes,
        "files_skipped_too_large": files_skipped_too_large, "files_skipped_empty": files_skipped_empty,
        "files_errored": files_errored, "files_incomplete": files_incomplete,
        "truncated": truncated, "stopped": stopped, **coverage.as_dict(),
    }

@image_browser_bp.route('/api/image/recover_deleted', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir')
def image_recover_deleted():
    """Request-parsing here, real work in _run_recover_deleted_body() above."""
    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    dest_dir = safe_path((req.get('destination_dir') or EVIDENCE_ROOT))

    if not image_path:
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    if not dest_dir or not os.path.isdir(dest_dir):
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400

    user = getattr(g, 'forensic_user', None)
    return _start_image_tool_job(
        "image_recover_deleted", "Recover Deleted Files",
        lambda progress, should_stop: _run_recover_deleted_body(image_path, dest_dir, progress=progress,
                                                                should_stop=should_stop, max_seconds=None,
                                                                max_files=IMAGE_RECOVER_JOB_MAX_FILES, user=user),
        _summarize_recover_deleted,
        "recover_deleted_files_image",
        lambda r: {"image_path": image_path, "output_dir": r["output_dir"], "files_recovered": r["files_recovered"],
                   "total_bytes": r["total_bytes"], "files_skipped_too_large": r["files_skipped_too_large"],
                   "files_skipped_empty": r["files_skipped_empty"], "files_errored": r["files_errored"],
                   "files_incomplete": r["files_incomplete"], "truncated": r["truncated"], **_recovered_list_fields(r),
                   "search_gaps": r["search_gaps"], "partitions_skipped": r["partitions_skipped"]},
        {"image_path": image_path, "destination": dest_dir})

# --- Auto Analyze: Windows/Linux disk-image profiles (Phase 3, 2026-08-25) ---
# Detects an image's filesystem type (core.tsk_utils.classify_image_profile,
# examiner-confirmed before this ever runs - see routes/auto_analyze.py's
# own /api/auto_analyze/detect) and runs a curated, station-hardware-
# appropriate default set of already-existing tools against it sequentially,
# as ONE background job.
#
# Scoped down from the original design (confirmed with the user, per this
# session's own AskUserQuestion round): the three async whole-image tools
# that already have their own current_job-driven progress (Geolocation,
# Triage Scan, Memory Forensics) live in a DIFFERENT blueprint
# (routes/file_explorer.py's Memory Forensics; the other two are also in
# THIS file but still deliberately excluded here) - reaching them would
# have needed either a cross-blueprint import (a pattern this app has
# never used anywhere - confirmed via a full grep before deciding against
# it) or moving substantial already-shipped async workers into core/ (real
# regression risk to already-tested code). Narrowed instead: only tools
# with NO current_job involvement at all are sequenced here (Hash
# Manifest, the artifact parsers, optionally Recover Deleted) - Triage
# Scan/Geolocation stay one manual click away, just not automatic.
#
# Every step function below has the exact same (image_path, case_folder)
# -> dict signature the generic loop expects, and NONE of them touch
# current_job/update_job internally - this orchestrator is the only thing
# in the whole run that owns job-slot progress, unlike Auto Analyze's
# originally-designed (and since narrowed away) need to coexist with a
# step that manages its own progress.
AUTO_ANALYZE_ALL_VALID_STEPS = set(IMAGE_STEP_LABELS)


def _auto_analyze_run_generic_artifact_scan(image_path, case_folder, matcher_fn, parse_fn, max_candidates, coc_action,
                                             source_ip=None, user=None, pass_evidence_path=False):
    """Shared whole-image discovery+extract+parse+record loop - the exact
    same shape every existing image_parse_X() route in this file already
    has (_image_scan_candidate_files + extract-to-temp + parse + tally +
    _record_parsed_artifacts), reused here instead of duplicated 5 times.
    Also logs its own chain-of-custody entry under the SAME action name
    the equivalent standalone route uses, so an Auto Analyze run produces
    the same granular per-tool audit trail running each tool individually
    would have, in addition to Auto Analyze's own rollup log entry.

    source_ip/user MUST be threaded through explicitly (not left to
    log_chain_of_custody()'s own request/g fallback) - this function runs
    inside execution_worker_auto_analyze_image()'s background daemon
    thread, which has no Flask application context at all. This is the
    exact same class of bug this project has hit and fixed before for
    other background-thread log calls (network config's delayed-revert
    thread, the image triage scan job) - caught live here via a real
    "Working outside of application context" exception on the very first
    end-to-end Auto Analyze run, not caught by design review."""
    candidates, truncated, coverage = _image_scan_candidate_files(image_path, matcher_fn, max_candidates)
    if candidates is None:
        return {"success": False, "error": "No recognized filesystem found in this image."}
    counts = {}
    files_parsed = 0
    for fs, fsinfo, entry, path in candidates:
        try:
            with _extracted_candidate(fs, entry, path) as tmp_path:
                if pass_evidence_path:
                    records = parse_fn(tmp_path, entry['name'], evidence_path=path)
                else:
                    try:
                        records = parse_fn(tmp_path, entry['name'])
                    except TypeError:
                        records = parse_fn(tmp_path)  # a couple of the older parsers take no filename arg at all
        except Exception:
            records = []
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {
                "source_type": "image", "image_path": image_path, "fs_offset": fsinfo['offset'],
                "inode": entry['inode'], "path": path,
            }, records)
    log_chain_of_custody(coc_action, {
        "image_path": image_path, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, **coverage,
    }, source_ip=source_ip, user=user)
    return {"success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
            "counts": counts, "truncated": truncated, **coverage}


def _auto_analyze_step_registry(image_path, case_folder, source_ip=None, user=None):
    upper_names = {n.upper() for n in REGISTRY_HIVE_FILENAMES}
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, lambda name, path: name.upper() in upper_names,
        parse_registry_hive_file, REGISTRY_SCAN_MAX_CANDIDATES, "registry_hives_parsed_image",
        source_ip=source_ip, user=user)


def _auto_analyze_step_evtx(image_path, case_folder, source_ip=None, user=None):
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, lambda name, path: is_event_log_candidate(name),
        parse_evtx_file, EVTX_SCAN_MAX_CANDIDATES, "evtx_files_parsed_image",
        source_ip=source_ip, user=user)


def _auto_analyze_step_prefetch(image_path, case_folder, source_ip=None, user=None):
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, lambda name, path: is_program_run_candidate(name),
        parse_prefetch_file, PREFETCH_SCAN_MAX_CANDIDATES, "prefetch_files_parsed_image",
        source_ip=source_ip, user=user)


def _auto_analyze_step_srum(image_path, case_folder, source_ip=None, user=None):
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, lambda name, path: name.lower() == SRUM_FILENAME.lower(),
        parse_srum_file, SRUM_SCAN_MAX_CANDIDATES, "srum_files_parsed_image",
        source_ip=source_ip, user=user)


def _auto_analyze_step_winsearch(image_path, case_folder, source_ip=None, user=None):
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, lambda name, path: name.lower() == WINSEARCH_FILENAME.lower(),
        parse_winsearch_file, WINSEARCH_SCAN_MAX_CANDIDATES, "winsearch_parsed_image",
        source_ip=source_ip, user=user)


def _auto_analyze_step_webcache(image_path, case_folder, source_ip=None, user=None):
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, lambda name, path: name.lower() in WEBCACHE_FILENAMES,
        parse_webcache_file, WEBCACHE_SCAN_MAX_CANDIDATES, "webcache_parsed_image",
        source_ip=source_ip, user=user)


def _auto_analyze_step_bits(image_path, case_folder, source_ip=None, user=None):
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, lambda name, path: name.lower() == BITS_FILENAME.lower(),
        parse_bits_file, BITS_SCAN_MAX_CANDIDATES, "bits_parsed_image",
        source_ip=source_ip, user=user)


def _auto_analyze_step_windows_activity(image_path, case_folder, source_ip=None, user=None):
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, lambda name, path: name.lower() in ('wpndatabase.db', 'activitiescache.db'),
        parse_windows_activity_file, WINDOWS_ACTIVITY_SCAN_MAX_CANDIDATES, "windows_activity_files_parsed_image",
        source_ip=source_ip, user=user)


def _auto_analyze_step_macos_artifacts(image_path, case_folder, source_ip=None, user=None):
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, lambda name, path: is_macos_artifact_candidate(name, path.rsplit('/', 1)[0]),
        parse_macos_artifact_file, LAUNCHD_SCAN_MAX_CANDIDATES, "macos_launchd_parsed_image",
        source_ip=source_ip, user=user)


def _auto_analyze_step_scheduled_tasks(image_path, case_folder, source_ip=None, user=None):
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, is_scheduled_task_candidate, parse_scheduled_task_file,
        SCHEDULED_TASKS_MAX_CANDIDATES, "scheduled_tasks_parsed_image",
        source_ip=source_ip, user=user, pass_evidence_path=True)


def _auto_analyze_step_rdp_bitmap_cache(image_path, case_folder, source_ip=None, user=None):
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, _is_rdp_bitmap_cache_candidate,
        parse_rdp_bitmap_cache_file, RDP_BITMAP_CACHE_SCAN_MAX_CANDIDATES, "rdp_bitmap_cache_parsed_image",
        source_ip=source_ip, user=user)


def _auto_analyze_step_powershell_history(image_path, case_folder, source_ip=None, user=None):
    def _is_powershell_history_candidate(name, path):
        if not name.lower().endswith(POWERSHELL_HISTORY_FILENAME_SUFFIX.lower()):
            return False
        parts = path.split('/')
        return len(parts) >= 2 and parts[-2].lower() == POWERSHELL_HISTORY_PARENT_DIR_NAME.lower()
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, _is_powershell_history_candidate,
        parse_powershell_history_file, POWERSHELL_HISTORY_SCAN_MAX_CANDIDATES, "powershell_history_parsed_image",
        source_ip=source_ip, user=user)


def _auto_analyze_step_firewall_log(image_path, case_folder, source_ip=None, user=None):
    lower_names = {n.lower() for n in FIREWALL_LOG_FILENAMES}
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, lambda name, path: name.lower() in lower_names,
        parse_firewall_log_file, FIREWALL_LOG_SCAN_MAX_CANDIDATES, "firewall_log_parsed_image",
        source_ip=source_ip, user=user)


def _auto_analyze_step_jumplists(image_path, case_folder, source_ip=None, user=None):
    def _is_jumplist_candidate(name, path):
        lower = name.lower()
        return lower.endswith(JUMPLIST_AUTOMATIC_EXTENSION) or lower.endswith(JUMPLIST_CUSTOM_EXTENSION)
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, _is_jumplist_candidate,
        parse_jumplist_file, JUMPLIST_SCAN_MAX_CANDIDATES, "jumplists_parsed_image",
        source_ip=source_ip, user=user)


def _auto_analyze_step_recyclebin(image_path, case_folder, source_ip=None, user=None):
    def _is_recyclebin_candidate(name, path):
        return is_recyclebin_metadata(os.path.dirname(path), name)
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, _is_recyclebin_candidate,
        parse_recyclebin_file, RECYCLEBIN_SCAN_MAX_CANDIDATES, "recyclebin_files_parsed_image",
        source_ip=source_ip, user=user)


def _auto_analyze_step_browser_artifacts(image_path, case_folder, source_ip=None, user=None):
    # The known-bad URL lists are always checked, as in image_parse_browser_artifacts().
    url_list_sets = load_url_list_sets([r['id'] for r in get_url_lists()])
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, lambda name, path: name in BROWSER_ARTIFACT_FILENAMES,
        lambda p, name: parse_browser_profile_file(p, name, url_list_sets=url_list_sets),
        BROWSER_ARTIFACT_SCAN_MAX_CANDIDATES, "browser_artifacts_parsed_image",
        source_ip=source_ip, user=user)


def _auto_analyze_step_linux_artifacts(image_path, case_folder, source_ip=None, user=None):
    return _run_linux_artifacts_scan(image_path, case_folder, LINUX_ARTIFACT_DEFAULT_TYPES,
                                     source_ip=source_ip, user=user)


def _auto_analyze_step_hash_manifest(image_path, case_folder, source_ip=None, user=None):
    # Real bug fixed 2026-09-07: this used to pass a hardcoded {} for
    # hash_sets, so an Auto Analyze run's own hash manifest never actually
    # cross-referenced anything - the standalone /api/image/hash_manifest
    # route (image_hash_manifest() below) already does this correctly via
    # whatever hash_list_ids the examiner explicitly picks, but Auto Analyze
    # has no per-run selection UI at all, so the only sensible automatic
    # behavior is to check every hash set the station currently has
    # configured - the same "check every configured list automatically, no
    # examiner selection" precedent already established for URL Lists'
    # own cross-referencing (routes/file_explorer.py). Filtered to sha256
    # only, matching this exact algorithm's own already-hashed digests -
    # a station's md5/sha1-only hash set is silently skipped here rather
    # than forcing a second, unrequested hash pass just to check it.
    all_ids = [hl["id"] for hl in get_hash_lists()]
    hash_sets = {lid: s for lid, s in load_hash_list_sets(all_ids).items() if s["algorithm"] == "sha256"}
    result = _run_hash_manifest_body(image_path, case_folder, 'sha256', hash_sets)
    if result["success"]:
        log_chain_of_custody("hash_manifest_export_image", {
            "image_path": image_path, "algorithm": "sha256", "files_hashed": result["files_hashed"],
            "files_errored": result["files_errored"], "truncated": result["truncated"],
            "hash_list_matches": result["hash_list_match_count"],
        }, source_ip=source_ip, user=user)
    return result


def _auto_analyze_step_android_artifacts(image_path, case_folder, source_ip=None, user=None):
    lower_names = {n.lower() for n in ANDROID_ARTIFACT_DB_FILENAMES}
    return _auto_analyze_run_generic_artifact_scan(
        image_path, case_folder, lambda name, path: name.lower() in lower_names,
        parse_android_artifact_file, ANDROID_SCAN_MAX_CANDIDATES, "android_artifacts_parsed_image",
        source_ip=source_ip, user=user)


def _auto_analyze_step_file_types(image_path, case_folder, source_ip=None, user=None):
    """Reads the first bytes of every file whose extension names a known type
    and records the ones that hold something else (core/file_type_check.py)."""
    coverage = _SearchCoverage()
    filesystems = coverage.resolve(image_path)
    if not filesystems:
        return {"success": False, "error": "No recognized filesystem found in this image."}
    tally = Tally()
    for fsinfo in filesystems:
        try:
            fs = _tsk_open_fs(image_path, fsinfo['offset'])
        except Exception as e:
            coverage.note_open_failure(fsinfo, e)
            continue
        time_is = f"file modified time, {FAT_TIME_IS}" if fat_volume_type(fs) else "file modified time"
        walk_stats = {}
        for entry, path in _tsk_walk(fs, stats=walk_stats):
            if entry['is_dir'] or entry['deleted'] or entry['is_virtual'] or not entry['size'] or not expected_type(entry['name']):
                continue
            if job_stop_requested():
                coverage.note(IMAGE_TOOL_STOPPED_NOTE)
                break
            if tally.full():
                coverage.note(f"{tally.limit}, so later files were not checked.")
                break
            try:
                header = fs.open_meta(inode=_tsk_parse_inode(entry['inode'])).read_random(0, min(HEADER_BYTES, entry['size']))
            except Exception:
                tally.unreadable += 1
                continue
            tally.checked += 1
            record = check_file(entry['name'], header, entry['size'], entry.get('mtime') or None, time_is)
            if record:
                tally.found += 1
                _record_parsed_artifacts(case_folder, {"source_type": "image", "image_path": image_path, "path": path,
                                                       "fs_offset": fsinfo['offset'], "inode": entry['inode']}, [record])
        coverage.note_walk(walk_stats, fsinfo)
        if coverage.incomplete and (tally.limit or job_stop_requested()):
            break
    result = {**tally.result(), "truncated": coverage.incomplete, **coverage.as_dict()}
    log_chain_of_custody("file_types_checked_image", {"image_path": image_path, "files_checked": tally.checked,
        "files_unreadable": tally.unreadable, "counts": result["counts"], "truncated": result["truncated"]},
        source_ip=source_ip, user=user)
    return result


def _auto_analyze_step_yara_sweep(image_path, case_folder, source_ip=None, user=None):
    # Auto Analyze has no per-run ruleset-selection UI (matching hash_
    # manifest's own identical precedent) - auto-selects every ruleset
    # currently configured on the station. A station with ZERO configured
    # rulesets is a genuinely common, expected state (this feature is
    # opt-in station configuration, not installed with anything by
    # default) - reported here as a real success with an explicit reason,
    # not a scary "error" step, since there's nothing wrong, just nothing
    # to check against yet. This is also why yara_sweep can safely default
    # ON for every Auto Analyze run regardless of whether a given station
    # has ever set up a ruleset.
    all_ids = [rs["id"] for rs in get_yara_rulesets()]
    if not all_ids:
        return {"success": True, "files_scanned": 0, "matched_file_count": 0,
                "skipped_reason": "No YARA rulesets are configured on this station (Settings > Case & Reporting > Analysis & IOC Lists)."}
    result = _run_yara_sweep_body(image_path, case_folder, all_ids, case_folder=case_folder)
    if result["success"]:
        log_chain_of_custody("yara_sweep_image", {
            "image_path": image_path, "files_scanned": result["files_scanned"],
            "files_errored": result["files_errored"], "truncated": result["truncated"],
            "matched_file_count": result["matched_file_count"],
        }, source_ip=source_ip, user=user)
    return result


def _auto_analyze_step_keyword_scan(image_path, case_folder, source_ip=None, user=None):
    result = _run_keyword_scan_body(image_path, case_folder, case_folder=case_folder)
    if result["success"]:
        log_chain_of_custody("keyword_scan_auto_analyze_image", {
            "image_path": image_path, "files_scanned": result["files_scanned"],
            "files_errored": result["files_errored"], "truncated": result["truncated"],
            "total_hits": result["total_hits"],
        }, source_ip=source_ip, user=user)
    return result


def _auto_analyze_step_recover_deleted(image_path, case_folder, source_ip=None, user=None):
    result = _run_recover_deleted_body(image_path, case_folder, user=user)
    if result["success"]:
        log_chain_of_custody("recover_deleted_files_image", {
            "image_path": image_path, "output_dir": result["output_dir"], "files_recovered": result["files_recovered"],
            "total_bytes": result["total_bytes"], "files_skipped_too_large": result["files_skipped_too_large"],
            "files_skipped_empty": result["files_skipped_empty"], "files_errored": result["files_errored"],
            "truncated": result["truncated"], **_recovered_list_fields(result),
        }, source_ip=source_ip, user=user)
    return result


_AUTO_ANALYZE_STEP_FUNCTIONS = {
    "hash_manifest": _auto_analyze_step_hash_manifest,
    "file_types": _auto_analyze_step_file_types,
    "registry": _auto_analyze_step_registry,
    "evtx": _auto_analyze_step_evtx,
    "prefetch": _auto_analyze_step_prefetch,
    "recyclebin": _auto_analyze_step_recyclebin,
    "browser_artifacts": _auto_analyze_step_browser_artifacts,
    "jumplists": _auto_analyze_step_jumplists,
    "linux_artifacts": _auto_analyze_step_linux_artifacts,
    "recover_deleted": _auto_analyze_step_recover_deleted,
    "android_artifacts": _auto_analyze_step_android_artifacts,
    "srum": _auto_analyze_step_srum,
    "powershell_history": _auto_analyze_step_powershell_history,
    "firewall_log": _auto_analyze_step_firewall_log,
    "winsearch": _auto_analyze_step_winsearch,
    "webcache": _auto_analyze_step_webcache,
    "windows_activity": _auto_analyze_step_windows_activity,
    "macos_artifacts": _auto_analyze_step_macos_artifacts,
    "bits": _auto_analyze_step_bits,
    "scheduled_tasks": _auto_analyze_step_scheduled_tasks,
    "rdp_bitmap_cache": _auto_analyze_step_rdp_bitmap_cache,
    "yara_sweep": _auto_analyze_step_yara_sweep,
    "keyword_scan": _auto_analyze_step_keyword_scan,
}


def execution_worker_auto_analyze_image(image_path, case_folder, steps, source_ip=None, user=None):
    """Runs each requested step in turn against image_path, as ONE
    continuously-held job-slot claim. Each step gets its OWN try/except -
    a deliberate, pressure-test-driven design choice (see the plan this
    was built from): a naive one-big-try/except-around-the-whole-loop
    shape (the pattern execution_worker_verify_all_evidence uses) would
    silently abort every remaining step on the first unhandled exception,
    with no record distinguishing "never attempted" from "failed" - a
    materially misleading result for a tool whose whole point is a
    complete, auditable sweep.

    begin_suppress_active_false()/end_suppress_active_false() wrap the
    ENTIRE run (not just calls into a specific pre-existing async worker,
    which is what this mechanism was originally built for in Phase 2,
    before "narrow the defaults" removed Triage Scan/Geolocation - the two
    steps that would have needed it for that original reason - from Auto
    Analyze's step set entirely). A second, equally real need for it
    surfaced live during Stop-button testing on the very first real run:
    stop_imaging() (routes/acquisition.py) sets active=False the moment
    Stop is clicked, from a completely different HTTP request/thread than
    this one - with no suppression in place, that immediately released the
    shared job slot while THIS thread's current step (e.g. a multi-minute
    Hash Manifest walk over a real multi-GB image) was still genuinely
    running in the background, confirmed live via `ps`/`top` showing the
    orphaned thread still consuming real CPU/IO seconds after the job
    already read back as inactive - exactly the "another job could sneak
    in mid-run" failure this whole mechanism exists to prevent. Suppressing
    for the whole run (not just around individual step calls) closes both
    the original and the newly-found reason with one wrap: `status`/`log`
    still flip to "Stopped" immediately either way (only `active` is ever
    filtered), so the between-step Stop-check below is unaffected -
    Stop still take effect at the next step boundary, same latency this
    was always going to have, it just no longer also drops the job slot
    early."""
    global current_job
    log_history = []

    def append_log(msg):
        if msg:
            log_history.append(msg)
            update_job(log="\n".join(log_history[-200:]))

    total = len(steps)
    step_results = []
    begin_suppress_active_false()
    try:
        update_job(format="auto_analyze_image", status="Starting Auto Analyze...", progress_percent=0.0,
                    transferred_bytes=0, total_bytes=total, summary="")
        append_log(f"[*] Auto Analyze starting against {image_path} - {total} step(s): "
                   + ", ".join(IMAGE_STEP_LABELS.get(s, s) for s in steps))

        for i, step_key in enumerate(steps):
            label = IMAGE_STEP_LABELS.get(step_key, step_key)
            if snapshot_job()["status"] == "Stopped":
                step_results.append({"step": step_key, "status": "skipped", "reason": "stopped by user"})
                continue
            append_log(f"=== Step {i + 1}/{total}: {label} ===")
            update_job(status=f"Step {i + 1}/{total}: {label}...")
            try:
                fn = _AUTO_ANALYZE_STEP_FUNCTIONS[step_key]
                result = fn(image_path, case_folder, source_ip=source_ip, user=user)
                if result.get("skipped_reason"):
                    # Nothing was checked, so the coverage list must not count it as done.
                    step_results.append({"step": step_key, "status": "skipped", "reason": result["skipped_reason"]})
                    append_log(f"[*] Step {i + 1}/{total} skipped: {result['skipped_reason']}")
                elif result.get("success"):
                    # A step that ran but could not cover the whole image says
                    # so - "complete" alone read as "searched everything".
                    gaps = result.get("search_gaps") or []
                    incomplete = bool(gaps or result.get("truncated"))
                    step_results.append({"step": step_key, "status": "ok", "incomplete": incomplete, "detail": result})
                    append_log(f"[+] Step {i + 1}/{total} complete.{describe_step_result(result)}"
                               + (" NOT everything was searched." if incomplete else ""))
                    for gap in gaps:
                        append_log(f"[!]   {gap}")
                else:
                    step_results.append({"step": step_key, "status": "error", "detail": result.get("error")})
                    append_log(f"[-] Step {i + 1}/{total} reported an error: {result.get('error')}")
            except Exception as e:
                step_results.append({"step": step_key, "status": "error", "detail": str(e)})
                append_log(f"[-] Step {i + 1}/{total} raised an exception: {e}")
            update_job(transferred_bytes=i + 1, progress_percent=round((i + 1) / total * 100, 1))

        steps_ok = sum(1 for r in step_results if r["status"] == "ok")
        steps_failed = sum(1 for r in step_results if r["status"] == "error")
        steps_skipped = sum(1 for r in step_results if r["status"] == "skipped")
        steps_incomplete = sum(1 for r in step_results if r.get("incomplete"))

        if snapshot_job()["status"] == "Stopped":
            append_log(f"[!] Auto Analyze stopped by user - {steps_ok} of {total} step(s) completed before stopping.")
        else:
            update_job(status=finished_status(step_results), progress_percent=100.0, format="auto_analyze_image",
                       summary=summarize_run(step_results))
            append_log(f"[+] Auto Analyze complete - {steps_ok} ok ({steps_incomplete} of them incomplete), "
                       f"{steps_failed} failed, {steps_skipped} skipped, of {total} step(s).")

        log_chain_of_custody("auto_analyze_complete", {
            "image_path": image_path, "steps_requested": steps, "steps_ok": steps_ok,
            "steps_failed": steps_failed, "steps_skipped": steps_skipped, "steps_incomplete": steps_incomplete,
            "results": step_results,
        }, source_ip=source_ip, user=user)
    except Exception as e:
        update_job(status="Failed")
        append_log(f"[-] Execution Exception: {str(e)}")
    finally:
        # end_suppress_active_false() MUST run before this update_job(active=False)
        # or that call would itself still be suppressed - suppression is only
        # ever meant to hold while THIS run is genuinely still in flight.
        end_suppress_active_false()
        update_job(active=False)

@image_browser_bp.route('/api/image/auto_analyze/steps', methods=['GET'])
@requires_auth
@requires_permission('file_explorer')
def auto_analyze_steps():
    """The Auto Analyze window's step list, per operating system
    (core/auto_analyze_steps.py)."""
    return jsonify({"success": True, "step_labels": IMAGE_STEP_LABELS, "default_steps": IMAGE_DEFAULT_STEPS,
                    "extra_steps": IMAGE_EXTRA_STEPS})

@image_browser_bp.route('/api/image/auto_analyze/start', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def start_auto_analyze_image():
    global current_job
    with job_lock:
        if current_job["active"]:
            return jsonify({"success": False, "error": "Another job is already running station-wide - wait for it to finish or stop it first."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    image_path = _resolve_browsable_source(req.get('image_path'))
    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    requested_steps = req.get('steps') or []
    steps = [s for s in requested_steps if s in AUTO_ANALYZE_ALL_VALID_STEPS]

    if not image_path:
        update_job(active=False)
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None
    if not steps:
        update_job(active=False)
        return jsonify({"success": False, "error": "No valid steps selected."}), 400

    # dest_dir for every step is EITHER the active case folder or, with no
    # case active, the image's own containing directory - matches this
    # app's own "case selection optional, nothing breaks if none is
    # active" convention (every other whole-image tool defaults to
    # EVIDENCE_ROOT via destination_dir; Auto Analyze uses the image's own
    # folder instead so its several output files land next to the image
    # rather than scattered at the evidence root).
    dest_dir = case_folder or os.path.dirname(image_path)

    requester_ip = _effective_client_ip()
    requester_user = getattr(g, 'forensic_user', None)

    thread = threading.Thread(
        target=execution_worker_auto_analyze_image,
        args=(image_path, dest_dir, steps, requester_ip, requester_user)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("auto_analyze_start", {"image_path": image_path, "steps": steps})
    return jsonify({"success": True, "message": f"Auto Analyze started - {len(steps)} step(s)."})
