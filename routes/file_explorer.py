"""File Explorer: browse/copy/delete, preview (raw/text/hex), metadata
(ExifTool + plain stat_info), hash verification, and the analysis-tool
actions (Binwalk, ClamAV, hashdeep, Geolocation KML export, strings, Quick
Triage Scan, MVT). /api/report/load and /api/report/save stay behind in
app.py for now - reclassified into routes/reporting.py in a later step
(they're reporting-permission-gated, not file_explorer-permission-gated,
despite sitting physically inside this block today).

Part of the app.py -> core/ + routes/ split. See the dated CLAUDE.md
entry for this refactor.
"""
import os
import csv
import re
import time
import json
import stat
import sqlite3
import pwd
import grp
import mimetypes
import base64
import shutil
import hashlib
import subprocess
import threading
import uuid

from flask import Blueprint, jsonify, request, send_file, g

from core.errors import friendly_error
from core.auth import requires_auth, requires_permission, _effective_client_ip
from core.case_file import refuses_closed_case_work
from core.strings_utils import strings_first_lines, format_strings_output, run_capped
from core.image_io import is_ewf, open_media_to_hash
from core.paths import closed_case_refusal, safe_path, log_chain_of_custody, case_consolidated_path, classify_case_role, format_epoch, acquisition_output_location, path_is_within
from core.config import EVIDENCE_ROOT, ALLOWED_HASH_ALGOS, MVT_IOS_BIN, MVT_ANDROID_BIN, VOL3_BIN, MQUIRE_BIN, INSTALL_DIR, load_hash_list_sets, load_yara_ruleset_sources, get_url_lists, load_url_list_sets, ALEAPP_DIR, ALEAPP_VENV_PYTHON, ILEAPP_DIR, ILEAPP_VENV_PYTHON
import yara
from core.case_index_db import (scan_chunk_matches, 
    build_scan_patterns, resolve_scan_category_label, scan_match_is_reportable,
    case_index_db_path, _case_index_connect, _case_index_open_readonly, _record_analysis_result,
    _auto_tag_case_artifact, _record_parsed_artifacts,
)
from core.geo_utils import (
    GEO_IMAGE_EXTENSIONS, EXIF_GEO_TAGS, _geo_points_from_exiftool_entries, _geo_points_from_leapp_records, _build_geo_kml,
    exiftool_unreadable, exiftool_unreadable_warning,
)
from core.browser_artifacts import find_browser_artifact_files, parse_browser_profile_file, _open_sqlite_readonly
from core.registry_utils import find_registry_hive_files, parse_registry_hive_file
from core.leapp_tsv_utils import parse_leapp_tsv_exports, LEAPP_TSV_ALL_ARTIFACT_TYPES
from core.takeout_utils import prepare_takeout_root, import_takeout_archive
from core.apple_export_utils import import_apple_export
from core.file_type_check import HEADER_BYTES, Tally, check_file, expected_type
from core.crypto_artifacts import find_crypto_wallet_files, parse_crypto_wallet_file
from core.android_artifacts import find_android_artifact_files, parse_android_artifact_file
from core.mobile_artifacts import find_mobile_backup_manifest, parse_mobile_backup_manifest
from core.prefetch_utils import find_prefetch_files, parse_prefetch_file
from core.jumplist_utils import find_jumplist_files, parse_jumplist_file
from core.thumbcache_utils import find_thumbcache_files, extract_thumbcache_entries, parse_thumbcache_container_header
from core.stickynotes_utils import find_sticky_notes_files, parse_sticky_notes_directory
from core.windows_activity_utils import find_windows_activity_files, parse_windows_activity_file
from core.auto_analyze_steps import (FOLDER_STEP_LABELS, FOLDER_STEPS, describe_step_result, finished_status,
                                     folder_target_kind, summarize_run)
from core.srum_utils import find_srum_files, parse_srum_file
from core.powershell_history_utils import find_powershell_history_files, parse_powershell_history_file
from core.firewall_log_utils import find_firewall_log_files, parse_firewall_log_file
from core.macos_launchd_utils import find_launchd_plist_files, parse_macos_artifact_file
from core.scheduled_tasks_utils import find_scheduled_task_files, parse_scheduled_task_file
from core.winsearch_utils import find_winsearch_files, parse_winsearch_file
from core.webcache_utils import find_webcache_files, parse_webcache_file
from core.bits_utils import find_bits_files, parse_bits_file
from core.rdp_bitmap_cache_utils import find_rdp_bitmap_cache_files, parse_rdp_bitmap_cache_file
from core.ocr_utils import is_ocr_candidate_image, run_ocr_on_image
from core.video_keyframe_utils import generate_video_contact_sheet, is_video_candidate_file
from core.recyclebin_utils import find_recyclebin_files, parse_recyclebin_file
from core.mft_utils import find_mft_files, analyze_mft_file
from core.usnjrnl_utils import find_usnjrnl_files, parse_usnjrnl_file
from core.email_utils import find_email_files, parse_email_file
from core.fuzzy_hash_utils import compute_tlsh_hash, compare_tlsh_hashes
from core.linux_artifacts import (
    LINUX_ARTIFACT_DEFAULT_TYPES, LINUX_ARTIFACT_IMAGE_MATCHERS, find_linux_artifact_files, parse_linux_artifact,
)
from core.android_backup_utils import (
    extract_parsed_artifact_records_from_backup, extract_backup_to_directory,
    AndroidBackupError, AndroidBackupPasswordError,
)

from core.evtx_utils import find_evtx_files, parse_evtx_file
from core.lnk_utils import parse_lnk_file
from core.sqlite_dissect_utils import run_sqlite_dissect
from core.apk_utils import analyze_apk
from core.whatsapp_utils import (
    decrypt_whatsapp_backup, find_whatsapp_databases,
    parse_whatsapp_messages, parse_whatsapp_call_log, parse_whatsapp_contacts,
)
from core.ipa_utils import analyze_ipa
from core.bugreport_utils import parse_bugreport
from core.jobs import (job_stop_requested, mark_job_slot_claimed, 
    job_lock, current_job, update_job, snapshot_job, _stream_subprocess,
    begin_suppress_active_false, end_suppress_active_false, _SERVICE_ACCOUNT_NAME,
)
from core.f2fs_utils import detect_f2fs
from core.evidence_walk import walk_evidence

file_explorer_bp = Blueprint('file_explorer', __name__)

def _resolve_analysis_output_dir(requested_dest, source_dir, allow_same_as_source=False):
    """Validates and returns the real output directory an analysis tool
    (hashdeep, Geolocation Export, MVT scan, ...) should write its generated
    file(s)/folder into - never nested inside source_dir, and (unless
    allow_same_as_source) never source_dir itself either. This app's own
    culture is that acquired evidence, including a folder's own contents,
    must never be modified by a later analysis step (found live, 2026-08-30:
    real Geolocation KML and MVT scan output had both been written directly
    inside a real acquired Android pull folder - each tool independently
    defaulted its output path to the very folder it was scanning, which a
    LATER re-scan of that same folder would then pick back up as if it were
    more evidence). requested_dest is normally the active case's folder
    (frontend already computes this the same way every other properly-
    designed tool in this app does - Memory Forensics, Logical Acquisition,
    ALEAPP/iLEAPP); if omitted, falls back to source_dir's own parent
    directory, which is still never source_dir itself regardless of
    allow_same_as_source (a parent can never equal its own child, so this
    fallback path never needs the relaxation below).

    allow_same_as_source=True (found in a review pass, 2026-09-13) exists for
    the single-FILE analysis tools (source_dir is one specific file's own
    os.path.dirname(), never itself recursively walked) - $MFT/$UsnJrnl/
    SQLite Dissect/APK/WhatsApp-decrypt/bugreport-parse/backup-extract/video-
    contact-sheet. For these, dest_dir == source_dir is genuinely harmless:
    there is no directory walk of source_dir happening at all, so a sibling
    output file dropped next to the source can never get swept up by a
    future re-scan the way it could for a real folder-scan tool. This
    mattered for real: bugreport/backup acquisition (routes/mobile.py) write
    their .zip/.ab flat into the destination directory (unlike pull mode,
    which makes its own subfolder), so source_dir IS the case folder itself
    whenever one was captured with the default destination - the exact,
    very common case the frontend's own default `destinationDir =
    activeCase.case_folder` (static/js/main.js) produces. Before this
    parameter existed, Deep-Parse Bugreport was hard-broken for that entire
    common case, confirmed live against a real captured bugreport archive.
    Genuine folder-scan tools (hashdeep -r, Geolocation Export's exiftool
    -r, Thumbcache's os.walk, MVT's whole-backup-folder mode) must keep
    allow_same_as_source=False (the default) - dest_dir == source_dir is
    exactly the real, previously-shipped bug this guard exists to prevent
    for those.

    Returns None (never nested under source_dir, and never source_dir itself
    unless allow_same_as_source) on any invalid/missing/disallowed
    destination - the caller should treat that as a 400."""
    dest = safe_path(requested_dest) if requested_dest else safe_path(os.path.dirname(source_dir.rstrip(os.sep)))
    if not dest or not os.path.isdir(dest):
        return None
    real_dest = os.path.realpath(dest)
    real_source = os.path.realpath(source_dir)
    if real_dest.startswith(real_source + os.sep):
        return None
    if real_dest == real_source and not allow_same_as_source:
        return None
    return dest

# --- File Explorer Endpoints ---
@file_explorer_bp.route('/api/files/browse', methods=['POST'])
@requires_auth
# Every tab's folder picker browses through here, so any of their permissions
# will do - but it needed one (2026-10-02): any logged-in account, a
# reporting-only one included, could list the whole evidence tree.
@requires_permission('file_explorer', 'acquisition', 'mobile', 'recovery', 'reporting')
def browse_files():
    req = request.get_json() or {}
    path = safe_path(req.get('path', EVIDENCE_ROOT))
    if not path:
        return jsonify({"error": "Path is outside the permitted evidence directory."}), 403
    if not os.path.exists(path):
        return jsonify({"error": f"Path '{path}' does not exist"}), 404

    items = []
    unreadable = []
    try:
        for entry in os.scandir(path):
            # A link whose target is gone, or an entry that cannot be stat'ed,
            # used to vanish from the listing (2026-10-02) - on evidence media
            # a broken link is itself worth seeing. It is listed with its own
            # (lstat) details; anything else unreadable is named in
            # `unreadable` rather than silently left out.
            broken_link = False
            try:
                try:
                    st = entry.stat()
                except FileNotFoundError:
                    if not entry.is_symlink():
                        raise
                    st = entry.stat(follow_symlinks=False)
                    broken_link = True
                is_dir = False if broken_link else entry.is_dir()
                is_link = entry.is_symlink()
                try:
                    link_target = os.readlink(entry.path) if is_link else None
                except OSError:
                    link_target = None
                # Full MACB timestamp set per entry (Modified/Accessed/Changed/Born), matching what
                # the Sleuth Kit image-mode listing already exposes - "Created" stays honestly
                # best-effort (see format_epoch/_human_size above: st_ctime is inode-change time on
                # the ext4/XFS filesystems this app targets, never mislabeled as a real creation
                # time; a genuine st_birthtime is used only when the platform/filesystem actually
                # provides one).
                items.append({
                    "name": entry.name,
                    "path": entry.path,
                    "is_dir": is_dir,
                    "size_bytes": st.st_size if not is_dir else 0,
                    "size_str": _human_size(st.st_size) if not is_dir else "--",
                    "modified": format_epoch(st.st_mtime),
                    "accessed": format_epoch(st.st_atime),
                    "changed": format_epoch(st.st_ctime),
                    "created": format_epoch(getattr(st, 'st_birthtime', None)),
                    # None for a directory or anything that isn't a
                    # recognized artifact kind this app itself generates -
                    # see classify_case_role()'s own docstring. A folder-
                    # shaped artifact kind (an ALEAPP/iLEAPP output folder,
                    # a Live Collection import folder) still gets tagged
                    # into the per-case index directly by its own write
                    # site (_auto_tag_case_artifact(), core/case_index_
                    # db.py) - the tree's own visual "Case Artifacts"
                    # grouping is deliberately files-only by design (real
                    # folders stay flat/immediately-navigable, no extra
                    # collapse click), so classifying a directory here
                    # would be inert for that purpose anyway.
                    "case_role": None if is_dir else classify_case_role(entry.name),
                    "is_symlink": is_link,
                    "link_target": link_target,
                    "broken_link": broken_link,
                })
            except Exception as e:
                unreadable.append({"name": entry.name, "error": str(e)[:200]})
        return jsonify({"path": path, "items": sorted(items, key=lambda x: (not x['is_dir'], x['name'].lower())),
                        "unreadable": unreadable})
    except Exception as e:
        return jsonify({"error": friendly_error(e)}), 500

def _safe_leaf_path(path_str):
    """Like safe_path(), but a symlink resolves to the LINK, not its target.

    safe_path() realpath()s the whole path, so delete/copy on a listed symlink
    acted on whatever it pointed at - deleting a link "x -> ../other_case"
    rmtree'd the other case (2026-10-03). Only the parent is resolved and
    sandboxed; the last component is kept as-is."""
    if not path_str or not isinstance(path_str, str):
        return None
    parent = safe_path(os.path.dirname(path_str.rstrip(os.sep)) or os.sep)
    name = os.path.basename(path_str.rstrip(os.sep))
    if parent and name and name not in ('.', '..'):
        leaf = os.path.join(parent, name)
        if os.path.islink(leaf):
            return leaf
    return safe_path(path_str)


@file_explorer_bp.route('/api/files/copy', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def copy_file():
    req = request.get_json() or {}
    src = _safe_leaf_path(req.get('source'))
    dest_dir = safe_path(req.get('destination_dir'))

    if not src or not os.path.lexists(src) or not dest_dir or not os.path.exists(dest_dir):
        return jsonify({"success": False, "error": "Invalid source or destination path"}), 400
    # 2026-09-27 review: copy used to overwrite a same-named file (copy2) or
    # silently MERGE into an existing folder (dirs_exist_ok=True), into
    # Closed cases too, and copytree followed symlinks - a suspect drive's
    # link to /etc or ~/.ssh copied those files into the evidence share.
    _closed = closed_case_refusal(dest_dir)
    if _closed:
        return jsonify({"success": False, "error": f"The destination is in a case marked {_closed}. "
                                                   f"Re-open it from the Case Manager first."}), 409
    dest_path = os.path.join(dest_dir, os.path.basename(src))
    if os.path.lexists(dest_path):
        return jsonify({"success": False, "error": f"{os.path.basename(src)} already exists in that folder - "
                                                   f"nothing was copied, nothing was overwritten."}), 409
    if os.path.isdir(src) and not os.path.islink(src) and (dest_path == src or dest_path.startswith(src.rstrip(os.sep) + os.sep)):
        return jsonify({"success": False, "error": "A folder can't be copied into itself."}), 400

    try:
        if os.path.isdir(src) and not os.path.islink(src):
            shutil.copytree(src, dest_path, symlinks=True)   # links copied AS links, never followed
        else:
            shutil.copy2(src, dest_path, follow_symlinks=False)
        log_chain_of_custody("file_copy", {"source": src, "destination": dest_path})
        return jsonify({"success": True, "message": f"Copied {os.path.basename(src)} to {dest_dir}"})
    except Exception as e:
        return jsonify({"success": False, "error": friendly_error(e)}), 500

def _delete_refusal(path):
    """Why `path` must not be deleted from the File Explorer, or None.

    2026-09-27 review: delete was one confirm() away from rmtree on the
    evidence root, a mounted share, or a whole case - images, notes, custody
    log and case JSON - including a Closed case. Deleting a case is not a
    file operation; nothing here offers it."""
    if path == EVIDENCE_ROOT:
        return "The evidence root itself can't be deleted."
    if os.path.ismount(path):
        return "This is a mounted share - unmount it from Settings > Network instead."
    try:
        with open('/proc/mounts', 'r') as f:
            mount_points = [line.split()[1].replace('\\040', ' ') for line in f if len(line.split()) > 1]
    except OSError:
        mount_points = []
    if any(mp.startswith(path.rstrip(os.sep) + os.sep) for mp in mount_points):
        return "This folder contains a mounted share - deleting it would delete files on that share."
    if os.path.isdir(path) and case_consolidated_path(path):
        return "This is a case folder. Cases aren't deleted from the File Explorer."
    if os.path.isfile(path) and path.endswith('_case.json') and case_consolidated_path(os.path.dirname(path)) == path:
        return "This is the case's own record file and can't be deleted here."
    _closed = closed_case_refusal(path)
    if _closed:
        return f"This is inside a case marked {_closed}. Re-open it from the Case Manager first."
    return None


def _acquisition_output_hit(path):
    """(evidence_id, output path) when `path` is, contains, or sits inside an
    acquisition output recorded in its case - an image and its sidecars
    (.log, .sha256, E01 segments) or a pull/container folder - else None.

    Maintainer decision 2026-11-20 (10-09 item 8): deleting one of these from an
    open case needs its name typed, not one tap. Closed cases are refused
    outright by _delete_refusal() before this matters. An unreadable case
    file answers None: the plain confirm still applies, and this guard must
    not become a way to be unable to clean up."""
    import core.paths as _paths  # read at call time, like safe_path()
    root = os.path.abspath(_paths.EVIDENCE_ROOT)
    current = os.path.abspath(path)
    marker = None
    while path_is_within(current, root):
        marker = case_consolidated_path(current)
        if marker or current == root:
            break
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    if not marker:
        return None
    try:
        with open(marker, 'r') as f:
            events = (json.load(f) or {}).get('events') or []
    except (OSError, ValueError, AttributeError):
        return None
    real = os.path.realpath(path)
    case_dir = os.path.realpath(os.path.dirname(marker))
    for event in events:
        if not isinstance(event, dict):
            continue
        out, kind = acquisition_output_location(event.get('acquisition_parameters'))
        if not out or not isinstance(out, str):
            continue
        out_real = os.path.realpath(out)
        if path_is_within(case_dir, out_real):
            continue  # a tool that wrote straight into the case folder - not one item's container
        hit = path_is_within(real, out_real) or path_is_within(out_real, real)
        if not hit and kind == 'image' and os.path.dirname(real) == os.path.dirname(out_real):
            hit = os.path.basename(real).startswith(os.path.splitext(os.path.basename(out_real))[0])
        if hit:
            return (event.get('case_metadata') or {}).get('evidence_id') or 'an evidence item', out
    return None


@file_explorer_bp.route('/api/files/delete_check', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def delete_check():
    """Read-only: tells the Delete dialog whether to ask for the name typed."""
    path = _safe_leaf_path((request.get_json() or {}).get('path'))
    hit = _acquisition_output_hit(path) if path and os.path.lexists(path) and not os.path.islink(path) else None
    return jsonify({"success": True, "typed_name_required": bool(hit),
                    "evidence_id": hit[0] if hit else None, "name": os.path.basename(path) if path else None})


@file_explorer_bp.route('/api/files/delete', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def delete_file():
    req = request.get_json() or {}
    path = _safe_leaf_path(req.get('path'))

    if not path or not os.path.lexists(path):
        return jsonify({"success": False, "error": "Path does not exist or is outside the permitted evidence directory."}), 400
    if os.path.islink(path):
        # Removing a link never touches its target, so only the closed-case
        # rule applies to it.
        _closed = closed_case_refusal(os.path.dirname(path))
        refusal = f"This is inside a case marked {_closed}. Re-open it from the Case Manager first." if _closed else None
    else:
        refusal = _delete_refusal(path)
    if refusal:
        return jsonify({"success": False, "error": refusal}), 409
    hit = None if os.path.islink(path) else _acquisition_output_hit(path)
    if hit and req.get('confirm_name') != os.path.basename(path):
        return jsonify({"success": False, "requires_typed_name": True, "name": os.path.basename(path),
                        "error": f"This is acquired evidence ({hit[0]}). Type its name to delete it."}), 409

    try:
        if os.path.islink(path):
            os.unlink(path)   # the link only - never what it points at
        elif os.path.isdir(path):
            shutil.rmtree(path)
        else:
            os.remove(path)
        log_chain_of_custody("file_delete", {"path": path, **({"acquisition_output_of": hit[0]} if hit else {})})
        return jsonify({"success": True, "message": f"Deleted {os.path.basename(path)}"})
    except Exception as e:
        return jsonify({"success": False, "error": friendly_error(e)}), 500

# --- File Preview (image/PDF src / text content) ---
_PREVIEWABLE_IMAGE_EXT = {'.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp'}
_PREVIEWABLE_TEXT_EXT = {'.txt', '.json', '.log', '.md', '.csv', '.xml', '.html', '.htm', '.py', '.js', '.sh', '.conf', '.ini', '.cfg', '.yaml', '.yml'}
# PDF is deliberately in its own set, not merged into _PREVIEWABLE_IMAGE_EXT - it's still
# served raw (needs the real bytes for the browser's native PDF viewer, can't be inlined as
# text), but unlike images it's never routed through innerHTML-adjacent code, and its
# eventual rendering context (a plain <iframe src=...>, browser's built-in PDF viewer) has no
# script-execution surface, unlike HTML - see the note on get_raw_file() below for why HTML
# preview deliberately does NOT go through this same raw-serving endpoint.
_PREVIEWABLE_PDF_EXT = {'.pdf'}
_PREVIEW_TEXT_MAX_BYTES = 200 * 1024  # 200 KB - enough for a meaningful preview without loading huge files into memory
_HEX_PREVIEW_MAX_BYTES = 64 * 1024  # 64 KB - rendered client-side as a classic hex dump (offset/hex/ASCII), kept smaller than the plain-text cap since hex output is far denser per byte

@file_explorer_bp.route('/api/files/raw', methods=['GET'])
@requires_auth
@requires_permission('file_explorer', 'reporting')
def get_raw_file():
    # Deliberately excludes HTML: serving a suspect-drive HTML file at a directly-navigable,
    # same-origin URL with a real text/html Content-Type would let it execute script with this
    # app's own origin/session if ever opened outside the sandboxed-iframe preview (bookmarked,
    # pasted into another tab, etc.) - the exact stored-XSS risk this app's "never innerHTML
    # untrusted content" discipline exists to prevent, just via a URL instead of the DOM. HTML
    # preview instead reuses the existing JSON-only preview_text_file() below and is rendered
    # into a fully sandboxed iframe (sandbox="", no allow-scripts/allow-same-origin) client-side
    # - see previewSelectedFile() in main.js - so no route ever serves raw HTML bytes as HTML.
    path = safe_path(request.args.get('path', ''))
    if not path or not os.path.isfile(path):
        return jsonify({"error": "File not found or outside the permitted evidence directory."}), 404

    ext = os.path.splitext(path)[1].lower()
    if ext not in _PREVIEWABLE_IMAGE_EXT and ext not in _PREVIEWABLE_PDF_EXT:
        return jsonify({"error": "Only image and PDF files can be served this way."}), 400

    resp = send_file(path)
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp

@file_explorer_bp.route('/api/files/preview_text', methods=['POST'])
@requires_auth
# 'reporting' too, not just 'file_explorer': this route is also reached
# from Reporting's own Geolocation section and its Files gallery's KML
# viewer, not only File Explorer's Preview pane - same two-permission
# pattern already used for attach_file_to_case()/report_templates_custom_
# detail() for the identical reason. Found missing entirely during the
# 2026-08-22 security audit (no permission check at all, letting a
# 'file_explorer'-revoked account still read full evidence content).
@requires_permission('file_explorer', 'reporting')
def preview_text_file():
    req = request.get_json() or {}
    path = safe_path(req.get('path'))
    if not path or not os.path.isfile(path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 404

    try:
        size = os.path.getsize(path)
        with open(path, 'rb') as f:
            raw = f.read(_PREVIEW_TEXT_MAX_BYTES)
        text = raw.decode('utf-8', errors='replace')
        truncated = size > _PREVIEW_TEXT_MAX_BYTES
        return jsonify({"success": True, "content": text, "truncated": truncated, "size_bytes": size})
    except Exception as e:
        return jsonify({"success": False, "error": friendly_error(e)}), 500

@file_explorer_bp.route('/api/files/hex', methods=['POST'])
@requires_auth
# Found missing entirely during the 2026-08-22 security audit - every
# sibling content route (copy/delete/verify_hash/exif/binwalk/etc.) has
# this check; this one didn't, letting a 'file_explorer'-revoked account
# still read the full raw bytes of any evidence file. Unlike
# preview_text_file() above, the Hex tab is File-Explorer-only (no
# Reporting call site), so a single permission key is correct here.
@requires_permission('file_explorer')
def get_file_hex():
    """Capped raw-byte read for the Hex tab - returns base64, not a
    pre-formatted dump; the client builds the offset/hex/ASCII columns
    (matches how image_preview()/image_hex() already hand back base64 image
    data for client-side rendering rather than doing layout server-side)."""
    req = request.get_json() or {}
    path = safe_path(req.get('path'))
    if not path or not os.path.isfile(path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 404

    try:
        size = os.path.getsize(path)
        with open(path, 'rb') as f:
            raw = f.read(_HEX_PREVIEW_MAX_BYTES)
        return jsonify({
            "success": True, "data": base64.b64encode(raw).decode('ascii'),
            "bytes_read": len(raw), "total_size": size, "truncated": size > len(raw),
        })
    except Exception as e:
        return jsonify({"success": False, "error": friendly_error(e)}), 500

# --- Post-Acquisition Hash Verifier ---
@file_explorer_bp.route('/api/verify_hash', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def verify_file_hash():
    req = request.get_json() or {}
    file_path = safe_path(req.get('file_path'))
    algo = req.get('algorithm', 'sha256').lower()

    if not file_path or not os.path.exists(file_path):
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400

    if algo not in ALLOWED_HASH_ALGOS:
        return jsonify({"success": False, "error": f"Unsupported algorithm '{algo}'. Use one of {sorted(ALLOWED_HASH_ALGOS)}."}), 400

    try:
        hasher = getattr(hashlib, algo)()
        # An E01's recorded hash covers the imaged media, so that is what is
        # hashed: the container file's own hash can never match it.
        with open_media_to_hash(file_path) as f:
            while chunk := f.read(1024 * 1024):
                hasher.update(chunk)
        computed = hasher.hexdigest()

        return jsonify({
            "success": True,
            "hashed_media": is_ewf(file_path),
            "file_name": os.path.basename(file_path),
            "algorithm": algo.upper(),
            "hash": computed
        })
    except Exception as e:
        return jsonify({"success": False, "error": friendly_error(e)}), 500

@file_explorer_bp.route('/api/files/check_hash_lists', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def check_hash_lists():
    """D2 (hash-set filtering) - hashes a single selected file with
    whichever algorithm(s) the requested hash lists actually use (a file
    is only ever hashed once per distinct algorithm, even if several
    selected lists share one), then checks membership against each list's
    loaded set. No new hashing implementation - this is the same plain
    read-and-update-in-chunks pattern verify_file_hash() above already
    uses, just possibly repeated for more than one algorithm."""
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    hash_list_ids = req.get('hash_list_ids') or []
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400
    if not hash_list_ids:
        return jsonify({"success": False, "error": "No hash sets selected."}), 400

    hash_sets = load_hash_list_sets(hash_list_ids)
    if not hash_sets:
        return jsonify({"success": False, "error": "None of the selected hash sets could be loaded."}), 400

    needed_algos = {s["algorithm"] for s in hash_sets.values()}
    computed = {}
    try:
        for algo in needed_algos:
            hasher = hashlib.new(algo)
            with open(file_path, 'rb') as f:
                while chunk := f.read(65536):
                    hasher.update(chunk)
            computed[algo] = hasher.hexdigest()
    except Exception as e:
        return jsonify({"success": False, "error": friendly_error(e)}), 500

    matches = []
    for list_id, s in hash_sets.items():
        digest = computed.get(s["algorithm"])
        if digest and digest in s["hashes"]:
            matches.append({"list_id": list_id, "list_name": s["name"], "label": s.get("label", "known_bad"),
                             "algorithm": s["algorithm"], "hash": digest})

    log_chain_of_custody("hash_list_check", {"path": file_path, "lists_checked": len(hash_sets), "matches": len(matches)})
    return jsonify({"success": True, "file_name": os.path.basename(file_path), "computed_hashes": computed, "matches": matches})

@file_explorer_bp.route('/api/files/fuzzy_hash', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def fuzzy_hash():
    """Computes a single selected file's TLSH fuzzy-hash digest
    (core/fuzzy_hash_utils.py) - closes a real gap in the exact-match-only
    Hash Sets check above: a one-byte-modified copy of a known file is
    invisible to that, but similar/near-duplicate to a fuzzy hash."""
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    result = compute_tlsh_hash(file_path)
    if result["success"]:
        log_chain_of_custody("fuzzy_hash_computed", {"path": file_path, "hash": result["hash"]})
    return jsonify({**result, "file_name": os.path.basename(file_path)})

@file_explorer_bp.route('/api/files/fuzzy_hash_compare', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def fuzzy_hash_compare_route():
    """Compares two already-computed TLSH digests for similarity - no
    file/path involved, this is pure hash-string comparison (an examiner
    pasting in a hash from elsewhere, e.g. a threat-intel report)."""
    req = request.get_json() or {}
    result = compare_tlsh_hashes(req.get('hash_a', ''), req.get('hash_b', ''))
    return jsonify(result)

@file_explorer_bp.route('/api/files/yara_scan', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def yara_scan():
    """D3 - scans a single selected file against one or more saved YARA
    rulesets. Mirrors run_binwalk()/run_clamscan() above: a synchronous,
    single-file "Analyze" action whose result is recorded via the same
    already-generic _record_analysis_result() every other tool here already
    uses - no new storage layer needed for this one. rules.match(filepath=)
    reads the file directly (no need to load it into Python memory first),
    with an explicit timeout as a safety net against a pathological rule/
    file combination."""
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    ruleset_ids = req.get('ruleset_ids') or []
    case_folder = req.get('case_folder')  # optional, best-effort - see quick_triage_scan()
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400
    if not ruleset_ids:
        return jsonify({"success": False, "error": "No YARA rulesets selected."}), 400

    sources = load_yara_ruleset_sources(ruleset_ids)
    if not sources:
        return jsonify({"success": False, "error": "None of the selected YARA rulesets could be loaded."}), 400

    try:
        compiled = yara.compile(sources={rid: s['rule_text'] for rid, s in sources.items()})
        raw_matches = compiled.match(filepath=file_path, timeout=60)
    except yara.Error as e:
        return jsonify({"success": False, "error": f"YARA scan failed: {e}"}), 500
    except Exception as e:
        return jsonify({"success": False, "error": friendly_error(e)}), 500

    matches = [{"ruleset_id": m.namespace, "ruleset_name": sources[m.namespace]["name"],
                "rule": m.rule, "tags": list(m.tags), "meta": dict(m.meta)} for m in raw_matches]

    summary = f"{len(matches)} match(es)" if matches else "No matches"
    output = "\n".join(f"[{m['ruleset_name']}] {m['rule']}" + (f" (tags: {', '.join(m['tags'])})" if m['tags'] else "")
                        for m in matches) or "No matches against the selected ruleset(s)."
    log_chain_of_custody("yara_scan", {"path": file_path, "rulesets_checked": len(sources), "matches": len(matches)})
    _record_analysis_result(case_folder, {"source_type": "real_fs", "path": file_path,
                                           "name": os.path.basename(file_path)}, "YARA", summary, output)
    return jsonify({"success": True, "file_name": os.path.basename(file_path), "matches": matches})

# --- File Metadata (ExifTool) ---
@file_explorer_bp.route('/api/files/exif', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def get_file_exif():
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))

    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    try:
        # -j = JSON output, -a = allow duplicate tags, -G = group names (helps
        # distinguish e.g. EXIF:CreateDate from File:FileModifyDate at a glance)
        res = subprocess.run(['exiftool', '-j', '-a', '-G', file_path], capture_output=True, text=True, timeout=30)
        if res.returncode != 0 and not res.stdout.strip():
            return jsonify({"success": False, "error": res.stderr.strip() or "exiftool failed with no output."}), 500

        parsed = json.loads(res.stdout)
        metadata = parsed[0] if parsed else {}
        # SourceFile is just the path we already know - drop it to avoid
        # re-exposing the full server-side path in the UI unnecessarily.
        metadata.pop('SourceFile', None)

        return jsonify({"success": True, "file_name": os.path.basename(file_path), "metadata": metadata})
    except FileNotFoundError:
        # The exiftool binary itself is missing: friendly_error() would call this "The
        # file or folder no longer exists", which sends the examiner looking for a
        # missing evidence file. Same wording as the batch EXIF paths below.
        return jsonify({"success": False, "error": "exiftool is not installed (package libimage-exiftool-perl)."}), 503
    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "error": "exiftool timed out."}), 500
    except json.JSONDecodeError:
        return jsonify({"success": False, "error": "Could not parse exiftool output."}), 500
    except Exception as e:
        return jsonify({"success": False, "error": friendly_error(e)}), 500


def _human_size(num_bytes):
    size = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024


# Real filesystem facts (size, timestamps, permissions, owner) for whatever is currently selected
# in File Explorer - works for both files and directories, unlike /api/files/exif above (ExifTool-
# only, file-only, embedded metadata). Deliberately does NOT compute a hash here - that's a
# dedicated, already-existing right-click action (Verify Image Hash) precisely because hashing a
# large file is slow and shouldn't happen as a side effect of just clicking to look at something.
@file_explorer_bp.route('/api/files/stat_info', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def get_file_stat_info():
    req = request.get_json() or {}
    target_path = safe_path(req.get('path'))
    if not target_path or not os.path.exists(target_path):
        return jsonify({"success": False, "error": "Path not found or outside the permitted evidence directory."}), 400

    try:
        st = os.stat(target_path)
        is_dir = os.path.isdir(target_path)
        name = os.path.basename(target_path)

        try:
            owner = pwd.getpwuid(st.st_uid).pw_name
        except KeyError:
            owner = str(st.st_uid)
        try:
            group = grp.getgrgid(st.st_gid).gr_name
        except KeyError:
            group = str(st.st_gid)

        extension = None
        mime_type = None
        if not is_dir:
            _, ext = os.path.splitext(name)
            extension = ext[1:].lower() if ext else None
            mime_type, _ = mimetypes.guess_type(name)

        # "Created" is honestly best-effort, not guaranteed - st_ctime is inode-change time on the
        # ext4/XFS filesystems this app actually targets, NOT a real creation time, and Python's
        # st_birthtime attribute (a genuine creation time, via statx()) is only populated when both
        # the Python version and the underlying filesystem support it. Reported as null/"Unknown"
        # rather than silently mislabeling ctime as a creation date when birthtime isn't available.
        created_epoch = getattr(st, 'st_birthtime', None)

        return jsonify({
            "success": True,
            "name": name,
            "path": target_path,
            "is_dir": is_dir,
            "size_bytes": st.st_size,
            "size_str": _human_size(st.st_size) if not is_dir else None,
            "extension": extension,
            "mime_type": mime_type,
            "created": format_epoch(created_epoch) if created_epoch else None,
            "modified": format_epoch(st.st_mtime),
            "accessed": format_epoch(st.st_atime),
            "permissions": stat.filemode(st.st_mode),
            "permissions_octal": oct(stat.S_IMODE(st.st_mode))[2:].zfill(4),
            "owner": owner,
            "group": group,
        })
    except Exception as e:
        return jsonify({"success": False, "error": friendly_error(e)}), 500

# --- Binwalk: Embedded Filesystem / Firmware Signature Scan ---
@file_explorer_bp.route('/api/files/binwalk', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def run_binwalk():
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    # Optional, best-effort - see quick_triage_scan()'s matching comment.
    # Only persisted into the case's analysis index when this file is being
    # scanned in the context of an active, already-consolidated case.
    case_folder = req.get('case_folder')

    try:
        # Signature scan only - deliberately not using -e (extract), which
        # would write files into the evidence directory automatically.
        # Extraction can be added as an explicit, separate action later if
        # needed, with its own destination picker rather than happening
        # silently as a side effect of scanning.
        output, rc, _cut, timed_out = run_capped(['binwalk', file_path], timeout=120)
        if timed_out and not output.strip():
            return jsonify({"success": False, "error": "binwalk timed out."}), 500
        if rc and not timed_out:
            # Without this a crash read as "No signatures found".
            return jsonify({"success": False, "error": f"binwalk failed (exit {rc}): {output.strip()[-300:]}"}), 500
        output = output or "[no output]"
        sig_count = len(re.findall(r'^\d+\s', output, re.MULTILINE))
        summary = f"{sig_count} signature(s) found" if sig_count else "No signatures found"
        log_chain_of_custody("binwalk_scan", {"path": file_path})
        _record_analysis_result(case_folder, {"source_type": "real_fs", "path": file_path,
                                               "name": os.path.basename(file_path)}, "Binwalk", summary, output)
        return jsonify({"success": True, "file_name": os.path.basename(file_path), "output": output})
    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "error": "binwalk timed out."}), 500
    except Exception as e:
        return jsonify({"success": False, "error": friendly_error(e)}), 500

# testdisk_analyze now lives in routes/recovery.py, alongside the other 5
# recovery routes - see the dated CLAUDE.md entry for this refactor.

# --- ClamAV: Malware Scan ---
@file_explorer_bp.route('/api/files/clamscan', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def run_clamscan():
    req = request.get_json() or {}
    target_path = safe_path(req.get('path'))
    if not target_path or not os.path.exists(target_path):
        return jsonify({"success": False, "error": "Path not found or outside the permitted evidence directory."}), 400

    case_folder = req.get('case_folder')  # optional, best-effort - see quick_triage_scan()

    try:
        # -r = recursive (harmless no-op on a single file), --no-summary
        # keeps output focused on actual findings rather than a stats block.
        output, rc, cut, timed_out = run_capped(['clamscan', '-r', '--no-summary', target_path], timeout=300)
        output = output or "[no output]"
        # clamscan exit codes: 0 = clean, 1 = virus(es) found, 2 = error. A run
        # stopped early (time limit / output cap) or ending in error is never
        # reported as CLEAN (2026-10-02).
        if rc not in (0, 1):
            reason = ("it was stopped at its time limit" if timed_out else
                      "its output was cut at the size limit" if cut else f"clamscan exited {rc}")
            return jsonify({"success": False, "error": f"The scan did not complete ({reason}) - no verdict.",
                            "output": output}), 500
        infected = rc == 1
        log_chain_of_custody("clamav_scan", {"path": target_path, "infected": infected})
        _record_analysis_result(case_folder, {"source_type": "real_fs", "path": target_path,
                                               "name": os.path.basename(target_path)}, "ClamAV",
                                 "THREAT(S) FOUND" if infected else "CLEAN", output)
        return jsonify({"success": True, "path": target_path, "infected": infected, "output": output})
    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "error": "clamscan timed out."}), 500
    except Exception as e:
        return jsonify({"success": False, "error": friendly_error(e)}), 500

# --- hashdeep: Recursive Directory Hash Manifest ---
def _hashdeep_directory_body(target_dir, dest_dir, algo='sha256'):
    """The actual hashdeep subprocess call + manifest write + auto-tag,
    factored out of run_hashdeep() so Auto Analyze's mobile-folder
    orchestrator (below) can call it directly as one sequenced step -
    same body/route split already established for _run_hash_manifest_
    body()/_run_mvt_scan_body(). Returns a plain dict; the caller (the
    route below, or an Auto Analyze step) does its own log_chain_of_
    custody()/response shaping."""
    manifest_path = os.path.join(dest_dir, f"{os.path.basename(target_dir.rstrip(os.sep))}_hashdeep_{algo}_manifest.txt")
    # Checked before the manifest is opened: opening it empties an earlier run's
    # manifest, and left a zero-byte one when the program was missing.
    if not shutil.which('hashdeep'):
        return {"success": False, "error": "hashdeep is not installed on this station (package hashdeep)."}
    try:
        # Written straight to the manifest file - it can be hundreds of MB for
        # a big folder, and capture_output held all of it in memory (2026-10-02).
        with open(manifest_path, 'w') as f:
            res = subprocess.run(['hashdeep', '-r', '-c', algo, target_dir], stdout=f,
                                 stderr=subprocess.PIPE, text=True, timeout=600)
        if res.returncode != 0:
            return {"success": False, "manifest_path": manifest_path,
                    "error": f"hashdeep exited {res.returncode}: {(res.stderr or '').strip()[:300]} - the manifest "
                             f"may be incomplete."}
        _auto_tag_case_artifact(dest_dir, manifest_path)
        with open(manifest_path, 'r', errors='replace') as f:
            file_count = sum(1 for line in f if line.strip() and not line.startswith('%') and not line.startswith('#'))
        return {"success": True, "manifest_path": manifest_path, "file_count": file_count}
    except subprocess.TimeoutExpired:
        return {"success": False, "error": "hashdeep timed out (large directory - consider a subdirectory instead)."}
    except Exception as e:
        return {"success": False, "error": friendly_error(e)}

@file_explorer_bp.route('/api/files/hashdeep', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir', 'path')
def run_hashdeep():
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    algo = req.get('algorithm', 'sha256').lower()
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400
    if algo not in ALLOWED_HASH_ALGOS:
        return jsonify({"success": False, "error": f"Unsupported algorithm '{algo}'. Use one of {sorted(ALLOWED_HASH_ALGOS)}."}), 400

    dest_dir = _resolve_analysis_output_dir(req.get('destination_dir'), target_dir)
    if not dest_dir:
        return jsonify({"success": False, "error": "Destination directory not found, outside the permitted evidence directory, or the same folder being analyzed - evidence must never be modified."}), 400

    result = _hashdeep_directory_body(target_dir, dest_dir, algo)
    if not result["success"]:
        return jsonify(result), 500
    log_chain_of_custody("hashdeep_manifest", {"directory": target_dir, "algorithm": algo, "file_count": result["file_count"], "manifest_path": result["manifest_path"]})
    return jsonify(result)

# --- Geolocation: Extract GPS EXIF Data as a KML File ---
# GEO_IMAGE_EXTENSIONS/_kml_escape/_geo_points_from_exiftool_entries/
# _build_geo_kml now live in core/geo_utils.py (imported at the top of this
# file) - shared with the in-image geolocation route, which still lives in
# app.py pending its own Step 7 extraction into routes/image_browser.py.

def _geolocation_kml_directory_body(target_dir, dest_dir):
    """The actual exiftool call + KML build/write + auto-tag, factored out
    of extract_geolocation_kml() so Auto Analyze's mobile-folder
    orchestrator (below) can call it directly as one sequenced step - same
    body/route split as _hashdeep_directory_body() just above. Returns a
    plain dict; the caller does its own log_chain_of_custody()."""
    # -n: signed decimal degrees for GPSLatitude/GPSLongitude (exiftool applies the
    # N/S/E/W hemisphere sign automatically) instead of a "39 deg 21' N" DMS string -
    # this is what makes the values directly usable as KML <coordinates>.
    cmd = ['exiftool', '-j', '-n', '-r']
    for ext in GEO_IMAGE_EXTENSIONS:
        cmd += ['-ext', ext]
    # -Error: see exiftool_unreadable() - an unreadable photo is otherwise
    # indistinguishable from one with no GPS.
    cmd += [*EXIF_GEO_TAGS, '-FileName', '-Directory', '-Error', target_dir]

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        if res.returncode != 0 and not res.stdout.strip():
            return {"success": False, "error": res.stderr.strip() or "exiftool failed with no output."}
        entries = json.loads(res.stdout) if res.stdout.strip() else []
    except FileNotFoundError:
        return {"success": False, "error": "exiftool is not installed (package libimage-exiftool-perl)."}
    except subprocess.TimeoutExpired:
        return {"success": False, "error": "exiftool timed out (large directory - consider a subdirectory instead)."}
    except json.JSONDecodeError:
        return {"success": False, "error": "Could not parse exiftool output."}
    except Exception as e:
        return {"success": False, "error": str(e)}

    unreadable, first_error = exiftool_unreadable(entries)
    if entries and unreadable == len(entries):
        return {"success": False, "error": f"exiftool could not read any of the {unreadable} photo(s) "
                                           f"({first_error}) - GPS was not checked."}
    warning = exiftool_unreadable_warning(unreadable, len(entries), first_error)

    points = _geo_points_from_exiftool_entries(entries)
    kml_doc = _build_geo_kml(points, f"{os.path.basename(target_dir)} - Geolocation Export")

    kml_path = None
    if kml_doc:
        # Only written when at least one point is found - this action is expected
        # to be run on plenty of folders with no GPS-tagged photos at all, and a
        # dead empty file every time would just be clutter, not documentation.
        kml_path = os.path.join(dest_dir, f"{os.path.basename(target_dir.rstrip(os.sep))}_geolocation_export.kml")
        try:
            with open(kml_path, 'w', encoding='utf-8') as f:
                f.write(kml_doc)
        except Exception as e:
            return {"success": False, "error": f"Failed to write KML file: {friendly_error(e)}"}
        _auto_tag_case_artifact(dest_dir, kml_path)

    result = {"success": True, "kml_path": kml_path, "files_scanned": len(entries) - unreadable,
              "points_found": len(points), "unreadable_files": unreadable}
    if warning:
        result["warning"] = warning
        result["detail"] = warning  # Auto Analyze shows a step's detail
    return result

@file_explorer_bp.route('/api/files/geolocation_kml', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir', 'path')
def extract_geolocation_kml():
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    dest_dir = _resolve_analysis_output_dir(req.get('destination_dir'), target_dir)
    if not dest_dir:
        return jsonify({"success": False, "error": "Destination directory not found, outside the permitted evidence directory, or the same folder being analyzed - evidence must never be modified."}), 400

    result = _geolocation_kml_directory_body(target_dir, dest_dir)
    if not result["success"]:
        return jsonify(result), 500
    log_chain_of_custody("geolocation_kml_export", {
        "directory": target_dir, "files_scanned": result["files_scanned"], "points_found": result["points_found"],
        "unreadable_files": result["unreadable_files"],
    })
    return jsonify(result)

@file_explorer_bp.route('/api/files/export_leapp_geolocation', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir', 'case_folder')
def export_leapp_geolocation():
    """Location-history map visualization (Android forensics expansion,
    Phase C) - unlike extract_geolocation_kml() above, this doesn't scan a
    directory at all: it reads whatever leapp_* records Phase A's ALEAPP/
    iLEAPP TSV parsing has ALREADY persisted into the case's own analysis
    index (a prior "Parse with ALEAPP/iLEAPP..." run), adapts any that
    carry plausible coordinates via core/geo_utils.py's
    _geo_points_from_leapp_records(), and writes a KML file through the
    exact same _build_geo_kml() every other geolocation source in this app
    already uses - Reporting's Geolocation tab and PDF/HTML map embedding
    need zero changes to pick this up."""
    req = request.get_json() or {}
    case_folder = safe_path(req.get('case_folder'))
    conn = _case_index_open_readonly(case_folder)
    if not conn:
        return jsonify({"success": False, "error": "No active, indexed case - run an ALEAPP/iLEAPP scan against this case first."}), 400

    # Deliberately NOT _resolve_analysis_output_dir() (which rejects a
    # destination equal to its "source" - correct for a real folder being
    # scanned as evidence, but this route never scans case_folder's own
    # contents, only reads from the already-existing SQLite index). The
    # case folder itself is the normal, expected destination here, same
    # as most other analysis-output routes in this app already default to.
    dest_dir = safe_path(req.get('destination_dir') or case_folder)
    if not dest_dir or not os.path.isdir(dest_dir):
        conn.close()
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400

    try:
        placeholders = ",".join("?" for _ in LEAPP_TSV_ALL_ARTIFACT_TYPES)
        cur = conn.execute(
            f"SELECT artifact_type, title, url, value, timestamp, extra_json FROM parsed_artifacts "
            f"WHERE artifact_type IN ({placeholders})", tuple(LEAPP_TSV_ALL_ARTIFACT_TYPES))
        records = []
        for artifact_type, title, url, value, timestamp, extra_json in cur:
            try:
                extra = json.loads(extra_json) if extra_json else {}
            except json.JSONDecodeError:
                extra = {}
            records.append({"artifact_type": artifact_type, "title": title, "url": url,
                             "value": value, "timestamp": timestamp, "extra": extra})
    finally:
        conn.close()

    points = _geo_points_from_leapp_records(records)
    kml_doc = _build_geo_kml(points, f"{os.path.basename(case_folder)} - ALEAPP/iLEAPP Location History")

    kml_path = None
    if kml_doc:
        kml_path = os.path.join(dest_dir, f"{os.path.basename(case_folder)}_leapp_location_history.kml")
        try:
            with open(kml_path, 'w', encoding='utf-8') as f:
                f.write(kml_doc)
        except Exception as e:
            return jsonify({"success": False, "error": f"Failed to write KML file: {friendly_error(e)}"}), 500
        _auto_tag_case_artifact(dest_dir, kml_path)

    log_chain_of_custody("leapp_geolocation_kml_export", {
        "case_folder": case_folder, "records_scanned": len(records), "points_found": len(points)
    })
    return jsonify({"success": True, "kml_path": kml_path, "records_scanned": len(records), "points_found": len(points)})

# --- Google Takeout archive import (Android forensics expansion, Phase D) ---
# SCOPE BOUNDARY: imports an archive the examiner already obtained through
# Google's own official self-service export tool - never live account
# access, OAuth, or credential handling of any kind. See core/takeout_
# utils.py's own module docstring for the full disclosure. A real async
# job (not a blocking request) since a real Photos export can be large -
# mirrors Live Collection USB's own "prepare, then parse, in one worker"
# shape (execution_worker_import_live_collection, routes/acquisition.py).
def execution_worker_import_takeout(paths, case_folder, dest_dir, source_ip=None, user=None):
    log_history = []

    def append_log(msg):
        if msg:
            log_history.append(msg)
            update_job(log="\n".join(log_history[-150:]))

    try:
        update_job(format="takeout_import", status="Preparing archive...", progress_percent=10.0)
        append_log(f"[*] Preparing Takeout input from {len(paths)} source path(s)...")
        # Its own working folder per import (2026-10-02): a fixed name meant a
        # second import merged into the first's files, and its re-index then
        # replaced the first import's records (same source path).
        stamp = time.strftime("%Y%m%d_%H%M%S")
        work_dir = os.path.join(dest_dir, f"takeout_import_work_{stamp}")
        takeout_root, extracted, skipped = prepare_takeout_root(paths, work_dir)
        if extracted or skipped:
            append_log(f"[*] Extracted {extracted} file(s) from archive part(s){f', skipped {skipped} unsafe entrie(s)' if skipped else ''}.")

        update_job(status="Parsing Takeout data...", progress_percent=50.0)
        result = import_takeout_archive(takeout_root)
        append_log(f"[*] Products found: {', '.join(result['products_found']) or '(none recognized)'}")
        for w in result["warnings"]:
            append_log(f"[*] {w}")

        case_folder_valid = case_folder if case_folder and case_consolidated_path(case_folder) else None
        if case_folder_valid and result["records"]:
            identity = {"source_type": "real_fs", "path": takeout_root, "name": "Google Takeout Import"}
            written = _record_parsed_artifacts(case_folder_valid, identity, result["records"])
            # The index keeps at most PARSED_ARTIFACTS_MAX_PER_SOURCE rows per
            # source - say what was really recorded, not what was parsed.
            append_log(f"[+] Recorded {written} of {len(result['records'])} parsed record(s) - see File Views > "
                       f"Parsed Artifacts." + ("" if written == len(result['records']) else
                                               " Not all were recorded (index limit, or an index error)."))

        kml_path = None
        kml_doc = _build_geo_kml(result["location_points"], "Google Takeout - Location Data")
        if kml_doc:
            kml_path = os.path.join(dest_dir, f"takeout_location_history_{stamp}.kml")
            with open(kml_path, 'w', encoding='utf-8') as f:
                f.write(kml_doc)
            _auto_tag_case_artifact(dest_dir, kml_path)
            append_log(f"[+] {len(result['location_points'])} location point(s) exported to {kml_path}")

        log_chain_of_custody("takeout_import", {
            "input_paths": paths, "products_found": result["products_found"],
            "record_count": len(result["records"]), "location_points": len(result["location_points"]),
        }, source_ip=source_ip, user=user)

        update_job(status="Completed Successfully", progress_percent=100.0)
        append_log("[+] Google Takeout import complete.")
    except Exception as e:
        update_job(status="Failed")
        append_log(f"[-] Execution Exception: {str(e)}")
    finally:
        update_job(active=False)

@file_explorer_bp.route('/api/files/import_takeout_archive', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir', 'case_folder')
def start_takeout_import():
    global current_job
    with job_lock:
        if current_job["active"]:
            return jsonify({"success": False, "error": "Another job is already running station-wide - wait for it to finish or stop it first."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    selected_path = safe_path(req.get('path'))
    if not selected_path or not os.path.isdir(selected_path):
        update_job(active=False)
        return jsonify({"success": False, "error": "Select the folder containing your Takeout export (either the already-extracted Takeout/ tree, or a folder with the downloaded .zip part(s) in it)."}), 400

    # Auto-detect the two real shapes an examiner might select, so the
    # frontend only ever needs one plain folder-picker action, not a
    # separate "is it a folder or zip files" choice: a folder directly
    # containing real .zip parts (Google's own multi-part naming) is
    # treated as those zips; anything else is treated as an already-
    # extracted Takeout tree, used directly.
    try:
        zip_names = sorted(f for f in os.listdir(selected_path) if f.lower().endswith('.zip'))
    except OSError:
        zip_names = []
    if zip_names:
        paths = [os.path.join(selected_path, z) for z in zip_names]
    else:
        paths = [selected_path]

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    dest_dir = safe_path(req.get('destination_dir') or case_folder)
    if not dest_dir or not os.path.isdir(dest_dir):
        update_job(active=False)
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400

    update_job(format="takeout_import", status="Initializing...", progress_percent=0.0,
               log="[*] Initializing Google Takeout import...")

    requester_ip = _effective_client_ip()
    requester_user = getattr(g, 'forensic_user', None)

    thread = threading.Thread(
        target=execution_worker_import_takeout,
        args=(paths, case_folder, dest_dir, requester_ip, requester_user)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("takeout_import_start", {"paths": paths, "destination": dest_dir})
    return jsonify({"success": True, "message": "Google Takeout import started."})

# --- Apple "Data & Privacy" export import ---
# SCOPE BOUNDARY, identical to Google Takeout's above: imports an archive
# the examiner already obtained through Apple's own official self-service
# export tool at privacy.apple.com - never live account access of any
# kind. Apple delivers this as an ENCRYPTED zip + a separately-emailed
# password (a real, confirmed difference from Google Takeout's plain
# zips) - this app deliberately never handles that password; the
# examiner must extract it themselves first (same "you hold the key, we
# just read what it unlocks" boundary already established for BitLocker/
# LUKS/VeraCrypt), so only an already-extracted folder is accepted here.
def execution_worker_import_apple_export(export_root, case_folder, dest_dir, source_ip=None, user=None):
    log_history = []

    def append_log(msg):
        if msg:
            log_history.append(msg)
            update_job(log="\n".join(log_history[-150:]))

    try:
        update_job(format="apple_export_import", status="Parsing Apple export data...", progress_percent=30.0)
        append_log(f"[*] Scanning {export_root} for Apple export categories...")
        result = import_apple_export(export_root)
        append_log(f"[*] Categories found: {', '.join(result['products_found']) or '(none recognized)'}")
        for w in result["warnings"]:
            append_log(f"[*] {w}")

        case_folder_valid = case_folder if case_folder and case_consolidated_path(case_folder) else None
        if case_folder_valid and result["records"]:
            identity = {"source_type": "real_fs", "path": export_root, "name": "Apple Data & Privacy Export"}
            _record_parsed_artifacts(case_folder_valid, identity, result["records"])
            append_log(f"[+] Recorded {len(result['records'])} record(s) - see File Views > Parsed Artifacts.")

        kml_path = None
        points_found = 0
        gps_problem = None
        gps_unreadable = 0
        if result["photos_dir"]:
            update_job(status="Extracting Photos GPS data...", progress_percent=70.0)
            append_log(f"[*] Running EXIF geolocation extraction against {result['photos_dir']}...")
            cmd = ['exiftool', '-j', '-n', '-r']
            for ext in GEO_IMAGE_EXTENSIONS:
                cmd += ['-ext', ext]
            cmd += [*EXIF_GEO_TAGS, '-FileName', '-Directory', '-Error',
                    result["photos_dir"]]
            # A failed or timed-out exiftool run used to become an empty list
            # and "No GPS-tagged photos found" (2026-10-02) - it is reported as
            # what it is, and the import ends with that problem stated.
            entries = []
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
                if proc.returncode != 0 and not proc.stdout.strip():
                    gps_problem = f"exiftool failed: {(proc.stderr or '').strip()[:200] or f'exit {proc.returncode}'}"
                else:
                    entries = json.loads(proc.stdout) if proc.stdout.strip() else []
            except subprocess.TimeoutExpired:
                gps_problem = "exiftool timed out after 10 minutes"
            except json.JSONDecodeError:
                gps_problem = "exiftool's output could not be parsed"
            except FileNotFoundError:
                gps_problem = "exiftool is not installed (package libimage-exiftool-perl)"
            # Unreadable photos (2026-11-20): all of them is a problem, some of
            # them is stated in the log and the custody entry.
            gps_unreadable, first_error = exiftool_unreadable(entries)
            if entries and gps_unreadable == len(entries):
                gps_problem = f"exiftool could not read any of the {gps_unreadable} photo(s) ({first_error})"
            else:
                gps_warning = exiftool_unreadable_warning(gps_unreadable, len(entries), first_error)
                if gps_warning:
                    append_log(f"[!] {gps_warning}")
            points = _geo_points_from_exiftool_entries(entries)
            points_found = len(points)
            kml_doc = _build_geo_kml(points, "Apple Export - Photos Location Data")
            if kml_doc:
                kml_path = os.path.join(dest_dir, f"apple_photos_location_history_{time.strftime('%Y%m%d_%H%M%S')}.kml")
                with open(kml_path, 'w', encoding='utf-8') as f:
                    f.write(kml_doc)
                _auto_tag_case_artifact(dest_dir, kml_path)
                append_log(f"[+] {points_found} GPS-tagged photo(s) exported to {kml_path}")
            elif gps_problem:
                append_log(f"[!] Photos GPS was NOT checked - {gps_problem}.")
            else:
                append_log("[*] No GPS-tagged photos found in the Photos export.")

        log_chain_of_custody("apple_export_import", {
            "export_root": export_root, "products_found": result["products_found"],
            "record_count": len(result["records"]), "photo_gps_points": points_found,
            "photo_gps_problem": gps_problem, "photo_gps_unreadable": gps_unreadable,
        }, source_ip=source_ip, user=user)

        update_job(status="Completed with 1 problem - see the log" if gps_problem else "Completed Successfully",
                   progress_percent=100.0)
        append_log("[+] Apple Data & Privacy export import complete.")
    except Exception as e:
        update_job(status="Failed")
        append_log(f"[-] Execution Exception: {str(e)}")
    finally:
        update_job(active=False)

@file_explorer_bp.route('/api/files/import_apple_export', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir', 'case_folder')
def start_apple_export_import():
    global current_job
    with job_lock:
        if current_job["active"]:
            return jsonify({"success": False, "error": "Another job is already running station-wide - wait for it to finish or stop it first."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    export_root = safe_path(req.get('path'))
    if not export_root or not os.path.isdir(export_root):
        update_job(active=False)
        return jsonify({"success": False, "error": "Select the already-extracted folder from your Apple Data & Privacy export (Apple delivers this as an encrypted zip - extract it yourself first using the password Apple emailed separately)."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    dest_dir = safe_path(req.get('destination_dir') or case_folder)
    if not dest_dir or not os.path.isdir(dest_dir):
        update_job(active=False)
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400

    update_job(format="apple_export_import", status="Initializing...", progress_percent=0.0,
               log="[*] Initializing Apple Data & Privacy export import...")

    requester_ip = _effective_client_ip()
    requester_user = getattr(g, 'forensic_user', None)

    thread = threading.Thread(
        target=execution_worker_import_apple_export,
        args=(export_root, case_folder, dest_dir, requester_ip, requester_user)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("apple_export_import_start", {"path": export_root, "destination": dest_dir})
    return jsonify({"success": True, "message": "Apple Data & Privacy export import started."})

# --- Browser Artifacts: real per-app parsing (Chrome/Chromium family + Firefox) ---
# core/browser_artifacts.py holds the actual parsing (History/Downloads/
# Bookmarks/Cookies, either browser family) and the real-fs candidate-file
# walk; this route is
# just the HTTP layer - find candidates under target_dir, parse each,
# persist into the case's analysis index (File Views' new "Web Artifacts"
# category reads it back), and report a summary. No flat report file is
# written for this one (unlike hashdeep/geolocation above) - the per-case
# SQLite index is already the durable, queryable record, and this is the
# first analysis feature built after that index existed, so there's no
# legacy flat-file expectation to preserve here.
@file_explorer_bp.route('/api/files/parse_browser_artifacts', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_browser_artifacts():
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    # Automatic, not per-scan-selectable like Hash Sets - a url_list here is
    # always "known bad" (no known-good-URL concept makes sense the way
    # hash_lists' known_good/known_bad split does), so there's no ambiguity
    # to resolve via a checklist; every saved list is simply always checked.
    url_list_sets = load_url_list_sets([r['id'] for r in get_url_lists()])

    candidate_paths, truncated = find_browser_artifact_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        filename = os.path.basename(path)
        records = parse_browser_profile_file(path, filename, url_list_sets=url_list_sets)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("browser_artifacts_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated,
        "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_registry', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_registry():
    """Whole-directory scan for Windows Registry hives (NTUSER.DAT/SYSTEM/
    SOFTWARE) - same shape as parse_browser_artifacts() above, just a
    different candidate-file matcher/dispatcher pair."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_registry_hive_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        filename = os.path.basename(path)
        records = parse_registry_hive_file(path, filename)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("registry_hives_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_crypto_wallets', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_crypto_wallets():
    """Whole-directory scan for cryptocurrency wallet FILES (wallet.dat,
    geth/Ethereum keystores, Electrum) - detection only, not internal
    parsing (see core/crypto_artifacts.py's module docstring for why). Same
    shape as parse_registry()/parse_browser_artifacts() above."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_crypto_wallet_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        filename = os.path.basename(path)
        records = parse_crypto_wallet_file(path, filename)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("crypto_wallets_scanned", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_evtx', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_evtx():
    """Whole-directory scan for Windows Event Log (.evtx) files - same
    shape as parse_browser_artifacts()/parse_registry() above."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_evtx_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        records = parse_evtx_file(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("evtx_files_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_prefetch', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_prefetch():
    """Whole-directory scan for Windows Prefetch (.pf) files - same shape
    as parse_registry()/parse_evtx() above, just a different candidate-file
    matcher/dispatcher pair (core/prefetch_utils.py)."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_prefetch_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        records = parse_prefetch_file(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("prefetch_files_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_windows_activity', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_windows_activity():
    """Whole-directory scan for the Windows Notification database
    (wpndatabase.db) and Windows Timeline / Activity History
    (ActivitiesCache.db) - same shape as parse_prefetch()/parse_registry()
    above, just a different candidate-file matcher/dispatcher pair
    (core/windows_activity_utils.py)."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_windows_activity_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        records = parse_windows_activity_file(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("windows_activity_files_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_srum', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_srum():
    """Whole-directory scan for SRUM (SRUDB.dat) - same shape as
    parse_prefetch()/parse_windows_activity() above, just a different
    candidate-file matcher/dispatcher pair (core/srum_utils.py)."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_srum_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        records = parse_srum_file(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("srum_files_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_powershell_history', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_powershell_history():
    """Whole-directory scan for PowerShell/PSReadLine console command
    history (*_history.txt under a PSReadLine folder) - same shape as
    parse_srum()/parse_prefetch() above, just a different candidate-file
    matcher/dispatcher pair (core/powershell_history_utils.py)."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_powershell_history_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        records = parse_powershell_history_file(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("powershell_history_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_firewall_log', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_firewall_log():
    """Whole-directory scan for the Windows Defender Firewall connection
    log (pfirewall.log(.old)) - same shape as parse_srum()/parse_prefetch()
    above, just a different candidate-file matcher/dispatcher pair
    (core/firewall_log_utils.py)."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_firewall_log_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        records = parse_firewall_log_file(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("firewall_log_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_macos_launchd', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_macos_launchd():
    """Whole-directory scan for macOS LaunchAgents/LaunchDaemons .plist
    persistence items and the QuarantineEventsV2 download history - same
    shape as parse_srum()/parse_prefetch() above, just a different
    candidate-file matcher/dispatcher pair (core/macos_launchd_utils.py)."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_launchd_plist_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        records = parse_macos_artifact_file(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("macos_launchd_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_scheduled_tasks', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_scheduled_tasks():
    """Whole-directory scan for Windows Task Scheduler definitions
    (core/scheduled_tasks_utils.py). The folder must still contain
    System32/Tasks: task files have no extension to go by."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_scheduled_task_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        records = parse_scheduled_task_file(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("scheduled_tasks_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_winsearch', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_winsearch():
    """Whole-directory scan for the Windows Search Index (Windows.edb,
    Vista-10) - same shape as parse_srum() above, just a different
    candidate-file matcher/dispatcher pair (core/winsearch_utils.py)."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_winsearch_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        records = parse_winsearch_file(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("winsearch_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_webcache', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_webcache():
    """Whole-directory scan for legacy IE10/11 and pre-Chromium EdgeHTML
    Edge history/cookies (WebCacheV01.dat/WebCacheV24.dat) - same shape as
    parse_srum() above, just a different candidate-file matcher/dispatcher
    pair (core/webcache_utils.py)."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_webcache_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        records = parse_webcache_file(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("webcache_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_bits', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_bits():
    """Whole-directory scan for the Windows 10+ BITS queue database
    (qmgr.db) - same shape as parse_srum() above, just a different
    candidate-file matcher/dispatcher pair (core/bits_utils.py)."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_bits_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        records = parse_bits_file(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("bits_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_rdp_bitmap_cache', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_rdp_bitmap_cache():
    """Whole-directory scan for RDP Bitmap Cache containers (Cache####.bin/
    bcache##.bmc under a Terminal Server Client folder) - same shape as
    parse_srum() above, just a different candidate-file matcher/dispatcher
    pair (core/rdp_bitmap_cache_utils.py). Metadata-only (tile count/keys/
    dimensions), no pixel/image extraction - see that module's own
    docstring for why."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_rdp_bitmap_cache_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        records = parse_rdp_bitmap_cache_file(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("rdp_bitmap_cache_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_jumplists', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def parse_jumplists():
    """Whole-directory scan for Windows Jump List files
    (.automaticDestinations-ms / .customDestinations-ms) - same shape as
    parse_prefetch()/parse_registry() above, just a different candidate-
    file matcher/dispatcher pair (core/jumplist_utils.py)."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_jumplist_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        records = parse_jumplist_file(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("jumplists_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_thumbcache', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def parse_thumbcache():
    """Whole-directory scan for Windows Thumbcache containers
    (thumbcache_*.db) - a genuinely different shape from every sibling
    parse_X() route above: this one also WRITES real, directly-viewable
    extracted thumbnail image files (core/thumbcache_utils.py's own
    module docstring explains why), so it needs a real output destination
    the same way hashdeep/geolocation-export already do, not just an
    optional case_folder to index metadata into."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    dest_dir = _resolve_analysis_output_dir(req.get('destination_dir'), target_dir)
    if not dest_dir:
        return jsonify({"success": False, "error": "Destination directory not found, outside the permitted evidence directory, or the same folder being analyzed - evidence must never be modified."}), 400
    # Closed/Archived cases take no new work (2026-09-23 review - these
    # analysis/extraction routes write into the case but were never gated).
    _closed = closed_case_refusal(dest_dir, safe_path(req.get('case_folder')) if req.get('case_folder') else None)
    if _closed:
        return jsonify({"success": False, "error": f"This case is marked {_closed}. Re-open it from the "
                                                   f"Case Manager before adding new work to it."}), 409

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_thumbcache_files(target_dir)
    counts = {}
    files_parsed = 0
    thumbnails_extracted = 0
    unsupported_versions = []
    for path in candidate_paths:
        filename = os.path.basename(path)
        header_info = parse_thumbcache_container_header(path)
        if header_info and not header_info["supported"]:
            unsupported_versions.append({"file": filename, "version_label": header_info["version_label"]})
            continue
        try:
            records = extract_thumbcache_entries(path, filename, dest_dir)
        except Exception:
            records = []
        if not records:
            continue
        files_parsed += 1
        thumbnails_extracted += len(records)
        counts[records[0]["artifact_type"]] = counts.get(records[0]["artifact_type"], 0) + len(records)
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)
        _auto_tag_case_artifact(dest_dir, os.path.join(dest_dir, f"{os.path.splitext(filename)[0]}_thumbcache_extracted"))

    log_chain_of_custody("thumbcache_parsed", {
        "directory": target_dir, "destination_dir": dest_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "thumbnails_extracted": thumbnails_extracted,
        "unsupported_versions": unsupported_versions, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "thumbnails_extracted": thumbnails_extracted, "counts": counts,
        "unsupported_versions": unsupported_versions, "truncated": truncated,
        "destination_dir": dest_dir, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_sticky_notes', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_sticky_notes():
    """Whole-directory scan for Windows Sticky Notes (plum.sqlite) - real
    user-generated note content, a genuinely different artifact family
    from every sibling parse_X() route (execution/access metadata).
    Metadata-only (no real output file written), same shape as
    parse_registry()/parse_jumplists() above - core/stickynotes_utils.py's
    own parse_sticky_notes_directory() handles gathering the main file
    together with its -wal/-shm sidecars internally."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_sticky_notes_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        records = parse_sticky_notes_directory(os.path.dirname(path))
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("sticky_notes_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_recyclebin', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_recyclebin():
    """Whole-directory scan for Recycle Bin $I metadata files - same shape
    as the other whole-directory scanners above (core/recyclebin_utils.py)."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_recyclebin_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        records = parse_recyclebin_file(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("recyclebin_files_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_android_backup', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_android_backup():
    """Parses a real .ab file - this app's own Mobile Forensics "Backup"
    acquisition mode's output (routes/mobile.py execution_worker_android(),
    `adb backup -apk -shared -all -f output.ab`) - via a hand-rolled decoder
    (core/android_backup_utils.py), extracting SMS/MMS content directly into
    the case's parsed_artifacts index. A single-file action, not a
    whole-directory scan, matching analyze_mft()'s shape below - `.ab` is
    always exactly one file, never a folder to walk. Built 2026-09-04,
    Android pattern-of-life follow-up: a rooted phone (needed for the
    already-existing native mmssms.db parser) is rare in real casework, but
    this app's own non-root `adb backup` acquisition mode already produces a
    real .ab file with nothing to ever parse it - this closes that gap."""
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    password = req.get('password') or None
    try:
        result = extract_parsed_artifact_records_from_backup(file_path, password=password)
    except AndroidBackupPasswordError as e:
        return jsonify({"success": False, "error": str(e), "password_required": True}), 400
    except AndroidBackupError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    except Exception as e:
        return jsonify({"success": False, "error": f"Failed to parse Android backup: {e}"}), 500

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None
    if case_folder and result["records"]:
        _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": file_path}, result["records"])

    counts = {}
    for r in result["records"]:
        counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1

    log_chain_of_custody("android_backup_parsed", {
        "path": file_path, "encrypted": result["header"]["encryption"] != "none",
        "total_files_in_backup": len(result["files"]),
        "sms_files": len(result["sms_files"]), "mms_files": len(result["mms_files"]),
        "counts": counts,
    })
    return jsonify({
        "success": True, "header": result["header"], "total_files_in_backup": len(result["files"]),
        "sms_files_found": len(result["sms_files"]), "mms_files_found": len(result["mms_files"]),
        "counts": counts, "indexed": bool(case_folder and result["records"]),
    })

@file_explorer_bp.route('/api/files/extract_android_backup', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def extract_android_backup():
    """Full extraction of EVERY real file bundled inside a .ab (Android
    Backup File) - not just the SMS/MMS records parse_android_backup()
    above already indexes. A real .ab produced with -apk/-shared (this
    app's own Mobile Forensics "Backup" acquisition mode always uses both)
    can bundle installed APKs, shared-storage files, and per-app data
    blobs that were never browsable or extractable anywhere in this app
    before this route. core/android_backup_utils.py's own
    extract_backup_to_directory() (tar-slip-guarded, filter='data'-
    hardened) already existed and was already unit-tested - it just had
    no route calling it (found during a 2026-09-05 review). Writes into a
    real destination directory, never the source .ab's own containing
    folder - matching every other analysis action that produces real
    output files (Thumbcache, $MFT, hashdeep). Refuses (409) if the target
    output folder already exists, matching this app's own "hard error over
    silent data loss" convention (e.g. Image Format Conversion's identical
    collision guard) rather than silently overwriting a prior extraction."""
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    dest_parent = _resolve_analysis_output_dir(req.get('destination_dir'), os.path.dirname(file_path), allow_same_as_source=True)
    if not dest_parent:
        return jsonify({"success": False, "error": "Destination directory not found, outside the permitted evidence directory, or the same folder being analyzed - evidence must never be modified."}), 400
    # Closed/Archived cases take no new work (2026-09-23 review - these
    # analysis/extraction routes write into the case but were never gated).
    _closed = closed_case_refusal(dest_parent, safe_path(req.get('case_folder')) if req.get('case_folder') else None)
    if _closed:
        return jsonify({"success": False, "error": f"This case is marked {_closed}. Re-open it from the "
                                                   f"Case Manager before adding new work to it."}), 409

    base_name = os.path.splitext(os.path.basename(file_path))[0]
    output_dir = os.path.join(dest_parent, f"{base_name}_android_backup_extracted")
    if os.path.exists(output_dir):
        return jsonify({"success": False, "error": f"'{os.path.basename(output_dir)}' already exists at the destination - refusing to overwrite a prior extraction."}), 409

    password = req.get('password') or None
    try:
        result = extract_backup_to_directory(file_path, output_dir, password=password)
    except AndroidBackupPasswordError as e:
        return jsonify({"success": False, "error": str(e), "password_required": True}), 400
    except AndroidBackupError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    except Exception as e:
        return jsonify({"success": False, "error": f"Failed to extract Android backup: {e}"}), 500

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None
    _auto_tag_case_artifact(case_folder or dest_parent, output_dir)

    log_chain_of_custody("android_backup_extracted", {
        "path": file_path, "output_dir": output_dir,
        "encrypted": result["header"]["encryption"] != "none",
        "files_extracted": len(result["files"]),
    })
    return jsonify({
        "success": True, "output_dir": output_dir, "files_extracted": len(result["files"]),
        "header": result["header"],
    })

@file_explorer_bp.route('/api/files/analyze_mft', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def analyze_mft():
    """Parses a single already-extracted $MFT file via analyzeMFT
    (core/mft_utils.py) - a single-file action, not a whole-directory scan
    like every other artifact parser above, since a $MFT file is identified
    and selected directly (its own context-menu button, gated on filename)
    rather than discovered by walking a folder. Real work can take real
    time on a large MFT (analyzeMFT's own internal timeout is 900s), so
    this stays a plain synchronous route matching every other single-file
    analysis action here (Binwalk/Strings/hashdeep) rather than the
    background-job system - a single $MFT is bounded (one file per NTFS
    volume, typically tens to low hundreds of MB), unlike a whole-image
    walk."""
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    # Refuse BEFORE the (possibly minutes-long) parse, not just before the
    # write: the output lands beside the source unless destination_dir says otherwise.
    _closed = closed_case_refusal(safe_path(req.get('destination_dir')) if req.get('destination_dir') else os.path.dirname(file_path),
                                  safe_path(req.get('case_folder')) if req.get('case_folder') else None)
    if _closed:
        return jsonify({"success": False, "error": f"This case is marked {_closed}. Re-open it from the "
                                                   f"Case Manager before adding new work to it."}), 409
    result = analyze_mft_file(file_path, compute_hashes=bool(req.get('compute_hashes')))
    if not result["success"]:
        return jsonify(result), 500

    dest_dir = _resolve_analysis_output_dir(req.get('destination_dir'), os.path.dirname(file_path), allow_same_as_source=True)
    if not dest_dir:
        return jsonify({"success": False, "error": "Destination directory not found, outside the permitted evidence directory, or the same folder being analyzed - evidence must never be modified."}), 400
    # Closed/Archived cases take no new work (2026-09-23 review - these
    # analysis/extraction routes write into the case but were never gated).
    _closed = closed_case_refusal(dest_dir, safe_path(req.get('case_folder')) if req.get('case_folder') else None)
    if _closed:
        return jsonify({"success": False, "error": f"This case is marked {_closed}. Re-open it from the "
                                                   f"Case Manager before adding new work to it."}), 409

    base_name = os.path.splitext(os.path.basename(file_path))[0]
    output_path = os.path.join(dest_dir, f"{base_name}_mft_analysis.json")
    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(result["records"], f, indent=2, default=str)
    except OSError as e:
        return jsonify({"success": False, "error": f"Analyzed successfully but could not write output: {friendly_error(e)}"}), 500

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None
    if case_folder:
        _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": file_path}, result["records"])
        _auto_tag_case_artifact(case_folder, output_path)
    else:
        _auto_tag_case_artifact(dest_dir, output_path)

    summary = f"{result['total_records']} MFT record(s) parsed"
    if result["timestomp_count"]:
        summary += f" - {result['timestomp_count']} record(s) with suspected timestomping"

    log_chain_of_custody("mft_file_analyzed", {
        "path": file_path, "output_path": output_path,
        "total_records": result["total_records"], "timestomp_count": result["timestomp_count"],
    })
    return jsonify({
        "success": True, "output_path": output_path, "total_records": result["total_records"],
        "timestomp_count": result["timestomp_count"], "summary": summary, "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_usnjrnl', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def parse_usnjrnl():
    """Parses a single already-extracted $UsnJrnl:$J stream
    (core/usnjrnl_utils.py's hand-rolled USN_RECORD_V2 parser) - a
    single-file action, same shape as analyze_mft() above."""
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    # Refuse BEFORE the (possibly minutes-long) parse, not just before the
    # write: the output lands beside the source unless destination_dir says otherwise.
    _closed = closed_case_refusal(safe_path(req.get('destination_dir')) if req.get('destination_dir') else os.path.dirname(file_path),
                                  safe_path(req.get('case_folder')) if req.get('case_folder') else None)
    if _closed:
        return jsonify({"success": False, "error": f"This case is marked {_closed}. Re-open it from the "
                                                   f"Case Manager before adding new work to it."}), 409
    records = parse_usnjrnl_file(file_path)

    dest_dir = _resolve_analysis_output_dir(req.get('destination_dir'), os.path.dirname(file_path), allow_same_as_source=True)
    if not dest_dir:
        return jsonify({"success": False, "error": "Destination directory not found, outside the permitted evidence directory, or the same folder being analyzed - evidence must never be modified."}), 400
    # Closed/Archived cases take no new work (2026-09-23 review - these
    # analysis/extraction routes write into the case but were never gated).
    _closed = closed_case_refusal(dest_dir, safe_path(req.get('case_folder')) if req.get('case_folder') else None)
    if _closed:
        return jsonify({"success": False, "error": f"This case is marked {_closed}. Re-open it from the "
                                                   f"Case Manager before adding new work to it."}), 409

    base_name = os.path.splitext(os.path.basename(file_path))[0]
    output_path = os.path.join(dest_dir, f"{base_name}_usnjrnl_parsed.json")
    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(records, f, indent=2, default=str)
    except OSError as e:
        return jsonify({"success": False, "error": f"Parsed successfully but could not write output: {friendly_error(e)}"}), 500

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None
    if case_folder:
        _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": file_path}, records)
        _auto_tag_case_artifact(case_folder, output_path)
    else:
        _auto_tag_case_artifact(dest_dir, output_path)

    log_chain_of_custody("usnjrnl_file_parsed", {"path": file_path, "output_path": output_path, "record_count": len(records)})
    return jsonify({
        "success": True, "output_path": output_path, "record_count": len(records), "indexed": bool(case_folder),
    })

@file_explorer_bp.route('/api/files/parse_linux_artifacts', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_linux_artifacts():
    """Whole-directory scan for Linux forensic artifacts (shell history,
    /etc/passwd, cron jobs, systemd units, SSH keys, auth.log, the systemd
    journal and login records) - same shape as the
    other whole-directory scanners above (core/linux_artifacts.py)."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    requested_types = req.get('types') or LINUX_ARTIFACT_DEFAULT_TYPES
    requested_types = [t for t in requested_types if t in LINUX_ARTIFACT_IMAGE_MATCHERS]

    candidates, gaps = find_linux_artifact_files(target_dir, requested_types)
    counts = {}
    files_parsed = 0
    for artifact_key, path in candidates:
        records = parse_linux_artifact(artifact_key, path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("linux_artifacts_parsed", {
        "directory": target_dir, "types": requested_types, "candidates_found": len(candidates),
        "files_parsed": files_parsed, "counts": counts, "truncated": bool(gaps), "search_gaps": gaps,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
        "counts": counts, "truncated": bool(gaps), "search_gaps": gaps, "indexed": bool(case_folder),
    })

def _mobile_artifacts_directory_body(target_dir, case_folder, requested_types=None, source_ip=None, user=None):
    """The scan of parse_mobile_artifacts(), shared with Auto Analyze."""
    manifest_dirs, truncated = find_mobile_backup_manifest(target_dir)
    counts = {}
    files_parsed = 0
    any_encrypted = False
    # A Manifest.db or app database that could not be read is reported, never
    # folded into "nothing found" (core/mobile_artifacts.py, 2026-10-02).
    unreadable = []
    for manifest_dir in manifest_dirs:
        records, summary = parse_mobile_backup_manifest(manifest_dir, requested_types)
        if summary.get("encrypted"):
            any_encrypted = True
        for artifact_type, reason in summary.get("unreadable", {}).items():
            unreadable.append({"backup": os.path.basename(manifest_dir), "artifact_type": artifact_type,
                               "reason": reason})
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": manifest_dir}, records)

    android_paths, android_truncated = ([], False) if requested_types else find_android_artifact_files(target_dir)
    truncated = truncated or android_truncated
    for path in android_paths:
        records = parse_android_artifact_file(path, os.path.basename(path))
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)
    candidates_found = len(manifest_dirs) + len(android_paths)

    log_chain_of_custody("mobile_artifacts_parsed", {
        "directory": target_dir, "candidates_found": candidates_found, "android_databases_found": len(android_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated, "any_encrypted": any_encrypted,
        "unreadable": unreadable,
    }, source_ip=source_ip, user=user)
    return {
        "success": True, "candidates_found": candidates_found, "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder), "any_encrypted": any_encrypted,
        "unreadable": unreadable,
    }

@file_explorer_bp.route('/api/files/parse_mobile_artifacts', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_mobile_artifacts():
    """Whole-directory scan for an already-pulled, unencrypted iOS backup
    (idevicebackup2 --full output) - SMS/iMessage, Contacts, and Call
    History (core/mobile_artifacts.py) - plus the Android message and contact
    databases (mmssms.db/contacts2.db, core/android_artifacts.py) that a full
    file-system extraction from another tool holds. Unlike every other whole-directory
    scanner above, "just try it, report 0 candidates if nothing matches" -
    left ungated in the frontend the same way, no directory-content
    sniffing needed before offering the button; a candidate here is a whole
    backup folder (one Manifest.db/Info.plist pair), not an individual
    file, so candidates_found/files_parsed count backup folders found/
    yielded-any-records respectively, not files."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    return jsonify(_mobile_artifacts_directory_body(target_dir, case_folder, req.get('types') or None))

@file_explorer_bp.route('/api/files/parse_email', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_email():
    """Whole-directory scan for email containers (.eml/.mbox/.pst/.ost) -
    same shape as parse_prefetch()/parse_recyclebin() above
    (core/email_utils.py)."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    candidate_paths, truncated = find_email_files(target_dir)
    counts = {}
    files_parsed = 0
    for path in candidate_paths:
        records = parse_email_file(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("email_files_parsed", {
        "directory": target_dir, "candidates_found": len(candidate_paths),
        "files_parsed": files_parsed, "counts": counts, "truncated": truncated,
    })
    return jsonify({
        "success": True, "candidates_found": len(candidate_paths), "files_parsed": files_parsed,
        "counts": counts, "truncated": truncated, "indexed": bool(case_folder),
    })

SQLITE_QUERY_MAX_ROWS = 500  # a page's worth - real pagination via limit/offset, not a hard cap on total table size

def _sqlite_list_tables(conn):
    """Real table names + row counts - `table` here is always read back from
    sqlite_master itself (never client-supplied) before being interpolated
    into a COUNT(*) query, so this is safe despite the f-string: the only
    way a name reaches this loop is if SQLite itself already reports it as
    a real table in this exact file."""
    tables = []
    for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"):
        try:
            count = conn.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
        except sqlite3.DatabaseError:
            count = None
        tables.append({"name": name, "row_count": count})
    return tables

@file_explorer_bp.route('/api/files/sqlite/tables', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def sqlite_list_tables():
    """Generic SQLite viewer (D1) - lists every real table in a selected
    .db/.sqlite/.sqlite3 file, read-only. No raw client-supplied SQL
    anywhere in this feature - see sqlite_query_table() below."""
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400
    try:
        conn, _sqlite_cleanup = _open_sqlite_readonly(file_path)
        try:
            tables = _sqlite_list_tables(conn)
        finally:
            conn.close()
            _sqlite_cleanup()
    except sqlite3.DatabaseError as e:
        return jsonify({"success": False, "error": f"Not a readable SQLite database: {e}"}), 400
    return jsonify({"success": True, "tables": tables})

@file_explorer_bp.route('/api/files/sqlite/query', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def sqlite_query_table():
    """Paginated row browser for one table - `table` is validated against
    the file's own live sqlite_master listing before ever being
    interpolated into a query (never raw client-supplied SQL, and never a
    name that wasn't already confirmed to be a real table in this exact
    file), then only `limit`/`offset` (always parameterized) vary the
    actual SELECT."""
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    table = req.get('table', '')
    try:
        offset = max(0, int(req.get('offset', 0)))
    except (TypeError, ValueError):
        offset = 0
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400
    if not table:
        return jsonify({"success": False, "error": "No table specified."}), 400

    try:
        conn, _sqlite_cleanup = _open_sqlite_readonly(file_path)
        try:
            real_tables = {t["name"] for t in _sqlite_list_tables(conn)}
            if table not in real_tables:
                return jsonify({"success": False, "error": "Not a real table in this database."}), 400
            cur = conn.execute(f'SELECT * FROM "{table}" LIMIT ? OFFSET ?', (SQLITE_QUERY_MAX_ROWS, offset))
            columns = [d[0] for d in cur.description]
            rows = [list(r) for r in cur.fetchall()]
            total_rows = conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
        finally:
            conn.close()
            _sqlite_cleanup()
    except sqlite3.DatabaseError as e:
        return jsonify({"success": False, "error": f"Query failed: {e}"}), 400

    return jsonify({
        "success": True, "columns": columns, "rows": rows, "total_rows": total_rows,
        "offset": offset, "returned": len(rows), "page_size": SQLITE_QUERY_MAX_ROWS,
    })

@file_explorer_bp.route('/api/files/parse_lnk', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def parse_lnk():
    """Single selected .lnk file - unlike Registry/EVTX above, an LNK is
    one artifact, not a container to scan for candidates, so this mirrors
    run_strings()'s single-file shape instead."""
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    records = parse_lnk_file(file_path, name_hint=os.path.basename(file_path))
    if case_folder and records:
        _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": file_path}, records)

    log_chain_of_custody("lnk_file_parsed", {"path": file_path, "parsed": bool(records)})
    return jsonify({
        "success": bool(records), "record": records[0] if records else None,
        "indexed": bool(case_folder and records),
        "error": None if records else "Could not parse this file as a valid .lnk shortcut.",
    })

# --- SQLite Dissect: Recover Deleted Rows From a SQLite File ---
@file_explorer_bp.route('/api/files/sqlite_dissect', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def run_sqlite_dissect_route():
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    dest_dir = _resolve_analysis_output_dir(req.get('destination_dir'), os.path.dirname(file_path), allow_same_as_source=True)
    if not dest_dir:
        return jsonify({"success": False, "error": "Destination directory not found, outside the permitted evidence directory, or the same folder being analyzed - evidence must never be modified."}), 400
    # Closed/Archived cases take no new work (2026-09-23 review - these
    # analysis/extraction routes write into the case but were never gated).
    _closed = closed_case_refusal(dest_dir, safe_path(req.get('case_folder')) if req.get('case_folder') else None)
    if _closed:
        return jsonify({"success": False, "error": f"This case is marked {_closed}. Re-open it from the "
                                                   f"Case Manager before adding new work to it."}), 409

    base_name = os.path.splitext(os.path.basename(file_path))[0]
    output_dir = os.path.join(dest_dir, f"{base_name}_sqlite_dissect_recovery")
    os.makedirs(output_dir, exist_ok=True)

    result = run_sqlite_dissect(file_path, output_dir)
    if not result["success"]:
        return jsonify(result), 500

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None
    identity = {"source_type": "real_fs", "path": file_path, "name": os.path.basename(file_path)}
    _record_analysis_result(case_folder, identity, "SQLite Dissect", result["summary"], result["log"])
    _auto_tag_case_artifact(case_folder or dest_dir, output_dir)

    log_chain_of_custody("sqlite_dissect_recovery", {"path": file_path, "output_dir": output_dir, "summary": result["summary"]})
    return jsonify({"success": True, "output_dir": output_dir, "summary": result["summary"], "log": result["log"], "files": result["files"]})

# --- androguard: Android APK Static Analysis ---
@file_explorer_bp.route('/api/files/apk_analyze', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def run_apk_analyze():
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    # Refuse BEFORE the (possibly minutes-long) parse, not just before the
    # write: the output lands beside the source unless destination_dir says otherwise.
    _closed = closed_case_refusal(safe_path(req.get('destination_dir')) if req.get('destination_dir') else os.path.dirname(file_path),
                                  safe_path(req.get('case_folder')) if req.get('case_folder') else None)
    if _closed:
        return jsonify({"success": False, "error": f"This case is marked {_closed}. Re-open it from the "
                                                   f"Case Manager before adding new work to it."}), 409
    result = analyze_apk(file_path)
    if not result["success"]:
        return jsonify(result), 500

    package = result["package"]
    signer_count = len(package.get("signing") or [])
    summary = (f"{package.get('package_name') or '(unknown package)'} "
               f"v{package.get('version_name') or '?'} - "
               f"{len(package.get('permissions') or [])} permission(s), {signer_count} signer(s)")

    # Optional written report - the returned JSON is the real value of this
    # analysis, so a destination-resolution failure (no active case, e.g.)
    # is non-fatal, matching run_strings()'s own optional-report-file
    # pattern rather than run_sqlite_dissect_route()'s hard-required one.
    output_path = None
    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None
    dest_dir = _resolve_analysis_output_dir(req.get('destination_dir'), os.path.dirname(file_path), allow_same_as_source=True)
    # Closed/Archived cases take no new work (2026-09-23 review - these
    # analysis/extraction routes write into the case but were never gated).
    _closed = closed_case_refusal(dest_dir, safe_path(req.get('case_folder')) if req.get('case_folder') else None)
    if _closed:
        return jsonify({"success": False, "error": f"This case is marked {_closed}. Re-open it from the "
                                                   f"Case Manager before adding new work to it."}), 409
    if dest_dir:
        base_name = os.path.splitext(os.path.basename(file_path))[0]
        output_path = os.path.join(dest_dir, f"{base_name}_apk_analysis.json")
        try:
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(package, f, indent=2)
            _auto_tag_case_artifact(case_folder or dest_dir, output_path)
        except OSError:
            output_path = None

    identity = {"source_type": "real_fs", "path": file_path, "name": os.path.basename(file_path)}
    _record_analysis_result(case_folder, identity, "androguard APK Analysis", summary, json.dumps(package, indent=2))

    log_chain_of_custody("apk_analyzed", {"path": file_path, "package_name": package.get("package_name"), "summary": summary})
    return jsonify({"success": True, "package": package, "summary": summary, "output_path": output_path})

# --- wadecrypt: Decrypt a WhatsApp Local Backup (crypt12/14/15) ---
@file_explorer_bp.route('/api/files/whatsapp_decrypt', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def run_whatsapp_decrypt():
    req = request.get_json() or {}
    crypt_path = safe_path(req.get('path'))
    if not crypt_path or not os.path.isfile(crypt_path):
        return jsonify({"success": False, "error": "Encrypted backup file not found or outside the permitted evidence directory."}), 400

    key_path = safe_path(req.get('key_path'))
    if not key_path or not os.path.isfile(key_path):
        return jsonify({"success": False, "error": "Key file not found or outside the permitted evidence directory."}), 400

    dest_dir = _resolve_analysis_output_dir(req.get('destination_dir'), os.path.dirname(crypt_path), allow_same_as_source=True)
    if not dest_dir:
        return jsonify({"success": False, "error": "Destination directory not found, outside the permitted evidence directory, or the same folder being analyzed - evidence must never be modified."}), 400
    # Closed/Archived cases take no new work (2026-09-23 review - these
    # analysis/extraction routes write into the case but were never gated).
    _closed = closed_case_refusal(dest_dir, safe_path(req.get('case_folder')) if req.get('case_folder') else None)
    if _closed:
        return jsonify({"success": False, "error": f"This case is marked {_closed}. Re-open it from the "
                                                   f"Case Manager before adding new work to it."}), 409

    base_name = os.path.splitext(os.path.basename(crypt_path))[0]
    output_path = os.path.join(dest_dir, f"{base_name}_decrypted.db")

    result = decrypt_whatsapp_backup(crypt_path, key_path, output_path)
    if not result["success"]:
        return jsonify(result), 500

    # Deliberately NOT auto-tagged via _auto_tag_case_artifact() - a
    # decrypted .db is real, examiner-facing evidence content (browsable
    # via the existing Database tab), not app-generated housekeeping like
    # a hash manifest or triage-scan report; tagging it as a "Case
    # Artifact" would miscategorize it in File Views.
    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None
    identity = {"source_type": "real_fs", "path": crypt_path, "name": os.path.basename(crypt_path)}
    summary = f"Decrypted to {os.path.basename(output_path)}"
    _record_analysis_result(case_folder, identity, "WhatsApp Backup Decryption (wadecrypt)", summary, result["log"])

    log_chain_of_custody("whatsapp_backup_decrypted", {"path": crypt_path, "key_path": key_path, "output_path": output_path})
    return jsonify({"success": True, "output_path": output_path, "log": result["log"]})

@file_explorer_bp.route('/api/files/parse_whatsapp', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def parse_whatsapp():
    """Whole-directory scan for a real (decrypted) msgstore.db and/or
    wa.db - same shape as parse_browser_artifacts()/parse_registry()
    above. Reachable both against this app's own WhatsApp-decrypt
    feature's output (a plain folder, no root needed) and a rooted
    physical image's extracted /data/data/com.whatsapp/databases/ folder.
    A wa.db found alongside a msgstore.db is parsed BOTH ways - attached
    for name resolution inside the message/call-log parse, AND parsed on
    its own for a standalone contact list - these are genuinely different
    outputs, matching how ALEAPP itself keeps its own WhatsApp Contacts
    module separate from its own message modules even though both
    reference the same table."""
    req = request.get_json() or {}
    target_dir = safe_path(req.get('path'))
    if not target_dir or not os.path.isdir(target_dir):
        return jsonify({"success": False, "error": "Directory not found or outside the permitted evidence directory."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    found = find_whatsapp_databases(target_dir)
    counts = {}
    files_parsed = 0

    for path in found["msgstore"]:
        records = parse_whatsapp_messages(path) + parse_whatsapp_call_log(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    for path in found["wa_db"]:
        records = parse_whatsapp_contacts(path)
        if not records:
            continue
        files_parsed += 1
        for r in records:
            counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
        if case_folder:
            _record_parsed_artifacts(case_folder, {"source_type": "real_fs", "path": path}, records)

    log_chain_of_custody("whatsapp_databases_parsed", {
        "directory": target_dir, "msgstore_found": len(found["msgstore"]),
        "wa_db_found": len(found["wa_db"]), "files_parsed": files_parsed, "counts": counts,
    })
    return jsonify({
        "success": True, "candidates_found": len(found["msgstore"]) + len(found["wa_db"]),
        "files_parsed": files_parsed, "counts": counts, "indexed": bool(case_folder),
    })

# --- iOS .ipa Static Analysis (Info.plist / mobileprovision / optional LIEF Mach-O) ---
@file_explorer_bp.route('/api/files/ipa_analyze', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def run_ipa_analyze():
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    run_macho = bool(req.get('run_macho', True))
    result = analyze_ipa(file_path, run_macho=run_macho)
    if not result["success"]:
        return jsonify(result), 500

    plist = result["info_plist"]
    summary = f"{plist.get('bundle_id') or '(unknown bundle)'} v{plist.get('version') or '?'}"
    if result["macho"]:
        archs = ", ".join(s["architecture"] for s in result["macho"]["slices"])
        summary += f" - {archs}" if archs else ""

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None
    identity = {"source_type": "real_fs", "path": file_path, "name": os.path.basename(file_path)}
    _record_analysis_result(case_folder, identity, "IPA Static Analysis (plist/mobileprovision/LIEF)",
                             summary, json.dumps({k: v for k, v in result.items() if k != "success"}, indent=2, default=str))

    log_chain_of_custody("ipa_analyzed", {"path": file_path, "bundle_id": plist.get("bundle_id"), "summary": summary})
    return jsonify(result)

# --- dumpstate-py: Deep-Parse an adb bugreport Archive ---
def _bugreport_parse_body(file_path, dest_dir, case_folder, run_by=None):
    """The actual dumpstate-py parse + JSON write + auto-tag + analysis-
    result/parsed-artifact recording, factored out of run_bugreport_parse()
    so Auto Analyze's mobile-folder orchestrator (below) can call it
    directly as one sequenced step - same body/route split as the two
    helpers just above. case_folder here is already validated (real
    consolidated case, or None) by the caller - unlike the other two body
    functions, this one itself needs case_folder (not just dest_dir) since
    2026-09-04's artifact-record indexing was written to key off it
    directly, matching the original route's own exact behavior. Returns a
    plain dict; the caller does its own log_chain_of_custody()."""
    # A failed attempt is itself part of the examination record (2026-09-14).
    # This used to return silently, leaving no trace anywhere that the tool had
    # been run at all - so Analysis Coverage showed "Not yet run" for an item
    # whose bugreport parse had genuinely been attempted and had genuinely
    # failed, and an examiner had no way to know re-running it was futile. This
    # is the exact real case that prompted the whole item: a real Pixel 8a
    # bugreport that fails on dumpstate-py's own upstream IndexError, not on
    # anything wrong here. Recorded with the "FAILED" summary convention the
    # Volatility3 and mquire routes already established.
    result = parse_bugreport(file_path)
    if not result["success"]:
        identity = {"source_type": "real_fs", "path": file_path, "name": os.path.basename(file_path)}
        _record_analysis_result(case_folder, identity, "Bugreport Deep Parse (dumpstate-py)",
                                f"FAILED - {result.get('error') or 'no detail reported'}", "",
                                run_by=run_by)
        return result

    base_name = os.path.splitext(os.path.basename(file_path))[0]
    output_path = os.path.join(dest_dir, f"{base_name}_bugreport_parsed.json")
    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(result["sections"], f, indent=2)
        _auto_tag_case_artifact(case_folder or dest_dir, output_path)
    except OSError as e:
        identity = {"source_type": "real_fs", "path": file_path, "name": os.path.basename(file_path)}
        _record_analysis_result(case_folder, identity, "Bugreport Deep Parse (dumpstate-py)",
                                f"FAILED - could not write output: {friendly_error(e)}", "", run_by=run_by)
        return {"success": False, "error": f"Parsed successfully but could not write output: {friendly_error(e)}"}

    section_count = len(result["sections"])
    artifact_records = result.get("artifact_records") or []
    summary = f"{section_count} section(s) parsed"
    if artifact_records:
        summary += f", {len(artifact_records)} record(s) indexed"

    identity = {"source_type": "real_fs", "path": file_path, "name": os.path.basename(file_path)}
    _record_analysis_result(case_folder, identity, "Bugreport Deep Parse (dumpstate-py)", summary,
                             json.dumps(result["sections"], indent=2)[:20000], run_by=run_by)

    # 2026-09-04, Android pattern-of-life item 6: the genuinely record-
    # shaped sections (package install/delete events, GPS fixes, crash
    # tombstones, kernel modules, power events - see core/bugreport_
    # utils.py::_extract_parsed_artifact_records()'s own docstring for the
    # exact scope) are indexed individually here, on top of the existing
    # full raw sections dump above - closing the "structured data, but a
    # dead-end JSON blob" gap this route originally shipped with. Every
    # OTHER section stays exactly as before (the raw JSON sidecar file +
    # the one summary analysis_result), not silently expanded beyond
    # what's actually confirmed record-shaped.
    if case_folder and artifact_records:
        _record_parsed_artifacts(case_folder, identity, artifact_records)

    return {"success": True, "output_path": output_path, "sections": result["sections"], "summary": summary,
            "artifact_record_count": len(artifact_records)}

@file_explorer_bp.route('/api/files/bugreport_parse', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir', 'case_folder', 'path')
def run_bugreport_parse():
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    dest_dir = _resolve_analysis_output_dir(req.get('destination_dir'), os.path.dirname(file_path), allow_same_as_source=True)
    if not dest_dir:
        return jsonify({"success": False, "error": "Destination directory not found, outside the permitted evidence directory, or the same folder being analyzed - evidence must never be modified."}), 400

    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    result = _bugreport_parse_body(file_path, dest_dir, case_folder)
    if not result["success"]:
        return jsonify(result), 500
    log_chain_of_custody("bugreport_parsed", {"path": file_path, "output_path": result["output_path"], "summary": result["summary"]})
    return jsonify(result)

# --- strings: Extract Printable Text From a Binary File ---
@file_explorer_bp.route('/api/files/strings', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def run_strings():
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    case_folder = req.get('case_folder')  # optional, best-effort - see quick_triage_scan()

    try:
        lines, more, timed_out = strings_first_lines(file_path)
        output = format_strings_output(lines, more, timed_out)
        summary = f"{len(lines)} line(s) extracted" + (" (capped)" if more or timed_out else "")
        _record_analysis_result(case_folder, {"source_type": "real_fs", "path": file_path,
                                               "name": os.path.basename(file_path)}, "Strings", summary, output)
        return jsonify({"success": True, "file_name": os.path.basename(file_path), "output": output})
    except Exception as e:
        return jsonify({"success": False, "error": friendly_error(e)}), 500

@file_explorer_bp.route('/api/files/video_contact_sheet', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def run_video_contact_sheet():
    """Generates a real, single JPEG "contact sheet" image (a grid of
    evenly-spaced keyframe thumbnails) for a single right-clicked video
    file - the same shape as Thumbcache extraction above (writes a real
    output file, needs an explicit destination), just for a single file
    producing a single output rather than a whole-directory bulk scan
    (core/video_keyframe_utils.py)."""
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    dest_dir = _resolve_analysis_output_dir(req.get('destination_dir'), os.path.dirname(file_path), allow_same_as_source=True)
    if not dest_dir:
        return jsonify({"success": False, "error": "Destination directory not found, outside the permitted evidence directory, or the same folder being analyzed - evidence must never be modified."}), 400
    # Closed/Archived cases take no new work (2026-09-23 review - these
    # analysis/extraction routes write into the case but were never gated).
    _closed = closed_case_refusal(dest_dir, safe_path(req.get('case_folder')) if req.get('case_folder') else None)
    if _closed:
        return jsonify({"success": False, "error": f"This case is marked {_closed}. Re-open it from the "
                                                   f"Case Manager before adding new work to it."}), 409

    case_folder = req.get('case_folder')  # optional, best-effort - see quick_triage_scan()

    base = re.sub(r'[^A-Za-z0-9_.-]', '_', os.path.splitext(os.path.basename(file_path))[0])
    out_path = os.path.join(dest_dir, f"{base}_contact_sheet.jpg")
    frame_count, error = generate_video_contact_sheet(file_path, out_path)
    if error:
        return jsonify({"success": False, "error": error}), 500

    summary = f"{frame_count}-frame contact sheet generated"
    _record_analysis_result(case_folder, {"source_type": "real_fs", "path": file_path,
                                           "name": os.path.basename(file_path)}, "Video Contact Sheet", summary, out_path)
    _auto_tag_case_artifact(dest_dir, out_path)
    log_chain_of_custody("video_contact_sheet_generated", {"path": file_path, "output_path": out_path})
    return jsonify({"success": True, "file_name": os.path.basename(file_path),
                     "frame_count": frame_count, "output_path": out_path})

@file_explorer_bp.route('/api/files/ocr', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def run_ocr():
    """OCR text extraction (Tesseract) for a single right-clicked image
    file - same shape as run_strings() above, just a different underlying
    tool (core/ocr_utils.py)."""
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    case_folder = req.get('case_folder')  # optional, best-effort - see quick_triage_scan()

    text, error = run_ocr_on_image(file_path)
    if error:
        return jsonify({"success": False, "error": error}), 500

    summary = f"{len(text)} character(s) recognized" if text else "no recognizable text found"
    _record_analysis_result(case_folder, {"source_type": "real_fs", "path": file_path,
                                           "name": os.path.basename(file_path)}, "OCR", summary, text)
    log_chain_of_custody("ocr_scan", {"path": file_path})
    return jsonify({"success": True, "file_name": os.path.basename(file_path),
                     "output": text or "[no recognizable text found]"})

# --- Quick Triage Scan: fast, capped IOC scan for a single right-clicked file ---
# Reuses build_scan_patterns()/the same regex-per-chunk-with-overlap
# technique execution_worker_triage_scan() (File Recovery's background job)
# already uses - this is deliberately NOT a second scanning implementation,
# just a capped, synchronous entry point into the same category matching
# (the 5 built-in structured-data categories, plus any keyword_list_ids the
# caller selects), for a quick right-click look at a .dd/.E01 image (or any
# other file) without configuring and running the full background job. Only
# scans the first QUICK_TRIAGE_MAX_BYTES of the file - large/exhaustive
# scans still belong to the File Recovery tab's Triage Scan tool.
QUICK_TRIAGE_MAX_BYTES = 32 * 1024 * 1024  # 32 MB - fast enough to stay synchronous within one request
QUICK_TRIAGE_MAX_MATCHES_PER_CATEGORY = 500  # smaller than the background job's 50000 - this is a quick preview, not an exhaustive collection

@file_explorer_bp.route('/api/files/quick_triage_scan', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def quick_triage_scan():
    req = request.get_json() or {}
    file_path = safe_path(req.get('path'))
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    # Optional - the frontend sends activeCase.case_folder when a case is
    # selected (no server-side "active case" state, matching every other
    # case-aware route in this app). If it resolves to a real, already-
    # consolidated case folder, this scan's hits get recorded into that
    # case's analysis index too, alongside whatever image-based scans have
    # already indexed - a quick single-file scan never needs a full re-index.
    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None

    patterns = build_scan_patterns(req.get('keyword_list_ids'))

    CHUNK_SIZE = 8 * 1024 * 1024
    OVERLAP = 256  # bytes carried over between chunks so a match spanning a chunk boundary isn't missed
    results = {name: set() for name in patterns}
    truncated = {name: False for name in patterns}

    try:
        total_size = os.path.getsize(file_path)
        bytes_read = 0
        tail = b""
        def record(data, at_eof):
            # Same boundary handling as the Recovery tab's Triage Scan: no
            # prefix fragment (a match touching the buffer end is held back)
            # and no suffix fragment (the carry starts at a token boundary) -
            # this scan had neither (2026-10-02).
            found, carry_from = scan_chunk_matches(patterns, data, at_eof, OVERLAP,
                                                   skip={n for n, t in truncated.items() if t})
            for name, val in found:
                # Per-category: a keyword-list term is deliberate, so a short
                # one is reportable. See scan_match_is_reportable().
                if truncated[name] or not scan_match_is_reportable(name, val):
                    continue
                results[name].add(val)
                if len(results[name]) >= QUICK_TRIAGE_MAX_MATCHES_PER_CATEGORY:
                    truncated[name] = True
            return data[carry_from:]

        with open(file_path, 'rb') as f:
            while bytes_read < QUICK_TRIAGE_MAX_BYTES:
                chunk = f.read(min(CHUNK_SIZE, QUICK_TRIAGE_MAX_BYTES - bytes_read))
                if not chunk:
                    if tail:
                        record(tail, at_eof=True)  # the real end of the file
                    break
                tail = record(tail + chunk, at_eof=False)
                bytes_read += len(chunk)
            else:
                if tail and bytes_read >= total_size:
                    record(tail, at_eof=True)  # the scan cap and the file ended together
    except Exception as e:
        return jsonify({"success": False, "error": f"Scan failed: {e}"}), 500

    scan_truncated_to_prefix = total_size > QUICK_TRIAGE_MAX_BYTES
    total_hits = sum(len(v) for v in results.values())

    if case_folder and total_hits:
        index_db_path = case_index_db_path(case_folder)
        if index_db_path:
            found_at = time.strftime("%Y-%m-%d %H:%M:%S")
            hit_rows = [
                ('real_fs', None, None, None, file_path, name, val.decode('utf-8', errors='replace'), found_at)
                for name, matches in results.items() for val in matches
            ]
            try:
                conn = _case_index_connect(index_db_path)
                conn.executemany(
                    "INSERT INTO triage_hits (source_type, image_path, fs_offset, inode, path, category, value, found_at) VALUES (?,?,?,?,?,?,?,?)",
                    hit_rows)
                conn.commit()
                conn.close()
            except Exception as e:
                print(f"Warning: quick_triage_scan could not write to case index: {e}")

    # Bytes for a small file: "0.0 MiB of 0.0 MiB" reads as if nothing was scanned.
    def _size(n):
        return f"{n / (1024*1024):.1f} MiB" if total_size >= 1024 * 1024 else f"{n:,} bytes"
    lines = [f"Scanned {_size(bytes_read)} of {_size(total_size)} total."]
    if scan_truncated_to_prefix:
        lines.append("(First-32MB quick preview only - use the full Triage Scan tool in File Recovery for an exhaustive scan of the whole file.)")
    lines.append("")
    for name in patterns:
        matches = sorted(results[name])
        label = resolve_scan_category_label(name)
        cap_note = " (capped)" if truncated[name] else ""
        lines.append(f"{label} ({len(matches)} found{cap_note}):")
        if matches:
            for val in matches:
                lines.append(f"  {val.decode('utf-8', errors='replace')}")
        lines.append("")

    log_chain_of_custody("quick_triage_scan", {"path": file_path, "bytes_scanned": bytes_read, "total_hits": total_hits})
    return jsonify({
        "success": True, "file_name": os.path.basename(file_path),
        "output": "\n".join(lines).strip(), "total_hits": total_hits,
    })

# --- MVT (Mobile Verification Toolkit): Spyware/IOC Analysis ---
# Analyzes an already-acquired mobile backup for indicators of compromise
# (known spyware, e.g. Pegasus) - this does NOT acquire anything itself, it
# runs against output the Mobile Forensics tab already produced. iOS is a
# clean fit: mvt-ios's check-backup expects exactly the directory structure
# idevicebackup2 --full already writes. Android's adb pull/bugreport output
# stays best-effort only (mvt-android's check-backup wants a real `adb
# backup` .ab file or an ABE-decrypted extraction of one, not a pull/
# bugreport directory - it errors clearly rather than silently finding
# nothing, so it's still exposed rather than blocked outright).
#
# 2026-09-04 correction, Android pattern-of-life follow-up: this module's own
# comment previously claimed mvt-android's check-backup "expects a decrypted
# .ab extraction" - wrong, confirmed via MVT's own real official docs
# (docs.mvt.re/en/latest/android/backup/): check-backup takes the raw .ab
# FILE directly (password via MVT_ANDROID_BACKUP_PASSWORD for an encrypted one) as its
# recommended, primary path; ABE-based manual pre-extraction is only listed
# as a fallback "if issues occur". Fixed here by accepting a real .ab file as
# a target (alongside the existing directory-target mode, unchanged) and
# passing the password through mvt's environment variable when supplied.
def _mvt_scan_outcome(output_dir):
    """{"indicators", "alerts", "summary"} of a finished scan, from the files
    MVT wrote. A scan with no indicators loaded can only find nothing, which
    must not read as a clean phone."""
    indicators = alerts = None
    try:
        with open(os.path.join(output_dir, 'command.log'), encoding='utf-8', errors='replace') as f:
            loaded = re.findall(r'Loaded a total of (\d+) unique indicators', f.read())
        indicators = int(loaded[-1]) if loaded else None
    except OSError:
        pass
    try:
        with open(os.path.join(output_dir, 'alerts_timeline.csv'), newline='', encoding='utf-8', errors='replace') as f:
            alerts = max(sum(1 for _row in csv.reader(f)) - 1, 0)
    except (OSError, csv.Error):
        pass
    if indicators == 0:
        summary = ("No spyware indicators are installed on this station, so this scan could not detect any. "
                   "Update them in Settings, then scan again.")
    else:
        summary = ("MVT scan complete" + (f": {alerts} alert(s)" if alerts is not None else "")
                   + (f", checked against {indicators:,} indicators" if indicators else "") + ".")
    return {"indicators": indicators, "alerts": alerts, "summary": summary}


def _run_mvt_scan_body(target_path, dest_dir, platform, backup_password=None):
    """The actual mvt-ios/mvt-android subprocess call, extracted verbatim
    out of run_mvt_scan() (Phase 3 of Linux Artifacts + Auto Analyze,
    2026-08-25) so Auto Analyze's mobile profile can call it directly as
    its one sequenced step - same reasoning/shape as _run_hash_manifest_
    body()/_run_recover_deleted_body() in routes/image_browser.py (this
    function never touched current_job/job_lock either). Returns a plain
    dict; the route builds its jsonify() response from it.

    dest_dir (2026-08-30 fix) is a real, separate directory the scan's own
    _mvt_<platform>_scan output folder is written into - this used to
    default to target_dir itself (the backup folder being scanned), a real
    live bug: MVT scan output was landing directly inside a real acquired
    Android pull folder, silently modifying evidence. Never target_dir
    again - see _resolve_analysis_output_dir()'s own docstring.

    Disclosed, not silently fixed here: this subprocess.run(timeout=900)
    call is not killable mid-call via this app's Stop button (it never
    registers set_active_proc()) - a pre-existing gap, unchanged by this
    extraction, surfaced to the examiner in Auto Analyze's own UI rather
    than fixed as part of this unrelated refactor."""
    mvt_bin = MVT_IOS_BIN if platform == 'ios' else MVT_ANDROID_BIN
    if not os.path.isfile(mvt_bin):
        return {"success": False, "status_code": 400,
                "error": f"{os.path.basename(mvt_bin)} is not installed. Check Advanced Settings > Tool Versions."}

    base_name = os.path.basename(target_path.rstrip(os.sep)) if os.path.isdir(target_path) else os.path.basename(target_path)
    output_dir = os.path.join(dest_dir, f"{base_name}_mvt_{platform}_scan")
    os.makedirs(output_dir, exist_ok=True)

    # The backup password goes to mvt through its own environment variable,
    # never argv: a command-line argument is readable by every local user in
    # `ps` / /proc/<pid>/cmdline for as long as the scan runs. Only
    # mvt-android's check-backup takes a password; mvt-ios check-backup has
    # no such option (an encrypted iOS backup needs decrypt-backup first).
    cmd = [mvt_bin, 'check-backup', '--output', output_dir, target_path]
    env = None
    if backup_password:
        env = dict(os.environ, MVT_ANDROID_BACKUP_PASSWORD=backup_password)

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=900, env=env)
        output = ((res.stdout or "") + (("\n" + res.stderr) if res.stderr else "")).strip() or "[no output]"
        if res.returncode != 0:
            # Until 2026-12-29 this was reported, and logged in the custody
            # record, as a completed scan.
            reason = re.search(r'(?:FATAL|CRITICAL|ERROR)\s+(?:\[[^\]]*\]\s*)?(.+)', output, re.DOTALL)
            text = ' '.join((reason.group(1) if reason else output).split())[:300]
            return {"success": False, "status_code": 422, "error": f"MVT did not complete the scan: {text}"}
        return {"success": True, "platform": platform, "output_dir": output_dir, "output": output,
                **_mvt_scan_outcome(output_dir)}
    except subprocess.TimeoutExpired:
        return {"success": False, "status_code": 500,
                "error": "MVT scan timed out (large backup - partial results may still be in output_dir)."}
    except Exception as e:
        return {"success": False, "status_code": 500, "error": str(e)}

@file_explorer_bp.route('/api/files/mvt_scan', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir', 'path')
def run_mvt_scan():
    """Request-parsing here, real work in _run_mvt_scan_body() above.

    target_path may be either a directory (the original ios/android backup-
    folder mode, unchanged) or - for platform == 'android' only, since
    2026-09-04 - a real .ab file, matching mvt-android's own real check-backup
    contract. An optional `backup_password` field is passed through for an
    AES-256-encrypted .ab file."""
    req = request.get_json() or {}
    target_path = safe_path(req.get('path'))
    platform = req.get('platform', '')
    backup_password = req.get('backup_password') or None

    is_valid_target = bool(target_path) and (
        os.path.isdir(target_path) or (platform == 'android' and os.path.isfile(target_path))
    )
    if not is_valid_target:
        return jsonify({"success": False, "error": "Path not found, outside the permitted evidence directory, or not a valid MVT scan target (a directory, or - for Android - a real .ab backup file)."}), 400
    if platform not in ('ios', 'android'):
        return jsonify({"success": False, "error": "platform must be 'ios' or 'android'."}), 400
    if backup_password and platform != 'android':
        return jsonify({"success": False, "error": "A backup password applies to an Android .ab backup only. Decrypt an encrypted iOS backup first, then scan the decrypted folder."}), 400

    # allow_same_as_source only for the single-.ab-file target (found in a
    # review pass alongside the identical bugreport-parse bug): the
    # directory-target mode genuinely recursively scans target_path itself
    # (mvt check-backup walks the whole folder) - that's the real hazard
    # this guard exists for, and must stay strict. A single .ab file has no
    # such walk, so writing the scan's own output alongside it is safe.
    is_dir_target = os.path.isdir(target_path)
    source_for_dest_guard = target_path if is_dir_target else os.path.dirname(target_path)
    dest_dir = _resolve_analysis_output_dir(req.get('destination_dir'), source_for_dest_guard, allow_same_as_source=not is_dir_target)
    if not dest_dir:
        return jsonify({"success": False, "error": "Destination directory not found, outside the permitted evidence directory, or the same folder being analyzed - evidence must never be modified."}), 400

    result = _run_mvt_scan_body(target_path, dest_dir, platform, backup_password=backup_password)
    if not result["success"]:
        status_code = result.pop("status_code", 500)
        return jsonify(result), status_code
    log_chain_of_custody("mvt_scan", {"path": target_path, "platform": platform, "output_dir": result["output_dir"],
                                      "indicators": result["indicators"], "alerts": result["alerts"]})
    return jsonify(result)

# --- Memory Forensics: Volatility3 analysis of an already-captured Windows
# RAM image. This app never acquires memory itself (there's no live target
# to capture from - it's a dead-box disk-imaging appliance); it only ever
# receives an already-captured image file (WinPmem/LiME/AVML/etc.), exactly
# like it already does for a logical acquisition.
#
# Windows-only for v1 (confirmed with the user) - Volatility3 needs an
# OS-specific symbol table to interpret a memory image's kernel structures,
# fetched live from the Volatility Foundation's public symbol server by
# default (no useful symbols ship bundled with the package at all -
# confirmed by inspecting the installed package's own symbols/ directory,
# which holds nothing but unrelated generic VMCS/CPU-architecture data).
# Windows is the only one of the three OSes where this online-fetch-based
# resolution reliably works out of the box; Linux/Mac need a symbol bank
# built from the *exact* source kernel, which a downstream station
# receiving just a raw memory dump essentially never has separately - not
# offered this pass rather than silently shipped as an unreliable surface.
#
# A curated plugin allowlist, not all ~170 real windows/linux/mac plugins -
# matches this project's own established curation philosophy elsewhere
# (e.g. scalpel.conf's curated signature set) - and is a real security
# boundary too: the plugin identifier is passed directly on the `vol`
# command line, so only ever a value from this fixed server-side map, never
# an arbitrary client-supplied string.
MEMORY_FORENSICS_PLUGINS = {
    "info": {"plugin": "windows.info.Info", "label": "OS & Kernel Info"},
    "pslist": {"plugin": "windows.pslist.PsList", "label": "Process List"},
    "pstree": {"plugin": "windows.pstree.PsTree", "label": "Process Tree"},
    "cmdline": {"plugin": "windows.cmdline.CmdLine", "label": "Process Command Lines"},
    "netscan": {"plugin": "windows.netscan.NetScan", "label": "Network Connections (netscan)"},
    "netstat": {"plugin": "windows.netstat.NetStat", "label": "Network Connections (netstat)"},
    "dlllist": {"plugin": "windows.dlllist.DllList", "label": "Loaded DLLs"},
    "filescan": {"plugin": "windows.filescan.FileScan", "label": "Open File Handles (filescan)"},
    "malfind": {"plugin": "windows.malfind.Malfind", "label": "Injected Code Detection (malfind)"},
    "svcscan": {"plugin": "windows.svcscan.SvcScan", "label": "Windows Services"},
    "handles": {"plugin": "windows.handles.Handles", "label": "Process Handles"},
}
MEMORY_FORENSICS_PLUGIN_TIMEOUT_SECONDS = 1800  # 30 min per plugin - some (handles/filescan) can run long on a busy system's memory image

def execution_worker_memory_forensics_scan(image_path, dest_dir, plugin_keys, source_ip=None, user=None):
    """Runs each requested Volatility3 plugin against image_path in turn,
    writing each plugin's own -r json output to a real file (mirrors Hash
    Manifest/Triage-Scan-report/Geolocation-KML's own "write a real result
    file, don't index every row into SQLite" pattern - Volatility3 output
    can run into the thousands of rows for filescan/handles, well past what
    the per-case parsed_artifacts index was ever sized for). A failing
    plugin (wrong OS, missing symbols, no internet) records its own real
    error and the scan continues with the next plugin, rather than aborting
    the whole run - surfaced to the examiner directly, never silently
    skipped."""
    global current_job
    log_history = []

    def append_log(msg):
        if msg:
            log_history.append(msg)
            update_job(log="\n".join(log_history[-100:]))

    base_name = os.path.splitext(os.path.basename(image_path))[0]
    total = len(plugin_keys)
    completed = 0
    failed = 0

    try:
        update_job(format="memory_forensics_scan", status="Initializing...", progress_percent=0.0,
                   transferred_bytes=0, total_bytes=total)
        append_log(f"[*] Starting Volatility3 memory forensics scan of {image_path} ({total} plugin(s) requested)...")

        for key in plugin_keys:
            if snapshot_job()["status"] == "Stopped":
                append_log("[!] Stopped by user.")
                return

            info = MEMORY_FORENSICS_PLUGINS.get(key)
            if not info:
                append_log(f"[-] Skipping unrecognized plugin key '{key}'.")
                continue

            update_job(status=f"Running {info['label']}...", transferred_bytes=completed + failed)
            append_log(f"[*] Running {info['plugin']}...")

            try:
                res = subprocess.run(
                    [VOL3_BIN, "-f", image_path, "-r", "json", info["plugin"]],
                    capture_output=True, text=True, timeout=MEMORY_FORENSICS_PLUGIN_TIMEOUT_SECONDS,
                )
            except subprocess.TimeoutExpired:
                failed += 1
                append_log(f"[-] {info['plugin']} timed out after {MEMORY_FORENSICS_PLUGIN_TIMEOUT_SECONDS}s.")
                continue
            except FileNotFoundError:
                append_log("[-] volatility3 is not installed on this station. Check Settings > Service Controls & Diagnostics > Tool Versions.")
                update_job(status="Failed")
                return

            identity = {"source_type": "real_fs", "path": image_path, "name": os.path.basename(image_path)}
            tool_label = f"Volatility3 {info['plugin']}"

            if res.returncode != 0 or not res.stdout.strip():
                failed += 1
                err = (res.stderr or res.stdout or "Unknown volatility3 error.").strip()
                append_log(f"[-] {info['plugin']} failed: {err[:300]}")
                _record_analysis_result(dest_dir, identity, tool_label, "FAILED", err, run_by=user)
                continue

            out_path = os.path.join(dest_dir, f"{base_name}_vol3_{key}.json")
            with open(out_path, 'w', encoding='utf-8') as f:
                f.write(res.stdout)
            _auto_tag_case_artifact(dest_dir, out_path)

            try:
                rows = json.loads(res.stdout)
                row_count = len(rows) if isinstance(rows, list) else 0
            except (ValueError, TypeError):
                row_count = 0

            completed += 1
            summary = f"{row_count} row(s)"
            _record_analysis_result(dest_dir, identity, tool_label, summary, res.stdout[:20000], run_by=user)
            log_chain_of_custody("memory_forensics_scan", {
                "image_path": image_path, "plugin": info["plugin"], "row_count": row_count,
                "output_path": out_path,
            }, source_ip=source_ip, user=user)
            append_log(f"[+] {info['plugin']} complete - {summary} -> {out_path}")

        update_job(status="Completed Successfully" if failed == 0 or completed > 0 else "Failed",
                  progress_percent=100.0, transferred_bytes=completed + failed)
        append_log(f"[+] Scan complete: {completed} plugin(s) succeeded, {failed} failed.")
    except Exception as e:
        update_job(status="Failed")
        append_log(f"[-] Execution Exception: {str(e)}")
    finally:
        update_job(active=False)

@file_explorer_bp.route('/api/files/memory/start_scan', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir', 'path')
def start_memory_forensics_scan():
    global current_job
    with job_lock:
        if current_job["active"]:
            return jsonify({"success": False, "error": "Another job is already running station-wide - wait for it to finish or stop it first."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    image_path = safe_path(req.get('path'))
    dest_dir = safe_path((req.get('destination_dir') or EVIDENCE_ROOT))
    plugin_keys = [k for k in (req.get('plugins') or []) if k in MEMORY_FORENSICS_PLUGINS]

    if not image_path or not os.path.isfile(image_path):
        update_job(active=False)
        return jsonify({"success": False, "error": "Memory image file not found or outside the permitted evidence directory."}), 400
    if not dest_dir or not os.path.isdir(dest_dir):
        update_job(active=False)
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400
    if not plugin_keys:
        update_job(active=False)
        return jsonify({"success": False, "error": "Select at least one plugin to run."}), 400

    update_job(
        format="memory_forensics_scan", progress_percent=0.0, speed_mbps=0.0,
        transferred_bytes=0, total_bytes=len(plugin_keys), status="Initializing...",
        log=f"[*] Initializing Volatility3 memory forensics scan of {image_path}..."
    )

    # Captured now, in the real request thread - the worker runs in a
    # background daemon thread with no Flask request context (request/g
    # would raise RuntimeError if touched directly there).
    requester_ip = _effective_client_ip()
    requester_user = getattr(g, 'forensic_user', None)

    thread = threading.Thread(
        target=execution_worker_memory_forensics_scan,
        args=(image_path, dest_dir, plugin_keys, requester_ip, requester_user)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("memory_forensics_scan_start", {"image_path": image_path, "plugins": plugin_keys, "destination": dest_dir})
    return jsonify({"success": True, "message": "Memory forensics scan started."})


# ALEAPP/iLEAPP (Android/iOS Logs Events And Protobuf/Plist Parser, 2026-08-30)
# - comprehensive, community-maintained, third-party mobile artifact parsers
# run against an already-acquired logical extraction (adb pull output for
# ALEAPP, an idevicebackup2 --full backup for iLEAPP), covering far more
# app-specific artifacts (WhatsApp, Signal, Telegram, Chrome, WiFi history,
# app usage, and much more) than this app's own small hand-curated iOS-only
# parser in core/mobile_artifacts.py. Each tool lives in its own dedicated,
# isolated venv - see core/config.py's ALEAPP_VENV_PYTHON/ILEAPP_VENV_PYTHON
# docstring for the real, hard packaging-version conflict (confirmed live
# via pip's own resolver refusal) that makes sharing this app's own venv
# impossible for these two tools. Neither is pip-importable - both are
# git-cloned CLI scripts (install.py's build step), invoked as a subprocess
# exactly like every other external tool this app shells out to, never
# imported into this app's own process.
LEAPP_TOOLS = {
    "aleapp": {
        "label": "ALEAPP (Android)", "venv_python": ALEAPP_VENV_PYTHON,
        "script_path": os.path.join(ALEAPP_DIR, "aleapp.py"), "input_type": "fs",
    },
    "ileapp": {
        # 'itunes' (not 'fs') confirmed live via iLEAPP's own --help output -
        # this app's idevicebackup2 --full output is exactly a raw iTunes-
        # style backup with hashed paths/names (matching Manifest.db's own
        # resolution scheme, the same one core/mobile_artifacts.py's iOS
        # parser already relies on), not a plain-named-folder 'fs' extraction.
        "label": "iLEAPP (iOS)", "venv_python": ILEAPP_VENV_PYTHON,
        "script_path": os.path.join(ILEAPP_DIR, "ileapp.py"), "input_type": "itunes",
    },
}
# Confirmed live: even a near-empty synthetic input takes multiple minutes to
# run ALEAPP's full ~1000+-module artifact catalog (it always runs every
# module against whatever's given, gracefully skipping anything not present
# - there's no per-module selection flag). A real multi-GB extraction is
# expected to take considerably longer (same order of magnitude as
# MVT-Android's own real ~16-minute run against comparable real data on this
# station) - generous cap, not a tight one.
LEAPP_SCAN_TIMEOUT_SECONDS = 3600
LEAPP_PROGRESS_RE = re.compile(r'^\[(\d+)/(\d+)\]')

def execution_worker_leapp_scan(tool_key, input_path, dest_dir, source_ip=None, user=None):
    """Streams a single ALEAPP or iLEAPP run to completion - one long-running
    process (not many short ones like Volatility3's per-plugin subprocess.run
    calls above), so this needs the shared job system's real Stop-button
    support via _stream_subprocess, not a blocking call with a timeout."""
    global current_job
    info = LEAPP_TOOLS[tool_key]
    log_history = []

    def append_log(msg):
        if msg:
            log_history.append(msg)
            update_job(log="\n".join(log_history[-150:]))

    def on_line(line):
        m = LEAPP_PROGRESS_RE.match(line)
        if m:
            done, total = int(m.group(1)), int(m.group(2))
            update_job(transferred_bytes=done, total_bytes=total,
                       progress_percent=round(done / total * 100, 1) if total else 0.0,
                       status=f"Running artifact modules ({done}/{total})...")
        append_log(line)

    try:
        update_job(format="leapp_scan", status="Initializing...", progress_percent=0.0,
                  transferred_bytes=0, total_bytes=0)
        append_log(f"[*] Starting {info['label']} scan of {input_path}...")

        if not os.path.exists(info["venv_python"]) or not os.path.exists(info["script_path"]):
            append_log(f"[-] {info['label']} is not installed on this station - "
                       f"re-run install.py, or check Settings > Service Controls & "
                       f"Diagnostics > Tool Versions.")
            update_job(status="Failed")
            return

        base_name = os.path.splitext(os.path.basename(input_path.rstrip(os.sep)))[0] or "extraction"
        tool_output_dir = os.path.join(dest_dir, f"{base_name}_{tool_key}_output")
        os.makedirs(tool_output_dir, exist_ok=True)
        before = set(os.listdir(tool_output_dir))

        cmd = [info["venv_python"], info["script_path"], "-t", info["input_type"],
               "-i", input_path, "-o", tool_output_dir]
        proc = _stream_subprocess(cmd, on_line, poll_interval=3.0)

        if snapshot_job()["status"] == "Stopped":
            append_log("[!] Stopped by user.")
            return

        if proc.returncode != 0:
            update_job(status="Failed")
            append_log(f"[-] {info['label']} exited with code {proc.returncode}.")
            # Recorded, not just logged to the job console (2026-09-14) - a
            # non-zero exit left no durable trace, so Analysis Coverage could
            # not tell this apart from never having been run. Same "FAILED"
            # summary convention the Volatility3/mquire routes established.
            identity = {"source_type": "real_fs", "path": input_path,
                        "name": os.path.basename(input_path.rstrip(os.sep))}
            _record_analysis_result(dest_dir, identity, info["label"],
                                    f"FAILED - {info['label']} exited with code {proc.returncode}",
                                    "\n".join(log_history)[-20000:], run_by=user)
            return

        after = set(os.listdir(tool_output_dir))
        new_dirs = sorted(after - before)
        result_dir = os.path.join(tool_output_dir, new_dirs[-1]) if new_dirs else tool_output_dir
        _auto_tag_case_artifact(dest_dir, tool_output_dir)

        html_files = []
        for root_dir, _dirs, files in os.walk(result_dir):
            for f in files:
                if f.lower().endswith('.html'):
                    html_files.append(os.path.join(root_dir, f))

        identity = {"source_type": "real_fs", "path": input_path, "name": os.path.basename(input_path.rstrip(os.sep))}
        summary = f"scan complete - {len(html_files)} HTML report file(s) -> {result_dir}"
        _record_analysis_result(dest_dir, identity, info["label"], summary, "\n".join(log_history)[-20000:], run_by=user)

        # ALEAPP/iLEAPP already write a per-module TSV for every module
        # that finds real data (see core/leapp_tsv_utils.py's own docstring
        # for why - a real, confirmed finding, not an assumption) - parse
        # that already-produced output into this app's standard Parsed
        # Artifacts pipeline, in this same worker right after the tool
        # itself finishes, mirroring Live Collection USB's own "run tool,
        # then parse its own output in the same background job" shape.
        tsv_export_dir = os.path.join(result_dir, "_TSV Exports")
        leapp_records, tsv_files_found, tsv_truncated = parse_leapp_tsv_exports(tsv_export_dir, tool_key)
        if leapp_records:
            _record_parsed_artifacts(dest_dir, identity, leapp_records)
            append_log(f"[+] Parsed {tsv_files_found} module TSV export(s) into {len(leapp_records)} "
                       f"record(s){' (capped)' if tsv_truncated else ''} - see File Views > Parsed Artifacts.")
        elif tsv_files_found:
            append_log(f"[*] Found {tsv_files_found} module TSV export(s) but none contained parseable rows.")
        else:
            # Confirmed live (2026-09-01): ALEAPP genuinely never creates
            # _TSV Exports/ at all when zero modules found any data - not
            # a bug in this app's own check, but worth a real log line so
            # an examiner sees this step ran rather than silent nothing.
            append_log("[*] No ALEAPP/iLEAPP module TSV exports found (none of the scanned modules found data).")

        log_chain_of_custody("leapp_scan", {
            "tool": tool_key, "input_path": input_path, "output_dir": result_dir,
            "tsv_files_found": tsv_files_found, "parsed_artifact_count": len(leapp_records),
        }, source_ip=source_ip, user=user)

        update_job(status="Completed Successfully", progress_percent=100.0)
        append_log(f"[+] {info['label']} scan complete - output at {result_dir}")
    except Exception as e:
        update_job(status="Failed")
        append_log(f"[-] Execution Exception: {str(e)}")
    finally:
        update_job(active=False)

@file_explorer_bp.route('/api/files/leapp/start_scan', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir', 'path')
def start_leapp_scan():
    global current_job
    with job_lock:
        if current_job["active"]:
            return jsonify({"success": False, "error": "Another job is already running station-wide - wait for it to finish or stop it first."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    tool_key = req.get('tool')
    input_path = safe_path(req.get('path'))
    dest_dir = safe_path((req.get('destination_dir') or EVIDENCE_ROOT))

    if tool_key not in LEAPP_TOOLS:
        update_job(active=False)
        return jsonify({"success": False, "error": "Select a mobile artifact parser (ALEAPP or iLEAPP)."}), 400
    if not input_path or not os.path.isdir(input_path):
        update_job(active=False)
        return jsonify({"success": False, "error": "Extraction folder not found or outside the permitted evidence directory."}), 400
    if not dest_dir or not os.path.isdir(dest_dir):
        update_job(active=False)
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400

    info = LEAPP_TOOLS[tool_key]
    update_job(
        format="leapp_scan", progress_percent=0.0, speed_mbps=0.0,
        transferred_bytes=0, total_bytes=0, status="Initializing...",
        log=f"[*] Initializing {info['label']} scan of {input_path}..."
    )

    requester_ip = _effective_client_ip()
    requester_user = getattr(g, 'forensic_user', None)

    thread = threading.Thread(
        target=execution_worker_leapp_scan,
        args=(tool_key, input_path, dest_dir, requester_ip, requester_user)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("leapp_scan_start", {"tool": tool_key, "input_path": input_path, "destination": dest_dir})
    return jsonify({"success": True, "message": f"{info['label']} scan started."})

# --- Auto Analyze: Mobile/Android profile (2026-09-05) ---
# Mirrors the Windows/Linux disk-image orchestrator's own design exactly
# (routes/image_browser.py: execution_worker_auto_analyze_image() and its
# surrounding comment) - the same reasoning that kept Triage Scan/
# Geolocation/Memory Forensics out of THAT orchestrator (they'd need a
# cross-blueprint import, a pattern this app has never used) doesn't apply
# here: every candidate step function for a Mobile Forensics acquisition
# target (ALEAPP, Hash Manifest, MVT scan, WhatsApp decrypt+parse,
# Geolocation Export, .ab extract/parse, bugreport parse) already lives in
# THIS SAME FILE, so this orchestrator lives here too, not in
# routes/auto_analyze.py (which - per its own docstring - never imports
# this file at all).
#
# A real, previously-live gap found while designing this (routes/
# auto_analyze.py's own _mobile_profile_from_case_event(), confirmed via a
# 2026-09-05 code review): the 'mobile_android' profile gets reported for
# ALL THREE of this app's Android acquisition modes indiscriminately - a
# real `pull`-mode output folder, a single `.ab` file (`backup` mode), or a
# single bugreport `.zip` (`bugreport` mode) - with no isdir/isfile branch
# at all. Rather than make detection itself more granular (touching an
# already-tested route, more risk for no real benefit), this orchestrator's
# OWN steps registry route below does that isdir/extension check itself
# and returns the RIGHT step menu for whichever of the three the resolved
# path actually is - detection stays coarse ("this is Android"), this
# route resolves the fine-grained "what does Android mean here" question.
AUTO_ANALYZE_MOBILE_ALL_VALID_STEPS = set(FOLDER_STEP_LABELS)

_WHATSAPP_CRYPT_RE = re.compile(r'\.(crypt12|crypt14|crypt15)$', re.IGNORECASE)

def _find_whatsapp_crypt_file(root_dir):
    """Best-effort walk for a real msgstore.db.crypt12/14/15 file anywhere
    under root_dir - mirrors the client-side isWhatsappCryptFile()-style
    extension gate already used to show the standalone WhatsApp Decrypt
    context-menu action, capped the same way find_whatsapp_databases()
    already is (40,000 files) so a huge pull folder can't hang this step."""
    walked = 0
    for root, _dirs, files in walk_evidence(root_dir):
        for fname in files:
            walked += 1
            if walked > 40_000:
                return None
            if _WHATSAPP_CRYPT_RE.search(fname):
                return os.path.join(root, fname)
    return None

def _find_whatsapp_key_file(root_dir):
    """Best-effort search for a previously-pulled WhatsApp key file,
    matching pull_whatsapp_key()'s own real naming convention
    (routes/mobile.py: f"{serial}_{timestamp}_whatsapp_key"; older pulls
    are plain f"{serial}_whatsapp_key" - both end the same way). See the module comment
    of FOLDER_STEPS (core/auto_analyze_steps.py) for why this is a
    disclosed best-effort heuristic, not a guaranteed-correct lookup - no
    case-event or other reliable signal exists for "was a key pulled for
    this case" since pull_whatsapp_key() only logs a chain-of-custody
    entry, never a case-report event."""
    if not root_dir or not os.path.isdir(root_dir):
        return None
    walked = 0
    found = []
    for root, _dirs, files in walk_evidence(root_dir):
        for fname in files:
            walked += 1
            if walked > 40_000:
                break
            if fname.endswith('_whatsapp_key'):
                found.append(os.path.join(root, fname))
        if walked > 40_000:
            break
    if not found:
        return None
    # Pulls are timestamped since 2026-09-23 ({serial}_{stamp}_whatsapp_key),
    # so a case can hold several - the most recent is the one to try.
    try:
        return max(found, key=os.path.getmtime)
    except OSError:
        return found[-1]

def _auto_analyze_mobile_step_hash_manifest(path, dest_dir, source_ip=None, user=None):
    if not os.path.isdir(path):
        return {"success": True, "status": "not_applicable", "detail": "Not a folder - hashdeep needs a real directory tree to walk."}
    result = _hashdeep_directory_body(path, dest_dir, 'sha256')
    if result["success"]:
        log_chain_of_custody("hashdeep_manifest", {"directory": path, "algorithm": "sha256",
            "file_count": result["file_count"], "manifest_path": result["manifest_path"]}, source_ip=source_ip, user=user)
    return result

def _auto_analyze_mobile_step_aleapp_scan(path, dest_dir, source_ip=None, user=None):
    if not os.path.isdir(path):
        return {"success": True, "status": "not_applicable", "detail": "Not a folder - ALEAPP needs a real extracted pull/backup folder to scan."}
    # execution_worker_leapp_scan() is the full, already-Stop-capable
    # worker (via _stream_subprocess, not a plain timeout) - it manages its
    # own current_job status/log/progress fields directly and ends with
    # its own `finally: update_job(active=False)`, exactly the shape
    # core/jobs.py's own begin_suppress_active_false() docstring says this
    # mechanism was built for ("run several existing execution_worker_*
    # functions sequentially inside ONE continuously-held job-slot claim").
    # It has no return value, so success/failure/stopped is read back from
    # current_job's own final status afterward - the one step here that
    # can't return a dict the normal way, disclosed rather than forced into
    # a shape it doesn't have.
    execution_worker_leapp_scan('aleapp', path, dest_dir, source_ip=source_ip, user=user)
    final_status = snapshot_job().get("status")
    if final_status == "Completed Successfully":
        return {"success": True, "detail": "ALEAPP scan complete - see File Views > Parsed Artifacts."}
    if final_status == "Stopped":
        return {"success": False, "error": "Stopped by user."}
    return {"success": False, "error": "ALEAPP scan failed, timed out, or the tool isn't installed - see the job log for detail."}

def _auto_analyze_mobile_step_mvt_scan(path, dest_dir, source_ip=None, user=None):
    # _run_mvt_scan_body() already accepts either a folder (pull mode) or
    # a real .ab file (platform == 'android') - no isdir branch needed
    # here, unlike every other step, since this one function already
    # handles both this orchestrator's pull_folder AND backup_file target
    # kinds identically.
    result = _run_mvt_scan_body(path, dest_dir, 'android')
    if not result["success"]:
        return {"success": False, "error": result.get("error")}
    # A real, disclosed gap closed here: run_mvt_scan()'s own standalone
    # route (above) has never indexed its result into analysis_results at
    # all - this step is the first place MVT output becomes visible in
    # Reporting's per-exhibit "Recently analyzed" summary.
    identity = {"source_type": "real_fs", "path": path, "name": os.path.basename(path.rstrip(os.sep))}
    summary = f"{result['summary']} Output at {result['output_dir']}"
    if result["indicators"] == 0:
        summary = f"FAILED - {summary}"
    _record_analysis_result(dest_dir, identity, "MVT (Mobile Verification Toolkit)", summary, result["output"], run_by=user)
    log_chain_of_custody("mvt_scan", {"path": path, "platform": "android", "output_dir": result["output_dir"],
                                      "indicators": result["indicators"], "alerts": result["alerts"]}, source_ip=source_ip, user=user)
    if result["indicators"] == 0:
        return {"success": False, "error": result["summary"]}
    return {"success": True, "detail": summary}

def _auto_analyze_mobile_step_whatsapp_decrypt_parse(path, dest_dir, source_ip=None, user=None):
    if not os.path.isdir(path):
        return {"success": True, "status": "not_applicable", "detail": "Not a folder - WhatsApp decrypt needs a real pull/backup folder to search."}
    crypt_path = _find_whatsapp_crypt_file(path)
    if not crypt_path:
        return {"success": True, "status": "not_applicable", "detail": "No WhatsApp .crypt12/.crypt14/.crypt15 file found in this folder."}
    # Search the destination (usually the active case folder) first, then
    # the pull folder itself - a key pulled earlier for this same case is
    # far more likely to live in the case's own folder than inside this
    # one specific acquisition's own subfolder.
    key_path = _find_whatsapp_key_file(dest_dir) or _find_whatsapp_key_file(path)
    if not key_path:
        return {"success": True, "status": "not_applicable",
                "detail": "Found a WhatsApp backup but no previously-pulled key file - "
                          "use Mobile Forensics' 'Pull WhatsApp Key' action first, then re-run this step."}

    base_name = os.path.splitext(os.path.basename(crypt_path))[0]
    output_path = os.path.join(dest_dir, f"{base_name}_decrypted.db")
    if os.path.exists(output_path):
        return {"success": True, "status": "not_applicable", "detail": f"{os.path.basename(output_path)} already exists - not re-decrypting."}

    decrypt_result = decrypt_whatsapp_backup(crypt_path, key_path, output_path)
    if not decrypt_result["success"]:
        return {"success": False, "error": decrypt_result["error"]}
    identity = {"source_type": "real_fs", "path": crypt_path, "name": os.path.basename(crypt_path)}
    _record_analysis_result(dest_dir, identity, "WhatsApp Backup Decryption (wadecrypt)",
                             f"Decrypted to {os.path.basename(output_path)}", decrypt_result["log"], run_by=user)
    log_chain_of_custody("whatsapp_backup_decrypted",
                          {"path": crypt_path, "key_path": key_path, "output_path": output_path}, source_ip=source_ip, user=user)

    records = parse_whatsapp_messages(output_path) + parse_whatsapp_call_log(output_path)
    if records:
        _record_parsed_artifacts(dest_dir, {"source_type": "real_fs", "path": output_path}, records)
    return {"success": True, "detail": f"Decrypted and parsed {len(records)} record(s)."}

def _auto_analyze_mobile_step_geolocation_export(path, dest_dir, source_ip=None, user=None):
    if not os.path.isdir(path):
        return {"success": True, "status": "not_applicable", "detail": "Not a folder - Geolocation Export needs a real directory tree to walk."}
    result = _geolocation_kml_directory_body(path, dest_dir)
    if result["success"]:
        log_chain_of_custody("geolocation_kml_export", {"directory": path, "files_scanned": result["files_scanned"],
            "points_found": result["points_found"], "unreadable_files": result["unreadable_files"]},
            source_ip=source_ip, user=user)
    return result

def _auto_analyze_mobile_step_android_backup_extract(path, dest_dir, source_ip=None, user=None):
    if os.path.isdir(path) or not path.lower().endswith('.ab'):
        return {"success": True, "status": "not_applicable", "detail": "Not a .ab (Android Backup File)."}
    base_name = os.path.splitext(os.path.basename(path))[0]
    output_dir = os.path.join(dest_dir, f"{base_name}_android_backup_extracted")
    if os.path.exists(output_dir):
        return {"success": False, "error": f"'{os.path.basename(output_dir)}' already exists at the destination - refusing to overwrite a prior extraction."}
    try:
        result = extract_backup_to_directory(path, output_dir, password=None)
    except AndroidBackupPasswordError as e:
        return {"success": False, "error": f"{e} Use File Explorer's own 'Android Backup (.ab)' action to enter a password manually."}
    except AndroidBackupError as e:
        return {"success": False, "error": str(e)}
    except Exception as e:
        return {"success": False, "error": f"Failed to extract Android backup: {e}"}
    _auto_tag_case_artifact(dest_dir, output_dir)
    log_chain_of_custody("android_backup_extracted", {"path": path, "output_dir": output_dir,
        "encrypted": result["header"]["encryption"] != "none", "files_extracted": len(result["files"])}, source_ip=source_ip, user=user)
    return {"success": True, "detail": f"Extracted {len(result['files'])} file(s) to {output_dir}"}

def _auto_analyze_mobile_step_android_backup_parse(path, dest_dir, source_ip=None, user=None):
    if os.path.isdir(path) or not path.lower().endswith('.ab'):
        return {"success": True, "status": "not_applicable", "detail": "Not a .ab (Android Backup File)."}
    try:
        result = extract_parsed_artifact_records_from_backup(path, password=None)
    except AndroidBackupPasswordError as e:
        return {"success": False, "error": f"{e} Use File Explorer's own 'Android Backup (.ab)' action to enter a password manually."}
    except AndroidBackupError as e:
        return {"success": False, "error": str(e)}
    except Exception as e:
        return {"success": False, "error": f"Failed to parse Android backup: {e}"}
    if result["records"]:
        _record_parsed_artifacts(dest_dir, {"source_type": "real_fs", "path": path}, result["records"])
    counts = {}
    for r in result["records"]:
        counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
    log_chain_of_custody("android_backup_parsed", {"path": path, "encrypted": result["header"]["encryption"] != "none",
        "total_files_in_backup": len(result["files"]), "sms_files": len(result["sms_files"]),
        "mms_files": len(result["mms_files"]), "counts": counts}, source_ip=source_ip, user=user)
    return {"success": True, "detail": f"Indexed {len(result['records'])} SMS/MMS record(s)."}

def _auto_analyze_mobile_step_bugreport_parse(path, dest_dir, source_ip=None, user=None):
    if os.path.isdir(path) or not path.lower().endswith('.zip'):
        return {"success": True, "status": "not_applicable", "detail": "Not a bugreport .zip file."}
    # dest_dir doubles as the (already-resolved) case_folder here, matching
    # the same overloaded meaning execution_worker_auto_analyze_image()'s
    # own step functions already give their own "case_folder" parameter -
    # see the orchestrator's own dest_dir-resolution comment below.
    # run_by passed explicitly - this step runs in a background thread, where
    # the recorder's fallback read of Flask's `g` raises and its own
    # best-effort except would silently record nothing.
    result = _bugreport_parse_body(path, dest_dir,
                                   dest_dir if case_consolidated_path(dest_dir) else None, run_by=user)
    if not result["success"]:
        return {"success": False, "error": result.get("error")}
    log_chain_of_custody("bugreport_parsed", {"path": path, "output_path": result["output_path"],
        "summary": result["summary"]}, source_ip=source_ip, user=user)
    return {"success": True, "detail": f"{result['summary']}, {result['artifact_record_count']} record(s) indexed."}

def _auto_analyze_folder_step(find_files, parse_file, coc_action, with_key=False):
    """A step that runs one artifact parser over a folder: the work of its own
    right-click action, logged under the same name. find_files returns
    (paths, truncated); with_key means (artifact key, path) pairs and a list
    of search gaps, as the Linux parser gives them."""
    def step(path, dest_dir, source_ip=None, user=None):
        if not os.path.isdir(path):
            return {"success": True, "status": "not_applicable", "detail": "Not a folder."}
        candidates, incomplete = find_files(path)
        gaps = incomplete if with_key else []
        counts, files_parsed = {}, 0
        for candidate in candidates:
            source = candidate[1] if with_key else candidate
            records = parse_file(*candidate) if with_key else parse_file(candidate)
            if not records:
                continue
            files_parsed += 1
            for r in records:
                counts[r["artifact_type"]] = counts.get(r["artifact_type"], 0) + 1
            _record_parsed_artifacts(dest_dir, {"source_type": "real_fs", "path": source}, records)
        log_chain_of_custody(coc_action, {
            "directory": path, "candidates_found": len(candidates), "files_parsed": files_parsed,
            "counts": counts, "truncated": bool(incomplete), **({"search_gaps": gaps} if with_key else {}),
        }, source_ip=source_ip, user=user)
        return {"success": True, "candidates_found": len(candidates), "files_parsed": files_parsed,
                "counts": counts, "truncated": bool(incomplete), "search_gaps": gaps}
    return step


def _auto_analyze_mobile_step_browser_artifacts(path, dest_dir, source_ip=None, user=None):
    url_list_sets = load_url_list_sets([r['id'] for r in get_url_lists()])
    return _auto_analyze_folder_step(
        find_browser_artifact_files,
        lambda p: parse_browser_profile_file(p, os.path.basename(p), url_list_sets=url_list_sets),
        "browser_artifacts_parsed")(path, dest_dir, source_ip=source_ip, user=user)


def _auto_analyze_mobile_step_android_artifacts(path, dest_dir, source_ip=None, user=None):
    if not os.path.isdir(path):
        return {"success": True, "status": "not_applicable", "detail": "Not a folder."}
    result = _mobile_artifacts_directory_body(path, dest_dir, source_ip=source_ip, user=user)
    gaps = [f"{u['backup']}: {u['artifact_type']} could not be read ({u['reason']})." for u in result["unreadable"]]
    if result["any_encrypted"]:
        gaps.append("An encrypted iPhone backup was found and not read.")
    return {**result, "search_gaps": gaps}


def _auto_analyze_mobile_step_file_types(path, dest_dir, source_ip=None, user=None):
    """The folder form of the image step of the same name."""
    if not os.path.isdir(path):
        return {"success": True, "status": "not_applicable", "detail": "Not a folder."}
    tally, gaps, failed = Tally(), [], []
    for folder, _dirs, names in walk_evidence(path, onerror=failed.append):
        if job_stop_requested() or tally.limit:
            break
        for name in sorted(names):
            if not expected_type(name):
                continue
            if tally.full():
                gaps.append(f"{tally.limit}, so later files were not checked.")
                break
            full = os.path.join(folder, name)
            try:
                with open(full, 'rb') as f:
                    header, st = f.read(HEADER_BYTES), os.fstat(f.fileno())
            except OSError:
                tally.unreadable += 1
                continue
            tally.checked += 1
            record = check_file(name, header, st.st_size, st.st_mtime)
            if record:
                tally.found += 1
                _record_parsed_artifacts(dest_dir, {"source_type": "real_fs", "path": full}, [record])
    if failed:
        gaps.append(f"{len(failed)} folder(s) could not be read.")
    result = {**tally.result(), "truncated": bool(gaps), "search_gaps": gaps}
    log_chain_of_custody("file_types_checked", {"directory": path, "files_checked": tally.checked,
        "files_unreadable": tally.unreadable, "counts": result["counts"], "truncated": bool(gaps)},
        source_ip=source_ip, user=user)
    return result


_AUTO_ANALYZE_MOBILE_STEP_FUNCTIONS = {
    "file_types": _auto_analyze_mobile_step_file_types,
    "registry": _auto_analyze_folder_step(
        find_registry_hive_files, lambda p: parse_registry_hive_file(p, os.path.basename(p)), "registry_hives_parsed"),
    "evtx": _auto_analyze_folder_step(find_evtx_files, parse_evtx_file, "evtx_files_parsed"),
    "prefetch": _auto_analyze_folder_step(find_prefetch_files, parse_prefetch_file, "prefetch_files_parsed"),
    "recyclebin": _auto_analyze_folder_step(find_recyclebin_files, parse_recyclebin_file, "recyclebin_files_parsed"),
    "browser_artifacts": _auto_analyze_mobile_step_browser_artifacts,
    "jumplists": _auto_analyze_folder_step(find_jumplist_files, parse_jumplist_file, "jumplists_parsed"),
    "scheduled_tasks": _auto_analyze_folder_step(
        find_scheduled_task_files, parse_scheduled_task_file, "scheduled_tasks_parsed"),
    "srum": _auto_analyze_folder_step(find_srum_files, parse_srum_file, "srum_files_parsed"),
    "webcache": _auto_analyze_folder_step(find_webcache_files, parse_webcache_file, "webcache_parsed"),
    "winsearch": _auto_analyze_folder_step(find_winsearch_files, parse_winsearch_file, "winsearch_parsed"),
    "windows_activity": _auto_analyze_folder_step(
        find_windows_activity_files, parse_windows_activity_file, "windows_activity_files_parsed"),
    "powershell_history": _auto_analyze_folder_step(
        find_powershell_history_files, parse_powershell_history_file, "powershell_history_parsed"),
    "firewall_log": _auto_analyze_folder_step(find_firewall_log_files, parse_firewall_log_file, "firewall_log_parsed"),
    "bits": _auto_analyze_folder_step(find_bits_files, parse_bits_file, "bits_parsed"),
    "rdp_bitmap_cache": _auto_analyze_folder_step(
        find_rdp_bitmap_cache_files, parse_rdp_bitmap_cache_file, "rdp_bitmap_cache_parsed"),
    "macos_artifacts": _auto_analyze_folder_step(
        find_launchd_plist_files, parse_macos_artifact_file, "macos_launchd_parsed"),
    "linux_artifacts": _auto_analyze_folder_step(
        lambda p: find_linux_artifact_files(p, LINUX_ARTIFACT_DEFAULT_TYPES), parse_linux_artifact,
        "linux_artifacts_parsed", with_key=True),
    "android_artifacts": _auto_analyze_mobile_step_android_artifacts,
    "hash_manifest": _auto_analyze_mobile_step_hash_manifest,
    "aleapp_scan": _auto_analyze_mobile_step_aleapp_scan,
    "mvt_scan": _auto_analyze_mobile_step_mvt_scan,
    "whatsapp_decrypt_parse": _auto_analyze_mobile_step_whatsapp_decrypt_parse,
    "geolocation_export": _auto_analyze_mobile_step_geolocation_export,
    "android_backup_extract": _auto_analyze_mobile_step_android_backup_extract,
    "android_backup_parse": _auto_analyze_mobile_step_android_backup_parse,
    "bugreport_parse": _auto_analyze_mobile_step_bugreport_parse,
}

def execution_worker_auto_analyze_mobile(path, dest_dir, steps, source_ip=None, user=None):
    """Runs each requested step in turn against a Mobile Forensics
    acquisition target (a pull folder, or a single .ab/.zip file), as ONE
    continuously-held job-slot claim - mirrors execution_worker_auto_
    analyze_image()'s exact shape (routes/image_browser.py), including its
    own per-step try/except (never one big try/except around the whole
    loop - a materially misleading result for a tool whose point is a
    complete, auditable sweep) and its begin_suppress_active_false()/
    end_suppress_active_false() wrap around the ENTIRE run (not just
    individual step calls) - needed for the identical real reason that
    orchestrator's own docstring documents: stop_imaging() sets active=
    False from a different thread the instant Stop is clicked, which would
    otherwise release the shared job slot early while a step (e.g. a
    multi-minute ALEAPP scan) is still genuinely running.

    A "not_applicable" step status (distinct from "ok"/"error"/the
    between-steps user-Stop "skipped") is this orchestrator's own addition,
    not present in the image orchestrator - since the SAME mobile_android
    profile can point at a folder, a .ab file, or a .zip file, several
    steps are only ever meaningful for one of those three shapes; a step
    that doesn't apply to this particular target reports that honestly
    rather than being silently omitted from the results or misreported as
    a failure."""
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
        update_job(format="auto_analyze_mobile", status="Starting Auto Analyze...", progress_percent=0.0,
                    transferred_bytes=0, total_bytes=total, summary="")
        append_log(f"[*] Auto Analyze starting against {path} - {total} step(s): "
                   + ", ".join(FOLDER_STEP_LABELS.get(s, s) for s in steps))

        for i, step_key in enumerate(steps):
            label = FOLDER_STEP_LABELS.get(step_key, step_key)
            if snapshot_job()["status"] == "Stopped":
                step_results.append({"step": step_key, "status": "skipped", "reason": "stopped by user"})
                continue
            append_log(f"=== Step {i + 1}/{total}: {label} ===")
            update_job(status=f"Step {i + 1}/{total}: {label}...")
            try:
                fn = _AUTO_ANALYZE_MOBILE_STEP_FUNCTIONS[step_key]
                result = fn(path, dest_dir, source_ip=source_ip, user=user)
                if result.get("status") == "not_applicable":
                    step_results.append({"step": step_key, "status": "not_applicable", "detail": result.get("detail")})
                    append_log(f"[*] Step {i + 1}/{total} not applicable: {result.get('detail')}")
                elif result.get("success"):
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
            # A between-step (not between-step-and-step within the same
            # index) progress update, right after the step above finishes -
            # note aleapp_scan's own internal module-count progress will
            # have briefly overwritten transferred_bytes/total_bytes while
            # IT was running; this restores step-count meaning immediately
            # afterward so the rest of the sequence displays correctly.
            update_job(transferred_bytes=i + 1, total_bytes=total, progress_percent=round((i + 1) / total * 100, 1))

        steps_ok = sum(1 for r in step_results if r["status"] == "ok")
        steps_failed = sum(1 for r in step_results if r["status"] == "error")
        steps_skipped = sum(1 for r in step_results if r["status"] == "skipped")
        steps_na = sum(1 for r in step_results if r["status"] == "not_applicable")

        if snapshot_job()["status"] == "Stopped":
            append_log(f"[!] Auto Analyze stopped by user - {steps_ok} of {total} step(s) completed before stopping.")
        else:
            # A step with its own worker (ALEAPP) leaves its own format behind.
            update_job(status=finished_status(step_results), progress_percent=100.0, format="auto_analyze_mobile",
                       summary=summarize_run(step_results))
            append_log(f"[+] Auto Analyze complete - {steps_ok} ok, {steps_failed} failed, "
                       f"{steps_na} not applicable, {steps_skipped} skipped, of {total} step(s).")

        log_chain_of_custody("auto_analyze_mobile_complete", {
            "path": path, "steps_requested": steps, "steps_ok": steps_ok,
            "steps_failed": steps_failed, "steps_skipped": steps_skipped, "steps_not_applicable": steps_na,
            "results": step_results,
        }, source_ip=source_ip, user=user)
    except Exception as e:
        update_job(status="Failed")
        append_log(f"[-] Execution Exception: {str(e)}")
    finally:
        end_suppress_active_false()
        update_job(active=False)

@file_explorer_bp.route('/api/files/auto_analyze/mobile/steps', methods=['GET'])
@requires_auth
@requires_permission('file_explorer')
def auto_analyze_mobile_steps():
    """The Auto Analyze step list for a folder, an Android backup or a bug
    report (core/auto_analyze_steps.py). `profile` is the examiner's choice;
    without it the folder's own content decides."""
    path = safe_path(request.args.get('path'))
    if not path or not (os.path.isdir(path) or os.path.isfile(path)):
        return jsonify({"success": False, "error": "Path not found or outside the permitted evidence directory."}), 400

    target_kind = folder_target_kind(path, request.args.get('profile'))
    default_steps, extra_steps = FOLDER_STEPS[target_kind]
    return jsonify({
        "success": True, "target_kind": target_kind, "step_labels": FOLDER_STEP_LABELS,
        "default_steps": default_steps, "extra_steps": extra_steps,
    })

@file_explorer_bp.route('/api/files/auto_analyze/mobile/start', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('case_folder')
def start_auto_analyze_mobile():
    global current_job
    with job_lock:
        if current_job["active"]:
            return jsonify({"success": False, "error": "Another job is already running station-wide - wait for it to finish or stop it first."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    path = safe_path(req.get('path'))
    case_folder = safe_path(req.get('case_folder')) if req.get('case_folder') else None
    requested_steps = req.get('steps') or []
    steps = [s for s in requested_steps if s in AUTO_ANALYZE_MOBILE_ALL_VALID_STEPS]

    if not path or not (os.path.isdir(path) or os.path.isfile(path)):
        update_job(active=False)
        return jsonify({"success": False, "error": "Path not found or outside the permitted evidence directory."}), 400
    if case_folder and not case_consolidated_path(case_folder):
        case_folder = None
    if not steps:
        update_job(active=False)
        return jsonify({"success": False, "error": "No valid steps selected."}), 400

    # dest_dir: EITHER the active case folder, or, with no case active, the
    # target's own containing directory - identical convention to Auto
    # Analyze's disk-image orchestrator (os.path.dirname() on a folder
    # path gives its PARENT, matching the same "never write into the exact
    # folder being analyzed" principle _resolve_analysis_output_dir()
    # already enforces everywhere else in this file).
    dest_dir = case_folder or os.path.dirname(path.rstrip(os.sep))

    requester_ip = _effective_client_ip()
    requester_user = getattr(g, 'forensic_user', None)

    thread = threading.Thread(
        target=execution_worker_auto_analyze_mobile,
        args=(path, dest_dir, steps, requester_ip, requester_user)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("auto_analyze_mobile_start", {"path": path, "steps": steps})
    return jsonify({"success": True, "message": f"Auto Analyze started - {len(steps)} step(s)."})


# mquire (Linux memory forensics, 2026-08-25) - Volatility3 above is
# Windows-only by deliberate scoping decision (see its own docstring:
# Linux/Mac need a symbol bank built from the exact source kernel, which a
# downstream station essentially never has). mquire sidesteps that entirely
# by reading BTF (BPF Type Format) type info and kallsyms symbol info that
# modern Linux kernels embed directly in the memory image itself - no
# external debug info needed at all. Confirmed live before writing this:
# built cleanly from source on this station's own real ARM64/Debian-trixie
# hardware (native compile, no cross-compilation), and fails gracefully
# (a real, readable error, not a crash) against a non-snapshot file.
#
# Scoped to x86_64 ("Intel", in mquire's own terminology) Linux targets
# ONLY for this v1 - confirmed directly against mquire's own source
# (src/architecture/ has exactly one implementation, intel/) that ARM/
# aarch64 target support doesn't exist yet, with no visible open issue or
# roadmap item for it either. This does NOT mean mquire can't run on this
# Pi's own ARM64 host - the analysis host and the memory dump's own
# architecture are two different things, and mquire runs here just fine;
# it just can't yet make sense of a memory dump that was itself captured
# from an ARM Linux target (another Pi, an embedded device, etc.) - not
# silently broken, just not offered, exactly like Volatility3's own
# Windows-only scoping above.
#
# A curated table allowlist, not the full ~14+N tables mquire exposes -
# matches this project's own established curation philosophy (Volatility3's
# plugin list right above, scalpel.conf's curated signature set, MVT's
# curated indicator set) and is a real security boundary too: the table
# name is passed directly into a SQL query string built by this app, so it
# must only ever come from this fixed server-side map, never an arbitrary
# client-supplied string - confirmed via mquire's own real table registry
# (src/bin/mquire/database/table_registry.rs) before picking this set, not
# guessed from documentation alone. mquire_diagnostics (a tool-health
# self-check table, not examiner-facing forensic content) is deliberately
# excluded entirely, matching Volatility3's own exclusion of Volatility3's
# purely-internal machinery from its curated plugin list.
MQUIRE_TABLES = {
    "os_version": {"table": "os_version", "label": "OS & Kernel Version"},
    "tasks": {"table": "tasks", "label": "Process List"},
    "network_connections": {"table": "network_connections", "label": "Network Connections"},
    "kernel_modules": {"table": "kernel_modules", "label": "Loaded Kernel Modules"},
    "memory_mappings": {"table": "memory_mappings", "label": "Process Memory Mappings"},
    "dmesg": {"table": "dmesg", "label": "Kernel Log (dmesg)"},
    "task_open_files": {"table": "task_open_files", "label": "Open File Handles"},
    "task_capabilities": {"table": "task_capabilities", "label": "Process Capabilities"},
    "task_ptrace_flags": {"table": "task_ptrace_flags", "label": "Ptrace Flags"},
    "ftrace_ops": {"table": "ftrace_ops", "label": "Function Tracing Hooks (ftrace)"},
    "kernel_module_mem_entries": {"table": "kernel_module_mem_entries", "label": "Kernel Module Memory Regions"},
    "network_interfaces": {"table": "network_interfaces", "label": "Network Interfaces"},
    "boot_time": {"table": "boot_time", "label": "System Boot Time"},
    "kallsyms": {"table": "kallsyms", "label": "Kernel Symbol Table"},
    "system_info": {"table": "system_info", "label": "General System Info"},
}
MQUIRE_QUERY_TIMEOUT_SECONDS = 1800  # matches Volatility3's own per-plugin timeout above - kallsyms/tasks can run long on a busy system's memory image


def execution_worker_mquire_scan(image_path, dest_dir, table_keys, source_ip=None, user=None):
    """Runs each requested mquire table query in turn against image_path -
    same overall shape as execution_worker_memory_forensics_scan() above
    (one real output file per query, a failing query records its own error
    and the scan continues rather than aborting), adapted for mquire's own
    CLI (`mquire query <snapshot> "SELECT * FROM <table>" -f json` instead
    of Volatility3's `-f <image> -r json <plugin>`)."""
    global current_job
    log_history = []

    def append_log(msg):
        if msg:
            log_history.append(msg)
            update_job(log="\n".join(log_history[-100:]))

    base_name = os.path.splitext(os.path.basename(image_path))[0]
    total = len(table_keys)
    completed = 0
    failed = 0

    try:
        update_job(format="mquire_scan", status="Initializing...", progress_percent=0.0,
                   transferred_bytes=0, total_bytes=total)
        append_log(f"[*] Starting mquire memory forensics scan of {image_path} ({total} table(s) requested)...")

        for key in table_keys:
            if snapshot_job()["status"] == "Stopped":
                append_log("[!] Stopped by user.")
                return

            info = MQUIRE_TABLES.get(key)
            if not info:
                append_log(f"[-] Skipping unrecognized table key '{key}'.")
                continue

            update_job(status=f"Querying {info['label']}...", transferred_bytes=completed + failed)
            append_log(f"[*] Querying {info['table']}...")

            try:
                res = subprocess.run(
                    [MQUIRE_BIN, "query", "--operating-system", "linux", "--architecture", "intel",
                     "-f", "json", image_path, f"SELECT * FROM {info['table']}"],
                    capture_output=True, text=True, timeout=MQUIRE_QUERY_TIMEOUT_SECONDS,
                )
            except subprocess.TimeoutExpired:
                failed += 1
                append_log(f"[-] {info['table']} timed out after {MQUIRE_QUERY_TIMEOUT_SECONDS}s.")
                continue
            except FileNotFoundError:
                append_log("[-] mquire is not installed on this station. Check Settings > Service Controls & Diagnostics > Tool Versions.")
                update_job(status="Failed")
                return

            identity = {"source_type": "real_fs", "path": image_path, "name": os.path.basename(image_path)}
            tool_label = f"mquire {info['table']}"

            if res.returncode != 0 or not res.stdout.strip():
                failed += 1
                err = (res.stderr or res.stdout or "Unknown mquire error.").strip()
                append_log(f"[-] {info['table']} failed: {err[:300]}")
                _record_analysis_result(dest_dir, identity, tool_label, "FAILED", err, run_by=user)
                continue

            out_path = os.path.join(dest_dir, f"{base_name}_mquire_{key}.json")
            with open(out_path, 'w', encoding='utf-8') as f:
                f.write(res.stdout)
            _auto_tag_case_artifact(dest_dir, out_path)

            try:
                rows = json.loads(res.stdout)
                row_count = len(rows) if isinstance(rows, list) else 0
            except (ValueError, TypeError):
                row_count = 0

            completed += 1
            summary = f"{row_count} row(s)"
            _record_analysis_result(dest_dir, identity, tool_label, summary, res.stdout[:20000], run_by=user)
            log_chain_of_custody("mquire_scan", {
                "image_path": image_path, "table": info["table"], "row_count": row_count,
                "output_path": out_path,
            }, source_ip=source_ip, user=user)
            append_log(f"[+] {info['table']} complete - {summary} -> {out_path}")

        update_job(status="Completed Successfully" if failed == 0 or completed > 0 else "Failed",
                  progress_percent=100.0, transferred_bytes=completed + failed)
        append_log(f"[+] Scan complete: {completed} table(s) succeeded, {failed} failed.")
    except Exception as e:
        update_job(status="Failed")
        append_log(f"[-] Execution Exception: {str(e)}")
    finally:
        update_job(active=False)

@file_explorer_bp.route('/api/files/memory/start_mquire_scan', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
@refuses_closed_case_work('destination_dir', 'path')
def start_mquire_scan():
    global current_job
    with job_lock:
        if current_job["active"]:
            return jsonify({"success": False, "error": "Another job is already running station-wide - wait for it to finish or stop it first."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    image_path = safe_path(req.get('path'))
    dest_dir = safe_path((req.get('destination_dir') or EVIDENCE_ROOT))
    table_keys = [k for k in (req.get('tables') or []) if k in MQUIRE_TABLES]

    if not image_path or not os.path.isfile(image_path):
        update_job(active=False)
        return jsonify({"success": False, "error": "Memory image file not found or outside the permitted evidence directory."}), 400
    if not dest_dir or not os.path.isdir(dest_dir):
        update_job(active=False)
        return jsonify({"success": False, "error": "Destination directory not found or outside the permitted evidence directory."}), 400
    if not table_keys:
        update_job(active=False)
        return jsonify({"success": False, "error": "Select at least one table to query."}), 400

    update_job(
        format="mquire_scan", progress_percent=0.0, speed_mbps=0.0,
        transferred_bytes=0, total_bytes=len(table_keys), status="Initializing...",
        log=f"[*] Initializing mquire memory forensics scan of {image_path}..."
    )

    # Captured now, in the real request thread - the worker runs in a
    # background daemon thread with no Flask request context (request/g
    # would raise RuntimeError if touched directly there) - the same
    # capture-before-spawn treatment this project has already hit and fixed
    # more than once for other background-thread log calls.
    requester_ip = _effective_client_ip()
    requester_user = getattr(g, 'forensic_user', None)

    thread = threading.Thread(
        target=execution_worker_mquire_scan,
        args=(image_path, dest_dir, table_keys, requester_ip, requester_user)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("mquire_scan_start", {"image_path": image_path, "tables": table_keys, "destination": dest_dir})
    return jsonify({"success": True, "message": "mquire memory forensics scan started."})

# --- F2FS filesystem browsing: kernel-native read-only mount + a bindfs
# ownership-remap layer on top, real-fs File Explorer browses the result.
#
# Sleuth Kit / pytsk3 has no F2FS driver at all - a real, disclosed gap
# already flagged elsewhere in this app's own history (the multi-partition
# tree-rendering work), and F2FS is a common on-disk filesystem for a rooted
# "physical" Android acquisition's own data partition. Since Sleuth Kit can't
# open it, this doesn't hand-roll an F2FS parser either - it mounts the
# filesystem read-only through the deployed station's own kernel F2FS driver
# (confirmed compiled directly into the kernel, not a loadable module - see
# /proc/filesystems), producing an ordinary real directory tree that's then
# browsed/extracted/hashed through the EXACT same real-filesystem File
# Explorer routes every other real folder already uses - zero new browsing
# code needed, the same "reuse everything downstream of the mount point"
# payoff already established for BitLocker/LUKS/VeraCrypt-decrypted volumes.
#
# Deliberately lives here, not in routes/acquisition.py alongside BitLocker/
# LUKS/VeraCrypt - those three ALSO serve a live-device pre-acquisition-
# unlock role (_resolve_acquisition_source() in that file), which is why
# their unlock logic has to live wherever acquisition's own source-
# resolution code lives. F2FS has no equivalent acquisition-source angle at
# all - dd/dc3dd image a raw device/partition identically regardless of
# what filesystem sits on top of it, so there's nothing for an "unlock this
# live F2FS device before imaging" flow to even mean. F2FS mounting exists
# purely to make an ALREADY-ACQUIRED image's F2FS content browsable, which
# is squarely this file's own domain (real-fs routes + their context-menu
# wiring already live here) - scoped to an already-acquired image file only
# in this pass, not a live-device variant (Live Device Preview's own ACL-
# grant mechanism can't reach F2FS either, since that's also pytsk3-based;
# a live-device F2FS preview would need its own separate mechanism, not
# built here - disclosed as a real, deliberate scope boundary, not silently
# left out).
#
# Two-layer mount, not one, because F2FS - unlike the FAT/exFAT volumes
# BitLocker/VeraCrypt decrypt into - is a genuine Linux-native filesystem
# with REAL per-inode Unix ownership baked into its own on-disk structure
# (no uid=/gid=-style mount-option override exists for it, unlike FAT's own
# driver). A rooted Android device's own userdata partition is full of files
# owned by various Android AID_* UIDs, many mode 0700 and owned by an app's
# own UID - genuinely unreadable to this app's own unprivileged service
# account through a plain read-only kernel mount alone. Mounting read-write
# to chown everything would risk the F2FS driver performing its own
# housekeeping writes (journal replay, etc.) that alter the ALREADY-ACQUIRED
# image file's own bytes - unacceptable for evidence integrity, and ruled
# out for exactly that reason before this was built. bindfs (confirmed a
# real Debian trixie/arm64 package, github.com/mpartel/bindfs, GPL-2.0)
# solves this correctly: mounted read-only on TOP of the (also read-only)
# kernel F2FS mount, it presents every file as owned by this app's own
# service account with a fixed readable mode, entirely at the FUSE
# presentation layer - it never writes anything back to the F2FS mount
# underneath it, so the acquired image's own bytes are never touched either
# way. -o allow_other (the same FUSE option BitLocker's dislocker mount
# already needs and already has enabled system-wide via /etc/fuse.conf,
# install.py's own user_allow_other setting from that earlier work) is what
# lets this app's own unprivileged process actually read through the mount,
# since bindfs itself runs as root via sudo.
F2FS_MOUNT_STAGING_ROOT = os.path.join(INSTALL_DIR, ".f2fs_mounts")
f2fs_lock = threading.Lock()
active_f2fs_mounts = {}  # mount_id -> {raw_dir, browse_dir, loop_device, image_path, offset, mounted_at}
# Tracks a browse_dir that a call to _f2fs_mount() has already claimed but
# hasn't finished mounting yet - closes a real, narrow TOCTOU race found
# during a 2026-09-09 systematic sweep: browse_dir's own os.path.exists()
# pre-flight check has no lock held across the multi-subprocess sequence
# (losetup/mount/bindfs) that follows before browse_dir is actually
# created, so two genuinely concurrent requests for the identical
# image+destination+offset could both pass the early check and end up
# double-mounting onto the same browse_dir. Never a crash/security issue
# (both racing mounts would present identical read-only content), just a
# real bookkeeping/resource-leak risk - see the dated CLAUDE.md section for
# the full investigation.
_f2fs_browse_dirs_in_progress = set()

def _f2fs_cleanup_dirs(*dirs):
    for d in dirs:
        try:
            os.rmdir(d)
        except OSError:
            pass

def _f2fs_teardown_raw(raw_dir, loop_device):
    """Best-effort: unmount the kernel F2FS mount and detach its loop device
    (if one was attached for a nonzero partition offset), used both by a
    mid-setup failure's own cleanup and by a normal _f2fs_unmount()."""
    try:
        subprocess.run(["sudo", "/bin/umount", raw_dir], capture_output=True, timeout=15)
    except Exception:
        pass
    if loop_device:
        try:
            subprocess.run(["sudo", "/sbin/losetup", "-d", loop_device], capture_output=True, timeout=10)
        except Exception:
            pass
    _f2fs_cleanup_dirs(raw_dir)

def _f2fs_mount(image_path, offset, destination_dir):
    """Mounts an already-acquired image's F2FS partition/volume read-only via
    the kernel's own F2FS driver, then layers a read-only bindfs mount on top
    so this app's own unprivileged process can actually read it (see the
    module-level comment above for why both layers are needed).

    `offset` is the byte offset of the F2FS filesystem's own start within
    `image_path` - 0 for a whole-image F2FS filesystem, or a real partition's
    own byte offset within a larger multi-partition raw disk image (the same
    byte-offset convention BitLocker/LUKS/VeraCrypt's own image-file unlock
    flow already uses).

    `destination_dir` is normally the active case's own folder (mirroring
    every other job-launching route in this app) - the resulting browsable
    directory is created as a fresh subfolder of it
    ({destination_dir}/{image_basename}_f2fs_mounted/), refusing (not
    silently overwriting) if that folder already exists. Since this folder
    is a real path under EVIDENCE_ROOT from the moment it's created, the
    existing real-fs File Explorer routes (safe_path()-sandboxed) already
    browse it with zero code changes - no new browsing/trust-registry
    mechanism needed, unlike BitLocker/LUKS/VeraCrypt's own decrypted-
    sources registry (which exists specifically because THEIR decrypted
    output lives outside EVIDENCE_ROOT and feeds pytsk3 image-mode routes
    instead).

    Returns (success, mount_id_or_None, browse_dir_or_None, error_or_None).
    """
    validated_image = safe_path(image_path)
    if not validated_image or not os.path.isfile(validated_image):
        return False, None, None, "Image file not found or outside the permitted evidence directory."
    validated_dest = safe_path(destination_dir)
    if not validated_dest or not os.path.isdir(validated_dest):
        return False, None, None, "Destination directory not found or outside the permitted evidence directory."
    try:
        offset = int(offset or 0)
    except (TypeError, ValueError):
        return False, None, None, "Invalid partition offset."
    if offset < 0:
        return False, None, None, "Invalid partition offset."

    browse_dir = os.path.join(validated_dest, f"{os.path.basename(validated_image)}_f2fs_mounted")

    # The atomic check-and-reserve: both the existence check and the
    # in-progress-set membership check happen under the SAME lock
    # acquisition as the reservation itself, so two concurrent callers can
    # never both pass this gate for the same browse_dir - unlike a bare
    # os.path.exists() check with no lock, which is exactly the race this
    # closes (see _f2fs_browse_dirs_in_progress's own module-level comment).
    # The reservation is released in the finally block below regardless of
    # how the actual mount attempt turns out.
    with f2fs_lock:
        if os.path.exists(browse_dir) or browse_dir in _f2fs_browse_dirs_in_progress:
            return False, None, None, "A mount folder for this image already exists here - unmount the existing one first (see Active F2FS Mounts above), or choose a different destination."
        _f2fs_browse_dirs_in_progress.add(browse_dir)
    try:
        return _f2fs_do_mount(validated_image, offset, browse_dir)
    finally:
        with f2fs_lock:
            _f2fs_browse_dirs_in_progress.discard(browse_dir)

def _f2fs_do_mount(validated_image, offset, browse_dir):
    """The actual mount sequence (losetup for offset>0, mount, bindfs) -
    factored out of _f2fs_mount() so that function's own reservation-release
    try/finally doesn't need to re-indent this entire body. Every line here
    is unchanged from before the 2026-09-09 double-mount-race fix; only the
    caller's own validation/reservation wrapping around it changed."""
    os.makedirs(F2FS_MOUNT_STAGING_ROOT, exist_ok=True)
    mount_id = uuid.uuid4().hex
    raw_dir = os.path.join(F2FS_MOUNT_STAGING_ROOT, mount_id)
    os.makedirs(raw_dir, exist_ok=False)

    loop_device = None
    if offset > 0:
        # A plain `mount -o loop` only auto-attaches a loop device covering
        # the WHOLE file - for a partition sitting partway through a larger
        # multi-partition image, a loop device must be created first at the
        # exact byte offset (mirrors _luks_unlock()'s own identical pattern
        # for the exact same reason).
        try:
            res = subprocess.run(
                ["sudo", "/sbin/losetup", "-o", str(offset), "--show", "-f", validated_image],
                capture_output=True, text=True, timeout=30,
            )
        except subprocess.TimeoutExpired:
            _f2fs_cleanup_dirs(raw_dir)
            return False, None, None, "losetup timed out."
        except FileNotFoundError:
            _f2fs_cleanup_dirs(raw_dir)
            return False, None, None, "losetup is not available on this station."
        if res.returncode != 0 or not res.stdout.strip():
            _f2fs_cleanup_dirs(raw_dir)
            err = (res.stderr or res.stdout or "Unknown losetup error.").strip()
            return False, None, None, f"Could not create a loop device at this offset: {err[:300]}"
        loop_device = res.stdout.strip()
        mount_target = loop_device
        mount_opts = "ro"
    else:
        mount_target = validated_image
        mount_opts = "ro,loop"

    try:
        res = subprocess.run(
            ["sudo", "/bin/mount", "-o", mount_opts, "-t", "f2fs", mount_target, raw_dir],
            capture_output=True, text=True, timeout=30,
        )
    except subprocess.TimeoutExpired:
        if loop_device:
            subprocess.run(["sudo", "/sbin/losetup", "-d", loop_device], capture_output=True, timeout=10)
        _f2fs_cleanup_dirs(raw_dir)
        return False, None, None, "mount timed out - the image may be very large or the device unresponsive."
    if res.returncode != 0:
        if loop_device:
            subprocess.run(["sudo", "/sbin/losetup", "-d", loop_device], capture_output=True, timeout=10)
        _f2fs_cleanup_dirs(raw_dir)
        err = (res.stderr or res.stdout or "Unknown mount error.").strip()
        return False, None, None, f"Mount failed - is this really an F2FS filesystem/partition at this offset? {err[:300]}"

    os.makedirs(browse_dir, exist_ok=True)
    try:
        res = subprocess.run(
            [
                "sudo", "/usr/bin/bindfs",
                f"--force-user={_SERVICE_ACCOUNT_NAME}", f"--force-group={_SERVICE_ACCOUNT_NAME}",
                "-p", "0555", "-r", "-o", "allow_other",
                raw_dir, browse_dir,
            ],
            capture_output=True, text=True, timeout=30,
        )
    except subprocess.TimeoutExpired:
        _f2fs_teardown_raw(raw_dir, loop_device)
        _f2fs_cleanup_dirs(browse_dir)
        return False, None, None, "bindfs timed out."
    except FileNotFoundError:
        _f2fs_teardown_raw(raw_dir, loop_device)
        _f2fs_cleanup_dirs(browse_dir)
        return False, None, None, "bindfs is not installed on this station. Run 'sudo apt-get install bindfs' first."
    if res.returncode != 0 or not os.path.ismount(browse_dir):
        _f2fs_teardown_raw(raw_dir, loop_device)
        _f2fs_cleanup_dirs(browse_dir)
        err = (res.stderr or res.stdout or "Unknown bindfs error.").strip()
        return False, None, None, f"Could not present the mounted filesystem for browsing: {err[:300]}"

    with f2fs_lock:
        active_f2fs_mounts[mount_id] = {
            "raw_dir": raw_dir,
            "browse_dir": browse_dir,
            "loop_device": loop_device,
            "image_path": validated_image,
            "offset": offset,
            "mounted_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
    return True, mount_id, browse_dir, None

def _f2fs_unmount(mount_id):
    """Unmounts and cleans up an F2FS mount (the bindfs presentation layer
    first, then the underlying kernel F2FS mount, then any loop device).
    Safe to call more than once for the same id - a second call just finds
    nothing left to do, matching every other _*_lock()/_*_unmount() function
    in this app (_dislocker_lock, _luks_lock, _veracrypt_lock)."""
    if not mount_id:
        return True, None
    with f2fs_lock:
        info = active_f2fs_mounts.pop(mount_id, None)
    if not info:
        return True, None
    try:
        subprocess.run(["sudo", "/bin/umount", info["browse_dir"]], capture_output=True, timeout=15)
    except Exception:
        pass
    _f2fs_teardown_raw(info["raw_dir"], info.get("loop_device"))
    _f2fs_cleanup_dirs(info["browse_dir"])
    return True, None

def _f2fs_startup_mount_reconciliation():
    """One-shot check at process start, not a recurring sweep -
    active_f2fs_mounts is always empty at a fresh process start, so any real
    F2FS/bindfs mount already active under F2FS_MOUNT_STAGING_ROOT at this
    exact moment can only be a leftover from a prior crashed/restarted
    process. Never auto-unmounted here (a real, if unlikely, unrelated cause
    could theoretically explain it) - only logged, matching this app's own
    already-established disclose-don't-silently-act posture for exactly this
    situation (see _luks_startup_loop_device_reconciliation())."""
    try:
        res = subprocess.run(["mount"], capture_output=True, text=True, timeout=10)
    except Exception:
        return
    for line in (res.stdout or "").splitlines():
        if F2FS_MOUNT_STAGING_ROOT in line:
            log_chain_of_custody("f2fs_mount_orphan_detected", {"mount_line": line.strip()})

_f2fs_startup_mount_reconciliation()

@file_explorer_bp.route('/api/files/f2fs/detect_image', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def f2fs_detect_image():
    req = request.get_json() or {}
    image_path = safe_path(req.get('image_path'))
    if not image_path or not os.path.isfile(image_path):
        return jsonify({"success": False, "error": "Image file not found or outside the permitted evidence directory."}), 400
    try:
        offset = int(req.get('offset') or 0)
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid offset."}), 400
    is_f2fs = detect_f2fs(image_path, offset=offset)
    return jsonify({"success": True, "is_f2fs": is_f2fs})

@file_explorer_bp.route('/api/files/f2fs/mount_image', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def f2fs_mount_image_route():
    req = request.get_json() or {}
    image_path = req.get('image_path')
    offset = req.get('offset', 0)
    destination_dir = req.get('destination_dir') or EVIDENCE_ROOT
    success, mount_id, browse_dir, error = _f2fs_mount(image_path, offset, destination_dir)
    if not success:
        return jsonify({"success": False, "error": error}), 400
    log_chain_of_custody("f2fs_mount", {"image_path": image_path, "offset": offset, "mount_id": mount_id, "mount_point": browse_dir})
    return jsonify({"success": True, "mount_id": mount_id, "mount_point": browse_dir})

@file_explorer_bp.route('/api/files/f2fs/unmount', methods=['POST'])
@requires_auth
@requires_permission('file_explorer')
def f2fs_unmount_route():
    req = request.get_json() or {}
    mount_id = req.get('mount_id')
    success, error = _f2fs_unmount(mount_id)
    if not success:
        return jsonify({"success": False, "error": error}), 500
    log_chain_of_custody("f2fs_unmount", {"mount_id": mount_id})
    return jsonify({"success": True})

@file_explorer_bp.route('/api/files/f2fs/status', methods=['GET'])
@requires_auth
def f2fs_status_route():
    with f2fs_lock:
        mounts = [
            {
                "mount_id": mid,
                "image_path": info["image_path"],
                "offset": info["offset"],
                "mount_point": info["browse_dir"],
                "mounted_at": info["mounted_at"],
            }
            for mid, info in active_f2fs_mounts.items()
        ]
    return jsonify({"success": True, "mounts": mounts})

