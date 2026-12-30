"""Reporting: chain-of-custody log viewing/export, station-wide report
export defaults + custom Report Template Builder + report branding
(Settings > Case & Reporting's actual save targets, even though they're
reached from Settings), report/load + report/save (the loaded-case JSON
editor), the case-notes/attach/discover cluster, and the ~2,500-line PDF/
HTML report-builder helper block (REPORT_TEMPLATES/REPORT_SECTION_BLOCKS,
every _draw_pdf_*/_html_* drawing helper, and /api/export_report itself).

/api/report/load and /api/report/save moved here from routes/
file_explorer.py (Step 6 left them behind deliberately - they're
reporting-permission-gated, not file_explorer-gated). The cases/
discover_files, attach_file, notes/add, notes/edit cluster moved here
from app.py rather than routes/case_management.py - every one of them is
reporting-permission-gated, and discover_case_files()'s own
_discover_case_files() helper is also called directly by this file's own
report-building code (_collect_case_kml_files), so keeping the cluster
here avoids forcing that helper into core/ just to satisfy one caller
outside reporting.

reportlab imports stay exactly as lazy/local as they were in app.py -
never hoisted to module level - so a missing reportlab install only
breaks report *export*, not this blueprint's registration.

Part of the app.py -> core/ + routes/ split. See the dated CLAUDE.md
entry for this refactor.
"""
import os
import re
import io
import csv
import time
import json
import sqlite3
import datetime
import html
import uuid
import math
import base64
import hashlib
import subprocess
import threading
import shutil
import stat
import zipfile
import fnmatch
import contextvars
import functools
import itertools
# defusedxml, not the bare stdlib xml.etree.ElementTree - _parse_kml_placemarks()
# below parses KML files that may be hand-edited or third-party (not
# necessarily ones this app generated itself), and defusedxml is a drop-in
# replacement (same fromstring()/ParseError/.iter()/.tag surface - confirmed
# ParseError is literally the identical class, re-exported) that rejects
# entity declarations outright rather than relying on whichever libexpat
# happens to be bundled with the deployed Python to have its own billion-
# laughs/XXE protections active (2026-08-22 security audit, Informational
# finding, closed 2026-08-25 - both attack classes were empirically
# confirmed already blocked by the Pi's real installed libexpat 2.8.2
# before this change, but that's an environmental property this app has no
# control over and shouldn't depend on staying true forever).
import defusedxml.ElementTree as ET
import urllib.request

from flask import Blueprint, jsonify, request, g, send_file, Response

from core.errors import friendly_error
from core.geo_utils import _exif_datetime_to_iso
from core.auth import requires_auth, requires_permission, get_current_user_permissions, _effective_client_ip
from core.folder_manifest import MAX_NAMED, verify_listed_files
from core.image_io import open_media_to_hash
from core.paths import (
    safe_path, log_chain_of_custody, case_consolidated_path,
    classify_extension, classify_case_role, classify_case_role_at, sanitize_case_slug, format_epoch,
    is_bulk_tool_output_dir, acquisition_output_location, acquisition_verification_target,
    path_is_within,
)
from core.config import (
    EVIDENCE_ROOT, INSTALL_DIR, COC_LOG_FILE, HISTORY_FILE, ALLOWED_HASH_ALGOS,
    load_runtime_config, save_runtime_config, serializes_config_writes,
    get_report_defaults, get_custom_case_fields, get_app_version,
)
from core.jobs import (mark_job_slot_claimed, _read_case_file, _write_case_file, current_job, job_lock, update_job,
                       snapshot_job, CaseFileUnreadable, case_write_lock, serialize_case_writes,
                       is_case_record_path)
from core.case_file import refuses_read_only_case
from core.pdf_text import visual_order
from core.windows_activity_utils import format_seconds
from core import report_charts
from core.report_blocks import overview_blocks, activity_blocks
from core.report_insights import build_report_insights
from core.report_events import (RECOVERY_TOOLS, continued_passes, evidence_item_count, method_facts, run_line, source_facts, source_summary,
                                split_events, tool_label)
from core.windows_zones import WINDOWS_ZONES
from core.redaction import Redactor, RedactionError, REDACTION_MARK
from core.case_index_db import (
    NOT_AN_EXTRACTED_COPY,
    _tags_for_paths, _analysis_results_for_paths, _auto_tag_case_artifact,
    _case_index_open_readonly, list_case_folders, correlate_contacts,
    CONTACT_CORRELATION_COMM_TYPES, CONTACT_CORRELATION_EMAIL_COMM_TYPES,
    _extract_raw_counterpart_candidates, _extract_email_counterparts, normalize_phone_number,
    _comm_content_preview, tagged_real_fs_paths_for_case, derive_examiner_display,
    compute_case_analysis_coverage, ensure_examiner_recorded,
    _build_evidence_id_resolvers, _resolve_row_evidence_id,
    collect_case_analysis_findings, CaseIndexUnavailable, CaseFolderUnavailable,
)
# One of the few deliberate routes->routes imports in this app (the others:
# acquisition->image_browser, mobile->acquisition). CLAUDE.md documents
# PARSED_ARTIFACT_TYPE_LABELS as already having one twin that must be kept in
# sync by hand - main.js's FILE_VIEWS_WEB_ARTIFACT_LABELS - so the exported
# Analysis Results section importing the existing map is strictly better than
# adding a THIRD copy here. routes/case_index.py imports nothing from this
# module (only mentions it in comments), so there is no cycle.
from routes.case_index import PARSED_ARTIFACT_TYPE_LABELS
from core.tsk_utils import (FAT_ACCESS_TIME_IS, FAT_TIME_IS, fat_volume_type, _tsk_walk, _tsk_resolve_filesystems, _tsk_open_fs,
                            TSK_MAX_TIMELINE_ENTRIES, ImageUnreadable, walk_incomplete_notes)

reporting_bp = Blueprint('reporting', __name__)

@reporting_bp.route('/api/settings/case_reporting', methods=['GET', 'POST'])
@requires_auth
@serializes_config_writes
def settings_case_reporting():
    if request.method == 'GET':
        cfg = load_runtime_config()
        return jsonify({
            "success": True,
            "report_defaults": cfg.get('report_defaults', {}),
            "custom_case_fields": cfg.get('custom_case_fields', []),
            "reporting_stats": cfg.get('reporting_stats', {}),
        })

    # GET is left ungated above - Reporting's Export pane reads these
    # defaults too, not just Settings - only the write path is
    # Settings-exclusive.
    if not get_current_user_permissions().get('settings', False):
        return jsonify({"success": False, "error": "Your account's user group doesn't have permission to perform this action."}), 403

    req = request.get_json() or {}
    cfg = load_runtime_config()

    if 'report_defaults' in req:
        incoming = req['report_defaults'] or {}
        # logo_path is deliberately not settable here - it's managed only
        # by /api/settings/report_logo (upload) and its /clear counterpart,
        # so this save path can never point it at an arbitrary path string.
        existing_logo = cfg.get('report_defaults', {}).get('branding', {}).get('logo_path', '')
        # A station default must never persist a dangling custom:<id>
        # reference (e.g. the template was deleted, or the value is just
        # garbage) - _resolve_template_ref() is the single source of truth
        # for what a template string resolves to, shared with export_report().
        incoming_template = incoming.get('template')
        if incoming_template in REPORT_TEMPLATES:
            stored_template = incoming_template
        elif isinstance(incoming_template, str) and incoming_template.startswith('custom:'):
            try:
                _resolve_template_ref(incoming_template, cfg)
                stored_template = incoming_template
            except ValueError:
                stored_template = 'standard'
        else:
            stored_template = 'standard'
        cfg['report_defaults'] = {
            "template": stored_template,
            "sections": {k: bool(v) for k, v in (incoming.get('sections') or {}).items()},
            "job_fields": {k: bool(v) for k, v in (incoming.get('job_fields') or {}).items()},
            "branding": {
                "header_text": (incoming.get('branding', {}).get('header_text') or '').strip()[:200],
                "logo_path": existing_logo,
                # Sign-off (2026-10-03): who the examiner is and what they
                # attest, so the exported report can be signed as-is.
                "examiner_qualifications": (incoming.get('branding', {}).get('examiner_qualifications') or '').strip()[:500],
                "attestation_text": (incoming.get('branding', {}).get('attestation_text') or '').strip()[:2000],
            },
            # Station-wide only (2026-09-08) - see export_report()'s own
            # comment on why this couldn't live inside job_fields/sections.
            "include_timeline_previews": bool(incoming.get('include_timeline_previews', False)),
        }

    if 'custom_case_fields' in req:
        # A field's key is what every case's own custom_fields dict is
        # actually keyed by - it must stay stable across a label rename, the
        # same "id never regenerates from a name change" precedent every
        # other custom-list feature in this app already follows (Custom
        # Report Templates/Keyword Lists/Hash Sets/YARA Rulesets/User
        # Groups). This one field previously didn't: the key was recomputed
        # fresh from the label on every single save, so renaming a field
        # silently orphaned (and then, on the case's next save, permanently
        # deleted - a full-object replace, not a merge, on the Reporting
        # side) every existing case's already-typed value for it. Fixed
        # 2026-08-25 - a field whose incoming key matches one already on
        # file keeps that exact key; only a genuinely new field (empty/
        # unrecognized key - addCustomFieldDefRow() in main.js always sends
        # '' for a brand-new row) gets a freshly-derived one. Never trusts
        # an arbitrary client-supplied key outright - it must already exist
        # in this station's own stored config, or it's treated as new.
        existing_keys = {f['key'] for f in cfg.get('custom_case_fields', [])}
        fields = []
        seen_keys = set()
        for f in (req['custom_case_fields'] or []):
            label = (f.get('label') or '').strip()[:60]
            if not label:
                continue
            incoming_key = (f.get('key') or '').strip()
            if incoming_key and incoming_key in existing_keys and incoming_key not in seen_keys:
                key = incoming_key
            else:
                base_key = re.sub(r'[^a-z0-9_]+', '_', label.lower()).strip('_') or 'field'
                key = base_key
                n = 2
                while key in seen_keys:
                    key = f"{base_key}_{n}"
                    n += 1
            seen_keys.add(key)
            # Optional per-field default - seeded into every NEW case's own
            # custom_fields value at creation time (see create_case() in
            # routes/case_management.py), never retroactively applied to an
            # existing case's already-saved (possibly deliberately blank)
            # value.
            default_value = (f.get('default_value') or '').strip()[:200]
            fields.append({"key": key, "label": label, "default_value": default_value})
        cfg['custom_case_fields'] = fields

    if 'reporting_stats' in req:
        # Which stat cards Reporting's header row shows, station-wide - an
        # unrecognized/stale key (e.g. from a station on an older version
        # that hasn't picked up a newly-added stat definition, or the
        # reverse) is silently dropped rather than stored, so a bad value
        # here can never make /api/reporting/stats choke later. Order is
        # preserved (not sorted) - it's also render order for the row.
        incoming_enabled = (req['reporting_stats'] or {}).get('enabled') or []
        cfg['reporting_stats'] = {
            "enabled": [k for k in incoming_enabled if k in REPORTING_STAT_KEYS]
        }

    save_runtime_config(cfg)
    return jsonify({"success": True})

# Reporting's own header-row "stat cards" (Total Cases, Active Cases,
# Evidence Items, Reports Exported, ...) - station-wide, examiner-selected
# via Settings > Case & Reporting. REPORTING_STAT_DEFINITIONS is the single
# source of truth both the computation below AND the Settings picker read
# from (a GET route, not a second hardcoded JS copy - this app already got
# bitten once by exactly that duplication, see Auto Analyze's own step
# registry / GET /api/image/auto_analyze/steps for the identical fix).
REPORTING_STAT_DEFINITIONS = [
    {"key": "total_cases", "label": "Total Cases",
     "description": "Every case on this station, with a status breakdown (Open/In Progress/In Review/On Hold/Closed/Archived)."},
    {"key": "active_cases", "label": "Active Cases",
     "description": "Cases not yet marked Closed or Archived - work still open."},
    {"key": "evidence_items", "label": "Evidence Items",
     "description": "Different evidence items acquired, across every case. Two copies of one phone count once, and recovery runs are not counted."},
    {"key": "reports_exported", "label": "Reports Exported",
     "description": "PDF/HTML report exports logged station-wide. Only counts exports made after this stat "
                     "shipped (2026-09-03) - report exports weren't logged to the audit trail before then, "
                     "so there's no earlier history to retroactively count."},
    {"key": "tags_flagged", "label": "Tags/Notable Items Flagged",
     "description": "Every item tagged 'Notable Item' (or any other tag an examiner marked Notable) across "
                     "every case's own per-case analysis index, station-wide. Only counts cases that already "
                     "have an index (opened the moment anything is first tagged/scanned/triage-run) - a case "
                     "that's never had any of those actions run has no index yet and contributes 0, not an error."},
]
# "Cases Needing Migration" was removed here on 2026-09-15 along with the rest
# of legacy-case support. A saved station config may still list the key; the
# loop below already skips an unrecognised key silently, which is exactly the
# case this was written for ("a stale saved key shouldn't be able to break the
# whole row") - so a station that had the stat enabled simply stops showing it.
REPORTING_STAT_KEYS = {d["key"] for d in REPORTING_STAT_DEFINITIONS}
# Every existing station's saved config predates this feature and has no
# 'reporting_stats' key at all - defaulting to just total_cases (the one
# stat that already existed) means a station's Reporting header looks
# exactly the same after an update as before it, matching this app's own
# established "a brand-new toggle defaults to preserving today's behavior,
# not silently expanding it" precedent (see report_defaults.sections'
# geolocation key, defaulted unchecked for the identical reason).
REPORTING_STATS_DEFAULT_ENABLED = ["total_cases"]

# Throttled the same interval/reasoning as core/auth.py's LAST_LOGIN_
# PERSIST_INTERVAL and core/case_index_db.py's own _artifact_backfill_
# last_run - a real, live-measured cost on this station's own NFS-backed
# evidence storage (~15s across 9 real cases, one SQLite connection opened
# per case), confirmed directly via a standalone timing script BEFORE this
# throttle shipped, not assumed. Without it, enabling this one stat roughly
# doubled Reporting's own header-row load time on the deployed station (a
# separate, real, live-measured ~24s already comes from the shared
# list_case_folders() walk every other stat here already pays - a pre-
# existing, already-documented cost this throttle does NOT address, since
# it's shared by every stat, not specific to this one). A plain in-memory
# cache, resets on restart (a restart just means the next call pays the
# real cost once, harmless) - a newly-tagged item can take up to 5 minutes
# to be reflected here, an accepted tradeoff for a header stat, matching
# this app's own established eventual-consistency precedent for exactly
# this class of problem.
_TAGS_FLAGGED_CACHE_INTERVAL_SECONDS = 300
_tags_flagged_cache = {"value": 0, "computed_at": 0.0}

def _count_notable_tagged_items_station_wide(cases):
    """Sums COUNT(*) of tagged_items joined to a notable=1 tag, across every
    case's own per-case SQLite index - station-wide, not scoped to whichever
    case happens to be active. Takes the caller's own already-fetched
    list_case_folders() result rather than calling it again itself - a real,
    live-caught duplicate-walk bug from this stat's own first cut (confirmed
    directly: a cold-cache call paid for TWO separate list_case_folders()
    walks back to back, needlessly doubling an already-slow cost on this
    station's real NFS-backed storage). Skips a case with no index yet
    (nothing tagged/scanned there ever) via _case_index_open_readonly()'s own
    existing None-return convention, matching every other case-index reader
    in this file. Each connection is opened, queried, and closed per case
    rather than held open across the whole walk - these are small per-case
    files, and this mirrors _tags_for_paths()/_analysis_results_for_paths()'s
    own established one-connection-per-call pattern rather than a new one.

    See _TAGS_FLAGGED_CACHE_INTERVAL_SECONDS above for why this is throttled -
    a plain read path, so a rare double-compute right at the throttle
    window's own boundary (two concurrent requests both seeing a stale
    cache) is harmless, unlike a write-avoidance throttle."""
    now = time.time()
    if now - _tags_flagged_cache["computed_at"] < _TAGS_FLAGGED_CACHE_INTERVAL_SECONDS:
        return _tags_flagged_cache["value"]
    total = 0
    for c in cases:
        # One unreadable index must not take out a station-wide total that
        # spans every other case (2026-09-20). Before this guard, a single
        # corrupt file made the ENTIRE /api/reporting/stats response a 500 -
        # Total Cases, Active Cases and Evidence Items included, none of which
        # even consult the index. Proven live by planting this station's own
        # genuinely-malformed 2026-CASE-MOBILE-SWEEP index into a test case.
        # Skipping is right here specifically because this is an at-a-glance
        # dashboard total, not an examination result: the alternative - failing
        # the whole tile - hides 23 readable cases to report on 1 broken one.
        # The per-case readers deliberately do NOT skip; they raise, so an
        # examiner looking AT that case is told its index is damaged rather
        # than shown a confident zero.
        try:
            conn = _case_index_open_readonly(c.get("case_folder"))
        # CaseFolderUnavailable too: a case whose folder vanished between
        # list_case_folders() and this walk (an unmounted share, a deleted
        # case) must not fail a station-wide total covering every other one.
        except (CaseIndexUnavailable, CaseFolderUnavailable):
            continue
        if not conn:
            continue
        try:
            row = conn.execute(
                "SELECT COUNT(*) FROM tagged_items ti JOIN tags ON ti.tag_id = tags.id "
                f"WHERE tags.notable = 1 AND {NOT_AN_EXTRACTED_COPY}"
            ).fetchone()
            total += (row[0] if row else 0)
        except sqlite3.DatabaseError:
            # Corruption can also surface at query time rather than at open,
            # e.g. when only one page/table is damaged.
            continue
        finally:
            conn.close()
    _tags_flagged_cache["value"] = total
    _tags_flagged_cache["computed_at"] = now
    return total


def _compute_reporting_stats(enabled_keys):
    """Computes only the requested stat keys. total_cases/active_cases/
    evidence_items/tags_flagged all share ONE list_case_folders() walk
    rather than one per stat (tags_flagged included specifically to fix a
    real, live-caught duplicate-walk bug - see that function's own
    docstring); reports_exported reads the chain-of-
    custody log once, only if actually enabled. tags_flagged additionally
    opens each case's own per-case SQLite index only if actually enabled (a
    real per-case-DB cost the other stats don't have, throttled - see
    _TAGS_FLAGGED_CACHE_INTERVAL_SECONDS above). One unrecognized/removed key
    is silently skipped, never a 500 - this stays out of the request's own
    validation, since a stale saved key shouldn't be able to break the whole
    row."""
    stats = []
    needs_cases = any(k in enabled_keys for k in (
        "total_cases", "active_cases", "evidence_items", "tags_flagged",
    ))
    cases = list_case_folders() if needs_cases else []

    for key in enabled_keys:
        if key not in REPORTING_STAT_KEYS:
            continue
        definition = next(d for d in REPORTING_STAT_DEFINITIONS if d["key"] == key)
        entry = {"key": key, "label": definition["label"]}
        if key == "total_cases":
            # One bucketing rule now that every listed case is consolidated
            # (2026-09-15). This used to special-case an unmigrated case into a
            # "Legacy (Not Yet Migrated)" bucket while active_cases below
            # counted the same case as Open - so the two stats disagreed about
            # whether it was active. Removing the second schema removed the
            # disagreement rather than papering over it.
            counts = {}
            for c in cases:
                status = c.get("case_status") or "Open"
                counts[status] = counts.get(status, 0) + 1
            entry["value"] = len(cases)
            entry["breakdown"] = counts
        elif key == "active_cases":
            entry["value"] = sum(1 for c in cases if (c.get("case_status") or "Open") not in ("Closed", "Archived"))
        elif key == "evidence_items":
            entry["value"] = sum((c.get("evidence_item_count") or 0) for c in cases)
        elif key == "reports_exported":
            coc_entries = _read_coc_entries(limit=None)
            entry["value"] = sum(1 for e in coc_entries if e.get("action") == "report_exported")
        elif key == "tags_flagged":
            entry["value"] = _count_notable_tagged_items_station_wide(cases)
        stats.append(entry)
    return stats

@reporting_bp.route('/api/reporting/stats/registry', methods=['GET'])
@requires_auth
def reporting_stats_registry():
    return jsonify({"success": True, "stats": REPORTING_STAT_DEFINITIONS})

@reporting_bp.route('/api/reporting/stats', methods=['GET'])
@requires_auth
def reporting_stats():
    cfg = load_runtime_config()
    enabled = (cfg.get('reporting_stats', {}) or {}).get('enabled') or REPORTING_STATS_DEFAULT_ENABLED
    enabled = [k for k in enabled if k in REPORTING_STAT_KEYS] or REPORTING_STATS_DEFAULT_ENABLED
    try:
        return jsonify({"success": True, "stats": _compute_reporting_stats(enabled)})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

CUSTOM_REPORT_TEMPLATE_NAME_MAX = 80

def _custom_report_template_from_payload(req):
    """Validates and normalizes a create/update payload for a custom report
    template into the stored record shape (minus id/created_at, which the
    caller fills in - id in particular never changes across an update, see
    the PUT handler below). Returns (record_dict, None) or (None,
    error_message) - caller decides the HTTP status for an error.

    Unknown section keys are rejected outright (400) rather than silently
    dropped, since accepting them would let stale/malformed client state
    corrupt storage. Any known block missing from the payload is
    defensively auto-filled (default title, enabled) rather than rejected -
    every stored record is expected to always cover every key in
    REPORT_SECTION_BLOCKS (currently 17 - what the builder UI edits, and
    what _resolve_section_order() reads; deliberately not hardcoded here a
    second time, since this exact count has already drifted stale twice
    before as new report sections were added), so this is a self-healing
    default a slightly-out-of-date client shouldn't be punished for."""
    name = (req.get('name') or '').strip()[:CUSTOM_REPORT_TEMPLATE_NAME_MAX]
    if not name:
        return None, "Template name is required."

    by_key = {}
    for entry in (req.get('sections') or []):
        key = entry.get('key')
        if key not in _REPORT_SECTION_BLOCK_MAP:
            return None, f"Unknown report section '{key}'."
        block = _REPORT_SECTION_BLOCK_MAP[key]
        row = {
            "key": key,
            "title": (entry.get('title') or '').strip()[:120],
            "enabled": bool(entry.get('enabled', True)),
        }
        # source_field only ever stored for a remappable block, and only if
        # it's actually one of the recognized narrative fields - an
        # unrecognized value (stale client, hand-edited request) falls back
        # to the block's own default rather than being rejected outright,
        # matching this function's existing self-healing posture for a
        # missing block entirely (see the docstring above).
        if block["remappable"]:
            requested = entry.get('source_field')
            row["source_field"] = requested if requested in NARRATIVE_BLOCK_FIELD_MAP.values() else NARRATIVE_BLOCK_FIELD_MAP[key]
        by_key[key] = row
    # Preserve the payload's own order for keys it included, then append
    # any registry blocks it left out, in the registry's own default order.
    sections = list(by_key.values())
    for block in REPORT_SECTION_BLOCKS:
        if block['key'] not in by_key:
            # A block added after a template was saved stays off when a re-save
            # omits it, so the template keeps the shape it was built with.
            row = {"key": block['key'], "title": block['default_title'],
                   "enabled": block['key'] not in CUSTOM_TEMPLATE_BLOCKS_OFF_WHEN_OMITTED}
            if block["remappable"]:
                row["source_field"] = NARRATIVE_BLOCK_FIELD_MAP[block['key']]
            sections.append(row)

    job_fields_in = req.get('job_fields') or {}
    job_fields = {
        "telemetry": bool(job_fields_in.get('telemetry', True)),
        "params": bool(job_fields_in.get('params', True)),
        "hashes": bool(job_fields_in.get('hashes', True)),
    }

    return {
        "name": name,
        "sections": sections,
        "job_fields": job_fields,
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }, None

@reporting_bp.route('/api/report_templates/custom', methods=['GET', 'POST'])
@requires_auth
@serializes_config_writes
def report_templates_custom():
    cfg = load_runtime_config()
    if request.method == 'GET':
        return jsonify({
            "success": True,
            "templates": cfg.get('custom_report_templates', []),
            # Single source of truth for the frontend builder's palette -
            # it never hardcodes the block list itself (this exact count has
            # already drifted stale in a couple of comments before as new
            # report sections were added - deliberately not repeating a
            # specific number here again). field_options is
            # the same 7-entry map every remappable block can choose among
            # (value = header field name the way source_field stores it,
            # label = what a human calls it) - identical for every
            # remappable row, sent once at the top level rather than
            # repeated per block.
            "blocks": [{"key": b["key"], "default_title": b["default_title"], "remappable": b["remappable"]} for b in REPORT_SECTION_BLOCKS],
            "field_options": [{"value": v, "label": NARRATIVE_FIELD_LABELS[v]} for v in NARRATIVE_BLOCK_FIELD_MAP.values()],
        })

    # GET is left ungated above - both the Reporting Export pane and
    # Settings > Case & Reporting need the template list - only creating a
    # new one is gated, and by either area since the builder is reachable
    # from both.
    perms = get_current_user_permissions()
    if not (perms.get('settings', False) or perms.get('reporting', False)):
        return jsonify({"success": False, "error": "Your account's user group doesn't have permission to perform this action."}), 403

    req = request.get_json() or {}
    record, error = _custom_report_template_from_payload(req)
    if error:
        return jsonify({"success": False, "error": error}), 400

    templates = cfg.setdefault('custom_report_templates', [])
    # Soft-dedupe on name collision (numeric suffix), not a hard 409 like
    # case-folder creation - there's no on-disk artifact at stake for a
    # duplicate template *name*, just a cosmetic label.
    base_id = re.sub(r'[^a-z0-9_]+', '_', record['name'].lower()).strip('_') or 'template'
    existing_ids = {r['id'] for r in templates}
    template_id = base_id
    n = 2
    while template_id in existing_ids:
        template_id = f"{base_id}_{n}"
        n += 1

    record['id'] = template_id
    record['created_at'] = record['updated_at']
    templates.append(record)
    save_runtime_config(cfg)
    return jsonify({"success": True, "template": record})

@reporting_bp.route('/api/report_templates/custom/<template_id>', methods=['PUT', 'DELETE'])
@requires_auth
@requires_permission('settings', 'reporting')
@serializes_config_writes
def report_templates_custom_detail(template_id):
    cfg = load_runtime_config()
    templates = cfg.get('custom_report_templates', [])
    idx = next((i for i, r in enumerate(templates) if r.get('id') == template_id), None)
    if idx is None:
        return jsonify({"success": False, "error": "Custom report template not found."}), 404

    if request.method == 'DELETE':
        templates.pop(idx)
        # id never changes across an update (see below), so this exact
        # match is reliable - a station default that was pointing at the
        # just-deleted template must not be left dangling.
        if cfg.get('report_defaults', {}).get('template') == f'custom:{template_id}':
            cfg.setdefault('report_defaults', {})['template'] = 'standard'
        save_runtime_config(cfg)
        return jsonify({"success": True})

    req = request.get_json() or {}
    record, error = _custom_report_template_from_payload(req)
    if error:
        return jsonify({"success": False, "error": error}), 400
    # id is fixed at creation and never regenerated from a new name - a
    # rename must not silently invalidate a station default (or a bookmarked
    # per-export selection) already pointing at 'custom:<id>'.
    record['id'] = template_id
    record['created_at'] = templates[idx].get('created_at', record['updated_at'])
    templates[idx] = record
    save_runtime_config(cfg)
    return jsonify({"success": True, "template": record})

REPORT_LOGO_MAX_BYTES = 2_000_000

@reporting_bp.route('/api/settings/report_logo', methods=['POST'])
@requires_auth
@requires_permission('settings')
@serializes_config_writes
def upload_report_logo():
    logo_file = request.files.get('logo')
    if not logo_file or not logo_file.filename:
        return jsonify({"success": False, "error": "No logo file provided."}), 400

    ext = os.path.splitext(logo_file.filename)[1].lower()
    if ext not in ATTACHMENT_IMAGE_EXT:
        return jsonify({"success": False, "error": f"Unsupported image type '{ext}'. Use one of: {', '.join(sorted(ATTACHMENT_IMAGE_EXT))}"}), 400

    logo_file.seek(0, os.SEEK_END)
    size = logo_file.tell()
    logo_file.seek(0)
    if size > REPORT_LOGO_MAX_BYTES:
        return jsonify({"success": False, "error": f"Logo file too large ({size} bytes) - max {REPORT_LOGO_MAX_BYTES} bytes."}), 400

    logo_path = os.path.join(INSTALL_DIR, f"report_logo{ext}")
    # Remove any previously-saved logo under a different extension so
    # switching image types doesn't leave a stale, unreferenced file behind.
    for other_ext in ATTACHMENT_IMAGE_EXT:
        stale_path = os.path.join(INSTALL_DIR, f"report_logo{other_ext}")
        if stale_path != logo_path and os.path.exists(stale_path):
            try:
                os.remove(stale_path)
            except OSError:
                pass

    logo_file.save(logo_path)

    cfg = load_runtime_config()
    cfg.setdefault('report_defaults', {}).setdefault('branding', {})['logo_path'] = logo_path
    save_runtime_config(cfg)
    return jsonify({"success": True, "message": "Logo uploaded."})

@reporting_bp.route('/api/settings/report_logo/clear', methods=['POST'])
@requires_auth
@requires_permission('settings')
@serializes_config_writes
def clear_report_logo():
    cfg = load_runtime_config()
    logo_path = cfg.get('report_defaults', {}).get('branding', {}).get('logo_path', '')
    if logo_path and os.path.exists(logo_path):
        try:
            os.remove(logo_path)
        except OSError:
            pass
    if 'report_defaults' in cfg and 'branding' in cfg['report_defaults']:
        cfg['report_defaults']['branding']['logo_path'] = ''
    save_runtime_config(cfg)
    return jsonify({"success": True})

@reporting_bp.route('/api/report/examiner_names', methods=['GET'])
@requires_auth
@requires_permission('reporting')
def report_examiner_names():
    # Backs the Examiners picker on Report Narrative - an examiner name should
    # correspond to a real, accountable station account, not an arbitrary typed
    # string (a real gap: the field used to accept anything at all). Returns
    # every currently-registered username, sorted, so the frontend can render a
    # select-only add control instead of a free-text input. Deliberately no
    # extra per-user detail (group/last_login/etc, unlike /api/users/list) -
    # this route only needs to answer "who is a real account," and gating it on
    # 'reporting' rather than 'manage_users' means anyone who can edit a case's
    # own examiner list can also see who's eligible, without needing user-
    # management access just to add themselves.
    cfg = load_runtime_config()
    usernames = sorted({u.get('username') for u in (cfg.get('users') or []) if u.get('username')})
    return jsonify({"success": True, "usernames": usernames})

FSTAB_PATH = '/etc/fstab'


def _known_share_mount_points(target):
    points = set()
    for share in load_runtime_config().get('auto_mount_shares', []) or []:
        if share.get('mount_point'):
            points.add(share['mount_point'])
    try:
        with open(HISTORY_FILE, 'r') as f:
            for entry in json.load(f) or []:
                if isinstance(entry, dict) and entry.get('mount_point'):
                    points.add(entry['mount_point'])
    except (OSError, ValueError):
        pass  # no history yet, or unreadable - the other two sources still apply
    # A share mounted outside this app entirely is normally made permanent
    # with an /etc/fstab line - read it too (the mount point is field 2;
    # fstab escapes a space as a literal backslash-040).
    try:
        with open(FSTAB_PATH, 'r') as f:
            for line in f:
                fields = line.split()
                if len(fields) >= 2 and not fields[0].startswith('#') and fields[1].startswith('/'):
                    points.add(fields[1].replace('\\040', ' '))
    except OSError:
        pass
    root = os.path.realpath(EVIDENCE_ROOT)
    if path_is_within(target, root) and target != root:
        top = os.path.relpath(target, root).split(os.sep)[0]
        if top.startswith('network_'):
            points.add(os.path.join(root, top))
    return points


def _evidence_storage_unavailable(path):
    """True when a missing `path` is better explained by unreachable storage
    than by the file genuinely not existing.

    os.path.exists() alone cannot tell these apart - it answers False both for
    a deleted case and for one on an unmounted share (the mount point is left
    behind as an empty directory) or a soft-mounted NFS share that timed out
    (the OSError is swallowed). The frontend clears the active case on a 404,
    so conflating them silently drops a real case over a storage outage.
    Two checks: (1) any configured auto-mount share whose mount point is an
    ancestor of `path` but is not currently mounted; (2) any ancestor up to
    EVIDENCE_ROOT whose stat() fails with something other than not-found.
    "Share" in (1) means any mount point this app is known to use: saved
    auto-mount shares, the Settings mount history (every one-off mount is
    recorded there too), and - for a mount older than that 10-entry history -
    the naming convention /api/mount_network always uses,
    <EVIDENCE_ROOT>/network_<protocol>_<share>, and /etc/fstab for shares
    mounted outside this app. A mount made by hand, at a non-convention path,
    with no fstab line, is still undetectable - nothing records it should
    be there. Root-filesystem entries ("/") never match: path_is_within("/")
    is true for everything but "/" itself is always mounted."""
    target = os.path.realpath(path)
    for mp in _known_share_mount_points(target):
        if path_is_within(target, os.path.realpath(mp)) and not os.path.ismount(mp):
            return True
    cur = os.path.dirname(target)
    root = os.path.realpath(EVIDENCE_ROOT)
    while path_is_within(cur, root):
        try:
            os.stat(cur)
        except (FileNotFoundError, NotADirectoryError):
            pass
        except OSError:
            return True
        if cur == root:
            break
        cur = os.path.dirname(cur)
    return False

@reporting_bp.route('/api/report/load', methods=['POST'])
@requires_auth
@requires_permission('reporting')
def load_report_json():
    req = request.get_json() or {}
    report_file = safe_path(req.get('report_path'))

    if report_file and not os.path.exists(report_file) and _evidence_storage_unavailable(report_file):
        # 503 via the app-wide handler - "could not look", never "not there".
        raise CaseFolderUnavailable(os.path.dirname(report_file))
    if not report_file or not os.path.exists(report_file):
        return jsonify({"success": False, "error": "Report file not found or outside the permitted evidence directory."}), 404

    try:
        with open(report_file, 'r') as f:
            data = json.load(f)
        return jsonify({"success": True, "report": data})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

_SERVER_OWNED_CASE_KEYS = ('events', 'case_notes', 'custody_log', 'last_verification', 'timeline_key_events',
                           'status_before_archive', 'created_at', 'case_folder', 'schema_version')


# "This key is absent" - distinct from a key whose value is null, so a field
# the examiner deleted is deleted by the merge rather than written back as
# null (2026-10-02).
_MISSING = object()


def _three_way_merge(base, disk, mine, path):
    """Merge one editable value. Returns (merged_value, [conflicting paths]);
    merged_value is _MISSING when the key should not exist at all.

    Unchanged on one side -> take the other. Dicts merge per key. Lists merge
    as sets that keep order: an item either side removed is removed, an item
    either side added is added - so an examiner auto-recorded by a note, or a
    file attached from File Explorer, survives a save of an older snapshot
    without being reported as a conflict. A scalar both sides changed to
    different values is a conflict, and so is a list item BOTH sides edited
    (each removed the same original and added its own replacement) - merging
    those as sets used to keep both versions, duplicating the item."""
    def same(a, b):
        # An absent key and a null value are the same "nothing" when comparing
        # versions - the page sends null for a field it never had.
        return a == b or (a in (None, _MISSING) and b in (None, _MISSING))

    if same(mine, disk) or same(mine, base):
        return disk, []
    # A container that did not exist yet when the page loaded merges as empty.
    if base in (None, _MISSING) and isinstance(disk, dict) and isinstance(mine, dict):
        base = {}
    elif base in (None, _MISSING) and isinstance(disk, list) and isinstance(mine, list):
        base = []
    if same(disk, base):
        return mine, []
    if isinstance(base, dict) and isinstance(disk, dict) and isinstance(mine, dict):
        out, conflicts = {}, []
        for k in list(dict.fromkeys(list(disk) + list(mine) + list(base))):
            v, c = _three_way_merge(base.get(k, _MISSING), disk.get(k, _MISSING), mine.get(k, _MISSING),
                                    f"{path}.{k}")
            conflicts.extend(c)
            if v is not _MISSING:
                out[k] = v
        return out, conflicts
    if isinstance(base, list) and isinstance(disk, list) and isinstance(mine, list):
        removed_by_both = [x for x in base if x not in mine and x not in disk]
        added_mine = [x for x in mine if x not in base and x not in disk]
        added_disk = [x for x in disk if x not in base and x not in mine]
        if removed_by_both and added_mine and added_disk:
            return disk, [path]
        kept = [x for x in mine if x in disk or x not in base]
        return kept + added_disk, []
    return disk, [path]

@reporting_bp.route('/api/report/save', methods=['POST'])
@requires_auth
@requires_permission('reporting')
@serialize_case_writes
@refuses_read_only_case('report_path')
def save_report_json():
    req = request.get_json() or {}
    report_file = safe_path(req.get('report_path'))
    data = req.get('report_data')

    if not report_file or not os.path.exists(report_file):
        return jsonify({"success": False, "error": "Report target file not found or outside the permitted evidence directory."}), 404
    # safe_path() only confines the path to the evidence root. Without this,
    # any account with 'reporting' could overwrite ANY file there with JSON -
    # an acquired image included (reproduced live 2026-09-23).
    if not is_case_record_path(report_file):
        return jsonify({"success": False, "error": "Only a case file or job report can be saved here."}), 400
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "report_data must be an object."}), 400

    # Real bug, fixed 2026-09-09: this is the main "Save Report Changes"
    # round trip (Report Narrative/Case Details/exhibit captions/reference
    # URLs), yet it was the ONE case-mutating route in this file that never
    # refreshed updated_at - every sibling route (add_case_note/
    # edit_case_note/add_custody_entry/attach_file_to_case/set_case_status)
    # already does. Matches those routes' exact "if 'updated_at' in data"
    # guard, since the incoming payload could in principle be a legacy
    # report shape with no such key at all.
    #
    # Concurrency guard, added 2026-09-09: this route sends the FULL cached
    # report object from whenever the browser tab last loaded/refreshed it -
    # a second examiner's own concurrent save was previously silently
    # reverted the next time THIS tab's own stale copy got saved, with zero
    # warning either way. Every sibling write route (Case Notes/Custody
    # Log/tags/attach/set_case_status) is already safe from this, since
    # each re-reads fresh from disk immediately before writing; this is the
    # one route that never did. Reject rather than silently overwrite - the
    # same "hard error over silent data loss" pattern already used
    # elsewhere in this app for the identical class of problem (case-folder
    # collisions, F2FS double mounts). Only checked when BOTH the incoming
    # payload and the on-disk file actually carry an updated_at value - a
    # report saved before this field existed, or a payload shape with no
    # such key, skips the check rather than becoming permanently
    # unsaveable. Note this can never fire from a legitimate same-tab
    # double-save: the frontend's own success handler stores the fresh
    # updated_at this route returns back into its cached copy, so a second
    # save from the SAME tab always compares against the value it itself
    # just wrote.
    # Fail CLOSED (2026-09-23): an unreadable file used to become
    # on_disk=None, which skipped the check and wrote the stale payload over
    # whatever was there. _read_case_file raises CaseFileUnreadable instead
    # (app-wide 500 handler). And a payload with no updated_at no longer
    # bypasses the guard when the file on disk has one.
    on_disk = _read_case_file(report_file)
    # Never merge one case's edits into another (2026-10-02 review). The page
    # used to keep case A's unsaved edits and edit-base across a switch to
    # case B, and its next save three-way-merged A's narrative and exhibits
    # into B with no conflict reported. The page now sends the path its edit
    # base was captured from, and the record's own case number must match.
    base_report_path = req.get('base_report_path')
    if base_report_path is not None and safe_path(base_report_path) != report_file:
        return jsonify({
            "success": False,
            "conflict": True,
            "error": "These edits were started on a different case than the one being saved. "
                     "Reload this case and reapply them.",
        }), 409
    if (isinstance(on_disk, dict) and on_disk.get('case_number') and data.get('case_number')
            and on_disk['case_number'] != data['case_number']):
        return jsonify({
            "success": False,
            "conflict": True,
            "error": f"These edits belong to case {data['case_number']}, but this file is case "
                     f"{on_disk['case_number']}. Nothing was saved - reload the case and reapply them.",
        }), 409
    base_fields = req.get('base_fields')
    if isinstance(base_fields, dict) and isinstance(on_disk, dict):
        # Three-way merge (2026-09-23): the page sends the editable values it
        # originally loaded. Whatever someone else changed since is kept, the
        # examiner's own edits are applied, and only a field BOTH sides changed
        # differently is a conflict. Replaces the whole-file updated_at
        # comparison for this page, which a background refresh could defeat
        # (it hands the page a current updated_at over its stale edit state)
        # and which also false-conflicted on the examiner's own note or an
        # auto-recorded examiner.
        conflicts = []
        for key, base_val in base_fields.items():
            if key in _SERVER_OWNED_CASE_KEYS or key == 'updated_at':
                continue
            merged, key_conflicts = _three_way_merge(base_val, on_disk.get(key, _MISSING),
                                                     data.get(key, _MISSING), key)
            conflicts.extend(key_conflicts)
            if merged is _MISSING:
                data.pop(key, None)
                continue
            data[key] = merged
        if conflicts:
            return jsonify({
                "success": False,
                "error": "Someone else changed the same field(s) since this case was loaded here: "
                         + ", ".join(conflicts) + ". Reload the case to see their version, then reapply your changes.",
                "conflict": True,
                "conflict_fields": conflicts,
                "server_updated_at": on_disk.get('updated_at'),
            }), 409
    elif isinstance(on_disk, dict) and 'updated_at' in on_disk:
        if on_disk['updated_at'] != data.get('updated_at'):
                return jsonify({
                    "success": False,
                    "error": f"This case was edited elsewhere since it was loaded here (last updated "
                             f"{on_disk['updated_at']}). Reload the case to see the latest version, then "
                             f"reapply your changes.",
                    "conflict": True,
                    "server_updated_at": on_disk['updated_at'],
                }), 409
    # Keys only the server ever writes (job workers, the notes/custody/
    # verification routes) always come from disk, never from the browser's
    # snapshot (2026-09-23). The updated_at check above only has one-second
    # resolution and a background refresh can hand the browser a current
    # updated_at over otherwise-stale data, so relying on it alone let a
    # "Save Report Changes" wipe a job event or its recorded hashes that
    # landed after the page loaded. The page edits none of these keys.
    for key in _SERVER_OWNED_CASE_KEYS:
        if key in on_disk:
            data[key] = on_disk[key]
        else:
            data.pop(key, None)
    if 'updated_at' in data or 'updated_at' in on_disk:
        data['updated_at'] = time.strftime("%Y-%m-%d %H:%M:%S")

    try:
        _write_case_file(report_file, data)
        log_chain_of_custody("report_edit", {"report_path": report_file})
        return jsonify({
            "success": True,
            "message": "Report JSON updated successfully.",
            "updated_at": data.get('updated_at') if isinstance(data, dict) else None,
        })
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

def _read_coc_entries(limit=None):
    """Read chain-of-custody log entries, most recent first. limit=None reads the whole file."""
    entries = []
    if os.path.exists(COC_LOG_FILE):
        with open(COC_LOG_FILE, 'r') as f:
            lines = f.readlines()
        if limit:
            lines = lines[-limit:]
        for line in lines:
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    entries.reverse()
    return entries

@reporting_bp.route('/api/coc/log', methods=['GET'])
@requires_auth
@requires_permission('settings')
def get_chain_of_custody_log():
    limit = request.args.get('limit', 200, type=int)
    try:
        return jsonify({"success": True, "entries": _read_coc_entries(limit)})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

# Case-scoped view of the same log, for the Reporting tab's History sub-tab -
# distinct from /api/coc/log above, which is the station-wide Audit Log in
# Settings. No log entries are tagged with a case_number field (retrofitting
# that onto every one of the ~20 log_chain_of_custody() call sites would be
# a much larger change), so this filters by substring match against every
# logged detail value instead - covers both old flat-file evidence (case
# number was always the filename prefix) and new case-folder evidence (case
# number is the folder name) with one heuristic, no directory resolution
# needed.
class _CaseHistory(list):
    """The entries shown, plus how many matched in all - so a capped Audit
    Trail can say "the most recent N of M" instead of ending silently."""
    total_matched = 0


def _case_history_entries(case_number, limit=200, case_folder=None):
    """Same match filter used by /api/coc/case_history below, factored out so
    the report exporter's Audit Trail section can reuse it without an extra
    HTTP round-trip.

    The match is token-anchored, not a bare substring (fixed 2026-09-15). A
    plain `case_number in str(v)` attributed one case's activity to another
    whenever one case number was a prefix of the next: with cases CASE-1 and
    CASE-12 on the same station, every CASE-12 entry carries
    case_folder="/mnt/CASE-12", and "CASE-1" is a substring of that - so
    CASE-1's exported Audit Trail contained every acquisition, note edit and
    verification performed on CASE-12. A purely numeric case number was worse
    still: "2026" matched the %Y%m%d timestamp embedded in bundle/report
    filenames, absorbing dated activity from every case on the station.
    Requiring a non-alphanumeric character (or a string boundary) on each side
    keeps the "case number appears as a path segment or filename prefix"
    heuristic this was always built on, while rejecting mid-token hits.

    2026-10-02: a hyphen followed by more of a name no longer counts as a
    boundary either ("2026-001" matched every entry of "2026-001-B"); an
    entry whose details name a case_number is that case's or not, exactly;
    and with `case_folder` (an actual case folder) any detail path inside it
    matches - the folder, not the number, is what the work was done in.
    Returns a _CaseHistory: the most recent `limit` matches, with
    total_matched counting all of them."""
    pattern = re.compile(r'(?<![A-Za-z0-9])(?<![A-Za-z0-9]-)' + re.escape(case_number)
                         + r'(?![A-Za-z0-9]|-[A-Za-z0-9])')
    folder = os.path.realpath(case_folder) if case_folder and case_consolidated_path(case_folder) else None

    def belongs(details):
        if folder:
            for v in details.values():
                if isinstance(v, str) and v.startswith('/') and path_is_within(os.path.normpath(v), folder):
                    return True
        if 'case_number' in details:
            return str(details.get('case_number')) == case_number
        return any(pattern.search(str(v)) for v in details.values())

    matched = _CaseHistory()
    total = 0
    for entry in _read_coc_entries(limit=None):
        details = entry.get("details") or {}
        if isinstance(details, dict) and belongs(details):
            total += 1
            if len(matched) < limit:
                matched.append(entry)
    matched.total_matched = total
    return matched

@reporting_bp.route('/api/coc/case_history', methods=['GET'])
@requires_auth
@requires_permission('reporting')
def get_case_history():
    case_number = request.args.get('case_number', '').strip()
    limit = request.args.get('limit', 200, type=int)
    case_folder = safe_path(request.args.get('case_folder')) if request.args.get('case_folder') else None
    if not case_number:
        return jsonify({"success": False, "error": "case_number is required."}), 400

    try:
        entries = _case_history_entries(case_number, limit, case_folder=case_folder)
        return jsonify({"success": True, "entries": entries, "total_matched": entries.total_matched})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@reporting_bp.route('/api/coc/export_csv', methods=['GET'])
@requires_auth
@requires_permission('settings')
def export_chain_of_custody_csv():
    # Unlike /api/coc/log above (capped to the most recent `limit` entries
    # for the on-screen view), an export is expected to be the complete
    # record - no limit here.
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["timestamp", "utc_offset", "action", "user", "source_ip", "details"])

    try:
        if os.path.exists(COC_LOG_FILE):
            with open(COC_LOG_FILE, 'r') as f:
                for line in f:
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    # `details` is a free-form dict that varies by action
                    # type - flatten it to a single JSON string column
                    # rather than guessing at a fixed set of sub-columns.
                    writer.writerow([
                        entry.get("timestamp", ""),
                        entry.get("utc_offset", ""),  # absent on entries from before 2026-10-02
                        entry.get("action", ""),
                        entry.get("user", ""),
                        entry.get("source_ip", ""),
                        json.dumps(entry.get("details", {})),
                    ])
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

    filename = f"chain_of_custody_{time.strftime('%Y%m%d_%H%M%S')}.csv"
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )

# /api/cases/create, /api/cases/list and /api/cases/log_select now live in
# routes/case_management.py (registered as a Blueprint below). The two
# migration routes that also lived there were removed on 2026-09-15 with the
# rest of legacy-case support - see the
# dated CLAUDE.md entry for this refactor. A second, unrelated /api/cases/*
# cluster (discover_files, attach_file, notes/add, notes/edit) stays inline
# here for now - it is reporting-permission-gated, not case-management, and
# moves into routes/reporting.py in a later step.

# --- Sleuth Kit (pytsk3): Browse/Search/Timeline Filesystems Inside Acquired Images ---
# --- Sleuth Kit (pytsk3) Image Browser routes (browse/search/timeline/
# preview/hex/extract, plus the whole-image Geolocation/Hash-Manifest/
# Triage-Scan actions) moved to routes/image_browser.py - see the dated
# CLAUDE.md entry for this refactor.
# _case_index_open_readonly/_case_index_open_write/_tags_for_paths/
# --- Case Index (/api/case_index/*) routes moved to routes/case_index.py -
# see the dated CLAUDE.md entry for this refactor.
# --- Binwalk / Strings, run directly against a single selected in-image file ---
# --- Binwalk/Strings/ExifTool-on-a-single-in-image-file, and filesystem-
# aware deleted-file recovery, moved to routes/image_browser.py - see the
# dated CLAUDE.md entry for this refactor.
# --- Filesystem Timeline report block: reuses the pytsk3 walk above against
# a case's already-acquired disk image(s), rather than the interactive,
# single-image-at-a-time /api/image/timeline route. First real entry in the
# "feature module" pattern discussed for this app - see REPORT_SECTION_BLOCKS
# and FEATURE_MODULES further below.
TIMELINE_MIN_PER_FS_BUDGET = 200

# Bounds the os.walk() itself for a folder-based acquisition (mobile pull/
# backup, Logical Acquisition - see the folder-candidates pass below) - a
# pathologically large pulled directory shouldn't make the walk itself slow
# regardless of how the resulting events get budgeted afterward.
FOLDER_TIMELINE_MAX_FILES_WALKED = 20000


def _walk_files_with_stat(root):
    """Yields (path, lstat_result) for every file under `root`, top-down.

    A scandir walk rather than os.walk + os.lstat (2026-09-20). Two syscalls
    per directory disappear: os.walk with followlinks=False calls
    os.path.islink() on every subdirectory it is about to descend into, and
    that is a real lstat each time, whereas scandir's own d_type answers
    "is this a directory, not following symlinks" for free from the readdir
    that already happened.

    It matters here because this walk runs against NFS-backed evidence
    storage, where a syscall is ~4ms rather than ~4us. Profiled on the
    station against a 3,030-file Android pull: the whole enriched-timeline
    build was 21.3s, of which os.walk accounted for 10.3s - 5.6s in scandir,
    3.2s in those islink calls alone, 1.4s in is_dir.

    Deliberately identical in behaviour to what it replaces: top-down order,
    symlinked directories not followed, and unreadable directories skipped
    rather than raised (os.walk's default onerror=None). A file whose lstat
    fails is skipped, matching the caller's own existing try/except.
    """
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            continue           # matches os.walk's silent-skip default
        subdirs = []
        for entry in entries:
            try:
                # follow_symlinks=False: a symlinked directory is a FILE for
                # our purposes, exactly as os.walk(followlinks=False) treats
                # it - we record its own lstat rather than walking through it.
                if entry.is_dir(follow_symlinks=False):
                    subdirs.append(entry.path)
                    continue
                yield entry.path, entry.stat(follow_symlinks=False)
            except OSError:
                continue
        stack.extend(reversed(subdirs))

# _tsk_resolve_filesystems now lives in core/tsk_utils.py (imported at the
# top of this file) - see the Step 0 core/ extraction.

def _station_epoch(value):
    """A job's own "YYYY-MM-DD HH:MM:SS" (this station's local time) as Unix
    seconds, or None."""
    try:
        return time.mktime(time.strptime(str(value)[:19], "%Y-%m-%d %H:%M:%S"))
    except (ValueError, OverflowError):
        return None


def _collect_case_timeline(events, case_folder=None):
    """Builds a combined MACB timeline across every acquired disk image AND
    every folder-based acquisition (mobile pull/backup, Logical Acquisition)
    in a case's events, for the 'timeline' report block below. Returns
    {"events": [...], "notes": [...], "truncated": bool}.

    case_folder is optional and used for exactly one thing: refusing to walk
    the case folder itself as an evidence item's contents (see the check in
    the folder-candidate loop). A caller that doesn't have it still gets a
    correct timeline for every acquisition that wrote into its own subfolder,
    which is all of them except the historical shapes that check exists for.

    Correctness fixes folded in here that a naive version of this would not
    have had:

    1. Status + existence gating: only a COMPLETED event's output_image_path
       is considered, and only after routing it through safe_path() (matching
       this file's existing pattern for every other image-path input) and
       confirming the file still exists - a FAILED/IN_PROGRESS event's path
       can point at a partial image that might still open "successfully" and
       walk garbage without pytsk3 raising anything. The same gating applies
       to folder-based candidates below.
    2. Dedup by resolved path, not by event: ddrescue's base_name has no
       per-run component, and its own multi-pass design (stage1_fast/
       stage2_trim/stage3_intensive/reverse, each a separate POST against the
       same source/destination) means multiple distinct COMPLETED events can
       legitimately share one on-disk file, each overwriting the last. Only
       the event with the latest timestamp_start per unique resolved path is
       kept; how many earlier events were superseded is recorded so the
       report can disclose it rather than silently drop or (worse) triple-
       walk the same bytes. Folder-based events get the identical treatment
       - a re-run mobile pull against an unchanged Case#/Evidence ID lands
       in the exact same destination folder, the same class of collision.
    3. Per-source budget, not one shared global cap: image_timeline() above
       truncates in walk order, before sorting by time - so a single real
       filesystem (or one huge pulled folder) can consume the entire
       TSK_MAX_TIMELINE_ENTRIES cap by itself. Splitting the budget across
       every qualifying source - each (image, filesystem) pair AND each
       folder-based candidate, pooled together - means one large evidence
       item can't silently reduce every other item in the case to zero
       timeline entries.

    2026-08-29: folder-based acquisitions never produce a walkable disk
    image at all (adb pull/idevicebackup2/Logical Acquisition copy real
    files onto a real filesystem one at a time, there's no block-level
    image to open with pytsk3/Sleuth Kit) - previously this meant they had
    NO timeline contribution whatsoever, confirmed as a real, reported gap
    (an examiner asking "is there any way to generate a timeline from an
    Android pull? it doesn't show as an option"). The files themselves
    still carry real Modified/Accessed/Changed timestamps once copied onto
    this station's own filesystem, so a plain os.walk()+os.stat() pass over
    the acquisition's own output folder gives genuine MACB-style data - just
    gathered without a Sleuth Kit filesystem in between, and honestly
    labeled as such (no crtime/Born equivalent - POSIX os.stat() has no
    portable creation-time field the way pytsk3's TSK metadata layer does;
    st_birthtime is used only on the rare platform/filesystem combination
    that actually provides one, matching routes/file_explorer.py's own
    stat_info route's identical best-effort disclosure for the same field).

    2026-08-29 (same day, follow-up): the above copy-time behavior was, for
    android_pull specifically, discovered and disclosed to be a real
    limitation of adb pull itself (it never carries the phone's real
    on-device mtime across the transfer at all). execution_worker_android()
    (routes/mobile.py) now captures each file's genuine on-device
    modification time via a single `adb shell find` call right after a
    successful pull and writes it as a sibling "{output_dir}_device_
    timestamps.json" manifest - loaded here (once, cached in
    device_timestamp_manifests below) and, wherever available, used in
    place of the copy-time os.lstat() value for that file's 'M' event. A
    pull made before this shipped (or one where the capture failed/timed
    out) simply has no manifest and falls back to the pre-existing
    copy-time-only behavior, unchanged, with its existing disclosure note."""
    candidates = {}  # resolved image_path -> {"event": event, "superseded_count": int}
    for event in events:
        if event.get('acquisition_status') != 'COMPLETED':
            continue
        raw_path, kind = acquisition_output_location(event.get('acquisition_parameters'))
        if kind != 'image':
            continue
        image_path = safe_path(raw_path)
        if not image_path or not os.path.isfile(image_path):
            continue
        existing = candidates.get(image_path)
        if existing is None:
            candidates[image_path] = {"event": event, "superseded_count": 0}
        elif event.get('timestamp_start', '') > existing["event"].get('timestamp_start', ''):
            existing["event"] = event
            existing["superseded_count"] += 1
        else:
            existing["superseded_count"] += 1

    # Folder-based candidates: any COMPLETED event with a real, walkable
    # destination directory but no output_image_path (already claimed by
    # the image-based pass above). android_pull/ios_backup use
    # output_destination; Logical Acquisition uses output_container_path.
    # android_backup/bugreport also set output_destination, but it points
    # at a single .ab/.zip FILE, not a directory - os.path.isdir() below
    # naturally excludes those rather than needing a per-tool allowlist.
    folder_candidates = {}  # resolved dir path -> {"event": event, "superseded_count": int}
    skipped_case_root_ids = []  # evidence IDs whose destination WAS the case folder - see below
    for event in events:
        if event.get('acquisition_status') != 'COMPLETED':
            continue
        if event.get('tool') in RECOVERY_TOOLS:
            continue  # recovered files carry the time of the recovery, not of the evidence
        raw_dest, kind = acquisition_output_location(event.get('acquisition_parameters'))
        if kind != 'directory':
            continue  # no output at all, or already an image candidate above
        dest_path = safe_path(raw_dest)
        if not dest_path or not os.path.isdir(dest_path):
            continue
        # Refuse to walk the case folder itself (or anything containing it) as
        # if it were one evidence item's contents (2026-09-16). Confirmed on
        # the deployed station: two completed events in 2026-CASE-01 record
        # the case root as their destination, so the exported "Filesystem
        # Timeline (MACB)" led with rows like
        #   2026-09-16 09:06:58  A  USBDrive-1  /2026-CASE-01_case.html
        #   2026-09-16 09:06:56  M  USBDrive-1  /2026-CASE-01_case.html.sha256
        # - this app's OWN previous report export and its hash sidecar,
        # presented as filesystem activity on a seized USB drive, with access
        # times created by the export run that was reading them. Everything
        # else in the case folder (other items' images, KML exports, the case
        # index) was attributed to that one evidence ID too.
        #
        # Deliberately NOT solved by filtering filenames through
        # classify_case_role() during the walk: that would also drop a real
        # .log or .kml pulled off a suspect device from the timeline of the
        # item it genuinely belongs to, which is a worse failure than the one
        # being fixed. The case root is the only place this app writes its own
        # per-case output, so excluding it is both sufficient and safe.
        if case_folder:
            case_root = os.path.normpath(case_folder)
            if path_is_within(case_root, os.path.normpath(dest_path)):
                skipped_case_root_ids.append(
                    event.get('case_metadata', {}).get('evidence_id', 'N/A'))
                continue
        existing = folder_candidates.get(dest_path)
        if existing is None:
            folder_candidates[dest_path] = {"event": event, "superseded_count": 0}
        elif event.get('timestamp_start', '') > existing["event"].get('timestamp_start', ''):
            existing["event"] = event
            existing["superseded_count"] += 1
        else:
            existing["superseded_count"] += 1

    # Device-timestamp manifests (android_pull only) - a sibling JSON file
    # next to the pull's own output folder, written by
    # execution_worker_android() right after a successful pull
    # (routes/mobile.py) capturing each file's REAL on-device modification
    # time via a single `adb shell find` call. Loaded once per candidate
    # here and reused by both the notes pass and the walk pass below, so a
    # pull made before this manifest existed - or one where the capture
    # itself failed/timed out/the device disconnected right after the pull -
    # falls back to the pre-existing copy-time-only behavior with zero
    # special-casing: a missing/unreadable manifest is just None.
    device_timestamp_manifests = {}
    for dest_path, info in folder_candidates.items():
        if info["event"].get('tool') != 'android_pull':
            continue
        manifest_path = f"{dest_path.rstrip(os.sep)}_device_timestamps.json"
        try:
            with open(manifest_path, 'r') as f:
                manifest = json.load(f)
            files = manifest.get('files')
            if isinstance(files, dict) and files:
                device_timestamp_manifests[dest_path] = files
        except (OSError, ValueError):
            pass

    notes = []
    # State the exclusion rather than performing it silently - an examiner
    # comparing the timeline against the case folder must be able to see why
    # an item contributed nothing.
    for evidence_id in sorted(set(skipped_case_root_ids)):
        notes.append(f"{evidence_id}: this acquisition recorded the case folder itself as its destination, "
                     f"so there is no folder specific to it to walk. Its timeline entries are omitted rather "
                     f"than attributing the whole case folder - including this station's own exported reports "
                     f"and hash files - to this evidence item.")

    per_image_filesystems = {}
    for image_path in candidates:
        evidence_id = candidates[image_path]["event"].get('case_metadata', {}).get('evidence_id', 'N/A')
        skipped_partitions = []
        try:
            filesystems = _tsk_resolve_filesystems(image_path, skipped=skipped_partitions)
        except ImageUnreadable as e:
            filesystems = []
            notes.append(f"{evidence_id}: {e} - its timeline entries are absent, not empty.")
        else:
            if not filesystems:
                notes.append(f"{evidence_id}: no recognized filesystem found in the acquired image - skipped.")
        for part in skipped_partitions:
            notes.append(f"{evidence_id}: partition '{part['label']}' (sector {part['offset']}) has no filesystem "
                         f"this tool can read, so it contributed nothing ({part['error']}).")
        per_image_filesystems[image_path] = filesystems
        superseded = candidates[image_path]["superseded_count"]
        if superseded:
            plural = "es" if superseded != 1 else ""
            verb = "share" if superseded != 1 else "shares"
            notes.append(f"{evidence_id}: {superseded} earlier completed acquisition pass{plural} {verb} this "
                         f"same output file; showing the most recent only.")

    for dest_path, info in folder_candidates.items():
        event = info["event"]
        evidence_id = event.get('case_metadata', {}).get('evidence_id', 'N/A')
        superseded = info["superseded_count"]
        if superseded:
            plural = "es" if superseded != 1 else ""
            verb = "share" if superseded != 1 else "shares"
            notes.append(f"{evidence_id}: {superseded} earlier completed acquisition pass{plural} {verb} this "
                         f"same output folder; showing the most recent only.")
        # 2026-08-29: empirically confirmed against real `adb pull` output on this
        # station (every copied file's mtime landed on the pull's own run date, not
        # the phone's real dates baked into e.g. Screenshot_20260724-102354.png's own
        # filename) - adb pull does not carry the device's original file timestamps
        # across the transfer at all, it stamps local copy time instead. This is a
        # real, disclosed limitation of the underlying acquisition tool, not of this
        # walk - flagged once per affected evidence item so an examiner never mistakes
        # "today" for genuine device activity. Deliberately scoped to android_pull
        # only: Logical Acquisition uses shutil.copy2() (confirmed preserves source
        # mtime by design), and ios_backup's own timestamp behavior hasn't been
        # verified either way, so nothing is claimed about it here.
        #
        # 2026-08-29 (same day, follow-up): now suppressed whenever a real
        # device-timestamp manifest exists for this folder - a pull made
        # after execution_worker_android() started capturing real on-device
        # mtimes genuinely doesn't have this limitation anymore, and the note
        # would be actively wrong for it.
        if event.get('tool') == 'android_pull' and dest_path not in device_timestamp_manifests:
            notes.append(f"{evidence_id}: timestamps reflect when each file was copied onto this station during "
                         f"the adb pull, not the phone's original modified/accessed times - adb pull does not "
                         f"preserve on-device timestamps.")

    total_filesystems = sum(len(fss) for fss in per_image_filesystems.values())
    total_sources = total_filesystems + len(folder_candidates)
    if total_sources == 0:
        return {"events": [], "notes": notes, "truncated": False}
    per_source_budget = max(TSK_MAX_TIMELINE_ENTRIES // total_sources, TIMELINE_MIN_PER_FS_BUDGET)
    # The budget SHRINKS as a case grows - 5,000 entries split across every
    # filesystem and pulled folder, so a second evidence item halves what the
    # first one contributes. That is a deliberate bound (this walk is the
    # expensive part of building a timeline, and it streams, so a source's
    # total is not knowable before its share is already being spent), but it
    # used to be signalled only by the generic "this timeline was truncated"
    # line. An examiner who added an evidence item and found the first one's
    # coverage quietly halved had nothing to tell them why (2026-09-15).
    #
    # Each source that actually hits its share now says so by name, with the
    # arithmetic, so the effect is attributable rather than mysterious.
    def _budget_note(label):
        return (f"{label}: stopped at {per_source_budget:,} timeline entries. The "
                f"{TSK_MAX_TIMELINE_ENTRIES:,}-entry filesystem-timeline budget is shared across "
                f"{total_sources} source(s) in this case, so each gets {per_source_budget:,}. "
                f"Adding another evidence item reduces this further.")

    all_events = []
    truncated = False
    for image_path, filesystems in per_image_filesystems.items():
        evidence_id = candidates[image_path]["event"].get('case_metadata', {}).get('evidence_id', 'N/A')
        for fs_info in filesystems:
            try:
                fs = _tsk_open_fs(image_path, fs_info['offset'])
            except Exception as e:
                notes.append(f"{evidence_id} ({fs_info['label']}): could not open filesystem - {e}")
                continue
            fat = fat_volume_type(fs)
            if fat:
                notes.append(f"{evidence_id} ({fs_info['label']}): {fat} file times are the clock of the device that wrote "
                             f"each file, with no time zone. Read them in this station's time zone, where they show that "
                             f"clock unchanged. Any other zone gives the wrong hour.")
            time_is = {'M': FAT_TIME_IS, 'C': FAT_TIME_IS, 'B': FAT_TIME_IS,
                       'A': FAT_TIME_IS if fat == 'exFAT' else FAT_ACCESS_TIME_IS} if fat else {}
            count = 0
            # The walk has its OWN caps (directories visited, recursion depth)
            # separate from per_source_budget, and they used to stop it in
            # silence - a deeply nested real path was simply never reached, and
            # nothing in the response said so. Depth is the one that bites in
            # practice. See _tsk_walk()'s `stats` parameter (2026-09-15).
            walk_stats = {}
            for entry, path in _tsk_walk(fs, stats=walk_stats):
                if entry['is_virtual']:
                    continue  # TSK's own $MBR/$FAT1/$FAT2/$OrphanFiles pseudo-entries, not real evidence
                for ts_field, label in (('mtime', 'M'), ('atime', 'A'), ('ctime', 'C'), ('crtime', 'B')):
                    ts = entry.get(ts_field)
                    if ts:
                        all_events.append({"timestamp": ts, "activity": label, "path": path,
                                            "evidence_id": evidence_id, "filesystem": fs_info['label'],
                                            "time_is": time_is.get(label, ''),
                                            "deleted": bool(entry.get('deleted'))})
                        count += 1
                if count >= per_source_budget:
                    truncated = True
                    notes.append(_budget_note(f"{evidence_id} ({fs_info['label']})"))
                    break
            # Unreadable directories too (2026-10-02) - everything under one
            # used to be missing from the timeline without a word.
            walk_notes = walk_incomplete_notes(walk_stats, where=f"{evidence_id} ({fs_info['label']})")
            if walk_notes:
                notes.extend(walk_notes)
                truncated = True

    for dest_path, info in folder_candidates.items():
        event = info["event"]
        evidence_id = event.get('case_metadata', {}).get('evidence_id', 'N/A')
        source_label = f"{event.get('tool', 'acquisition')} (real filesystem)"
        real_device_label = f"{event.get('tool', 'acquisition')} (real device timestamp)"
        manifest_files = device_timestamp_manifests.get(dest_path)
        copy_started = _station_epoch(event.get('timestamp_start'))
        # adb pull gives every file the time it was pulled. Other copies keep
        # the modified time, but reading and creating the files here still
        # sets the accessed and changed times.
        copied_fields = 'MACB' if event.get('tool') == 'android_pull' else 'AC'
        manifest_fallback_count = 0
        count = 0
        files_walked = 0
        walk_capped = False
        # The evidence container's own manifest.json/manifest.txt (Logical
        # Acquisition, Live Collection import) are written by this station,
        # and Verify reading them sets an access time that looked like
        # activity on the evidence (tasks.md D14, decided 2026-11-20: exclude
        # them, and say so).
        own_files = set()
        manifest_json = (event.get('acquisition_parameters') or {}).get('manifest_path')
        if isinstance(manifest_json, str) and os.path.dirname(os.path.realpath(manifest_json)) == os.path.realpath(dest_path):
            own_files = {"manifest.json", "manifest.txt"}
            if event.get('tool') == 'live_collection_import':
                own_files |= {"summary.json", "SUMMARY.txt"}
        excluded_own = 0
        for fpath, st in _walk_files_with_stat(dest_path):
            rel_path_no_slash = os.path.relpath(fpath, dest_path).replace(os.sep, "/")
            if rel_path_no_slash in own_files:
                excluded_own += 1
                continue
            files_walked += 1
            if files_walked > FOLDER_TIMELINE_MAX_FILES_WALKED:
                walk_capped = True
                break
            rel_path = "/" + rel_path_no_slash

            # A real captured on-device mtime beats copy time whenever one is
            # available for this exact file - emit just the one genuine 'M'
            # event and skip the (still copy-time, now redundant/misleading)
            # lstat fallback below entirely for it.
            manifest_ts = manifest_files.get(rel_path_no_slash) if manifest_files else None
            if manifest_ts:
                all_events.append({"timestamp": manifest_ts, "activity": "M", "path": rel_path,
                                    "evidence_id": evidence_id, "filesystem": real_device_label,
                                    "deleted": False})
                count += 1
                if count >= per_source_budget:
                    truncated = True
                    break
                continue

            # st is already the file's OWN metadata (lstat semantics - never a
            # followed symlink target), supplied by the walk.
            if manifest_files is not None:
                manifest_fallback_count += 1  # this folder HAS a manifest, this one file just isn't in it
            ts_fields = [('st_mtime', 'M'), ('st_atime', 'A'), ('st_ctime', 'C')]
            birth = getattr(st, 'st_birthtime', None)
            if birth:
                ts_fields.append(('st_birthtime', 'B'))
            for ts_attr, label in ts_fields:
                ts = getattr(st, ts_attr, None)
                if ts:
                    station_time = copy_started is not None and label in copied_fields and ts >= copy_started
                    all_events.append({"timestamp": ts, "activity": label, "path": rel_path,
                                        "evidence_id": evidence_id, "filesystem": source_label,
                                        "deleted": False, "station_time": station_time})
                    if not station_time or label == 'M':
                        count += 1  # copy times must not use up the room for real ones
            if count >= per_source_budget:
                truncated = True
                break
        if count >= per_source_budget:
            notes.append(_budget_note(evidence_id))
            truncated = True
        if walk_capped:
            notes.append(f"{evidence_id}: folder contains more than {FOLDER_TIMELINE_MAX_FILES_WALKED} files - "
                         f"only the first {FOLDER_TIMELINE_MAX_FILES_WALKED} were scanned for timeline entries.")
            truncated = True
        if excluded_own:
            notes.append(f"{evidence_id}: left out this station's own container manifest "
                         f"({'/'.join(sorted(own_files, key=str.lower))}) - written at acquisition, not evidence.")
        if manifest_files is not None and manifest_fallback_count:
            notes.append(f"{evidence_id}: {manifest_fallback_count} file(s) have no captured on-device "
                         f"timestamp (added to the device after the timestamp capture ran, most likely) and "
                         f"fall back to copy time for those specific entries.")

    # `truncated` above is set by the per-source budget and the folder-walk
    # cap, both of which stop the walk WHERE IT HAPPENS TO BE - depth-first
    # traversal order, not time. Reporting that as "the newest were kept" (as
    # the CSV export did) is not a softening of the truth, it is the opposite
    # of it: on a 500 GB Windows image the budget fills inside /Windows/WinSxS
    # and /Users/<suspect>/Documents is never reached at all, while the
    # surviving rows still span 2019-2026 so nothing looks missing. Kept
    # separate from the recency cut below so each can be stated accurately.
    by_walk_order = truncated
    # Copy times go last whatever their date. They are newer than anything the
    # evidence holds, so a plain newest-first cut kept only them.
    all_events.sort(key=lambda e: (not e.get('station_time'), e['timestamp']), reverse=True)
    by_recency = sum(1 for e in all_events if not e.get('station_time')) > TSK_MAX_TIMELINE_ENTRIES
    return {"events": all_events[:TSK_MAX_TIMELINE_ENTRIES], "notes": notes,
            "truncated": by_walk_order or by_recency,
            "by_walk_order": by_walk_order, "by_recency": by_recency}


# The interactive timeline. Rows are plain JSON (~300 bytes each) that the page
# filters in memory and draws 200 at a time, so 20,000 is comfortable on the
# kiosk; a wider case is narrowed on the server instead (see case_timeline()).
CASE_TIMELINE_MAX_TOTAL_ENTRIES = 20000
CASE_TIMELINE_VALUE_CHARS = 300
# The exported report prints every row it is given, so it keeps a smaller cap.
REPORT_TIMELINE_MAX_ENTRIES = 6000
# Artifact types flagged "suspicious" in the interactive Evidence Timeline -
# deliberately narrow (just the one unambiguous anti-forensic indicator
# core/evtx_utils.py's own allowlist comment already calls out by name), not
# every "could theoretically matter" event type, to avoid the flag becoming
# noise (e.g. a failed logon is common and rarely itself evidence of
# tampering, unlike an audit log being cleared).
CASE_TIMELINE_FLAG_REASONS = {
    'evtx_audit_log_cleared': 'The event log was erased, so earlier events may be missing',
    'evtx_audit_policy_changed': 'What Windows writes to its security log was changed',
    'linux_ld_preload': 'A library is loaded into every program on this system',
    'live_collection_hash_list_match': 'The file matches a hash list',
    'evtx_defender': 'Windows Defender found malware, was turned off or lost its history',
    'file_type_mismatch': 'The file is not what its name says it is',
    'browser_url_ioc_match': 'The address matches a watch list',
}
CASE_TIMELINE_COMMAND_TYPES = {'powershell_console_history', 'evtx_powershell_script', 'linux_shell_history'}
# Every type _timeline_flag() can flag.
CASE_TIMELINE_FLAGGABLE_TYPES = {*CASE_TIMELINE_FLAG_REASONS, *CASE_TIMELINE_COMMAND_TYPES,
                                 'evtx_time_changed', 'evtx_service_installed', 'registry_service'}
# Typed commands whose only purpose is to remove a record of what happened.
_TRACE_WIPING_COMMANDS = [(re.compile(pattern, re.IGNORECASE), what) for pattern, what in (
    (r'\bwevtutil(\.exe)?\s+(cl|clear-log)\b|\bclear-eventlog\b|\bremove-eventlog\b', 'erases a Windows event log'),
    (r'\bvssadmin(\.exe)?\s+delete\s+shadows\b|\bwmic\b.*\bshadowcopy\s+delete\b', 'deletes the restore copies of this disk'),
    (r'\bfsutil(\.exe)?\s+usn\s+deletejournal\b', 'deletes the record of file changes'),
    (r'\b(sdelete(64)?(\.exe)?|shred|cipher(\.exe)?\s+/w)\b', 'overwrites deleted files so they can not be recovered'),
    (r'\bhistory\s+-c\b|\bclear-history\b|\b(rm|del|remove-item|erase)\b.*(consolehost_history|\.bash_history|\.zsh_history)',
     'erases the list of typed commands'),
)]
CASE_TIMELINE_MAX_EXTRA_FLAGGED = 1000
# Windows corrects its clock by a fraction of a second all day long.
CASE_TIMELINE_CLOCK_CHANGE_SECONDS = 60


def _timeline_flag(artifact_type, title, value, extra):
    """Why a record deserves a second look, or None. Kept to records that say
    so themselves: a flag on routine events teaches people to ignore it."""
    if artifact_type in CASE_TIMELINE_FLAG_REASONS:
        return CASE_TIMELINE_FLAG_REASONS[artifact_type]
    if artifact_type == 'evtx_time_changed':
        try:
            before, after = (datetime.datetime.fromisoformat(str(extra[k])[:19]) for k in ('PreviousTime', 'NewTime'))
        except (KeyError, ValueError):
            return None
        moved = (after - before).total_seconds()
        if abs(moved) < CASE_TIMELINE_CLOCK_CHANGE_SECONDS:
            return None
        return (f"The clock was moved {'forward' if moved > 0 else 'back'} by {format_seconds(abs(moved))}, "
                f"so times around it may be wrong")
    if artifact_type in CASE_TIMELINE_COMMAND_TYPES:
        for pattern, what in _TRACE_WIPING_COMMANDS:
            if pattern.search(f"{title} {value}"):
                return f'A typed command {what}'
    if artifact_type in ('evtx_service_installed', 'registry_service') and 'psexesvc' in f"{title} {value}".lower():
        return 'PsExec ran a command here from another computer'
    return None


def _timeline_source_budgets(macb_count, artifact_count, max_total):
    """Splits the row cap between file times and parsed artifacts.

    Returns (macb_budget, artifact_budget). Each side is guaranteed half, and
    whatever one side does not need goes to the other. Without a reserve, a
    phone pull whose files all carry the copy time fills the newest rows and
    pushes the phone's own messages out (2026-09-15)."""
    half = max_total // 2
    macb = min(macb_count, max(half, max_total - artifact_count))
    return macb, min(artifact_count, max_total - macb)


def _timeline_type_quotas(counts, budget):
    """Shares `budget` rows out between artifact types as evenly as possible.

    counts: {artifact_type: rows available}. Returns {artifact_type: rows to
    keep}. A type that needs less than an even share is kept whole and the
    rest is divided again, so 9 text messages are never dropped to make room
    for the 9,000th service-start event. A plain newest-first cut did exactly
    that (2026-12-29)."""
    quotas = {}
    left = budget
    waiting = sorted(counts.items(), key=lambda kv: (kv[1], kv[0]))
    while waiting:
        activity, available = waiting.pop(0)
        quotas[activity] = min(available, left // (len(waiting) + 1))
        left -= quotas[activity]
    return quotas


# Evidence Timeline category filter (2026-09-01) - lets an examiner narrow a
# phone's timeline down to just Communications/Web Activity/Social Media
# instead of scanning every raw activity string by eye. A single shared
# server-side dict, not a second frontend copy - static/js/main.js just
# renders whatever "category" string each row already carries in the JSON
# response, avoiding the exact "two label dicts that must stay in sync" bug
# class this project has already been bitten by twice (see
# PARSED_ARTIFACT_TYPE_LABELS's own comment). Deliberately NOT exhaustive
# over every artifact_type in this app (Windows Registry/NTFS/BITS/etc. -
# desktop/server forensics, not what a phone timeline needs) - anything not
# explicitly listed here falls back to "Device & System", a safe generic
# catch-all, never silently dropped from the timeline.
CASE_TIMELINE_DEFAULT_CATEGORY = "Device & System"
CASE_TIMELINE_CATEGORIES = ["Communications", "Web Activity", "Social Media", "Programs", "Logons & Accounts",
                            "Files Opened", CASE_TIMELINE_DEFAULT_CATEGORY, "Filesystem"]
CASE_TIMELINE_ACTIVITY_CATEGORY = {
    "file_type_mismatch": "Filesystem",
    # Communications - native SMS/MMS/calls + email, distinct from an app's
    # own in-app messaging (which reads as "Social Media" below).
    "mobile_sms_message": "Communications", "mobile_call_log": "Communications", "mobile_contact": "Communications",
    "android_sms_message": "Communications", "android_call_log": "Communications", "android_contact": "Communications",
    "android_mms_message": "Communications",
    "android_companion_sms_message": "Communications",
    "android_companion_contact": "Communications",
    "android_companion_call_log_entry": "Communications",
    # .ab (Android Backup File) - sourced SMS/MMS (core/android_backup_
    # utils.py) - the identical real signal as android_sms_message/
    # android_mms_message just above, only a different acquisition path
    # (a non-rooted `adb backup` archive instead of a rooted physical
    # image's mmssms.db). Found missing entirely during a 2026-09-05
    # review and fixed here.
    "android_ab_sms_message": "Communications", "android_ab_mms_message": "Communications",
    "leapp_sms_message": "Communications", "leapp_mms_message": "Communications", "leapp_call_log": "Communications",
    "leapp_contact": "Communications", "email_message": "Communications", "apple_contact": "Communications",
    "takeout_contact": "Communications",
    # android_companion_calendar_event/takeout_calendar_event/
    # takeout_reminder deliberately fall through to the default "Device &
    # System" category, exactly like their existing apple_calendar_event/
    # apple_reminder siblings - neither a calendar entry nor (as of
    # 2026-09-04) a Photo/Video metadata record is a real communication,
    # and this app's fixed 5-category timeline has no dedicated calendar/
    # scheduling or media bucket. (Found and fixed a real, pre-existing
    # miscategorization here: android_companion_calendar_event had been
    # left mapped to "Communications" above, directly contradicting this
    # very comment and its own sibling calendar types - corrected to match.)
    # Web Activity
    "chrome_history": "Web Activity", "chrome_downloads": "Web Activity",
    "chrome_bookmarks": "Web Activity", "chrome_cookies": "Web Activity",
    "firefox_history": "Web Activity", "firefox_downloads": "Web Activity",
    "firefox_bookmarks": "Web Activity", "firefox_cookies": "Web Activity",
    "safari_history": "Web Activity", "safari_downloads": "Web Activity",
    "safari_bookmarks": "Web Activity", "safari_cookies": "Web Activity",
    "leapp_browser_history": "Web Activity", "leapp_browser_web_visit": "Web Activity",
    "leapp_browser_bookmark": "Web Activity", "leapp_browser_autofill": "Web Activity",
    "browser_url_ioc_match": "Web Activity", "apple_safari_bookmark": "Web Activity",
    "takeout_search_history": "Web Activity", "takeout_youtube_history": "Web Activity",
    # Social Media / Messaging Apps
    "leapp_whatsapp_message": "Social Media", "leapp_whatsapp_call_log": "Social Media",
    "leapp_whatsapp_contact": "Social Media",
    # Native msgstore.db/wa.db parsing (core/whatsapp_utils.py) - same
    # category as its ALEAPP-sourced siblings just above, since it's the
    # identical real-world signal, just a different extraction path.
    "whatsapp_message": "Social Media", "whatsapp_call_log": "Social Media",
    "whatsapp_contact": "Social Media",
    "leapp_instagram_message": "Social Media",
    "leapp_snapchat_message": "Social Media", "leapp_facebook_messenger_message": "Social Media",
    "leapp_telegram_message": "Social Media", "leapp_signal_message": "Social Media",
    "leapp_tiktok_message": "Social Media", "leapp_reddit_message": "Social Media",
    # Added 2026-09-15 after a review pass found five types falling through to
    # the "Device & System" catch-all where an examiner would never look for
    # them. The catch-all is a safe default for types that genuinely have no
    # home in a phone-oriented timeline; it is not safe for types that plainly
    # belong to an existing category, because the category filter then HIDES
    # them from the examiner who narrowed to exactly that category.
    #
    # webcache_entry is WebCacheV01.dat - Legacy IE / Edge browsing history.
    # The map covered Chrome, Firefox and Safari but not the Microsoft
    # equivalent, so an examiner ticking only "Web Activity" on a Windows
    # image saw nothing and could reasonably conclude the machine had no
    # browser history at all.
    "webcache_entry": "Web Activity",
    "browser_form_entry": "Web Activity", "browser_search_term": "Web Activity",
    "browser_saved_login": "Web Activity",
    # What ran, who signed in and what was opened (2026-12-29). All of it sat in
    # "Device & System", under thousands of service events.
    **dict.fromkeys((
        "prefetch_execution", "registry_amcache", "registry_shimcache", "registry_bam_dam", "registry_userassist",
        "registry_run_history", "srum_app_usage", "windows_program_launch", "windows_timeline_activity",
        "macos_app_usage", "leapp_app_usage", "evtx_process_creation", "evtx_powershell_script",
        "powershell_console_history", "linux_shell_history", "live_collection_process"), "Programs"),
    **dict.fromkeys((
        "evtx_logon_success", "evtx_logon_failure", "evtx_explicit_credentials", "evtx_account_created",
        "evtx_account_change", "evtx_remote_desktop_session", "evtx_workstation_locked",
        "evtx_workstation_unlocked", "linux_wtmp_login", "linux_auth_log", "linux_passwd_account",
        "registry_user_account", "registry_user_profile", "registry_rdp_server", "registry_rdp_mru",
        "live_collection_logged_on_user"), "Logons & Accounts"),
    **dict.fromkeys((
        "registry_recent_docs", "registry_shellbag", "registry_wordwheelquery", "office_mru_file", "office_mru_place",
        "jumplist_automatic_entry", "jumplist_custom_shortcut", "lnk_shortcut", "winsearch_indexed_item"),
        "Files Opened"),
    "macos_quarantine_event": "Web Activity",
    # Typed URLs are the user's own keyboard input into the address bar -
    # among the strongest web-activity signals the registry holds.
    "registry_typed_urls": "Web Activity",
    # The richest filesystem timeline an NTFS image offers. Ticking only
    # "Filesystem" hid all of them, which is the exact opposite of what that
    # checkbox promises.
    "mft_file_record": "Filesystem", "usnjrnl_change_record": "Filesystem",
    "recyclebin_deleted_file": "Filesystem",
}


def _timeline_row_category(source, activity):
    if source == "macb":
        return "Filesystem"
    return CASE_TIMELINE_ACTIVITY_CATEGORY.get(activity, CASE_TIMELINE_DEFAULT_CATEGORY)


def _build_enriched_case_timeline(case_folder, events, max_total=None, categories=None,
                                  activities=None, ts_from=None, ts_to=None, terms=None,
                                  file_times=True, station_times=True, exclude=None, evidence_id=None):
    """Shared enrichment core behind both the interactive /api/cases/timeline
    route and the exported report's own Timeline section (2026-09-08) -
    merges _collect_case_timeline()'s existing MACB aggregation (unmodified,
    reused exactly as before) with parsed_artifacts rows (browser/registry/
    event-log records pulled from the acquired image itself), entity-linking
    "counterparts", "suspicious" flags, and "content_preview" text. Factored
    out of case_timeline() itself so the export builders can reuse the
    identical enrichment logic rather than a second, potentially-drifting
    copy of it - case_timeline() is now a thin wrapper around this. See that
    route's own (unchanged) docstring for the fuller rationale on each field;
    this function's own contract is simply: given a case folder and its
    events[], return (combined_events_sorted_and_capped, truncated, notes,
    contacts_summary, truncation_reasons) in exactly the shape
    case_timeline()'s JSON response exposes.

    categories/activities narrow the rows BEFORE the cap (either one matching
    is enough), and ts_from/ts_to limit the range to [from, to). A narrowed
    request therefore gets up to the full cap of what it asked for, where a
    filter applied afterwards only searches what survived. terms keeps parsed
    records that hold every word in their title, value, type name, evidence
    item or contact, exclude drops those that hold any, and evidence_id keeps
    one item's. file_times=False leaves the
    filesystem walk out. station_times=False drops file times that only say
    when this station made its copy, with a note of how many."""
    max_total = max_total or CASE_TIMELINE_MAX_TOTAL_ENTRIES

    def _wanted(source, activity):
        if categories is None and activities is None:
            return True
        return (_timeline_row_category(source, activity) in (categories or ())
                or (source != "macb" and activity in (activities or ())))

    def _in_range(ts):
        return (ts_from is None or ts >= ts_from) and (ts_to is None or ts < ts_to)

    # Real contact-key lookups, built once from correlate_contacts()'s own
    # already-resolved contact directory - never a second, independent
    # phone/email normalization+matching pass that could silently drift
    # from what the Relationship Graph itself actually shows.
    correlation = correlate_contacts(case_folder)
    contact_key_by_phone = {}
    contact_key_by_email = {}
    for contact in correlation.get("contacts", []):
        key = contact.get("normalized_number") or contact.get("normalized_email")
        if not key:
            continue
        if contact.get("normalized_number"):
            contact_key_by_phone[contact["normalized_number"]] = key
        if contact.get("normalized_email"):
            contact_key_by_email[contact["normalized_email"]] = key

    if file_times and _wanted("macb", None):
        macb = _collect_case_timeline(events, case_folder=case_folder)
    else:
        # Nothing asked for file times, so skip the slow filesystem walk.
        macb = {"events": [], "notes": [], "truncated": False, "by_walk_order": False, "by_recency": False}
    macb_rows = []
    same_moment = {}
    copy_times_left_out = 0
    for row in macb["events"]:
        if not _in_range(row["timestamp"]):
            continue
        station_time = bool(row.get("station_time"))
        if station_time and not station_times:
            copy_times_left_out += 1
            continue
        # One file's Modified, Changed and Created times are often the same
        # second. One row saying so reads better than three, and leaves room.
        moment = (int(row["timestamp"]), row["path"], row["evidence_id"], row["filesystem"], row.get("deleted", False),
                  station_time)
        if moment in same_moment:
            earlier = same_moment[moment]
            earlier["activity"] = ''.join(k for k in 'MACB' if k in earlier["activity"] + row["activity"])
            continue
        macb_rows.append({
            "timestamp": row["timestamp"], "source": "macb",
            "activity": row["activity"], "detail": row["path"],
            "evidence_id": row["evidence_id"], "deleted": row.get("deleted", False),
            "suspicious": False, "category": "Filesystem", "station_time": station_time,
            "time_is": row.get("time_is") or '',
            # 2026-08-29: row['filesystem'] (the exported PDF/HTML report's own
            # per-row source label, e.g. "android_pull (real device timestamp)"
            # vs "... (real filesystem)") was never carried into this JSON
            # response at all before today - only whether it's a genuine
            # on-device value matters to the interactive table, so that's
            # reduced to a single bool here rather than exposing the raw label.
            "real_device_timestamp": "real device timestamp" in row.get("filesystem", ""),
            "counterparts": [],  # a filesystem MACB event is never a communication
            "content_preview": None,  # a filesystem MACB event has no message text
        })
        same_moment[moment] = macb_rows[-1]
    if copy_times_left_out:
        macb["notes"].append(f"Left out {copy_times_left_out:,} file time(s) that only show when this station "
                             f"copied or read the files.")

    # Resolves a parsed_artifacts row's own image_path column back to the
    # evidence_id of whichever acquisition produced it, mirroring
    # _collect_case_timeline()'s own COMPLETED/output_image_path/safe_path
    # resolution above - kept as a second small pass here rather than having
    # that function return it too, since parsed_artifacts is a File Explorer/
    # image_browser concern that function has no other reason to know about.
    # A real-fs-sourced artifact (never inside an acquired image) correctly
    # resolves to no evidence_id at all, not a guessed one.
    # Now uses core/case_index_db's own resolver, which ALSO matches on
    # source_path (2026-09-15). Resolving by image_path alone meant every row
    # produced from a folder-based acquisition - an adb pull, a Logical
    # Acquisition, anything File Explorer's "Parse..." actions ran against a
    # real filesystem - carried image_path NULL and therefore evidence_id
    # None. Picking a specific evidence item in the timeline's dropdown then
    # dropped every SMS, call log and browser row from BOTH phones in a
    # two-phone case, leaving only folder-walk MACB rows; and in the
    # unfiltered view a message could not be attributed to a device at all.
    # _resolve_row_evidence_id() was written for exactly this gap on
    # 2026-09-14 but only correlate_contacts() had been converted to it.
    image_path_to_evidence_id, source_path_to_evidence_id = _build_evidence_id_resolvers(case_folder)

    artifact_rows = []
    available, quotas = {}, {}
    years = set()
    range_sql, range_args = "", []
    if ts_from is not None:
        range_sql += " AND timestamp >= ?"
        range_args.append(ts_from)
    if ts_to is not None:
        range_sql += " AND timestamp < ?"
        range_args.append(ts_to)
    contact_names = {c.get("normalized_number") or c.get("normalized_email"): ' '.join(c.get("display_names") or [])
                     for c in correlation.get("contacts", [])}

    def _row_extra(extra_json):
        try:
            extra = json.loads(extra_json) if extra_json else {}
        except (json.JSONDecodeError, TypeError):
            return {}
        return extra if isinstance(extra, dict) else {}

    def _row_counterparts(artifact_type, value, extra):
        """The contact keys a record involves, against the SAME directory
        correlate_contacts() built above. A type is phone-based or
        email-based, never both; every other type has none."""
        found = set()
        if artifact_type in CONTACT_CORRELATION_COMM_TYPES:
            raw_field = extra.get(CONTACT_CORRELATION_COMM_TYPES[artifact_type]["counterpart_key"])
            for raw_candidate in _extract_raw_counterpart_candidates(raw_field):
                normalized = normalize_phone_number(raw_candidate)
                if normalized and normalized in contact_key_by_phone:
                    found.add(contact_key_by_phone[normalized])
        elif artifact_type in CONTACT_CORRELATION_EMAIL_COMM_TYPES:
            for normalized_email in _extract_email_counterparts(artifact_type, value, extra):
                if normalized_email in contact_key_by_email:
                    found.add(contact_key_by_email[normalized_email])
        return found

    @functools.lru_cache(maxsize=4096)
    def _evidence_of(image_path, source_path):
        return _resolve_row_evidence_id(image_path, source_path, image_path_to_evidence_id, source_path_to_evidence_id)

    # What the page searches besides title and value. Without it a search for a
    # contact's name found only the messages already loaded.
    def _search_text(artifact_type, value, extra_json, image_path, source_path):
        extra = _row_extra(extra_json)
        contacts = _row_counterparts(artifact_type, value, extra)
        return '\n'.join([PARSED_ARTIFACT_TYPE_LABELS.get(artifact_type, ''), artifact_type,
                          _timeline_row_category("parsed_artifact", artifact_type),
                          _evidence_of(image_path, source_path) or '', *contacts,
                          *(contact_names.get(c, '') for c in contacts),
                          _comm_content_preview(artifact_type, value, extra) or '']).lower()

    holds = ("(instr(lower(coalesce(title, '')), ?) OR instr(lower(coalesce(value, '')), ?)"
             " OR instr(timeline_text(artifact_type, value, extra_json, image_path, source_path), ?))")
    for sql, words in ((f" AND {holds}", terms), (f" AND NOT {holds}", exclude)):
        for term in words or ():
            range_sql += sql
            range_args += [term.lower()] * 3
    if evidence_id is not None:
        range_sql += " AND timeline_evidence(image_path, source_path) = ?"
        range_args.append(evidence_id)
    device_zones = []
    conn = _case_index_open_readonly(case_folder)
    if conn:
        try:
            conn.create_function("timeline_text", 5, _search_text)
            conn.create_function("timeline_evidence", 2, _evidence_of)
            conn.create_function("timeline_flagged", 4, lambda activity, title, value, extra_json: bool(
                _timeline_flag(activity, title, value, _row_extra(extra_json))))
            for value, image_path, source_path in conn.execute(
                    "SELECT value, image_path, source_path FROM parsed_artifacts "
                    "WHERE artifact_type = 'registry_system_info' AND title = 'Time zone'"):
                name = (value or '').split(' (UTC')[0].strip()
                zone = {"evidence_id": _evidence_of(image_path, source_path), "name": name, "zone": WINDOWS_ZONES.get(name)}
                if name and zone not in device_zones:
                    device_zones.append(zone)
            for activity, count in conn.execute(
                    f"SELECT artifact_type, COUNT(*) FROM parsed_artifacts "
                    f"WHERE timestamp IS NOT NULL{range_sql} GROUP BY artifact_type", range_args):
                if _wanted("parsed_artifact", activity):
                    available[activity] = count
            # Every year that has an artifact, kept or not, so the year list
            # can offer one whose rows did not fit.
            years = {int(y) for (y,) in conn.execute(
                "SELECT DISTINCT strftime('%Y', timestamp, 'unixepoch') FROM parsed_artifacts "
                "WHERE timestamp IS NOT NULL") if y}
            macb_budget, artifact_budget = _timeline_source_budgets(
                len(macb_rows), sum(available.values()), max_total)
            quotas = _timeline_type_quotas(available, artifact_budget)
            columns = ("SELECT rowid, artifact_type, title, value, timestamp, image_path, source_path, extra_json "
                       f"FROM parsed_artifacts WHERE artifact_type = ? AND timestamp IS NOT NULL{range_sql} ")
            wanted_rows = [conn.execute(columns + "ORDER BY timestamp DESC LIMIT ?", [activity, *range_args, quota])
                           for activity, quota in quotas.items() if quota]
            # A flagged record is loaded even when its type is over its share:
            # "Flagged 3" has to mean three in the case, not three that fitted.
            wanted_rows += [conn.execute(columns + "AND timeline_flagged(artifact_type, title, value, extra_json) "
                                         "ORDER BY timestamp DESC LIMIT ?",
                                         [activity, *range_args, CASE_TIMELINE_MAX_EXTRA_FLAGGED])
                            for activity, count in available.items()
                            if quotas.get(activity, 0) < count and activity in CASE_TIMELINE_FLAGGABLE_TYPES]
            loaded_ids = set()
            for row in itertools.chain.from_iterable(wanted_rows):
                row_id, artifact_type, title, value, ts, image_path, source_path, extra_json = row
                if row_id in loaded_ids:
                    continue
                loaded_ids.add(row_id)
                extra = _row_extra(extra_json)
                # Most parsed_artifact types have no meaningful per-row
                # "deleted" concept at all (a Registry entry, a browser
                # history row, ...) - a plain False was correct-by-omission
                # for all of them. Sticky Notes (2026-09-01) is the first
                # type to carry a real one (a soft-delete tombstone, not a
                # row removal), found live while verifying that feature -
                # read it from extra_json when present rather than
                # hardcoding False, so this genuinely varies now instead of
                # silently misrepresenting a deleted note as not deleted.
                is_deleted = bool(extra.get('deleted', False))
                counterparts = _row_counterparts(artifact_type, value, extra)
                flag = _timeline_flag(artifact_type, title, value, extra)
                preview = _comm_content_preview(artifact_type, value, extra)
                artifact_rows.append({
                    "id": row_id, "timestamp": ts, "source": "parsed_artifact",
                    "activity": artifact_type, "detail": title or value or '',
                    # The rest of the record, unless it is already shown.
                    "value": (value or '')[:CASE_TIMELINE_VALUE_CHARS] if title and value != title and not preview else '',
                    # A shimcache or registry key time is not when a program ran.
                    "time_is": extra.get('timestamp_is') or (
                        'file modified time' if extra.get('timestamp_is_file_mtime') else ''),
                    "evidence_id": _evidence_of(image_path, source_path),
                    "deleted": is_deleted,
                    "suspicious": bool(flag), "flag": flag,
                    "category": _timeline_row_category("parsed_artifact", artifact_type),
                    "counterparts": sorted(counterparts),
                    "content_preview": preview,
                })
        finally:
            conn.close()

    macb_budget, _ = _timeline_source_budgets(len(macb_rows), sum(available.values()), max_total)
    combined = macb_rows[:macb_budget] + artifact_rows
    combined.sort(key=lambda r: r["timestamp"], reverse=True)
    capped_types = [{"activity": activity, "category": _timeline_row_category("parsed_artifact", activity),
                     "shown": quotas.get(activity, 0), "total": count}
                    for activity, count in sorted(available.items(), key=lambda kv: -kv[1])
                    if quotas.get(activity, 0) < count]
    by_recency = bool(macb.get("by_recency")) or macb_budget < len(macb_rows) or bool(capped_types)
    truncated = macb["truncated"] or by_recency
    truncation_reasons = {
        "by_walk_order": bool(macb.get("by_walk_order")),
        # File times cut to the newest. Parsed artifacts are reported per type.
        "by_recency": bool(macb.get("by_recency")) or macb_budget < len(macb_rows),
        "capped_types": capped_types,
        "total_artifacts": sum(available.values()),
        "years": sorted(years, reverse=True),
        "device_zones": device_zones,
    }

    # A trimmed contact directory for the frontend's own "Filter by contact"
    # dropdown - deliberately NOT the full correlate_contacts() payload
    # (samples/communication_counts/direction_counts, up to
    # CONTACT_CORRELATION_MAX_CONTACTS entries) piggybacked onto an already
    # potentially-large timeline response; just enough to label and rank
    # each contact key that could appear in a row's own "counterparts".
    # Already sorted by total_communications descending (correlate_
    # contacts()'s own ordering), so the dropdown's most-relevant entries
    # come first with no extra client-side sort needed.
    contacts_summary = [
        {"key": c.get("normalized_number") or c.get("normalized_email"),
         "display_names": c.get("display_names", []),
         "total_communications": c.get("total_communications", 0),
         "tier": c.get("tier")}
        for c in correlation.get("contacts", [])
    ]
    return combined, truncated, macb["notes"], contacts_summary, truncation_reasons


@reporting_bp.route('/api/cases/timeline', methods=['GET'])
@requires_auth
@requires_permission('reporting')
def case_timeline():
    """Interactive, evidence-only timeline - see _build_enriched_case_
    timeline()'s own docstring for how these rows are gathered/enriched.
    Deliberately does NOT include case_notes[]/custody_log[] - those are
    examiner-authored workflow entries, not evidence pulled off a drive/
    phone, and both already have their own dedicated Reporting tabs; mixing
    them in here diluted what this view is actually for (confirmed with the
    user, 2026-08-25 - see the dated CLAUDE.md entry). Every row gets a
    "source" tag for client-side filtering, since a busy case's MACB
    contribution alone can run to thousands of rows.

    Optional query arguments narrow the rows before the cap is applied:
    categories and activities (comma-separated), from and to (Unix seconds),
    q (repeatable, all words must match), x (repeatable, none may match),
    evidence_id, contacts=1 (messages, calls and email only) and file_times=0
    (records only)."""
    case_folder = safe_path(request.args.get('case_folder'))
    if not case_folder or not case_consolidated_path(case_folder):
        return jsonify({"success": False, "error": "Not a valid consolidated case folder."}), 400

    case_file = case_consolidated_path(case_folder)
    data = _read_case_file(case_file)
    events = data.get('events', [])

    def _names(arg):
        raw = request.args.get(arg)
        return None if raw is None else {part.strip() for part in raw.split(',') if part.strip()}

    ts_from = request.args.get('from', type=float)
    ts_to = request.args.get('to', type=float)
    contacts_only = request.args.get('contacts') == '1'
    combined, truncated, notes, contacts_summary, truncation_reasons = _build_enriched_case_timeline(
        case_folder, events, categories=None if contacts_only else _names('categories'),
        activities={*CONTACT_CORRELATION_COMM_TYPES, *CONTACT_CORRELATION_EMAIL_COMM_TYPES} if contacts_only
        else _names('activities'),
        ts_from=ts_from, ts_to=ts_to, terms=[t for t in request.args.getlist('q')[:10] if t],
        exclude=[t for t in request.args.getlist('x')[:10] if t], evidence_id=request.args.get('evidence_id'),
        file_times=request.args.get('file_times') != '0')
    return jsonify({
        "success": True, "events": combined,
        "notes": notes, "truncated": truncated,
        # WHY rows are missing, not just that some are. The two mechanisms
        # drop completely different rows, and only one of them keeps the
        # newest - see the comment in the MACB collector.
        "truncation_reasons": truncation_reasons,
        # The real, authoritative category list, not a second frontend-side
        # copy - static/js/main.js builds its filter checkboxes from this,
        # matching the "single source of truth" pattern already used for
        # Auto Analyze's own /api/image/auto_analyze/steps route.
        "categories": CASE_TIMELINE_CATEGORIES,
        "contacts": contacts_summary,
        "key_events": [k for k in data.get('timeline_key_events') or [] if isinstance(k, dict)],
    })


def _timeline_event_source(case_folder, evidence_id, path):
    """Where a file time came from: {kind, target_path, inner_path} for the
    file itself, or None when it is no longer on this station."""
    for event in reversed(_read_case_file(case_consolidated_path(case_folder)).get('events', [])):
        if (event.get('acquisition_status') != 'COMPLETED' or event.get('tool') in RECOVERY_TOOLS
                or event.get('case_metadata', {}).get('evidence_id', 'N/A') != evidence_id):
            continue
        raw, kind = acquisition_output_location(event.get('acquisition_parameters'))
        root = safe_path(raw)
        if kind == 'image' and root and os.path.isfile(root):
            return {"kind": "disk_image", "target_path": root, "inner_path": path}
        if kind == 'directory' and root and os.path.isdir(root):
            target = safe_path(os.path.join(root, path.lstrip('/')))
            if target and path_is_within(target, root) and os.path.exists(target):
                return {"kind": "folder", "target_path": target, "inner_path": "", "is_file": os.path.isfile(target)}
    return None


@reporting_bp.route('/api/cases/timeline/event', methods=['GET'])
@requires_auth
@requires_permission('reporting')
def case_timeline_event():
    """Everything known about one timeline row. Takes id (a parsed record) or
    evidence_id and path (a file time)."""
    case_folder = safe_path(request.args.get('case_folder'))
    if not case_folder or not case_consolidated_path(case_folder):
        return jsonify({"success": False, "error": "Not a valid consolidated case folder."}), 400
    row_id = request.args.get('id', type=int)
    if row_id is None:
        source = _timeline_event_source(case_folder, request.args.get('evidence_id', ''), request.args.get('path', ''))
        return jsonify({"success": True, "record": None, "source": source})
    conn = _case_index_open_readonly(case_folder)
    row = None
    if conn:
        try:
            row = conn.execute("SELECT artifact_type, title, url, value, extra_json, image_path, source_path, found_at "
                               "FROM parsed_artifacts WHERE rowid = ?", (row_id,)).fetchone()
        finally:
            conn.close()
    if not row:
        return jsonify({"success": False, "error": "This record is no longer in the case index. Rebuild the timeline."}), 404
    artifact_type, title, url, value, extra_json, image_path, source_path, found_at = row
    try:
        extra = json.loads(extra_json) if extra_json else {}
    except ValueError:
        extra = {}
    source = None
    if image_path:
        if safe_path(image_path) and os.path.isfile(safe_path(image_path)):
            source = {"kind": "disk_image", "target_path": safe_path(image_path), "inner_path": source_path}
    elif source_path and safe_path(source_path) and os.path.exists(safe_path(source_path)):
        source = {"kind": "folder", "target_path": safe_path(source_path), "inner_path": "",
                  "is_file": os.path.isfile(safe_path(source_path))}
    return jsonify({"success": True, "source": source, "record": {
        "type": artifact_type, "title": title, "url": url, "value": value,
        "extra": extra if isinstance(extra, dict) else {},
        "image_path": image_path, "source_path": source_path, "found_at": found_at}})


# --- Key events (2026-12-29) ---
# An examiner's own selection from the timeline, each with a note. Kept in the
# case file, not the analysis index: a re-parse rewrites index rows and gives
# them new ids. Each one is a copy of the row, so it survives a re-parse, a
# rebuilt index and the row cap.
TIMELINE_KEY_EVENT_NOTE_CHARS = 2000
TIMELINE_KEY_EVENT_TEXT_FIELDS = {"source": 40, "activity": 120, "category": 60, "evidence_id": 200, "detail": 4000,
                                  "value": CASE_TIMELINE_VALUE_CHARS, "content_preview": 2000, "flag": 300, "time_is": 200}
TIMELINE_KEY_EVENT_MAX = 1000


@reporting_bp.route('/api/cases/timeline/key_event', methods=['POST'])
@requires_auth
@requires_permission('reporting')
@serialize_case_writes
@refuses_read_only_case('case_folder')
def set_timeline_key_event():
    """Adds a key event, changes its note, or removes it (remove: true).
    `key` is the page's identity for the row; `event` is the row."""
    req = request.get_json(silent=True) or {}
    case_folder = safe_path(req.get('case_folder'))
    case_file = case_consolidated_path(case_folder) if case_folder else None
    if not case_file:
        return jsonify({"success": False, "error": "Not a valid consolidated case folder."}), 400
    key, row, note = req.get('key'), req.get('event'), req.get('note') or ''
    if not isinstance(key, str) or not key or len(key) > 5000 or not isinstance(note, str):
        return jsonify({"success": False, "error": "Not a valid timeline event."}), 400
    note = note.strip()
    if len(note) > TIMELINE_KEY_EVENT_NOTE_CHARS:
        return jsonify({"success": False, "error": f"The note is longer than {TIMELINE_KEY_EVENT_NOTE_CHARS:,} characters."}), 400

    data = _read_case_file(case_file)
    kept = [k for k in data.get('timeline_key_events') or [] if isinstance(k, dict)]
    existing = next((k for k in kept if k.get('key') == key), None)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    user = getattr(g, 'forensic_user', None)
    if req.get('remove'):
        action = "remove"
        kept = [k for k in kept if k is not existing]
    elif existing:
        action = "note"
        existing.update(note=note, edited_at=now, edited_by=user)
    else:
        action = "add"
        ts = row.get('timestamp') if isinstance(row, dict) else None
        if not isinstance(ts, (int, float)) or isinstance(ts, bool) or not math.isfinite(ts):
            return jsonify({"success": False, "error": "Not a valid timeline event."}), 400
        if len(kept) >= TIMELINE_KEY_EVENT_MAX:
            return jsonify({"success": False, "error": f"A case holds up to {TIMELINE_KEY_EVENT_MAX:,} key events."}), 400
        existing = {name: str(row.get(name) or '')[:limit] for name, limit in TIMELINE_KEY_EVENT_TEXT_FIELDS.items()}
        counterparts = row.get('counterparts')
        existing.update(
            key=key, timestamp=ts, deleted=bool(row.get('deleted')),
            real_device_timestamp=bool(row.get('real_device_timestamp')), station_time=bool(row.get('station_time')),
            counterparts=[str(c)[:200] for c in counterparts[:50]] if isinstance(counterparts, list) else [],
            note=note, added_at=now, added_by=user)
        kept.append(existing)
    data['timeline_key_events'] = sorted(kept, key=lambda k: k.get('timestamp') or 0)
    if 'updated_at' in data:
        data['updated_at'] = now
    try:
        _write_case_file(case_file, data)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not save the key event: {friendly_error(e)}"}), 500
    if existing and action != "remove":
        ensure_examiner_recorded(case_folder, user)
    log_chain_of_custody("timeline_key_event", {"case_folder": case_folder, "action": action,
                                                "timestamp": (existing or {}).get('timestamp'),
                                                "detail": str((existing or {}).get('detail', ''))[:200], "note": note[:200]})
    return jsonify({"success": True, "key_events": data['timeline_key_events']})


# --- Forensic Audit Report Exporter (PDF / HTML, configurable sections) ---
def _draw_pdf_facts(c, y, facts, size=10):
    """"Label: value" pairs, two to a row where both fit their half of the
    page and across the full width where they do not."""
    lines = [f"{label}: {value}" for label, value in facts]
    i = 0
    while i < len(lines):
        if y < 60:
            c.showPage()
            y = 750
        c.setFont("Helvetica", size)
        pair = lines[i:i + 2]
        if _pdf_text_width(pair[0], "Helvetica", size) <= 240 and (
                len(pair) < 2 or _pdf_text_width(pair[1], "Helvetica", size) <= PDF_RIGHT_MARGIN - 300):
            for x, line in zip((50, 300), pair):
                c.drawString(x, y, line)
            y -= 15
            i += 2
        else:
            y = _draw_pdf_wrapped_text(c, y, lines[i], size=size, leading=13) - 2
            i += 1
    return y


def _draw_pdf_recovery_runs(c, y, runs, hash_status_by_event=None):
    """Jobs that made no evidence of their own, one line each, under the inventory."""
    if not runs:
        return y
    y -= 4
    c.setFont("Helvetica-Bold", 9)
    if y < 80:
        c.showPage()
        y = 750
        c.setFont("Helvetica-Bold", 9)
    c.drawString(50, y, _RUNS_TITLE)
    y -= 12
    for event in runs:
        evidence_id = (event.get('case_metadata') or {}).get('evidence_id') or 'N/A'
        check = _hash_status_entry((hash_status_by_event or {}).get(event.get('event_id')))
        if check[0] in ('mismatch', 'missing_file'):
            c.setFillColorRGB(0.75, 0, 0.05)
        y = _draw_pdf_wrapped_text(c, y, f"{evidence_id}: {run_line(event, *check)}", x=60, size=8, leading=10) - 1
        c.setFillColorRGB(0, 0, 0)
    return y - 8


_RUNS_TITLE = "Earlier passes, recovery and scan runs (not separate evidence items)"


def _draw_pdf_job_section(c, y, event, job_fields=None):
    """Draws one job/event's telemetry + acquisition params + hashes block,
    each independently toggleable via job_fields - shared between the
    single-legacy-report path and the per-event loop for a consolidated case
    file below. Returns the y position after drawing."""
    job_fields = job_fields if job_fields is not None else {'telemetry': True, 'params': True, 'hashes': True}

    if job_fields.get('telemetry', True):
        c.setFont("Helvetica-Bold", 12)
        c.drawString(50, y, "Source")
        y -= 15
        # A drive's health is only stated for a drive: a phone or a folder has
        # none, and "SMART Status: FAILING" was once printed for one.
        facts = source_facts(event, _format_smart_status)
        y = _draw_pdf_facts(c, y, facts or [("Source", "Nothing about the source was recorded for this job.")]) - 10

    if job_fields.get('params', True):
        c.setFont("Helvetica-Bold", 12)
        c.drawString(50, y, "How It Was Copied")
        y -= 15
        y = _draw_pdf_facts(c, y, method_facts(event)) - 10

    if job_fields.get('hashes', True):
        c.setFont("Helvetica-Bold", 12)
        c.drawString(50, y, "Verification Hashes")
        y -= 15
        c.setFont("Helvetica", 10)
        hashes = event.get('computed_verification_hashes', {})
        if hashes:
            for k, v in hashes.items():
                c.drawString(50, y, f"{k.upper()}: {v}")
                y -= 15
        else:
            c.drawString(50, y, "No hashes recorded.")
            y -= 15
        y -= 5
    return y

def _draw_pdf_acquisition_method(c, y, events, job_fields, title="Acquisition Method"):
    """Renders the per-event acquisition loop - factored out of what used to
    be inlined directly in _build_pdf_report_standard so the registry-driven
    draw loop (see REPORT_SECTION_BLOCKS/_resolve_section_order) can treat
    it as one dispatchable block like every other section. `title` is used
    only for the block's bookmark/Report Contents label - there is no
    on-page heading for the block as a whole, each event draws its own
    "Evidence Item: ..." heading, matching this block's existing behavior.
    Each item is kept whole: it moves to the next page only when it does not
    fit on this one (2026-12-29; every item used to take a page of its own)."""
    for i, event in enumerate(split_events(events)[0]):
        # Heading and the three blocks at their usual height.
        needed = 45 + 15 * len(event.get('computed_verification_hashes') or [1])
        needed += 25 + 8 * len(source_facts(event, _format_smart_status)) if job_fields.get('telemetry', True) else 0
        needed += 50 + 8 * len(method_facts(event)) if job_fields.get('params', True) else 0
        if y - needed < 50:
            c.showPage()
            y = 750
        elif i or y < 750:
            y -= 14
            c.setStrokeColorRGB(0.8, 0.8, 0.8)
            c.setLineWidth(0.5)
            c.line(50, y + 10, 550, y + 10)
            c.setStrokeColorRGB(0, 0, 0)
            y -= 8
        meta = event.get('case_metadata', {})
        c.setFont("Helvetica-Bold", 13)
        c.drawString(50, y, f"Evidence Item {meta.get('evidence_id', 'N/A')}: {tool_label(event)}")
        y -= 20
        y = _draw_pdf_job_section(c, y, event, job_fields)
    return y

def _report_clock_sentence(events):
    """What the times in this report are. File times on a FAT stick or memory
    card are the exception to "this station's local time": they are named,
    because a reader who converts them gets the wrong hour (2026-12-30)."""
    text = (f"All times in this report are this station's local time ({_report_timezone_label()}), "
            f"not the device's and not the reader's.")
    fat_items = []
    for event in split_events(events)[0]:
        raw_path, kind = acquisition_output_location(event.get('acquisition_parameters'))
        path = safe_path(raw_path) if kind == 'image' and event.get('acquisition_status') == 'COMPLETED' else None
        if not path or not os.path.isfile(path):
            continue
        try:
            volumes = [fat_volume_type(_tsk_open_fs(path, v['offset'])) for v in _tsk_resolve_filesystems(path)]
        except Exception:
            continue  # the timeline section names an image it cannot read
        evidence_id = str((event.get('case_metadata') or {}).get('evidence_id') or 'N/A')
        if any(volumes) and evidence_id not in fat_items:
            fat_items.append(evidence_id)
    if fat_items:
        text += (f" Exception: file times on the FAT volumes of {', '.join(fat_items)} are the clock of the device that "
                 f"wrote each file. FAT stores no time zone, so do not convert them.")
    return text


def _report_timezone_label():
    """Names the timezone every timestamp in an exported report is rendered in.

    Added 2026-09-15. core/paths.py's format_epoch() uses time.localtime(), so
    a report's wall-clock times are the STATION's local time - while the app's
    own screens render the same values with JavaScript's toLocaleString(), i.e.
    the VIEWER's browser time. With the Pi at the Raspberry Pi OS default
    Etc/UTC and an analyst's laptop in America/Chicago, one cluster's Last Seen
    read 19:40:00 in the PDF and 2:40:00 PM on screen, and neither said which
    zone it was. The PDF is the artifact that leaves the building, so it is the
    one that most needs to say."""
    try:
        name = time.strftime('%Z') or ''
    except ValueError:
        name = ''
    offset = -(time.altzone if time.daylight and time.localtime().tm_isdst else time.timezone)
    sign = '+' if offset >= 0 else '-'
    hours, minutes = divmod(abs(offset) // 60, 60)
    utc = f"UTC{sign}{hours:02d}:{minutes:02d}"
    return f"{name} ({utc})" if name and name != utc else utc


def _draw_pdf_header(c, header, title="Case Information", y=745):
    if y < 260:
        c.showPage()
        y = 745
    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)
    y -= 20
    c.setFont("Helvetica", 10)
    # Case Number and Examiner share a line, so a long case number used to run
    # straight over the Examiner label at x=300 - and derive_examiner_display()
    # joins ALL examiners with ", ", so a three-examiner case then overran the
    # right edge as well. Both are trimmed to what their half of the line can
    # actually hold, with _pdf_cell marking the cut (2026-09-15).
    c.drawString(50, y, f"Case Number: {_pdf_cell(header['case_number'], 30)}")
    c.drawString(300, y, f"Examiner: {_pdf_cell(header['examiner'], 32)}")
    y -= 20
    c.drawString(50, y, f"Created: {_pdf_cell(header['created_at'], 30)}")
    c.drawString(300, y, f"Status: {_pdf_cell(header.get('case_status', 'Open'), 32)}")
    y -= 20
    # Notes is a <textarea> at case creation, so it is genuinely multi-line
    # free text. A bare drawString emitted it as ONE line: embedded newlines
    # vanished and everything past the right margin was clipped with no
    # ellipsis, silently reducing a two-sentence intake note to its first ~85
    # characters in every PDF export. _draw_pdf_wrapped_text exists for exactly
    # this and was simply not used here.
    # One statement covering every timestamp in the document - see
    # _report_timezone_label() for why the report has to name its own zone.
    c.setFont("Helvetica-Oblique", 8)
    c.setFillColorRGB(0.4, 0.4, 0.4)
    y = _draw_pdf_wrapped_text(c, y, header.get('clock_note') or _report_clock_sentence([]),
                               font="Helvetica-Oblique", size=8, leading=10)
    c.setFillColorRGB(0, 0, 0)
    c.setFont("Helvetica", 10)
    y -= 8
    c.drawString(50, y, "Notes:")
    y -= 14
    # _draw_pdf_wrapped_text already splits lines and paginates; it also leaves
    # its own font set, so restore 10pt Helvetica for the fields below.
    y = _draw_pdf_wrapped_text(c, y, str(header['notes'] or 'None'),
                               x=60, font="Helvetica", size=10)
    y -= 6
    c.setFont("Helvetica", 10)
    for field in header.get('custom_fields', []):
        if y < 60:
            c.showPage()
            c.setFont("Helvetica", 10)
            y = 750
        c.drawString(50, y, _pdf_cell(f"{field['label']}: {field['value']}", 110))
        y -= 15
    y -= 15
    return y

def _audit_value(value):
    """One audit detail as a person would write it, not as Python prints it."""
    if value is None or value == [] or value == {}:
        return 'none'
    if isinstance(value, bool):
        return 'yes' if value else 'no'
    if isinstance(value, dict) and len(value) > 4 and all(isinstance(v, int) and not isinstance(v, bool) for v in value.values()):
        # Every kind is counted in the report's own tables.
        kinds = [v for v in value.values() if v]
        return f"{sum(kinds):,} records of {len(kinds)} kinds"
    if isinstance(value, dict):
        return '; '.join(f"{PARSED_ARTIFACT_TYPE_LABELS.get(k, k)} {_audit_value(v)}" for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return ', '.join(_audit_value(v) for v in value)
    if isinstance(value, int):
        return f"{value:,}"
    return str(value)


def _audit_detail_lines(entry):
    """The text under one audit entry: who did it and the plain details, then
    a line for each Auto Analyze step."""
    details = dict(entry.get('details') or {})
    results = details.pop('results', None)
    steps = results if isinstance(results, list) and all(isinstance(r, dict) and r.get('step') for r in results) else None
    if results is not None and steps is None:
        details['results'] = results
    plain = [f"{k}={v if isinstance(v, (str, int)) and not isinstance(v, bool) else _audit_value(v)}"
             for k, v in details.items()]
    who = [f"user={entry['user']}"] if entry.get('user') else []
    lines = [', '.join(who + plain)] if who or plain else []
    for r in steps or []:
        status = str(r.get('status') or 'unknown') + (' (incomplete)' if r.get('incomplete') else '')
        detail = r.get('detail')
        if isinstance(detail, dict):
            # What it found or why not. Zero and empty entries say nothing.
            detail = ', '.join(f"{k}={_audit_value(v)}" for k, v in detail.items()
                               if k != 'success' and v not in (None, False, 0, '', [], {}))
        lines.append(f"  {r['step']}: {status}" + (f" - {detail}" if detail else ''))
    return lines


def _audit_groups(entries):
    """[(when, action, detail lines)], with an entry that repeats the one
    before it word for word counted instead of printed again."""
    groups = []
    for entry in entries:
        lines, when, action = _audit_detail_lines(entry), str(entry.get('timestamp', '')), str(entry.get('action', ''))
        if groups and groups[-1][1:3] == [action, lines]:
            groups[-1][3] += 1
            groups[-1][4] = when
        else:
            groups.append([when, action, lines, 1, when])
    return [(first if n == 1 else f"{first} to {last}", action, lines, f" ({n} times)" if n > 1 else "")
            for first, action, lines, n, last in groups]


def _draw_pdf_audit_trail(c, y, entries, title="Case Activity Log (Audit Trail)"):
    if y < 150:
        c.showPage()
        y = 730
    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)
    y -= 20
    c.setFont("Helvetica", 8)
    if not entries:
        c.drawString(50, y, "No activity log entries found for this case.")
        y -= 12
    total = getattr(entries, 'total_matched', len(entries))
    if total > len(entries):
        y = _draw_pdf_wrapped_text(c, y, f"Showing the most recent {len(entries)} of {total} entries for this "
                                         f"case - the full log is in Settings > Security (Station Audit Log).",
                                   x=50, font="Helvetica-Oblique", size=8, leading=11)
    # Wrapped, never cut (2026-10-02): these lines used to stop at 120/130
    # characters with nothing marking the cut - a path or hash in an audit
    # record that looks complete but isn't.
    for when, action, lines, repeats in _audit_groups(entries):
        if y < 71:
            c.showPage()
            y = 750
        y = _draw_pdf_wrapped_text(c, y, f"{when}  {action}{repeats}", x=50, size=8, leading=11)
        c.setFillColorRGB(0.4, 0.4, 0.4)
        for line in lines:
            y = _draw_pdf_wrapped_text(c, y, line.strip(), x=70 if line.startswith(' ') else 60, size=8, leading=11)
        c.setFillColorRGB(0, 0, 0)
    return y

def _artifact_type_table(insights):
    """Every kind of record in the case with its dates and evidence, grouped."""
    day = lambda ts: (format_epoch(ts) or '')[:10] if ts and ts > 0 else 'no date'
    return {"title": "", "note": "", "kind": "group",
            "columns": [("Kind of record", 3.6), ("Records", 0.9), ("First", 1.1), ("Last", 1.1), ("Evidence", 2.6)],
            "groups": [r["category"] for r in insights["type_rows"]],
            "rows": [[r["label"], f"{r['count']:,}", day(r["first"]), day(r["last"]), ', '.join(r["evidence"]) or 'not attributed']
                     for r in insights["type_rows"]]}


def _draw_pdf_table(c, y, table, size=7.5):
    """A table with the headings repeated on every page and cells wrapped to
    at most table["lines"] lines (three when not given). Numbers line up on
    the right."""
    most = table.get("lines", 3)
    total = sum(w for _, w in table["columns"])
    widths = [500 * w / total for _, w in table["columns"]]
    lefts = [50 + sum(widths[:i]) for i in range(len(widths))]
    numeric = [bool(table["rows"]) and all(re.fullmatch(r'[\d,]+', r[i]) for r in table["rows"]) for i in range(len(widths))]
    leading = size + 1.8

    def cells(values, y, font, color=(0, 0, 0)):
        c.setFont(font, size)
        c.setFillColorRGB(*color)
        lines = []
        for value, w in zip(values, widths):
            wrapped = _pdf_wrap(value, w - 8, font, size) or ['']
            lines.append(wrapped if len(wrapped) <= most else wrapped[:most - 1] + [_pdf_fit(' '.join(wrapped[most - 1:]), w - 8, font, size)])
        for column, (x, w, right) in zip(lines, zip(lefts, widths, numeric)):
            for i, text in enumerate(column):
                if right:
                    c.drawRightString(x + w - 12, y - leading * i, text)
                else:
                    c.drawString(x, y - leading * i, text)
        c.setFillColorRGB(0, 0, 0)
        return leading * max(len(column) for column in lines)

    def rule(y, shade, width):
        c.setStrokeColorRGB(shade, shade, shade)
        c.setLineWidth(width)
        c.line(50, y, 550, y)
        c.setStrokeColorRGB(0, 0, 0)

    def heading(y):
        y -= cells([name for name, _ in table["columns"]], y, "Helvetica-Bold", (0.35, 0.35, 0.35))
        rule(y + 5, 0.55, 0.7)
        return y - 5

    if y < 100:
        c.showPage()
        y = 745
    if table["title"]:
        c.setFont("Helvetica-Bold", 10)
        c.drawString(50, y, table["title"])
        y -= 13
    if table["note"]:
        c.setFillColorRGB(0.4, 0.4, 0.4)
        y = _draw_pdf_wrapped_text(c, y, table["note"], size=7.5, leading=10) - 3
        c.setFillColorRGB(0, 0, 0)
    y = heading(y)
    group = None
    for n, row in enumerate(table["rows"]):
        tallest = max(len(_pdf_wrap(v, w - 8, "Helvetica", size)) for v, w in zip(row, widths))
        if y - leading * min(tallest, most) < 50:
            c.showPage()
            y = heading(745)
            group = None if table.get("groups") else group
        if table.get("groups") and table["groups"][n] != group:
            group = table["groups"][n]
            if y < 90:
                c.showPage()
                y = heading(745)
            y -= 2
            c.setFont("Helvetica-Bold", 8)
            c.drawString(50, y, group)
            y -= 12
        y -= cells(row, y, "Helvetica")
        rule(y + 5.5, 0.88, 0.4)
        y -= 3.5
    return y - 4


def _html_table(table):
    esc = html.escape
    numeric = [bool(table["rows"]) and all(re.fullmatch(r'[\d,]+', r[i]) for r in table["rows"]) for i in range(len(table["columns"]))]
    cls = lambda i, v='': ' class="num"' if numeric[i] else ' class="date"' if re.match(r'\d{4}-\d\d-\d\d', v) else ''
    parts = [f'<h3>{esc(table["title"])}</h3>' if table["title"] else '',
             f'<p class="muted">{esc(table["note"])}</p>' if table["note"] else '', '<table class="data"><thead><tr>',
             ''.join(f'<th{cls(i)} style="min-width:{w * 4.6:.1f}em">{esc(name)}</th>' for i, (name, w) in enumerate(table["columns"])), '</tr></thead><tbody>']
    group = None
    for n, row in enumerate(table["rows"]):
        if table.get("groups") and table["groups"][n] != group:
            group = table["groups"][n]
            parts.append(f'<tr class="group"><th colspan="{len(row)}">{esc(group)}</th></tr>')
        parts.append('<tr>' + ''.join(f'<td{cls(i, v)}>{esc(v)}</td>' for i, v in enumerate(row)) + '</tr>')
    parts.append('</tbody></table>')
    return ''.join(parts)


def _draw_pdf_blocks(c, y, title, blocks):
    """Draws the figures and tables of core/report_blocks.py."""
    from reportlab.lib.colors import HexColor
    if y < 150:
        c.showPage()
        y = 745
    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)
    y -= 18
    for block in blocks:
        kind = block[0]
        if kind == "table":
            y = _draw_pdf_table(c, y, block[1]) - 8
            continue
        if kind == "note":
            c.setFillColorRGB(0.4, 0.4, 0.4)
            y = _draw_pdf_wrapped_text(c, y, block[1], font="Helvetica-Oblique", size=8, leading=11) - 8
            c.setFillColorRGB(0, 0, 0)
            continue
        _, heading, note, content = block
        scene = content(500) if kind == "chart" else None
        needed = (13 if heading else 0) + (10 * len(_pdf_wrap(note, 500, "Helvetica", 7.5)) + 3 if note else 0) + (scene.h if scene else 40)
        if y - needed < 48:
            c.showPage()
            y = 745
        if heading:
            c.setFont("Helvetica-Bold", 10)
            c.drawString(50, y, heading)
            y -= 13
        if note:
            c.setFillColorRGB(0.4, 0.4, 0.4)
            y = _draw_pdf_wrapped_text(c, y, note, size=7.5, leading=10) - (1 if scene else 4)
            c.setFillColorRGB(0, 0, 0)
        if scene:
            y += 6
            scene.draw(c, 50, y)
            y -= scene.h + 20
            continue
        for text, status in content:
            if y < 72:
                c.showPage()
                y = 750
            c.setFillColor(HexColor({"bad": report_charts.BAD, "warn": report_charts.WARN}.get(status, report_charts.BASE)))
            c.roundRect(51, y - 0.5, 6, 6, 1.5, stroke=0, fill=1)
            c.setFillColorRGB(0, 0, 0)
            y = _draw_pdf_wrapped_text(c, y, text, x=63, size=9, leading=12) - 2
        y -= 10
    return y


def _html_blocks(title, blocks, anchor_id=None):
    esc = html.escape
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''
    parts = [f'<h2{id_attr}>{esc(title)}</h2>']
    for n, block in enumerate(blocks):
        kind = block[0]
        if kind == "table":
            parts.append(_html_table(block[1]))
        elif kind == "note":
            parts.append(f'<p class="muted">{esc(block[1])}</p>')
        else:
            _, heading, note, content = block
            parts.append('<figure>' if kind == "chart" else '<div>')
            parts.append((f'<h3>{esc(heading)}</h3>' if heading else '') + (f'<p class="muted">{esc(note)}</p>' if note else ''))
            if kind == "chart":
                # Laid out twice, so a phone gets readable labels as well.
                uid = f'{anchor_id or "fig"}-{n}'
                parts.append(content(640).svg("wide", uid + "w") + content(330).svg("narrow", uid + "n") + '</figure>')
            else:
                parts.append('<ul class="facts">' + ''.join(
                    f'<li class="{status or "plain"}">{esc(text)}</li>' for text, status in content) + '</ul></div>')
    return ''.join(parts)


def _key_event_rows(key_events, evidence_ids, include_previews):
    """The events the examiner marked in the timeline, as table rows, without
    those of an evidence item that this export leaves out. Message text follows
    the station's own setting for the report timeline."""
    rows = []
    for e in key_events or []:
        if not isinstance(e, dict) or (e.get('evidence_id') and str(e['evidence_id']) not in evidence_ids):
            continue
        detail = _timeline_report_detail(e)
        if include_previews and e.get('content_preview'):
            detail += f' "{e["content_preview"]}"'
        rows.append([format_epoch(e.get('timestamp')) or 'no date', _timeline_event_label(e), detail,
                     str(e.get('note') or ''), str(e.get('evidence_id') or 'not attributed')])
    return rows


def _overview_content(insights, events, hash_status_by_event, findings, key_events=None):
    items = evidence_item_count(events)
    events = split_events(events)[0]
    states = {"hash-ok": "good", "hash-mismatch": "bad", "hash-warn": "warn"}
    statuses = []
    for event in events or []:
        meta = _HASH_STATUS_META.get(_hash_status_entry((hash_status_by_event or {}).get(event.get('event_id')))[0], _HASH_STATUS_UNKNOWN)
        statuses.append((meta["html_label"], states.get(meta["html_class"])))
    incomplete = sum(1 for e in events or [] if str(e.get('acquisition_status') or 'UNKNOWN').upper() != 'COMPLETED')
    return overview_blocks(insights, len(events), incomplete, statuses, findings, key_events, item_count=items)


def _draw_pdf_analysis_findings(c, y, findings, title="Analysis Results", insights=None):
    """PDF counterpart to _html_analysis_findings_block - same three tables,
    same caps, same disclosures. Uses the internal-pagination-guard shape of
    _draw_pdf_audit_trail (this section's length is driven by case data and can
    run to several pages), and _pdf_cell() for every fixed-width value so a cut
    is always marked rather than silent."""
    findings = findings or {}
    if y < 150:
        c.showPage()
        y = 730
    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)
    y -= 20
    c.setFont("Helvetica", 8)

    def line(text, indent=50, grey=False, gap=11):
        nonlocal y
        if y < 60:
            c.showPage()
            y = 750
            c.setFont("Helvetica", 8)
        if grey:
            c.setFillColorRGB(0.4, 0.4, 0.4)
        c.drawString(indent, y, text)
        if grey:
            c.setFillColorRGB(0, 0, 0)
        y -= gap

    def heading(text):
        nonlocal y
        if y < 80:
            c.showPage()
            y = 750
        y -= 4
        c.setFont("Helvetica-Bold", 9)
        c.drawString(50, y, text)
        c.setFont("Helvetica", 8)
        y -= 13

    if not findings.get('indexed'):
        line("No analysis index exists for this case, so no scan results, parsed artifacts or")
        line("flagged items can be reported. This means no analysis tool has been run against")
        line("this case - not that a tool was run and found nothing.")
        return y

    flagged = findings.get('flagged') or []
    flagged_total = findings.get('flagged_total', len(flagged))
    heading("Flagged Items")
    if flagged:
        if flagged_total > len(flagged):
            line(f"Showing {len(flagged)} of {flagged_total} flagged item(s) - notable items first.", grey=True)
        for item in flagged:
            marker = "* " if item.get('notable') else "  "
            name = item.get('name') or os.path.basename(item.get('path') or '') or '--'
            line(f"{marker}[{_pdf_cell(item.get('tag', ''), 22)}] {_pdf_cell(name, 46)}"
                 f"   {_pdf_cell(item.get('tagged_by') or '', 14)} {item.get('tagged_at') or ''}")
            if item.get('comment'):
                line(' '.join(str(item['comment']).split()), indent=62, grey=True)
    else:
        line("No items were flagged by the examiner in this case.", grey=True)

    hits = findings.get('keyword_hits') or []
    heading("Keyword & Indicator Hits")
    if hits:
        line("Pattern matches, not confirmed findings - each still needs review in context.", grey=True)
        for hit in hits:
            label = hit.get('label') or hit.get('category', '')
            line(f"{_pdf_cell(label, 44)}  {hit.get('count', 0)} match(es)")
            samples = ', '.join(str(s) for s in (hit.get('samples') or []))
            if samples:
                shown = len(hit.get('samples') or [])
                suffix = f"  ... ({hit.get('count', 0)} total, first {shown} shown)" if hit.get('samples_truncated') else ""
                # The count always stays readable; only the samples are cut.
                room = PDF_RIGHT_MARGIN - 62 - _pdf_text_width(suffix, "Helvetica", 8)
                line(_pdf_fit(samples, room, "Helvetica", 8) + suffix, indent=62, grey=True)
    else:
        line("No keyword or indicator matches were recorded for this case.", grey=True)

    artifacts = findings.get('parsed_artifacts') or []
    heading("Parsed Artifacts")
    if artifacts and insights:
        return _draw_pdf_table(c, y, _artifact_type_table(insights)) - 6
    if artifacts:
        for art in artifacts:
            label = PARSED_ARTIFACT_TYPE_LABELS.get(art.get('artifact_type'), art.get('artifact_type', ''))
            line(f"{_pdf_cell(label, 52)}  {art.get('count', 0)} record(s)")
    else:
        line("No artifacts have been parsed into this case's index.", grey=True)

    return y

def _custody_items(entry, exhibit_numbers):
    """What changed hands: evidence items first, then linked files."""
    return "; ".join([str(i) for i in entry.get('evidence_ids') or []] + [
        f"Exhibit {exhibit_numbers[p]} - {os.path.basename(p)}" if p in exhibit_numbers
        else f"{os.path.basename(p)} (tagged, not an exhibit)" for p in entry.get('linked_files') or []])


def _draw_pdf_custody_log_block(c, y, custody_log, title="Physical Evidence Custody Log", exhibit_numbers=None):
    """Renders the append-only physical-evidence custody_log[] (from-person
    -> to-person handoffs, distinct from the software Audit Trail above) -
    same internal-pagination-guard shape as _draw_pdf_audit_trail, not the
    header/job_section pattern (those two lack their own guard and are only
    safe because REPORT_SECTION_BLOCKS forces them to always draw first -
    see that registry's force_page_break docstring; this block has no such
    restriction, so it must guard itself).

    exhibit_numbers resolves a linked_files path back to its "Exhibit N"
    number for display (2026-09-09, item 8 of the investigation-workflow
    backlog) - the identical convention _draw_pdf_case_notes() already
    established for the same concept on a Case Note."""
    exhibit_numbers = exhibit_numbers or {}
    if y < 150:
        c.showPage()
        y = 730
    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)
    y -= 20
    c.setFont("Helvetica", 8)
    if not custody_log:
        c.drawString(50, y, "No custody log entries recorded for this case.")
        y -= 12
        return y
    # Wrapped, never cut (2026-10-02) - a custody record's notes used to stop
    # at 130 characters with nothing marking the cut.
    for entry in custody_log:
        if y < 65:
            c.showPage()
            y = 750
        y = _draw_pdf_wrapped_text(
            c, y, f"{entry.get('occurred_at') or entry.get('timestamp', '')}  {entry.get('from_custodian', '')} -> {entry.get('to_custodian', '')}",
            x=50, font="Helvetica-Bold", size=8, leading=11)
        y = _draw_pdf_wrapped_text(c, y, f"Reason: {entry.get('reason', '')}   Method: {entry.get('method', '')}",
                                   x=60, size=8, leading=11)
        if entry.get('notes'):
            c.setFillColorRGB(0.4, 0.4, 0.4)
            y = _draw_pdf_wrapped_text(c, y, f"Notes: {entry.get('notes', '')}", x=60, size=8, leading=11)
            c.setFillColorRGB(0, 0, 0)
        items = _custody_items(entry, exhibit_numbers)
        if items:
            y = _draw_pdf_wrapped_text(c, y, f"Items: {items}", x=60, size=8, leading=11)
        logged = " ".join(filter(None, [f"by {entry['logged_by']}" if entry.get('logged_by') else "",
                                        f"at {entry.get('timestamp', '')}" if entry.get('occurred_at') else ""]))
        if logged:
            c.setFillColorRGB(0.4, 0.4, 0.4)
            y = _draw_pdf_wrapped_text(c, y, f"Logged {logged}", x=60, size=8, leading=11)
            c.setFillColorRGB(0, 0, 0)
        y -= 4
    return y

# --- Case File Attachments: discovery + embedding ---
# Images and small text-ish files get their actual content embedded into
# the exported report (not just listed by path), since the point of
# attaching a photo or a note to a case is that it shows up IN the report
# an examiner hands off - a bare file path is not useful to someone who
# doesn't have filesystem access to the Pi.
ATTACHMENT_IMAGE_EXT = {'.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp'}
ATTACHMENT_TEXT_EXT = {'.txt', '.log', '.md', '.csv', '.json', '.eml', '.msg', '.rtf', '.xml', '.yaml', '.yml'}
ATTACHMENT_EXCLUDE_EXT = {'.dd', '.e01', '.aff', '.001', '.raw', '.img'}
ATTACHMENT_MAX_TEXT_EMBED_BYTES = 100_000
# Was an unnamed literal 400 inline in the PDF attachment renderer, and
# undisclosed - a 900-line exhibit ended at line 400 with the next exhibit's
# heading right after it, reading as a complete file. Named here so both the
# cap and the notice that reports it come from one place (2026-09-15).
ATTACHMENT_MAX_TEXT_EMBED_LINES = 400
ATTACHMENT_MAX_IMAGE_EMBED_BYTES = 8_000_000
ATTACHMENT_DISCOVERY_MAX_FILES = 200
def _discover_case_files(case_folder):
    """Find files physically present in a case folder that are candidates
    for attaching to a report (photos, notes, extracted emails, etc.) but
    weren't necessarily added via the explicit 'Add File Attachment' flow -
    e.g. dropped in via File Explorer's Copy-to action. Skips this case's
    own report artifacts, raw acquisition images (too large, already
    represented via the Jobs section), and recovery tools' bulk carved-file
    output directories (could be thousands of tiny files, impractical to
    list individually). Each result also carries category (classify_extension()
    - images/videos/audio/archives/documents/executables/other) and case_role
    (classify_case_role() - report/analysis_log/geolocation/backup, or None
    for real evidence) so a caller can group results the same way File
    Explorer's own folder tree already does, rather than everything landing
    in one undifferentiated list. Returns (files, truncated)."""
    slug = os.path.basename(case_folder.rstrip(os.sep))
    own_artifact_names = {f"{slug}_case.json", f"{slug}_case.pdf", f"{slug}_case.html", "case_info.json"}

    results = []
    truncated = False
    for root, dirs, files in os.walk(case_folder):
        dirs[:] = [d for d in dirs if not is_bulk_tool_output_dir(d)]
        for fname in files:
            if fname in own_artifact_names or fname.endswith(('.pre_consolidation_backup', '_report.json')) \
                    or classify_case_role(fname) == 'report':
                continue
            ext = os.path.splitext(fname)[1].lower()
            if ext in ATTACHMENT_EXCLUDE_EXT:
                continue
            fpath = os.path.join(root, fname)
            try:
                size = os.path.getsize(fpath)
            except OSError:
                continue
            kind = 'image' if ext in ATTACHMENT_IMAGE_EXT else ('text' if ext in ATTACHMENT_TEXT_EXT else 'other')
            category, _ext = classify_extension(fname)
            case_role = classify_case_role_at(fpath, case_folder)
            results.append({
                "path": fpath, "name": fname, "size_bytes": size, "kind": kind,
                "category": category, "case_role": case_role,
            })
            if len(results) >= ATTACHMENT_DISCOVERY_MAX_FILES:
                return results, True
    return results, truncated


def _kml_find_local(elem, tag_name):
    """First descendant of elem whose tag's local name (namespace prefix
    stripped) matches tag_name, in document order - the closest ElementTree
    equivalent of a namespace-agnostic querySelector() lookup, since KML's
    default namespace makes exact-tag matching fragile."""
    for child in elem.iter():
        if child is elem:
            continue
        if child.tag.rsplit('}', 1)[-1] == tag_name:
            return child
    return None


def _parse_kml_placemarks(kml_text):
    """Mirrors parseKmlPlacemarks() (main.js) - defusedxml's ElementTree
    (not the bare stdlib one - see the import comment above), namespace-
    agnostic tag matching, Placemark -> Point -> coordinates (lon,lat[,alt])
    + name + description. Skips any Placemark without valid parseable
    coordinates. Returns [] (never raises) on malformed/unparseable XML *or*
    a KML file that tries to declare entities at all (billion-laughs/XXE) -
    matching the JS side's own try/except-and-return-whatever-was-collected
    behavior - this may be a hand-edited or third-party KML file, not
    necessarily one this app generated itself."""
    placemarks = []
    try:
        root = ET.fromstring(kml_text)
    except (ET.ParseError, ET.EntitiesForbidden, ET.DTDForbidden, ET.ExternalReferenceForbidden):
        return placemarks

    for elem in root.iter():
        if elem.tag.rsplit('}', 1)[-1] != 'Placemark':
            continue
        point = _kml_find_local(elem, 'Point')
        coords_el = _kml_find_local(point, 'coordinates') if point is not None else None
        if coords_el is None or not (coords_el.text or '').strip():
            continue
        parts = coords_el.text.strip().split(',')
        if len(parts) < 2:
            continue
        try:
            lon, lat = float(parts[0]), float(parts[1])
        except ValueError:
            continue
        name_el = _kml_find_local(elem, 'name')
        desc_el = _kml_find_local(elem, 'description')
        # KML's own <TimeStamp><when> (2026-09-14). This app now writes it
        # (core/geo_utils.py::_build_geo_kml), and it is standard KML that a
        # third-party file may well carry too, so reading it recovers a real
        # per-point time that previously died in the round trip. Absent or
        # unparseable stays None - never a guessed time.
        when_el = _kml_find_local(elem, 'when')
        when_text = (when_el.text or '').strip() if when_el is not None else ''
        # KML this app wrote before 2026-12-29 carries EXIF's own "2026:09:01 10:00:00".
        when_text = _exif_datetime_to_iso(when_text) or when_text
        placemarks.append({
            "name": (name_el.text or '').strip() if name_el is not None else '',
            "description": (desc_el.text or '').strip() if desc_el is not None else '',
            "lat": lat, "lon": lon,
            "timestamp": _parse_kml_when(when_text),
            # A clock reading with no zone cannot be placed on a timeline, but
            # it is still evidence - shown as text, labelled for what it is.
            "local_time": when_text if when_text and _parse_kml_when(when_text) is None else None,
        })
    return placemarks


def _parse_kml_when(text):
    """Parses a KML <when> value into a Unix epoch float, or None.

    KML specifies ISO 8601 / XML Schema dateTime, where a value carrying no
    timezone designator means "local time" in a zone the document never
    states. This used to hand such a value straight to
    datetime.fromisoformat().timestamp(), which resolves a naive datetime
    against the SERVER's TZ - so `<when>2026-03-14T22:15:00</when>` landed at
    22:15Z on a station left at the Raspberry Pi OS default Etc/UTC and at
    03:15Z the next day on one set to America/New_York. The same evidence
    file produced different answers on two stations, and the docstring here
    claimed UTC while the code did neither.

    A timestamp that is wrong is worse than one that is absent: these values
    feed the visit/dwell counting, the implausible-speed check and the
    Home/Work inference, so a silently shifted one does not just mislabel a
    row, it manufactures a conclusion. Naive values are therefore rejected
    outright, exactly as core/leapp_tsv_utils._parse_leapp_datetime_str()
    already does for the same reason. The point still plots and still
    exports; it is simply undated, which the UI already states plainly
    ("N recordings, undated").

    KML this app writes from epoch values always carries a 'Z'. Photo times
    carry a zone only when the photo recorded one (GPS clock or UTC offset).
    """
    if not text or not str(text).strip():
        return None
    raw = str(text).strip()
    try:
        parsed = datetime.datetime.fromisoformat(
            raw[:-1] + '+00:00' if raw.endswith('Z') else raw)
    except (ValueError, TypeError):
        return None
    if parsed.tzinfo is None or parsed.tzinfo.utcoffset(parsed) is None:
        return None
    return parsed.timestamp()


def _collect_case_kml_files(case_folder, attachment_files):
    """Mirrors renderReportGeolocationList()'s (main.js) union logic: every
    .kml path already in the case's explicit attachments.files list, plus
    every .kml file _discover_case_files() finds sitting in the case folder
    that wasn't necessarily added through the explicit attach flow. Returns
    a de-duplicated, sorted list of absolute paths."""
    paths = set()
    for p in (attachment_files or []):
        if str(p).lower().endswith('.kml'):
            paths.add(p)
    if case_folder and os.path.isdir(case_folder):
        discovered, _truncated = _discover_case_files(case_folder)
        for f in discovered:
            if f['path'].lower().endswith('.kml'):
                paths.add(f['path'])
    return sorted(paths)


def _collect_case_geolocation(case_folder, attachment_files):
    """Reads every case KML file (_collect_case_kml_files) and parses its
    placemarks (_parse_kml_placemarks), returning one entry per file that
    has at least one valid placemark. A KML with zero parseable points
    contributes nothing to a 'map with pins' export section, so it's
    silently skipped here - the same reasoning _build_geo_kml() already
    applies to its own KML *generation* (refuses to write an empty KML with
    zero placemarks in the first place)."""
    results = []
    for path in _collect_case_kml_files(case_folder, attachment_files):
        real_path = safe_path(path)
        if not real_path or not os.path.isfile(real_path):
            continue
        try:
            with open(real_path, 'r', encoding='utf-8', errors='replace') as f:
                kml_text = f.read()
        except OSError:
            continue
        placemarks = _parse_kml_placemarks(kml_text)
        if not placemarks:
            continue
        results.append({"name": os.path.basename(real_path), "path": real_path, "placemarks": placemarks})
    return results


GEO_ACTIVITY_MAX_POINTS = 5000            # a bit above CASE_TIMELINE_MAX_TOTAL_ENTRIES's own scale for the same reason - cap, never silently truncate without disclosure
GEO_ACTIVITY_CLUSTER_PRECISION = 3        # lat/lon rounded to 3 decimal places - roughly a 111m grid cell at the equator, a "same neighborhood" granularity
GEO_ACTIVITY_MAX_FREQUENT_LOCATIONS = 20  # matches RELATIONSHIP_GRAPH_MAX_NODES's own "cap the ranked list, not the underlying data" precedent
GEO_ACTIVITY_MIN_FREQUENT_VISITS = 2      # a single-visit point isn't a "frequent" location by any reasonable definition - excluded from frequent_locations entirely, still present in points
# What actually separates one visit from the next (2026-09-14).
#
# "visit_count" used to be nothing of the sort: it was the raw number of GPS
# SAMPLES that landed in a grid cell. For sparse sources (a Takeout history, a
# handful of geotagged photos) one sample really is roughly one visit, which is
# why it went unnoticed. For a continuously-recorded track it is wildly wrong -
# a drone logging a point per second while hovering in one spot for an hour and
# a half produced 2,252 samples, which this reported as "Visited 2252 time(s)"
# against a first/last-seen span of 89 minutes. Confirmed against that real
# track: those 2,252 samples are 2 genuine visits, so the figure an examiner was
# being shown overstated reality by about 1,100x - and "visited 2,252 times" is
# a claim about behaviour, which is exactly the kind of thing this app must not
# assert from data that does not support it.
#
# A visit is now a run of samples at one location with no gap longer than this
# between them; a longer gap means the device left and came back. 15 minutes is
# deliberately forgiving - it keeps a brief signal dropout, a walk around the
# building, or a stop at traffic lights from being counted as a fresh visit.
GEO_ACTIVITY_VISIT_GAP_SECONDS = 900
# Correcting visit counting exposed that the "visited more than once" filter was
# itself a proxy for significance that only held while one sample meant one
# visit. Under real visit semantics a device that sat somewhere for three hours
# straight registers ONE visit and would have been dropped from the list
# entirely, while the question this section actually answers is "where did this
# device spend its time". So a location qualifies on either count: genuinely
# returned to, OR stayed at long enough to matter. A minute is the floor for
# "stayed" - below that is a pass-through or a stray fix, not a presence.
GEO_ACTIVITY_MIN_DWELL_SECONDS = 60


def _format_location_visits(loc):
    """The exported reports' equivalent of main.js's _formatVisitCount() - one
    place deciding how a location's visit figure reads, so the PDF, the HTML
    export and the screen cannot drift into describing the same place
    differently. An undated cluster has no derivable visit count and must not
    render its Python None into a report cell."""
    visits = loc.get("visit_count")
    samples = loc.get("sample_count") or 0
    if visits is None:
        return f"{samples} recording(s), undated"
    dwell = loc.get("total_dwell_seconds") or 0
    text = f"{visits} visit" + ("" if visits == 1 else "s")
    if dwell >= 60:
        text += f", {int(dwell // 60)} min"
    elif dwell:
        text += f", {int(dwell)}s"
    if samples > visits:
        text += f" ({samples} recordings)"
    return text


def _count_visits_and_dwell(timestamps):
    """Turns one location's sample times into (visit_count, total_dwell_seconds).

    A visit is a run of samples with no gap of GEO_ACTIVITY_VISIT_GAP_SECONDS or
    more between consecutive ones; dwell is the time actually spent there,
    summed across visits. Returns (None, None) when there are no timestamps at
    all - visits genuinely cannot be derived from undated points, so none is
    claimed rather than letting a sample count pass for one."""
    times = sorted(t for t in (timestamps or []) if t is not None)
    if not times:
        return None, None
    visits, dwell, start, prev = 1, 0.0, times[0], times[0]
    for t in times[1:]:
        if t - prev >= GEO_ACTIVITY_VISIT_GAP_SECONDS:
            dwell += prev - start
            visits += 1
            start = t
        prev = t
    dwell += prev - start
    return visits, round(dwell, 1)


def _collect_case_geo_activity(case_folder, attachment_files):
    """Shared core behind both GET /api/cases/geo_activity and the exported
    report's own "pattern_of_life" section (factored out 2026-09-08 for the
    export - case_geo_activity() itself is now a thin wrapper) - ties real
    GPS data into the same pattern-of-life view Contact Correlation already
    lives in, answering "where was this device, and how often was it at
    the same place" alongside "who did it talk to." Two sources, both
    already-established, no new parsing added here: takeout_location_
    history (parsed_artifacts rows this app already indexes from a Google
    Takeout import - real lat/lon/timestamp, read directly, no KML export
    needed first) and every .kml file already sitting in or attached to
    this case (the exact same _collect_case_geolocation() the PDF/HTML
    report's own Geolocation section already reuses - covers EXIF-tagged
    photos, an ALEAPP location export, or any KML an examiner has manually
    added). A KML placemark has no reliable structured timestamp
    (confirmed via _parse_kml_placemarks()'s own shape - {name,
    description, lat, lon}, nothing else), so those points always carry
    timestamp=None here rather than a guessed one.

    Clustered into "frequent_locations" (grid-rounded to ~111m cells,
    ranked by visit count, capped at GEO_ACTIVITY_MAX_FREQUENT_LOCATIONS,
    excludes any cluster with fewer than GEO_ACTIVITY_MIN_FREQUENT_VISITS
    visits - a place seen exactly once isn't "frequent" by any reasonable
    definition, and is already fully represented in the raw points list)
    - the same "most-X-first" ranking idea Contact Correlation's own
    tiering already established, applied to place instead of person; a
    deliberately plain, explainable grid rounding, not real geospatial
    clustering, matching this app's own established preference for a
    disclosed, simple rule over an opaque one.

    Returns (points, frequent_locations, truncated) - exactly the 3 keys
    case_geo_activity()'s own JSON response already exposed before this
    refactor."""
    points = []
    # Which device each point came off (2026-09-15), so Pattern of Life's
    # contact<->location cross-linking can require both sides of a comparison
    # to belong to the SAME device. Without it, a case holding a suspect's and
    # a victim's phone could list the suspect's contacts against the victim's
    # GPS cluster and present it as co-location nothing recorded.
    image_map, source_map = _build_evidence_id_resolvers(case_folder)
    conn = _case_index_open_readonly(case_folder)
    if conn:
        try:
            # LIMIT is deliberately one MORE than the real cap - this is what
            # lets the truncated check below correctly fire even when the
            # Takeout rows alone already exceed the cap (a real, live-caught
            # bug: with a plain LIMIT GEO_ACTIVITY_MAX_POINTS, a case with
            # >=5000 Takeout rows and few/no KML points would end up with
            # len(points) landing at exactly the cap, never over it, so
            # truncated would silently read False despite real data having
            # been dropped by the SQL LIMIT itself).
            for value, timestamp, extra_json, image_path, source_path in conn.execute(
                    "SELECT value, timestamp, extra_json, image_path, source_path FROM parsed_artifacts "
                    "WHERE artifact_type = 'takeout_location_history' "
                    # Newest first, so the retained window is DEFINED when the
                    # cap bites. Without this the surviving rows were whatever
                    # rowid order happened to produce - not "the most recent",
                    # despite that being what the UI's truncation note implies.
                    # SQLite sorts NULLs last under DESC, so dated rows are
                    # preferred over undated ones, which is also what we want.
                    "ORDER BY timestamp DESC LIMIT ?",
                    (GEO_ACTIVITY_MAX_POINTS + 1,)):
                try:
                    extra = json.loads(extra_json) if extra_json else {}
                except (json.JSONDecodeError, TypeError, AttributeError):
                    extra = {}
                lat, lon = extra.get('lat'), extra.get('lon')
                if not isinstance(lat, (int, float)) or not isinstance(lon, (int, float)):
                    continue
                points.append({"lat": lat, "lon": lon, "timestamp": timestamp,
                                "name": value or '(unnamed location)',
                                "source": "Google Takeout Location History",
                                "evidence_id": _resolve_row_evidence_id(image_path, source_path, image_map, source_map)})
        finally:
            conn.close()

    # The same photo exported twice (a folder export, then an Apple import of
    # the same folder) is one recording, not two: it counted as a place the
    # device returned to. The copy stays on its own file's map, flagged.
    seen_in = {}
    for kml_entry in _collect_case_geolocation(case_folder, attachment_files):
        source_path = kml_entry.get("path") or kml_entry["name"]
        for placemark in kml_entry["placemarks"]:
            when = placemark.get("timestamp") or placemark.get("local_time")
            key = (placemark["name"], placemark["lat"], placemark["lon"], when)
            duplicate = bool(placemark["name"]) and seen_in.setdefault(key, source_path) != source_path
            local_time = placemark.get("local_time")
            # Was hard-coded to None on the (then-true) basis that a KML
            # placemark carries no structured time. It can: _parse_kml_
            # placemarks() now reads KML's own <TimeStamp><when>, and this
            # app's own exporter now writes it. Still None for a placemark
            # that genuinely has none, which is most third-party KML.
            points.append({"lat": placemark["lat"], "lon": placemark["lon"],
                            "timestamp": placemark.get("timestamp"), "duplicate": duplicate,
                            "time_note": (f"Recorded: {local_time.replace('T', ' ')} (time zone not recorded)"
                                          if local_time else None),
                            "name": placemark["name"] or kml_entry["name"], "source": kml_entry["name"],
                            "evidence_id": _resolve_row_evidence_id(None, kml_entry.get("path"), image_map, source_map)})

    # FAIR SHARE PER SOURCE, not a head-slice of the concatenated list
    # (2026-09-15). Takeout rows are appended first and KML placemarks second,
    # so `points[:5000]` meant a case with 5,200 Takeout rows plus a 30-point
    # EXIF photo KML kept 5,000 Takeout rows and ZERO photo pins - an entire
    # evidence source deleted from the map, from Frequent Locations, from
    # Home/Work and from the exported report, under a note reading "list
    # truncated - too many points to show all", which reads as a display
    # limit rather than a dropped source.
    #
    # Smallest-source-first allocation: each source is offered an equal share
    # of what is left, and whatever a small source does not need flows to the
    # larger ones. A source that fits entirely is never touched, so the photo
    # KML above keeps all 30 points and Takeout absorbs the whole remainder.
    truncated = len(points) > GEO_ACTIVITY_MAX_POINTS
    truncation_detail = []
    if truncated:
        by_source = {}
        for point in points:
            by_source.setdefault(point["source"], []).append(point)
        remaining, left = GEO_ACTIVITY_MAX_POINTS, len(by_source)
        keep_counts = {}
        for source in sorted(by_source, key=lambda s: len(by_source[s])):
            share = remaining // left if left else 0
            keep_counts[source] = min(len(by_source[source]), share)
            remaining -= keep_counts[source]
            left -= 1
        kept = []
        for source, source_points in by_source.items():
            n = keep_counts[source]
            if n < len(source_points):
                truncation_detail.append({"source": source, "kept": n, "available": len(source_points)})
                # Newest first within the source, matching the SQL ORDER BY
                # above and the Evidence Timeline's own disclosed rule.
                source_points = sorted(
                    source_points,
                    key=lambda p: (p["timestamp"] is not None, p["timestamp"] or 0),
                    reverse=True)
            kept.extend(source_points[:n])
        points = kept
    
    return points, _frequent_locations(points), truncated, truncation_detail


def _frequent_locations(points):
    """The places the points keep coming back to, most visited first."""
    clusters = {}
    for point in points:
        if point.get("duplicate"):
            continue
        key = (round(point["lat"], GEO_ACTIVITY_CLUSTER_PRECISION), round(point["lon"], GEO_ACTIVITY_CLUSTER_PRECISION))
        cluster = clusters.setdefault(key, {"lat": key[0], "lon": key[1], "sample_count": 0,
                                             "timestamps": [], "first_seen": None, "last_seen": None})
        cluster["sample_count"] += 1
        if point["timestamp"] is not None:
            cluster["timestamps"].append(point["timestamp"])
            if cluster["first_seen"] is None or point["timestamp"] < cluster["first_seen"]:
                cluster["first_seen"] = point["timestamp"]
            if cluster["last_seen"] is None or point["timestamp"] > cluster["last_seen"]:
                cluster["last_seen"] = point["timestamp"]

    for cluster in clusters.values():
        visits, dwell = _count_visits_and_dwell(cluster.pop("timestamps"))
        cluster["visit_count"] = visits
        cluster["total_dwell_seconds"] = dwell

    # Ranked by real visits, with dwell time breaking ties: two places visited
    # the same number of times are not equally significant if one held the
    # device for an hour and the other for a minute. An untimestamped cluster
    # can only be ranked on samples, so it sorts below anything with real
    # visit data rather than being silently interleaved with it.
    def _is_significant(c):
        if c["visit_count"] is None:
            # Undated points: sample count is the only signal there is, and for
            # the sparse sources that produce them it remains a fair proxy -
            # exactly the original behaviour, kept for exactly that case.
            return c["sample_count"] >= GEO_ACTIVITY_MIN_FREQUENT_VISITS
        return (c["visit_count"] >= GEO_ACTIVITY_MIN_FREQUENT_VISITS
                or (c["total_dwell_seconds"] or 0) >= GEO_ACTIVITY_MIN_DWELL_SECONDS)

    frequent_locations = [c for c in clusters.values() if _is_significant(c)]
    frequent_locations.sort(
        key=lambda c: (c["visit_count"] is not None, c["visit_count"] or 0,
                       c["total_dwell_seconds"] or 0, c["sample_count"]),
        reverse=True)
    return frequent_locations[:GEO_ACTIVITY_MAX_FREQUENT_LOCATIONS]


@reporting_bp.route('/api/cases/geo_activity', methods=['GET'])
@requires_auth
@requires_permission('reporting')
def case_geo_activity():
    """Pattern of Life's own "Location Activity" section - see
    _collect_case_geo_activity()'s own docstring for how these rows are
    gathered/clustered."""
    case_folder = safe_path(request.args.get('case_folder'))
    if not case_folder or not case_consolidated_path(case_folder):
        return jsonify({"success": False, "error": "Not a valid consolidated case folder."}), 400

    case_file = case_consolidated_path(case_folder)
    data = _read_case_file(case_file)
    attachment_files = data.get('attachments', {}).get('files', [])

    points, frequent_locations, truncated, truncation_detail = _collect_case_geo_activity(case_folder, attachment_files)
    return jsonify({"success": True, "points": points, "frequent_locations": frequent_locations,
                    "truncated": truncated,
                    # Which source lost points, and how many. "truncated" alone
                    # could not distinguish "the list is capped for display"
                    # from "an entire evidence source was dropped" - and it was
                    # the second one that was actually happening.
                    "truncation_detail": truncation_detail})


@reporting_bp.route('/api/cases/discover_files', methods=['GET'])
@requires_auth
@requires_permission('reporting')
def discover_case_files():
    case_folder = safe_path(request.args.get('case_folder', ''))
    if not case_folder or not os.path.isdir(case_folder):
        return jsonify({"success": False, "error": "Case folder not found or outside the permitted evidence directory."}), 404
    files, truncated = _discover_case_files(case_folder)
    return jsonify({"success": True, "files": files, "truncated": truncated})

@reporting_bp.route('/api/cases/attach_file', methods=['POST'])
@requires_auth
@requires_permission('reporting', 'file_explorer')
@serialize_case_writes
@refuses_read_only_case('case_folder')
def attach_file_to_case():
    """Lets File Explorer's "Attach to Case" context-menu action bookmark a
    file the moment an examiner is looking at it, rather than requiring a
    separate trip to Reporting > Files to browse back to the same path -
    the same "tag it where you find it" model AXIOM/Autopsy use, adapted to
    this app's file-path-based attachment model. Writes straight to the
    case JSON on disk (unlike Reporting's own attachment editing, which is
    staged client-side and only persisted on "Save Report Changes") since
    File Explorer has no loaded-report state or Save button to stage
    through - matches how every other File Explorer action (hash, extract,
    scan) already commits immediately rather than queuing a pending edit."""
    req = request.get_json() or {}
    case_folder = safe_path(req.get('case_folder'))
    file_path = safe_path(req.get('file_path'))
    # Optional provenance note - populated automatically by call sites that
    # know something worth recording (e.g. "extracted from inside an
    # acquired image"), which is otherwise lost the moment the file lands on
    # disk as just another path. Only ever applied on first attach and only
    # if no caption already exists for this path - never overwrites an
    # examiner's own edit made since.
    caption = (req.get('caption') or '').strip() or None

    if not case_folder or not os.path.isdir(case_folder):
        return jsonify({"success": False, "error": "Case folder not found or outside the permitted evidence directory."}), 400
    if not file_path or not os.path.isfile(file_path):
        return jsonify({"success": False, "error": "File not found or outside the permitted evidence directory."}), 400

    case_file = case_consolidated_path(case_folder)
    if not case_file:
        return jsonify({"success": False, "error": "This case hasn't been migrated to the consolidated report format yet - attach files from the Reporting tab instead."}), 400

    data = _read_case_file(case_file)
    attachments = data.setdefault('attachments', {})
    files = attachments.setdefault('files', [])
    already_attached = file_path in files
    if not already_attached:
        files.append(file_path)
        if caption:
            captions = attachments.setdefault('file_captions', {})
            if file_path not in captions:
                captions[file_path] = caption
        data['updated_at'] = time.strftime("%Y-%m-%d %H:%M:%S")
        _write_case_file(case_file, data)
        log_chain_of_custody("file_attached_to_case", {"case_folder": case_folder, "file_path": file_path})
        # Attaching an exhibit is genuine case work - see add_case_note()'s
        # identical comment above. Only on a real new attachment, not a
        # repeat call against an already-attached path.
        ensure_examiner_recorded(case_folder, getattr(g, 'forensic_user', None))

    return jsonify({"success": True, "already_attached": already_attached, "file_count": len(files)})

@reporting_bp.route('/api/cases/set_file_caption', methods=['POST'])
@requires_auth
@requires_permission('reporting', 'file_explorer')
@serialize_case_writes
@refuses_read_only_case('case_folder')
def set_file_caption():
    """Sets or clears an exhibit's caption immediately - commits straight to
    the case JSON on disk, the same "tag it where you find it" immediacy
    attach_file_to_case()/case_index_tag_item() already have (2026-09-09,
    the last of the investigation-workflow backlog's own items). Closes a
    real data-loss trap: a caption previously only ever persisted through
    Reporting's own staged "Save Report Changes" flow, so navigating away
    (or simply forgetting to click Save) lost it silently - a trap File
    Explorer's Tag/Attach modal made worse, since that modal has no Save
    button at all to remind an examiner one exists. Only ever settable on a
    file that's ALREADY an attached exhibit - captioning something not yet
    attached is meaningless, there's no exhibit yet for the caption to
    describe (mirrors attach_file_to_case() itself: attach first, caption
    after, never the other way around).

    file_path is deliberately NOT re-validated through safe_path() here -
    unlike attach_file_to_case() (which does a real os.path.isfile() check
    against it), this route never touches the filesystem at file_path at
    all, only using it as a dict key checked against attachments.files (a
    list whose every entry was already safe_path()-validated the moment it
    was attached). Matches add_custody_entry()'s own identical linked_files
    membership-only check, for the identical reason."""
    req = request.get_json() or {}
    case_folder = safe_path(req.get('case_folder'))
    file_path = req.get('file_path')
    caption = (req.get('caption') or '').strip()

    if not case_folder or not os.path.isdir(case_folder):
        return jsonify({"success": False, "error": "Case folder not found or outside the permitted evidence directory."}), 400
    if not file_path or not isinstance(file_path, str):
        return jsonify({"success": False, "error": "A file path is required."}), 400

    case_file = case_consolidated_path(case_folder)
    if not case_file:
        return jsonify({"success": False, "error": "This case hasn't been migrated to the consolidated report format yet - edit captions from the Reporting tab instead."}), 400

    data = _read_case_file(case_file)
    attachments = data.setdefault('attachments', {})
    files = attachments.get('files', [])
    if file_path not in files:
        return jsonify({"success": False, "error": "This file isn't an attached exhibit yet - attach it to the case first."}), 400

    captions = attachments.setdefault('file_captions', {})
    if caption:
        captions[file_path] = caption
    else:
        captions.pop(file_path, None)

    data['updated_at'] = time.strftime("%Y-%m-%d %H:%M:%S")
    _write_case_file(case_file, data)
    log_chain_of_custody("file_caption_set", {"case_folder": case_folder, "file_path": file_path, "cleared": not bool(caption)})
    # Captioning an exhibit is genuine case work - see add_case_note()'s
    # identical comment above.
    ensure_examiner_recorded(case_folder, getattr(g, 'forensic_user', None), updated_at=data['updated_at'])

    return jsonify({"success": True, "caption": caption, "updated_at": data['updated_at']})

# --- Case Notes: timestamped, append-only journal entries ---
# Inspired by forensicnotes.com's contemporaneous-notes model, adapted to
# what this appliance can honestly provide: there's no real cryptographic
# timestamp authority here, so instead each note gets a local SHA-256
# integrity hash (detects local tampering, not a legal notarization
# service) and edits are append-only - a note's original text/timestamp/
# author is never overwritten, only superseded with the prior version kept
# in edit_history. This is what the "Forensic Analysis / Steps Taken"
# report section renders (see _draw_pdf_case_notes below).
def _hash_note_content(text, attachment_paths):
    """SHA-256 over a note's text and every attachment's bytes. Raises OSError
    when an attachment cannot be read (2026-10-02): it used to be skipped,
    producing a hash that looked valid but did not cover the attachment."""
    h = hashlib.sha256()
    h.update((text or '').encode('utf-8'))
    for path in attachment_paths:
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(65536), b''):
                h.update(chunk)
    return h.hexdigest()


def _note_attachment_name(raw, taken, fallback):
    """A bare, unique file name for an uploaded note attachment. Only the last
    path component is kept, control characters are dropped, '', '.' and '..'
    become `fallback`, and a name already used in this note gets " (2)",
    " (3)"... - two uploads called "photo.jpg" used to overwrite each other,
    leaving two attachment records pointing at one file (2026-10-02)."""
    name = os.path.basename(str(raw or '').replace('\\', '/'))
    name = ''.join(ch for ch in name if ch >= ' ' and ch != '\x7f').strip()
    if name in ('', '.', '..'):
        name = fallback
    stem, ext = os.path.splitext(name)
    stem, ext = stem[:150], ext[:20]
    candidate, n = stem + ext, 2
    while candidate.lower() in taken:
        candidate = f"{stem} ({n}){ext}"
        n += 1
    taken.add(candidate.lower())
    return candidate

CASE_NOTE_ATTACHMENT_MAX_BYTES = 25_000_000

@reporting_bp.route('/api/cases/notes/add', methods=['POST'])
@requires_auth
@requires_permission('reporting')
@serialize_case_writes
@refuses_read_only_case('report_path')
def add_case_note():
    report_file = safe_path(request.form.get('report_path', ''))
    if not report_file or not os.path.exists(report_file):
        return jsonify({"success": False, "error": "Report/case file not found or outside the permitted evidence directory."}), 404
    if not is_case_record_path(report_file):
        return jsonify({"success": False, "error": "Only a case file or job report can be modified here."}), 400

    text = request.form.get('text', '').strip()
    category = request.form.get('category', 'General').strip() or 'General'
    if not text:
        return jsonify({"success": False, "error": "Note text cannot be empty."}), 400

    try:
        with open(report_file, 'r') as f:
            data = json.load(f)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not read report: {e}"}), 500

    # Optional links to an already-attached exhibit file OR a real-fs item
    # already tagged Notable/Critical (2026-09-09) - so a note can say "found
    # in DCIM, see Exhibit 3" or reference something the examiner flagged
    # during investigation before ever attaching it as a report exhibit. Add-
    # time only - not editable via /api/cases/notes/edit, since editing is
    # for correcting text, not changing which files a note references. Sent
    # as a JSON-encoded string in a form field (this route is multipart,
    # unlike the JSON-bodied edit route). Any path not currently EITHER
    # attached OR tagged is silently dropped - a note shouldn't fail to save
    # over a stale reference (an exhibit later detached, or a tag later
    # removed).
    try:
        requested_links = json.loads(request.form.get('linked_files', '[]'))
    except (TypeError, ValueError):
        requested_links = []
    attached_files = set((data.get('attachments') or {}).get('files', []))
    linkable_paths = attached_files | tagged_real_fs_paths_for_case(os.path.dirname(report_file))
    linked_files = [p for p in requested_links if isinstance(p, str) and p in linkable_paths]

    note_id = uuid.uuid4().hex
    saved_attachments = []
    uploaded_files = request.files.getlist('files')
    if uploaded_files and any(f.filename for f in uploaded_files):
        # No extension allowlist here (unlike upload_report_logo() above) -
        # a note attachment is deliberately any file kind (the 'other' kind
        # below exists for exactly that), just classified for display, not
        # restricted. A per-file size cap is still worth having though -
        # unlike the logo upload this had none at all, so an examiner
        # dragging in an oversized file (a whole video, a full disk image)
        # by mistake had no guardrail. Checked for every file BEFORE any of
        # them are saved, so a rejection never leaves a partial attachment
        # set on disk.
        for uf in uploaded_files:
            if not uf.filename:
                continue
            uf.seek(0, os.SEEK_END)
            size = uf.tell()
            uf.seek(0)
            if size > CASE_NOTE_ATTACHMENT_MAX_BYTES:
                return jsonify({"success": False, "error": f"'{uf.filename}' is too large ({size} bytes) - max {CASE_NOTE_ATTACHMENT_MAX_BYTES} bytes per attachment."}), 400

        note_dir = safe_path(os.path.join(os.path.dirname(report_file), "case_notes_attachments", note_id))
        if not note_dir:
            return jsonify({"success": False, "error": "Could not resolve a safe attachment directory for this note."}), 500
        os.makedirs(note_dir, exist_ok=True)
        taken_names = set()
        for index, uf in enumerate(uploaded_files, start=1):
            if not uf.filename:
                continue
            fname = _note_attachment_name(uf.filename, taken_names, f"attachment_{index}")
            fpath = os.path.join(note_dir, fname)
            # note_dir is new (a fresh uuid) and names are unique, so O_EXCL
            # never refuses a legitimate file - it guarantees no overwrite.
            with os.fdopen(os.open(fpath, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644), 'wb') as out:
                uf.save(out)
            ext = os.path.splitext(fname)[1].lower()
            kind = 'image' if ext in ATTACHMENT_IMAGE_EXT else ('text' if ext in ATTACHMENT_TEXT_EXT else 'other')
            saved_attachments.append({
                "filename": fname,
                "path": fpath,
                "size_bytes": os.path.getsize(fpath),
                "kind": kind,
            })

    # assigned_to (2026-09-09) - a free string, matching the "Examiner" field's
    # own already-established convention of a free-text name rather than a
    # rigid FK to a user account (an examiner can hand a note to someone with
    # no login on this station at all - a colleague, an outside reviewer).
    assigned_to = request.form.get('assigned_to', '').strip() or None

    now = time.strftime("%Y-%m-%d %H:%M:%S")
    note = {
        "note_id": note_id,
        "timestamp": now,
        "author": getattr(g, 'forensic_user', None),
        "category": category,
        "text": text,
        "attachments": saved_attachments,
        "linked_files": linked_files,
        "content_hash": _hash_note_content(text, [a["path"] for a in saved_attachments]),
        "edited_at": None,
        "edit_history": [],
        # Follow-up/task flag (2026-09-09) - a note starts 'open' regardless
        # of whether it was ever meant as a task at all; most notes never
        # get their status touched again, which is fine - the field is only
        # ever surfaced/actionable once an examiner chooses to use it that
        # way (a status toggle button on every note, always visible).
        "status": "open",
        "assigned_to": assigned_to,
    }

    data.setdefault('case_notes', []).append(note)
    if 'updated_at' in data:
        data['updated_at'] = now

    try:
        _write_case_file(report_file, data)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not save note: {e}"}), 500

    # Adding a note is genuine case work - the examiner who wrote it should
    # show up in the case's own Examiners list without a separate manual
    # "+ Add" click (2026-09-10, user-flagged live).
    ensure_examiner_recorded(os.path.dirname(report_file), getattr(g, 'forensic_user', None))

    log_chain_of_custody("case_note_add", {"report_path": report_file, "note_id": note_id, "category": category})
    return jsonify({"success": True, "note": note})

@reporting_bp.route('/api/cases/notes/edit', methods=['POST'])
@requires_auth
@requires_permission('reporting')
@serialize_case_writes
@refuses_read_only_case('report_path')
def edit_case_note():
    req = request.get_json() or {}
    report_file = safe_path(req.get('report_path'))
    note_id = req.get('note_id', '')
    new_text = (req.get('text') or '').strip()

    if not report_file or not os.path.exists(report_file):
        return jsonify({"success": False, "error": "Report/case file not found or outside the permitted evidence directory."}), 404
    if not is_case_record_path(report_file):
        return jsonify({"success": False, "error": "Only a case file or job report can be modified here."}), 400
    if not new_text:
        return jsonify({"success": False, "error": "Note text cannot be empty."}), 400

    try:
        with open(report_file, 'r') as f:
            data = json.load(f)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not read report: {e}"}), 500

    notes = data.get('case_notes', [])
    note = next((n for n in notes if n.get('note_id') == note_id), None)
    if not note:
        return jsonify({"success": False, "error": "Note not found on this case/report."}), 404

    # Append-only: the prior text/hash/edited_at is preserved in
    # edit_history rather than overwritten - note_id/timestamp/author never
    # change, so a note's contemporaneous origin stays provable after edits.
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    note.setdefault('edit_history', []).append({
        "text": note["text"],
        "content_hash": note["content_hash"],
        "edited_at": note.get("edited_at"),
    })
    try:
        new_hash = _hash_note_content(new_text, [a["path"] for a in note.get("attachments", [])])
    except OSError as e:
        return jsonify({"success": False, "error": f"One of this note's attachments could not be read ({e}), so its "
                                                   f"content hash cannot be recomputed. The note was not changed."}), 409
    note["text"] = new_text
    note["content_hash"] = new_hash
    note["edited_at"] = now

    if 'updated_at' in data:
        data['updated_at'] = now

    try:
        _write_case_file(report_file, data)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not save note edit: {e}"}), 500

    # Same reasoning as add_case_note() above - editing a note is genuine
    # case work too, missed when that fix went in (2026-09-11).
    ensure_examiner_recorded(os.path.dirname(report_file), getattr(g, 'forensic_user', None))

    log_chain_of_custody("case_note_edit", {"report_path": report_file, "note_id": note_id})
    return jsonify({"success": True, "note": note})

CASE_NOTE_STATUS_VALUES = ('open', 'resolved')

@reporting_bp.route('/api/cases/notes/set_status', methods=['POST'])
@requires_auth
@requires_permission('reporting')
@serialize_case_writes
@refuses_read_only_case('report_path')
def set_case_note_status():
    """Follow-up/task flag on notes (2026-09-09) - deliberately a SEPARATE
    route from edit_case_note() above, not a new optional field on it: that
    route requires non-empty new text on every call (it's for correcting a
    note's own evidentiary content, appending to edit_history) and marking
    a note resolved or reassigning it is neither of those things - it
    shouldn't need to re-submit the note's full text just to flip a status,
    and it deliberately never touches edit_history at all (a status/
    assignment change isn't a correction to the note's own recorded
    content). Both fields are optional and independently settable - a
    caller changing only status leaves assigned_to untouched, and vice
    versa (checked via 'in req', not truthiness, so assigned_to can be
    explicitly cleared with an empty string)."""
    req = request.get_json() or {}
    report_file = safe_path(req.get('report_path'))
    note_id = req.get('note_id', '')

    if not report_file or not os.path.exists(report_file):
        return jsonify({"success": False, "error": "Report/case file not found or outside the permitted evidence directory."}), 404
    if not is_case_record_path(report_file):
        return jsonify({"success": False, "error": "Only a case file or job report can be modified here."}), 400
    if 'status' in req and req['status'] not in CASE_NOTE_STATUS_VALUES:
        return jsonify({"success": False, "error": f"Invalid status - must be one of: {', '.join(CASE_NOTE_STATUS_VALUES)}"}), 400
    if 'status' not in req and 'assigned_to' not in req:
        return jsonify({"success": False, "error": "Nothing to update - provide status and/or assigned_to."}), 400

    try:
        with open(report_file, 'r') as f:
            data = json.load(f)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not read report: {e}"}), 500

    notes = data.get('case_notes', [])
    note = next((n for n in notes if n.get('note_id') == note_id), None)
    if not note:
        return jsonify({"success": False, "error": "Note not found on this case/report."}), 404

    if 'status' in req:
        note['status'] = req['status']
    if 'assigned_to' in req:
        assigned_to = (req['assigned_to'] or '').strip()
        note['assigned_to'] = assigned_to or None

    now = time.strftime("%Y-%m-%d %H:%M:%S")
    if 'updated_at' in data:
        data['updated_at'] = now

    try:
        _write_case_file(report_file, data)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not save note status: {e}"}), 500

    # Same reasoning as add_case_note() above - resolving/reassigning a note
    # is genuine case work too, missed when that fix went in (2026-09-11).
    ensure_examiner_recorded(os.path.dirname(report_file), getattr(g, 'forensic_user', None))

    log_chain_of_custody("case_note_status_changed", {
        "report_path": report_file, "note_id": note_id,
        "status": note.get('status'), "assigned_to": note.get('assigned_to'),
    })
    return jsonify({"success": True, "note": note})

@reporting_bp.route('/api/cases/custody/add', methods=['POST'])
@requires_auth
@requires_permission('reporting')
@serialize_case_writes
# Deliberately NOT @refuses_read_only_case: returning or transferring physical
# evidence after a case closes is legitimate and must stay recordable.
def add_custody_entry():
    """Appends one physical evidence custody-transfer entry (from-person ->
    to-person, e.g. 'field examiner' -> 'evidence locker') - a genuinely
    different concept from a Case Note (investigative narrative) or the
    software Audit Trail (who did what in the app), closing a gap this
    codebase's own Police report template comment already disclosed. No
    edit endpoint on purpose - a correction is a new entry, matching real
    physical chain-of-custody practice, and deliberately simpler than Case
    Notes' own edit_history mechanism."""
    req = request.get_json() or {}
    report_file = safe_path(req.get('report_path'))
    if not report_file or not os.path.exists(report_file):
        return jsonify({"success": False, "error": "Report/case file not found or outside the permitted evidence directory."}), 404
    if not is_case_record_path(report_file):
        return jsonify({"success": False, "error": "Only a case file or job report can be modified here."}), 400

    from_custodian = (req.get('from_custodian') or '').strip()
    to_custodian = (req.get('to_custodian') or '').strip()
    if not from_custodian or not to_custodian:
        return jsonify({"success": False, "error": "Both From and To custodian are required."}), 400

    try:
        with open(report_file, 'r') as f:
            data = json.load(f)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not read report: {e}"}), 500

    # Optional link to WHICH exhibit(s) actually changed hands (item 8 of
    # the investigation-workflow backlog) - a custody-transfer entry
    # previously had no way to say this at all, just a from/to/reason/
    # method. Mirrors add_case_note()'s own linked_files precedent exactly:
    # only an already-attached exhibit or an already-tagged real-fs item
    # is accepted, anything else silently dropped rather than failing the
    # save over a stale reference. Add-time only, matching this route's
    # own already-established append-only/no-edit-endpoint design (a
    # correction is a new entry, never a rewrite of an existing one).
    requested_links = req.get('linked_files') or []
    if not isinstance(requested_links, list):
        requested_links = []
    attached_files = set((data.get('attachments') or {}).get('files', []))
    linkable_paths = attached_files | tagged_real_fs_paths_for_case(os.path.dirname(report_file))
    linked_files = [p for p in requested_links if isinstance(p, str) and p in linkable_paths]

    # The thing handed over is usually the seized drive or phone itself, so an
    # Evidence ID of this case can be named as well as a file.
    known_ids = {str((e.get('case_metadata') or {}).get('evidence_id') or '') for e in data.get('events') or []} - {''}
    requested_ids = req.get('evidence_ids')
    evidence_ids = [i for i in requested_ids if isinstance(i, str) and i in known_ids] if isinstance(requested_ids, list) else []

    now = time.strftime("%Y-%m-%d %H:%M:%S")
    # Handoffs are often logged later; `timestamp` stays the time of logging.
    occurred_at = str(req.get('occurred_at') or '').strip().replace('T', ' ')
    if occurred_at:
        try:
            occurred_at = time.strftime("%Y-%m-%d %H:%M", time.strptime(occurred_at[:16], "%Y-%m-%d %H:%M"))
        except ValueError:
            return jsonify({"success": False, "error": "The handover time is not a valid date and time."}), 400
        if occurred_at > now:
            return jsonify({"success": False, "error": "The handover time is in the future."}), 400
    entry = {
        "entry_id": uuid.uuid4().hex,
        "timestamp": now,
        "occurred_at": occurred_at,
        "evidence_ids": evidence_ids,
        "from_custodian": from_custodian,
        "to_custodian": to_custodian,
        "reason": (req.get('reason') or '').strip(),
        "method": (req.get('method') or '').strip(),
        "notes": (req.get('notes') or '').strip(),
        "logged_by": getattr(g, 'forensic_user', None),
        "linked_files": linked_files,
    }

    data.setdefault('custody_log', []).append(entry)
    if 'updated_at' in data:
        data['updated_at'] = now

    try:
        _write_case_file(report_file, data)
    except Exception as e:
        return jsonify({"success": False, "error": f"Could not save custody entry: {e}"}), 500

    # Logging a custody transfer is genuine case work - see add_case_note()'s
    # identical comment just above.
    ensure_examiner_recorded(os.path.dirname(report_file), getattr(g, 'forensic_user', None))

    log_chain_of_custody("custody_log_add", {"report_path": report_file, "entry_id": entry["entry_id"]})
    return jsonify({"success": True, "entry": entry})

def _verify_recompute_hashes(file_path, algos, chunk_size=8 * 1024 * 1024):
    """Local, deliberately-not-shared copy of routes/acquisition.py's own
    compute_file_hashes() - no route module in this app imports from
    another (confirmed before writing this), so a small self-contained
    helper here is lower-risk than introducing the first cross-blueprint
    dependency for one caller.

    Returns None when the file could not be READ (2026-09-14), as distinct
    from {} for "no usable algorithms". The caller previously could not tell
    those apart and treated any empty result as a hash MISMATCH - so a
    permission error, a bad sector, or an NFS drop mid-read was reported as
    "HASH MISMATCH" in the exported report AND written to the chain of custody
    as evidence_verification_mismatch. That is an accusation that evidence was
    altered, raised by a file this app merely failed to open. Unreadable and
    altered are completely different findings and must never be conflated.
    """
    hashers = {a: hashlib.new(a) for a in algos if a in ALLOWED_HASH_ALGOS}
    if not hashers:
        return {}
    if not os.path.exists(file_path):
        return None
    try:
        with open_media_to_hash(file_path) as f:  # the media inside an E01 or AFF, not its container
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                for h in hashers.values():
                    h.update(chunk)
        return {a: h.hexdigest() for a, h in hashers.items()}
    except Exception:
        return None

def execution_worker_verify_all_evidence(case_folder, case_file, requester_ip=None, requester_user=None):
    """Background job: re-hashes every completed acquisition's own output
    file and compares against the hashes recorded at acquisition time -
    the case-wide equivalent of the existing single-file 'Verify Image
    Hash' action. Mirrors execution_worker_image_triage_scan's exact
    scaffolding (routes/image_browser.py) - single shared job slot,
    request-context values captured by the caller before this thread
    starts, Stop-button interruption via snapshot_job(), finally:
    update_job(active=False) unconditionally.

    Three correctness rules, each real and each found before this shipped:
    1. A COMPLETED event with an EMPTY computed_verification_hashes dict
       (a real, previously-shipped bug elsewhere in this app once let this
       happen for an E01 acquisition) must never read as "verified" -
       comparing against nothing is vacuously true. Reported as
       "unverifiable", same bucket as an event type this tool can't check.
    2. Event types with no walkable output_image_path (Logical Acquisition,
       iOS backup, Android pull/bugreport) are explicitly listed in
       `skipped` with a reason, never silently omitted - a forensic
       examiner needs to know a tool DIDN'T check something, not just see
       it absent from the results.
    3. The final write is merge-only: the case file is re-read fresh
       immediately before writing, and only the last_verification key is
       touched - narrows (does not fully close - case JSON has no locking
       anywhere in this app) the race with a concurrent case-note/report
       edit landing while this potentially-long-running job is still
       walking multiple large image files.
    """
    global current_job
    log_history = []

    def append_log(msg):
        if msg:
            log_history.append(msg)
            update_job(log="\n".join(log_history[-200:]))

    results = []
    skipped = []
    mismatch_count = 0
    try:
        data = _read_case_file(case_file)
        events = data.get('events', [])
        candidates = [e for e in events if e.get('acquisition_status') == 'COMPLETED']
        continued = {id(e) for e in continued_passes(events)}

        update_job(format="verify_all_evidence", status="Verifying evidence...", progress_percent=0.0,
                   transferred_bytes=0, total_bytes=len(candidates))
        append_log(f"[*] Re-verifying {len(candidates)} completed acquisition event(s) for this case...")

        for i, event in enumerate(candidates):
            if snapshot_job()["status"] == "Stopped":
                append_log("[-] Stopped by user - results below reflect only what finished before the stop.")
                break

            event_id = event.get('event_id')
            evidence_id = (event.get('case_metadata') or {}).get('evidence_id') or 'UNKNOWN'
            tool = event.get('tool', 'unknown')
            # Altered carved files are not altered evidence: say which was checked.
            name = f"{evidence_id}, {tool_label(event)}" if tool in RECOVERY_TOOLS else evidence_id
            recorded_hashes = event.get('computed_verification_hashes') or {}
            # Every acquisition kind that recorded a hash anchored it to some
            # ONE file - see acquisition_verification_target(). This used to
            # read output_image_path alone, which skipped every logical
            # acquisition, Live Collection import and mobile acquisition as
            # "not verifiable by this tool" - including ones carrying both a
            # recorded hash AND the exact file it was taken over.
            image_path, verify_scope = acquisition_verification_target(
                event.get('acquisition_parameters'))

            if id(event) in continued:
                skipped.append({"event_id": event_id, "evidence_id": evidence_id, "tool": tool,
                                 "reason": "a later pass continued this image, so only the last pass is checked"})
                append_log(f"[i] {evidence_id} ({tool}): a later pass continued this image, so only the last pass is checked.")
            elif not image_path:
                skipped.append({"event_id": event_id, "evidence_id": evidence_id, "tool": tool,
                                 "reason": "no single output file was recorded to re-hash"})
                append_log(f"[i] {evidence_id} ({tool}): this acquisition wrote into a folder and recorded no "
                           f"manifest to anchor a hash to - there is no one file to re-hash, so it is skipped.")
            elif not recorded_hashes:
                results.append({"event_id": event_id, "evidence_id": evidence_id, "status": "unverifiable",
                                 "current_hashes": {}})
                append_log(f"[!] {name}: no hashes were ever recorded for this acquisition - cannot verify.")
            elif not os.path.exists(image_path):
                results.append({"event_id": event_id, "evidence_id": evidence_id, "status": "missing_file",
                                 "current_hashes": {}})
                append_log(f"[!] {name}: output file no longer exists at {image_path}.")
            else:
                algos = [a for a in recorded_hashes if a in ALLOWED_HASH_ALGOS]
                if not algos:
                    # Hashes WERE recorded, but in no algorithm this station can
                    # compute - so there is nothing to compare against. Without
                    # this branch _verify_recompute_hashes() returns {} (its "no
                    # usable algorithms" answer, distinct from None for "could
                    # not read"), `bool({})` makes is_match False, and the event
                    # is reported as a MISMATCH with an
                    # evidence_verification_mismatch entry written to the chain
                    # of custody - an accusation that evidence was altered,
                    # raised because we did not recognise an algorithm name.
                    #
                    # Not reachable today: every writer of
                    # computed_verification_hashes constrains its keys to
                    # md5/sha1/sha256. Guarded anyway, because it is one new
                    # algorithm away from re-creating exactly the
                    # "unreadable reported as altered" bug the read_error state
                    # was added to fix (2026-09-15).
                    results.append({"event_id": event_id, "evidence_id": evidence_id,
                                     "status": "unverifiable", "current_hashes": {}})
                    append_log(f"[!] {name}: hashes were recorded, but only as "
                               f"{', '.join(sorted(recorded_hashes))} - this station cannot recompute "
                               f"that, so the file can be neither confirmed nor called altered.")
                    update_job(transferred_bytes=i + 1,
                               progress_percent=round(((i + 1) / len(candidates)) * 100, 1) if candidates else 100.0)
                    continue
                current_hashes = _verify_recompute_hashes(image_path, algos)
                if current_hashes is None:
                    # Could not read it. NOT a mismatch - see
                    # _verify_recompute_hashes()'s own note.
                    status, current_hashes = "read_error", {}
                    append_log(f"[!] {name}: could not READ {image_path} to verify it (permissions, bad sector, or the share dropped) - this is NOT a mismatch.")
                else:
                    is_match = bool(current_hashes) and all(
                        current_hashes.get(a) == recorded_hashes.get(a) for a in algos)
                    status = "match" if is_match else "mismatch"
                files = None
                if status == "match" and verify_scope == 'manifest':
                    # The list is intact; now every file it lists.
                    append_log(f"[*] {name}: the file list is unaltered, re-hashing the files it lists...")
                    files = verify_listed_files(
                        image_path, should_stop=lambda: snapshot_job()["status"] == "Stopped",
                        progress=lambda n, total: update_job(status=f"Verifying {name}: {n:,} of {total:,} files"))
                    if files is None and snapshot_job()["status"] == "Stopped":
                        append_log("[-] Stopped by user - results below reflect only what finished before the stop.")
                        break
                if files:
                    verify_scope = 'files'
                    for word in ("altered", "missing", "unreadable"):
                        if files[word]:
                            append_log(f"[!] {name}: {len(files[word]):,} file(s) {word}: "
                                       + ", ".join(files[word][:MAX_NAMED]) + (", ..." if len(files[word]) > MAX_NAMED else ""))
                    if files["altered"] or files["missing"]:
                        status = "mismatch"
                    elif files["unreadable"]:
                        status = "read_error"
                results.append({"event_id": event_id, "evidence_id": evidence_id, "status": status,
                                 "current_hashes": current_hashes, "scope": verify_scope,
                                 **({"files_checked": files["checked"],
                                     **{f"files_{w}": len(files[w]) for w in ("altered", "missing", "unreadable")},
                                     "named_files": (files["altered"] + files["missing"] + files["unreadable"])[:MAX_NAMED]}
                                    if files else {})})
                if status == "mismatch":
                    mismatch_count += 1
                    append_log(f"[!!!] MISMATCH for {name} ({image_path}) - "
                               + ("files listed at acquisition were changed or are gone." if files
                                  else "recorded hashes no longer match computed hashes."))
                    log_chain_of_custody("evidence_verification_mismatch", {
                        "case_folder": case_folder, "event_id": event_id, "evidence_id": evidence_id, "tool": tool,
                        "image_path": image_path, "recorded_hashes": recorded_hashes, "current_hashes": current_hashes,
                        "verified_scope": verify_scope,
                        **({"altered": files["altered"][:MAX_NAMED], "missing": files["missing"][:MAX_NAMED]} if files else {}),
                    }, source_ip=requester_ip, user=requester_user)
                elif status == "match" and verify_scope == 'manifest':
                    append_log(f"[+] {name}: manifest hashes match - the acquisition record is unaltered. It lists "
                               f"no files to re-read, so this does not by itself confirm every copied file.")
                elif status == "match" and verify_scope == 'files':
                    append_log(f"[+] {name}: the file list and all {files['checked']:,} file(s) in it match.")
                elif status == "match":
                    append_log(f"[+] {name}: hashes match.")

            update_job(transferred_bytes=i + 1,
                       progress_percent=round(((i + 1) / len(candidates)) * 100, 1) if candidates else 100.0)

        # Merge-only final write - see rule 3 in the docstring above.
        # Held across read->merge->write so a concurrent note/status/job
        # write can't land in between and be erased (2026-09-23).
        with case_write_lock(case_file):
            fresh = _read_case_file(case_file)
            run_at = time.strftime("%Y-%m-%d %H:%M:%S")
            was_stopped = snapshot_job()["status"] == "Stopped"
            for r in results:
                r["verified_at"] = run_at

            # Carry forward any earlier result for an event THIS run did not
            # reach (2026-09-14). This used to replace last_verification
            # wholesale, so stopping a run part-way erased every result after
            # the stop point - including a recorded MISMATCH, which then fell
            # back to an amber "Not Yet Re-Verified". A detected mismatch
            # silently downgrading itself because someone cancelled a later
            # run is exactly the kind of quiet loss this tool must not do.
            # Each result carries its own verified_at so a carried-forward
            # finding is never mistaken for a fresh one.
            checked_ids = {r.get("event_id") for r in results}
            prior = (fresh.get('last_verification') or {})
            carried = [r for r in (prior.get('results') or [])
                       if r.get('event_id') not in checked_ids]
            for r in carried:
                r.setdefault("verified_at", prior.get("timestamp"))

            fresh['last_verification'] = {
                "timestamp": run_at,
                "run_completed": not was_stopped,
                "results": results + carried,
                "skipped": skipped,
            }
            # Bump updated_at like every other case-mutating path does
            # (_case_upsert_event, set_case_status, attach_file_to_case,
            # add_case_note, ensure_examiner_recorded). Added 2026-09-15.
            #
            # save_report_json()'s optimistic-concurrency check compares ONLY
            # updated_at, so leaving it untouched here meant a "Save Report
            # Changes" from a tab whose snapshot predates this verification passed
            # the conflict check and wrote back the stale (or absent)
            # last_verification - silently erasing a recorded MISMATCH, which then
            # falls back to an amber "Not Yet Re-Verified" in the next export.
            # That is the same quiet downgrade of a detected mismatch the
            # carry-forward above exists to prevent, arriving by a different door,
            # and the guard written to stop it could not fire because this write
            # was invisible to it.
            fresh['updated_at'] = run_at
            _write_case_file(case_file, fresh)
        if carried:
            append_log(f"[i] Kept {len(carried)} earlier result(s) for evidence this run did "
                       f"not re-check - each is dated by when it was actually verified.")

        if snapshot_job()["status"] != "Stopped":
            update_job(status="Completed Successfully", progress_percent=100.0)
        append_log(f"[+] Verification complete. {len(results)} checked, {mismatch_count} mismatch(es), {len(skipped)} not verifiable by this tool.")
        log_chain_of_custody("verify_all_evidence_complete", {
            "case_folder": case_folder, "checked": len(results), "mismatches": mismatch_count, "skipped": len(skipped),
        }, source_ip=requester_ip, user=requester_user)
    except Exception as e:
        update_job(status="Failed")
        append_log(f"[-] Execution Exception: {str(e)}")
    finally:
        update_job(active=False)

@reporting_bp.route('/api/cases/verify_all_evidence', methods=['POST'])
@requires_auth
@requires_permission('reporting')
# Deliberately NOT @refuses_read_only_case: re-verifying evidence is legitimate
# work on a finished case - its result is recorded, nothing is edited.
def start_verify_all_evidence():
    global current_job
    with job_lock:
        if current_job["active"]:
            return jsonify({"success": False, "error": "Another job is already running station-wide - wait for it to finish or stop it first."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    case_folder = safe_path(req.get('case_folder'))
    case_file = case_folder and case_consolidated_path(case_folder)
    if not case_file:
        update_job(active=False)
        return jsonify({"success": False, "error": "Not a valid consolidated case folder."}), 400

    update_job(format="verify_all_evidence", progress_percent=0.0, speed_mbps=0.0,
               transferred_bytes=0, total_bytes=0, status="Initializing...",
               log="[*] Initializing case-wide evidence verification...")

    # Captured now, in the real request thread - the worker runs in a
    # background daemon thread with no Flask request context (the same
    # capture-before-spawn gotcha this codebase has already hit and fixed
    # twice before for other background-thread log calls).
    requester_ip = _effective_client_ip()
    requester_user = getattr(g, 'forensic_user', None)

    thread = threading.Thread(
        target=execution_worker_verify_all_evidence,
        args=(case_folder, case_file, requester_ip, requester_user)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("verify_all_evidence_start", {"case_folder": case_folder})
    return jsonify({"success": True, "message": "Case-wide evidence verification started."})

# Module-level (not local to the worker) so tests can shrink them to exercise
# the chunked large-file path without writing a 256 MB fixture.
BUNDLE_LARGE_FILE_PROGRESS_THRESHOLD = 256 * 1024 * 1024  # 256 MB
BUNDLE_CHUNK_SIZE = 8 * 1024 * 1024  # 8 MB


class _BundleStoppedMidFile(Exception):
    """Raised inside the chunked copy when the user presses Stop."""

    def __init__(self, bytes_written):
        super().__init__("stopped")
        self.bytes_written = bytes_written


def _bundle_add_file(zf, fpath, arcname, compress_type, size, on_chunk):
    """Copies one regular file into the bundle in BUNDLE_CHUNK_SIZE chunks,
    hashing it on the way, and returns its SHA-256. on_chunk(n) is called after
    each chunk (progress); for a file of at least BUNDLE_LARGE_FILE_PROGRESS_
    THRESHOLD it also honours Stop mid-file by raising _BundleStoppedMidFile.
    The file is opened with O_NOFOLLOW, so a link swapped in after the walk is
    refused rather than followed."""
    h = hashlib.sha256()
    written = 0
    fd = os.open(fpath, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    with os.fdopen(fd, 'rb') as src:
        zinfo = zipfile.ZipInfo.from_file(fpath, arcname)
        zinfo.compress_type = compress_type
        with zf.open(zinfo, 'w', force_zip64=True) as dst:
            while True:
                if size >= BUNDLE_LARGE_FILE_PROGRESS_THRESHOLD and snapshot_job()["status"] == "Stopped":
                    raise _BundleStoppedMidFile(written)
                chunk = src.read(BUNDLE_CHUNK_SIZE)
                if not chunk:
                    break
                dst.write(chunk)
                h.update(chunk)
                written += len(chunk)
                on_chunk(len(chunk))
    if written != size:
        raise OSError(f"read {written} of {size} bytes - the file changed or could not be read in full")
    return h.hexdigest()


def _sha256_of_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(BUNDLE_CHUNK_SIZE), b''):
            h.update(chunk)
    return h.hexdigest()


def execution_worker_case_bundle_export(case_folder, include_images, requester_ip=None, requester_user=None):
    """Background job: zips the entire case folder (minus raw acquisition
    images, unless include_images is set, and this bundle mechanism's own
    prior output) for archival/handoff.

    Deliberately does NOT reuse _discover_case_files() for enumeration -
    confirmed that function hard-caps at ATTACHMENT_DISCOVERY_MAX_FILES
    (200) mid-directory (a real truncation, not just a warning), which is a
    reasonable limit for an attachment-picker UI but would silently produce
    an incomplete archival bundle for a case with more real files. It also
    doesn't reuse that function's is_bulk_tool_output_dir() pruning
    (recovery-tool output directories like RECOVERED_FILES) - that
    exclusion exists because "thousands of tiny carved files" are
    impractical to list *individually as attachments*, a reason that
    doesn't apply to an archival export whose whole point is capturing
    everything the case folder actually contains. This worker does its own
    unbounded os.walk instead, excluding only raw acquisition image
    extensions (unless include_images) and its own prior bundle output.

    Made verifiable and honest 2026-10-02:
    - Links are never followed: a symlink in the case folder (to the app's
      own secrets, or /dev/zero) used to be zipped as its target. Links and
      special files are listed in the manifest, not archived.
    - Every file is hashed while it is copied, and the bundle carries
      MANIFEST.json (path, size, SHA-256 of each file; what was left out and
      why). The finished zip's own SHA-256 goes into a .sha256 file beside it
      and into the custody log.
    - Unreadable folders and files are reported, not skipped in silence, and
      the job ends "Completed with N problem(s)" when there were any.
    - The zip is written as .zip.partial and only gets its final name when
      complete; a stopped or failed run is named ..._INCOMPLETE.zip."""
    global current_job
    log_history = []

    def append_log(msg):
        if msg:
            log_history.append(msg)
            update_job(log="\n".join(log_history[-200:]))

    partial_path = None
    try:
        slug = os.path.basename(case_folder.rstrip(os.sep))
        stamp = time.strftime("%Y%m%d-%H%M%S")
        zip_name = f"{slug}_case_bundle_{stamp}.zip"
        zip_path = os.path.join(case_folder, zip_name)
        partial_path = zip_path + ".partial"
        # os.walk() is a LIVE directory scan - once the bundle starts growing
        # inside case_folder an unguarded walk would add it to itself. Every
        # file this mechanism writes (.zip, .zip.partial, _INCOMPLETE.zip,
        # .sha256) starts with this prefix.
        self_pattern = f"{slug}_case_bundle_*"

        update_job(format="case_bundle_export", status="Enumerating case folder...", progress_percent=0.0,
                   transferred_bytes=0, total_bytes=0)
        append_log(f"[*] Enumerating {case_folder} for a case bundle export...")

        candidates = []  # (abs_path, arcname, size, is_raw_image)
        not_archived = []  # {"arcname", "reason"} - links, special files, unreadable entries
        problems = []
        total_size = 0

        def walk_error(err):
            problems.append(f"folder could not be read: {os.path.relpath(err.filename, case_folder)} ({err.strerror})")

        for root, dirs, files in os.walk(case_folder, onerror=walk_error):
            for dname in list(dirs):
                dpath = os.path.join(root, dname)
                if os.path.islink(dpath):
                    try:
                        target = os.readlink(dpath)
                    except OSError:
                        target = "?"
                    not_archived.append({"arcname": os.path.relpath(dpath, case_folder),
                                         "reason": f"link to {target} - not followed"})
            for fname in files:
                if fnmatch.fnmatch(fname, self_pattern):
                    continue
                ext = os.path.splitext(fname)[1].lower()
                is_raw_image = ext in ATTACHMENT_EXCLUDE_EXT
                if not include_images and is_raw_image:
                    continue
                fpath = os.path.join(root, fname)
                arcname = os.path.relpath(fpath, case_folder)
                try:
                    st = os.lstat(fpath)
                except OSError as e:
                    problems.append(f"{arcname} could not be read ({e.strerror})")
                    not_archived.append({"arcname": arcname, "reason": f"unreadable: {e.strerror}"})
                    continue
                if stat.S_ISLNK(st.st_mode):
                    try:
                        target = os.readlink(fpath)
                    except OSError:
                        target = "?"
                    not_archived.append({"arcname": arcname, "reason": f"link to {target} - not followed"})
                    continue
                if not stat.S_ISREG(st.st_mode):
                    not_archived.append({"arcname": arcname, "reason": "not a regular file"})
                    continue
                candidates.append((fpath, arcname, st.st_size, is_raw_image))
                total_size += st.st_size

        # Pre-flight storage check (found in a review pass, matching the one
        # start_imaging()/start_ddrescue() already do) - the zip is written
        # into case_folder alongside the files it's archiving, not in-place,
        # so including raw acquisition images means roughly doubling the
        # space those images already occupy, transiently, for the run's
        # duration. Compared against total_size as an upper-bound estimate
        # of the finished zip's size (a reasonable one now that raw images -
        # by far the largest candidates when included - are stored, not
        # compressed, below).
        dest_disk_usage = shutil.disk_usage(case_folder)
        if total_size > 0 and dest_disk_usage.free < total_size:
            free_gb = round(dest_disk_usage.free / (1024**3), 2)
            required_gb = round(total_size / (1024**3), 2)
            update_job(status="Failed")
            append_log(f"[-] Pre-flight storage check failed: this volume has only {free_gb} GiB free, "
                       f"but the bundle needs approximately {required_gb} GiB.")
            return

        update_job(status="Building bundle...", total_bytes=total_size)
        append_log(f"[*] {len(candidates)} file(s), {total_size / (1024**2):.1f} MiB total, will be included "
                   f"({'includes' if include_images else 'excludes'} raw acquisition images).")
        for item in not_archived:
            append_log(f"[!] Not archived: {item['arcname']} - {item['reason']}")

        written = 0
        errored = 0
        truncated = []
        manifest_files = []
        progress = {"bytes_done": 0, "last_update": time.time()}

        def on_chunk(n):
            progress["bytes_done"] += n
            if time.time() - progress["last_update"] > 0.5:
                update_job(transferred_bytes=progress["bytes_done"],
                           progress_percent=round((progress["bytes_done"] / total_size) * 100, 1) if total_size else 100.0)
                progress["last_update"] = time.time()

        # Raw acquisition images are never run through DEFLATE (found in a
        # review pass): already high-entropy or, for E01, already compressed,
        # so compressing them again spends a full CPU-bound pass for close to
        # zero size reduction. ZIP_STORED for those, ZIP_DEFLATED for the rest.
        with zipfile.ZipFile(partial_path, 'w', zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
            for fpath, arcname, size, is_raw_image in candidates:
                if snapshot_job()["status"] == "Stopped":
                    append_log("[-] Stopped by user - bundle contains only what was added before the stop.")
                    break
                compress_type = zipfile.ZIP_STORED if is_raw_image else zipfile.ZIP_DEFLATED
                before = progress["bytes_done"]
                try:
                    digest = _bundle_add_file(zf, fpath, arcname, compress_type, size, on_chunk)
                    manifest_files.append({"path": arcname, "size": size, "sha256": digest})
                    written += 1
                except _BundleStoppedMidFile as stop:
                    # A user Stop, not an error. zf.open('w') still closes the
                    # entry, so the partial copy remains in the zip under its
                    # real name - recorded durably, and in the manifest.
                    truncated.append({"arcname": arcname, "bytes_written": stop.bytes_written, "size": size})
                    append_log(f"[!] Stopped mid-file: {arcname} is in the bundle but TRUNCATED "
                               f"({stop.bytes_written:,} of {size:,} bytes) - do not use that copy.")
                    break
                except Exception as e:
                    errored += 1
                    copied = progress["bytes_done"] - before
                    problems.append(f"{arcname} could not be added ({e})")
                    append_log(f"[!] Could not add {arcname}: {e}")
                    if copied:
                        truncated.append({"arcname": arcname, "bytes_written": copied, "size": size})
                        append_log(f"[!] {arcname} is present in the bundle but TRUNCATED "
                                   f"({copied:,} of {size:,} bytes) - do not use that copy.")
                    progress["bytes_done"] = before + size  # count it as dealt with, for the progress bar

            stopped = snapshot_job()["status"] == "Stopped"
            manifest = {
                "case_folder": case_folder, "generated_at": time.strftime("%Y-%m-%d %H:%M:%S %z"),
                "complete": not stopped and not problems and not truncated,
                "include_raw_images": include_images,
                "files": manifest_files,
                "truncated_entries": truncated,
                "not_archived": not_archived,
                "problems": problems,
            }
            zf.writestr("MANIFEST.json", json.dumps(manifest, indent=2))

        bytes_done = progress["bytes_done"]
        # A stopped run's progress shows what was really written (2026-09-09).
        if stopped:
            update_job(transferred_bytes=bytes_done,
                       progress_percent=round((bytes_done / total_size) * 100, 1) if total_size else 100.0)
        else:
            update_job(transferred_bytes=total_size, progress_percent=100.0)

        final_path = zip_path if not stopped else zip_path[:-len(".zip")] + "_INCOMPLETE.zip"
        os.replace(partial_path, final_path)
        partial_path = None
        zip_sha256 = _sha256_of_file(final_path)
        with open(final_path + ".sha256", "w", encoding="utf-8") as f:
            f.write(f"{zip_sha256}  {os.path.basename(final_path)}\n")
        # No sudo/root involvement anywhere in this worker, so there's no
        # ownership to reclaim.
        _auto_tag_case_artifact(case_folder, final_path)

        problem_count = len(problems) + len(truncated)
        if stopped:
            append_log(f"[-] Bundle export STOPPED by user: {written} file(s) added, {errored} error(s) -> {final_path}")
        else:
            update_job(status="Completed Successfully" if not problem_count
                       else f"Completed with {problem_count} problem(s) - see the log")
            append_log(f"[+] Bundle export complete: {written} file(s) added, {errored} error(s), "
                       f"{len(not_archived)} not archived -> {final_path}")
        append_log(f"[*] Bundle SHA-256: {zip_sha256} (also in {os.path.basename(final_path)}.sha256; per-file "
                   f"hashes are in MANIFEST.json inside the bundle)")
        log_chain_of_custody("case_bundle_export_stopped" if stopped else "case_bundle_export_complete", {
            "case_folder": case_folder, "zip_path": final_path, "zip_sha256": zip_sha256,
            "files_added": written, "files_errored": errored, "include_images": include_images,
            # Entries left in the zip under their real names but incomplete -
            # the job log is overwritten by the next job, this record is not.
            "files_truncated": truncated,
            "not_archived": not_archived, "problems": problems,
        }, source_ip=requester_ip, user=requester_user)
    except Exception as e:
        update_job(status="Failed")
        append_log(f"[-] Execution Exception: {str(e)}")
        if partial_path and os.path.exists(partial_path):
            failed_path = partial_path[:-len(".zip.partial")] + "_INCOMPLETE.zip"
            try:
                os.replace(partial_path, failed_path)
                append_log(f"[-] The unfinished bundle was kept as {failed_path} - it is incomplete.")
            except OSError:
                pass
    finally:
        update_job(active=False)

@reporting_bp.route('/api/cases/export_bundle', methods=['POST'])
@requires_auth
@requires_permission('reporting')
def start_case_bundle_export():
    global current_job
    with job_lock:
        if current_job["active"]:
            return jsonify({"success": False, "error": "Another job is already running station-wide - wait for it to finish or stop it first."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    case_folder = safe_path(req.get('case_folder'))
    include_images = bool(req.get('include_images'))
    if not case_folder or not os.path.isdir(case_folder):
        update_job(active=False)
        return jsonify({"success": False, "error": "Case folder not found or outside the permitted evidence directory."}), 400

    update_job(format="case_bundle_export", progress_percent=0.0, speed_mbps=0.0,
               transferred_bytes=0, total_bytes=0, status="Initializing...",
               log=f"[*] Initializing case bundle export of {case_folder}...")

    # Captured now, in the real request thread - same capture-before-spawn
    # requirement as every other background-thread log call in this app.
    requester_ip = _effective_client_ip()
    requester_user = getattr(g, 'forensic_user', None)

    thread = threading.Thread(
        target=execution_worker_case_bundle_export,
        args=(case_folder, include_images, requester_ip, requester_user)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("case_bundle_export_start", {"case_folder": case_folder, "include_images": include_images})
    return jsonify({"success": True, "message": "Case bundle export started."})

def _embed_file_into_pdf(c, y, file_path, caption=None, exhibit_number=None, category=None, tags=None, analysis_summary=None):
    """Draws one file's content (image/text embedded, or a path+size
    fallback) at the current y and returns the new y. Shared by Exhibits
    (case attachments) and the Case Notes journal so the per-extension
    embedding dispatch isn't duplicated a third time. caption is
    examiner-entered free text, rendered as a small italic line under the
    filename heading when present.

    exhibit_number/category/tags/analysis_summary are Exhibits-only
    enrichment - the Case Notes journal's own call to this function never
    passes them (its attachments aren't exhibits), so they default to None
    and add nothing there. exhibit_number is the file's 1-based position in
    attachments.files; category is a plain string from classify_extension();
    tags is a list of {name, notable, comment} dicts; analysis_summary is a
    pre-formatted string of recent tool-run results. All render via
    _draw_pdf_wrapped_text (self-paginating), never a raw drawString, since
    an exhibit with several tags/analysis runs can genuinely run past one
    page's remaining room."""
    name = os.path.basename(file_path)
    ext = os.path.splitext(file_path)[1].lower()
    try:
        size = os.path.getsize(file_path)
    except OSError:
        size = 0

    label_prefix = f"Exhibit {exhibit_number}: " if exhibit_number else ""
    category_suffix = f" [{category}]" if category else ""

    def _draw_meta(y):
        c.setFont("Helvetica-Oblique", 8)
        if caption:
            y = _draw_pdf_wrapped_text(c, y, caption, x=50, font="Helvetica-Oblique", size=8, leading=10)
        if tags:
            tag_line = "Tags: " + "; ".join(
                (f"* {t['name']}" if t.get('notable') else t['name']) + (f' - "{t["comment"]}"' if t.get('comment') else "")
                for t in tags)
            y = _draw_pdf_wrapped_text(c, y, tag_line, x=50, font="Helvetica-Oblique", size=8, leading=10)
        if analysis_summary:
            y = _draw_pdf_wrapped_text(c, y, f"Analysis: {analysis_summary}", x=50, font="Helvetica-Oblique", size=8, leading=10)
        c.setFont("Helvetica", 10)
        return y

    if ext in ATTACHMENT_IMAGE_EXT and size <= ATTACHMENT_MAX_IMAGE_EMBED_BYTES:
        if y < 280:
            c.showPage()
            y = 750
        y = _draw_pdf_wrapped_text(c, y, f"{label_prefix}Image: {name}{category_suffix}",
                                   font="Helvetica-Bold", size=10, leading=13) - 1
        y = _draw_meta(y)
        y -= 134
        try:
            from reportlab.lib.utils import ImageReader
            c.drawImage(ImageReader(file_path), 60, y, width=220, height=140, preserveAspectRatio=True, anchor='sw')
        except Exception as img_err:
            c.setFont("Helvetica", 9)
            c.drawString(60, y + 130, f"(could not render image: {img_err})")
        y -= 15
        c.setFont("Helvetica", 10)
    elif ext in ATTACHMENT_TEXT_EXT and size <= ATTACHMENT_MAX_TEXT_EMBED_BYTES:
        if y < 160:
            c.showPage()
            y = 750
        y = _draw_pdf_wrapped_text(c, y, f"{label_prefix}Text File: {name}{category_suffix}",
                                   font="Helvetica-Bold", size=10, leading=13) - 1
        y = _draw_meta(y)
        c.setFont("Courier", 7.5)
        byte_capped = False
        try:
            with open(file_path, 'r', errors='replace') as tf:
                text_content = tf.read(ATTACHMENT_MAX_TEXT_EMBED_BYTES)
                byte_capped = bool(tf.read(1))
        except OSError as e:
            text_content = f"(could not read file: {e})"
        # Both caps are DISCLOSED (2026-09-15). This embedded the first 400
        # lines and stopped, with the next exhibit's heading immediately after
        # - so a 900-line keyword-hit CSV attached as Exhibit 3 read as a
        # complete exhibit that happened to end at line 400. The byte cap was
        # undisclosed the same way; only the size-based fallback to the
        # "Document:" path below was ever honest about not embedding.
        all_lines = text_content.splitlines()
        shown_lines = all_lines[:ATTACHMENT_MAX_TEXT_EMBED_LINES]
        widest = 108  # what 7.5pt Courier fits between the margins
        line_capped = False
        for line in shown_lines:
            if y < 50:
                c.showPage()
                y = 750
                c.setFont("Courier", 7.5)
            if len(line) > widest:
                line_capped = True
            c.drawString(55, y, _pdf_cell(line, widest))
            y -= 9
        notes = []
        if len(all_lines) > len(shown_lines):
            notes.append(f"only the first {len(shown_lines):,} of {len(all_lines):,} lines are shown")
        if byte_capped:
            notes.append(f"the file is larger than the {ATTACHMENT_MAX_TEXT_EMBED_BYTES:,}-byte embed limit, "
                         f"so it was read only that far")
        if line_capped:
            notes.append(f"lines longer than {widest} characters are cut (marked with an ellipsis)")
        if notes:
            if y < 60:
                c.showPage()
                y = 750
            c.setFont("Helvetica-Bold", 7.5)
            c.setFillColorRGB(0.75, 0.0, 0.05)
            y = _draw_pdf_wrapped_text(
                c, y, "NOT THE COMPLETE FILE - " + "; ".join(notes)
                      + ". The original is unmodified on disk at the path above.",
                x=55, font="Helvetica-Bold", size=7.5)
            c.setFillColorRGB(0, 0, 0)
        y -= 10
        c.setFont("Helvetica", 10)
    else:
        if y < 110:
            c.showPage()
            y = 750
            c.setFont("Helvetica", 10)
        size_note = f" ({size:,} bytes)" if size else ""
        # Laid out like the image and text exhibits above; it was one indented
        # line cut at 140 characters, which hid most of a long path.
        y = _draw_pdf_wrapped_text(c, y, f"{label_prefix}Document: {name}{category_suffix}{size_note}",
                                   font="Helvetica-Bold", size=10, leading=13) - 1
        y = _draw_pdf_wrapped_text(c, y, f"Not embedded. Stored at: {file_path}", size=8, leading=10)
        y = _draw_meta(y) - 8
    return y

# Right-hand text margin of every PDF page (US Letter is 612pt wide; the rules
# and the footer end at 550).
PDF_RIGHT_MARGIN = 550


def _pdf_text_width(text, font, size, mixed=False):
    """Width `text` will really take on the page, including the switch to the
    Unicode font and the [U+XXXX] markers the canvas applies when drawing."""
    from reportlab.pdfbase.pdfmetrics import stringWidth
    return sum(stringWidth(run, run_font, size) for run, run_font in _pdf_text_runs(text, font, mixed))


report_charts.text_width = lambda text, size, bold=False: _pdf_text_width(
    str(text), "Helvetica-Bold" if bold else "Helvetica", size)


def _pdf_break_long(token, max_width, font, size, mixed=False):
    """Splits one unbroken run (a path, a hash, a URL) into pieces that fit."""
    pieces, start = [], 0
    while start < len(token):
        lo, hi = 1, len(token) - start
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if _pdf_text_width(token[start:start + mid], font, size, mixed) <= max_width:
                lo = mid
            else:
                hi = mid - 1
        pieces.append(token[start:start + lo])
        start += lo
    return pieces


def _pdf_wrap(text, max_width, font, size):
    """textwrap.wrap(), but by measured width instead of character count
    (2026-12-29). A character count is a guess at the average letter: ordinary
    prose stopped at about 70% of the page, while a long path or a run of
    capitals still ran off the right-hand edge of the paper."""
    lines, current, width = [], '', 0.0
    # One foreign name switches its whole line to the wider Unicode font, so
    # every word of such a paragraph is measured in it.
    mixed = not _pdf_fits_builtin_font(text)
    for token in re.findall(r'\s+|\S+', text.expandtabs()):
        token_width = _pdf_text_width(token, font, size, mixed)
        if width + token_width <= max_width:
            current += token
            width += token_width
            continue
        if token.isspace():
            lines.append(current.rstrip())
            current, width = '', 0.0
            continue
        if current.strip():
            lines.append(current.rstrip())
        *full, current = _pdf_break_long(token, max_width, font, size, mixed)
        lines.extend(full)
        width = _pdf_text_width(current, font, size, mixed)
    if current.strip():
        lines.append(current.rstrip())
    return lines


def _pdf_fit(text, max_width, font, size):
    """One line that fits max_width, ending in an ellipsis when it was cut."""
    text = ' '.join(str(text if text is not None else 'N/A').split())
    if _pdf_text_width(text, font, size) <= max_width:
        return text
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if _pdf_text_width(text[:mid] + "…", font, size) <= max_width:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo].rstrip() + "…"


def _draw_pdf_wrapped_text(c, y, text, x=50, font="Helvetica", size=9, leading=12):
    """Word-wraps and paginates a block of text from x to the right margin -
    shared by the narrative sections, the Case Notes journal, exhibit captions
    and every other value that must be printed in full."""
    # Redacted before wrapping: a term split over two lines would no longer
    # match when each line reaches the canvas.
    redactor = _ACTIVE_REDACTOR.get()
    text = redactor(str(text or '')) if redactor is not None else str(text or '')
    c.setFont(font, size)
    # A new page starts in black, so the caller's grey was lost half way
    # through a paragraph.
    color = getattr(c, '_fillColorObj', None)
    for para in text.splitlines() or ['']:
        for line in (_pdf_wrap(para, PDF_RIGHT_MARGIN - x, font, size) or ['']):
            if y < 60:
                c.showPage()
                y = 750
                c.setFont(font, size)
                if color is not None:
                    c.setFillColor(color)
            c.drawString(x, y, line)
            y -= leading
    return y

def _draw_pdf_narrative_section(c, y, title, text):
    if y < 150:
        c.showPage()
        y = 730
    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)
    y -= 18
    if not (text or '').strip():
        c.setFont("Helvetica-Oblique", 9)
        c.setFillColorRGB(0.5, 0.5, 0.5)
        c.drawString(50, y, "(Not provided)")
        c.setFillColorRGB(0, 0, 0)
        y -= 14
        return y
    y = _draw_pdf_wrapped_text(c, y, text)
    y -= 8
    return y

def _format_smart_status(healthy):
    """Renders `smart_healthy` honestly, including the "not reported" case.

    Added 2026-09-15. Both report renderers used `'PASSED' if healthy else
    'FAILING'`, a two-valued rendering of a three-valued fact. Because
    routes/acquisition.py defaulted the value to True when smartctl returned
    no `smart_status` - the normal case for USB sticks, SD cards, and any
    device that does not implement SMART - a signed report could state PASSED
    for hardware whose health was never read. Now that the acquisition side
    records None for "not reported", say that instead of guessing either way:
    an unknown is a gap in the record, not a pass and not a failure."""
    if healthy is None:
        return "Not reported by the device"
    return "PASSED" if healthy else "FAILING"

def _pdf_cell(value, width):
    """Fits a value into a fixed-width PDF table cell, MARKING it when cut.

    Added 2026-09-15. Every fixed-width cell in this file was a bare
    `str(v)[:n]`, which truncates silently - the reader has no way to tell a
    serial number that really is "WD-WX51A" from one cut out of
    "WD-WX51A8D9F2C". In a document whose purpose is to identify specific
    physical evidence, a value that looks complete but isn't is worse than an
    obviously abbreviated one. The single-character ellipsis costs one
    character of content and removes the ambiguity entirely."""
    text = str(value)
    if len(text) <= width:
        return text
    return text[:max(1, width - 1)] + "…"

_HASH_DISPLAY_PRIORITY = ('sha256', 'sha1', 'md5')

def _hash_status_entry(entry):
    """Unpacks a hash_status_by_event value into (status, verified_at).

    The map used to hold a bare status string and now holds a
    (status, verified_at) pair. Tolerates the old shape so a caller this
    change missed degrades to "no date shown" rather than raising mid-export
    or, worse, unpacking a status string into two characters."""
    if isinstance(entry, tuple):
        return entry[0], (entry[1] if len(entry) > 1 else None)
    return entry, None

def _pick_display_hash(hashes):
    """Evidence Inventory's summary table shows one hash per item - picking
    silently via next(iter(hashes.values())) (the old behavior) shows a bare,
    unlabeled value with no way to tell which algorithm it is, which defeats
    the point of a verification hash. Always label the algorithm, and prefer
    the strongest one actually computed rather than whichever happened to be
    first in the dict. The full labeled set is always available in each
    item's own Verification Hashes section further down - this is only the
    at-a-glance summary column."""
    if not hashes:
        return "N/A"
    for algo in _HASH_DISPLAY_PRIORITY:
        if hashes.get(algo):
            return f"{algo.upper()}: {hashes[algo]}"
    algo, value = next(iter(hashes.items()))
    return f"{algo.upper()}: {value}"

# Verify All Evidence's own hash-verification status, per acquisition
# event - shared by both the PDF and HTML Evidence Inventory renderers so
# the exported report can never show a different verification picture than
# the app's own Reporting > Coverage tab, which already uses this exact
# status vocabulary/color scheme (see HASH_STATUS_META in main.js). Only
# the *labels* need to differ per output format - a fixed-width PDF cell
# still needs to stay short, an HTML cell has no such constraint - so this
# is one shared dict, not two separately-maintained copies of the same
# five real states.
_HASH_STATUS_META = {
    "match": {
        "pdf_label": "VERIFIED", "pdf_color": (0.0, 0.45, 0.15),
        "html_label": "Hash Verified", "html_class": "hash-ok",
    },
    # Same green as a full match - the check did pass - but named for what it
    # actually covered (2026-09-16). A Logical Acquisition and a Live
    # Collection import both anchor their recorded hash to their own
    # manifest.json, which lists every copied file's hash; re-hashing the
    # manifest proves the record is unaltered without re-reading the copied
    # files. Showing that as a plain "Hash Verified" next to a re-hashed disk
    # image would tell an examiner the same thing was checked in both rows.
    "match_manifest": {
        "pdf_label": "MANIFEST VERIFIED", "pdf_color": (0.0, 0.45, 0.15),
        "html_label": "Manifest Verified", "html_class": "hash-ok",
    },
    "mismatch": {
        "pdf_label": "HASH MISMATCH", "pdf_color": (0.75, 0.0, 0.05),
        "html_label": "HASH MISMATCH", "html_class": "hash-mismatch",
    },
    "missing_file": {
        "pdf_label": "FILE MISSING", "pdf_color": (0.75, 0.0, 0.05),
        "html_label": "File Missing", "html_class": "hash-mismatch",
    },
    # Read failure is amber, deliberately NOT the red of a mismatch: the
    # file could not be opened, which says nothing about whether its
    # contents changed. Colouring it like tampering is what this fixes.
    "read_error": {
        "pdf_label": "COULD NOT READ", "pdf_color": (0.6, 0.42, 0.0),
        "html_label": "Could Not Read", "html_class": "hash-warn",
    },
    "unverifiable": {
        "pdf_label": "UNVERIFIABLE", "pdf_color": (0.4, 0.4, 0.4),
        "html_label": "Unverifiable", "html_class": "hash-muted",
    },
    "not_yet_reverified": {
        "pdf_label": "NOT RE-VERIFIED", "pdf_color": (0.6, 0.42, 0.0),
        "html_label": "Not Yet Re-Verified", "html_class": "hash-warn",
    },
    # Was "N/A" in the PDF (2026-09-16) - which the PDF ALSO used for
    # _HASH_STATUS_UNKNOWN below, collapsing two states this registry's own
    # comments call deliberately distinct ("this item genuinely has no hash on
    # file" vs "verification was never computed for this row") into one
    # meaningless abbreviation, while the HTML kept them apart. Both formats
    # now use the same words for the same state.
    "no_hash_recorded": {
        "pdf_label": "NO HASH RECORDED", "pdf_color": (0.4, 0.4, 0.4),
        "html_label": "No Hash Recorded", "html_class": "hash-muted",
    },
}
# Falls back here for an event with no compute_case_analysis_coverage()
# entry at all - e.g. a legacy/not-yet-consolidated case (that function
# always returns {"items": []} for one), or an event that was never
# COMPLETED/never had a walkable output path. Distinct from
# "no_hash_recorded" above (a real, checked "this evidence item genuinely
# has no hash on file" state) - this is "verification status was never
# even computed for this row", an honest, separate thing to disclose.
_HASH_STATUS_UNKNOWN = {
    "pdf_label": "NOT CHECKED", "pdf_color": (0.4, 0.4, 0.4),
    "html_label": "Not Checked", "html_class": "hash-muted",
}

def _hash_summary(events, hash_status_by_event):
    """(line, has_problem) - one roll-up of every item's verification state,
    printed above the inventory table (2026-10-03) so integrity is readable
    at a glance instead of row by row. Counts use the same labels the rows
    do, in _HASH_STATUS_META order; the latest check date is stated."""
    events = split_events(events)[0]
    if not events:
        return "No evidence items recorded.", False
    counts, latest = {}, None
    for event in events:
        status, verified_at = _hash_status_entry((hash_status_by_event or {}).get(event.get('event_id')))
        label = _HASH_STATUS_META.get(status, _HASH_STATUS_UNKNOWN)["html_label"]
        counts[label] = counts.get(label, 0) + 1
        if verified_at and (latest is None or str(verified_at) > latest):
            latest = str(verified_at)
    order = [m["html_label"] for m in _HASH_STATUS_META.values()] + [_HASH_STATUS_UNKNOWN["html_label"]]
    parts = [f"{counts[label]} {label}" for label in dict.fromkeys(order) if counts.get(label)]
    items = evidence_item_count(events)
    copies = f" in {len(events)} copies" if len(events) != items else ""
    line = f"{items} item(s){copies}: " + ", ".join(parts)
    if latest:
        line += f". Most recent verification: {latest}."
    problem = any(counts.get(_HASH_STATUS_META[k]["html_label"]) for k in ("mismatch", "missing_file"))
    return line, problem


def _draw_pdf_evidence_inventory(c, y, events, title="Evidence Inventory", hash_status_by_event=None):
    if not events:
        return y
    hash_status_by_event = hash_status_by_event or {}
    if y < 150:
        c.showPage()
        y = 730
    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)
    y -= 16
    summary, problem = _hash_summary(events, hash_status_by_event)
    if problem:
        c.setFillColorRGB(0.75, 0.0, 0.05)
    y = _draw_pdf_wrapped_text(c, y, "Integrity summary: " + summary, x=50,
                               font="Helvetica-Bold" if problem else "Helvetica", size=8.5, leading=11)
    c.setFillColorRGB(0, 0, 0)
    y -= 6
    headers = ["Evidence ID", "Source", "Model or computer", "Serial", "Capacity", "Verified"]
    # Cells are fitted to their column by measured width (2026-11-21): the old
    # per-column character counts let a hash run straight into "NOT
    # RE-VERIFIED" and a serial into the capacity. Full hashes print below.
    xpos = [50, 130, 210, 315, 420, 467]
    col_right = xpos[1:] + [550]
    c.setFont("Helvetica-Bold", 8)
    for label, x in zip(headers, xpos):
        c.drawString(x, y, label)
    y -= 4
    c.line(50, y, 550, y)
    y -= 12
    c.setFont("Helvetica", 7.5)
    acquisitions, runs = split_events(events)
    for event in acquisitions:
        hashes = event.get('computed_verification_hashes', {}) or {}
        # Reserve room for the full-hash continuation lines too, so a row is
        # never split from the hashes that belong to it across a page break.
        if y < 60 + 9 * len(hashes):
            c.showPage()
            y = 750
            c.setFont("Helvetica", 7.5)
        meta = event.get('case_metadata', {})
        row = [meta.get('evidence_id') or 'N/A', *(value or 'N/A' for value in source_summary(event))]
        for val, x, right in zip(row, xpos[:5], col_right[:5]):
            c.drawString(x, y, _pdf_fit(val, right - x - 6, "Helvetica", 7.5))
        # Verified column - colored so a MISMATCH/File-Missing status can
        # never be mistaken for a routine value at a glance, matching this
        # app's already-established "a mismatch gets elevated visibility"
        # posture (execution_worker_verify_all_evidence's own dedicated,
        # higher-visibility chain-of-custody entry for the same real case).
        status, verified_at = _hash_status_entry(hash_status_by_event.get(event.get('event_id')))
        status_meta = _HASH_STATUS_META.get(status, _HASH_STATUS_UNKNOWN)
        c.setFillColorRGB(*status_meta["pdf_color"])
        c.drawString(xpos[5], y, status_meta["pdf_label"])
        c.setFillColorRGB(0, 0, 0)
        y -= 11
        # ACQUISITION status, stated for every row (2026-09-15). The inventory
        # listed a FAILED or user-Stopped acquisition in exactly the same
        # style as a completed one - same evidence id, same device, same
        # columns - so an incomplete image read as a finished exhibit. Shown
        # on every row rather than only the bad ones, because an absent marker
        # is ambiguous: a reader cannot tell "this one is fine" from "this
        # version of the report does not report that".
        acq_status = str(event.get('acquisition_status') or 'UNKNOWN')
        failed = acq_status.upper() not in ('COMPLETED',)
        c.setFont("Helvetica-Bold" if failed else "Helvetica", 7)
        c.setFillColorRGB(0.75, 0.0, 0.05) if failed else c.setFillColorRGB(0.35, 0.35, 0.35)
        c.drawString(60, y, f"{tool_label(event)}: {acq_status}"
                     + ("  - this image is INCOMPLETE and must not be treated as a full copy of the source."
                        if failed else ""))
        c.setFillColorRGB(0, 0, 0)
        c.setFont("Helvetica", 7.5)
        y -= 9
        if verified_at:
            # Beside the method line; a failed row's warning needs that width.
            c.setFont("Helvetica", 6.5)
            c.setFillColorRGB(0.35, 0.35, 0.35)
            c.drawString(xpos[5], y if failed else y + 9, f"on {verified_at}")
            c.setFillColorRGB(0, 0, 0)
            c.setFont("Helvetica", 7.5)
            if failed:
                y -= 9
        # The full, untruncated digest on its own line beneath the row
        # (2026-09-15). The Acquisition Hash column is 100pt wide and a
        # SHA-256 digest is 64 hex characters, so the cell could only ever
        # show a prefix - and it did so silently, with no ellipsis. A reader
        # would copy what looked like a complete hash, run sha256sum, and get
        # a mismatch against evidence that was actually intact. The Standard
        # report carries a full "Verification Hashes" block elsewhere, but the
        # Police, DFIR and CASE-UCO templates call ONLY this function, so
        # for those three the truncated cell was the only hash in the entire
        # document. One line per algorithm: two full digests do not fit on
        # one line at this size.
        if hashes:
            c.setFont("Helvetica", 6.5)
            c.setFillColorRGB(0.35, 0.35, 0.35)
            for algo, value in hashes.items():
                c.drawString(60, y, f"{algo.upper()}: {value}")
                y -= 9
            c.setFillColorRGB(0, 0, 0)
            c.setFont("Helvetica", 7.5)
        y -= 4
    y -= 12
    return _draw_pdf_recovery_runs(c, y, runs, hash_status_by_event)

def _draw_pdf_case_notes(c, y, notes, title="Forensic Analysis / Steps Taken (Case Notes)", exhibit_numbers=None):
    exhibit_numbers = exhibit_numbers or {}
    if y < 150:
        c.showPage()
        y = 730
    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)
    y -= 16
    c.setFont("Helvetica-Oblique", 7)
    c.setFillColorRGB(0.4, 0.4, 0.4)
    c.drawString(50, y, "Chronological case notes, each with a local SHA-256 integrity hash (tamper-evidence only, not a legal timestamp authority).")
    c.setFillColorRGB(0, 0, 0)
    y -= 16
    if not notes:
        c.setFont("Helvetica", 10)
        c.drawString(50, y, "No case notes recorded.")
        y -= 15
        return y
    for note in notes:
        if y < 100:
            c.showPage()
            y = 750
        # Wrapped, not cut at 110 characters with no marker (2026-10-03).
        y = _draw_pdf_wrapped_text(
            c, y, f"[{note.get('category', 'General')}] {note.get('timestamp', '')} — {note.get('author') or 'unknown'}",
            x=50, font="Helvetica-Bold", size=10, leading=13)
        if note.get('edited_at'):
            c.setFont("Helvetica-Oblique", 8)
            c.setFillColorRGB(0.4, 0.4, 0.4)
            c.drawString(50, y, f"(edited {note['edited_at']})")
            c.setFillColorRGB(0, 0, 0)
            y -= 11
        y = _draw_pdf_wrapped_text(c, y, note.get('text') or '', x=60)
        # The heading promises each note carries a SHA-256 hash - print it, and
        # every earlier version an edit replaced (2026-10-03). They were stored
        # but never shown, so the claimed tamper-evidence could not be checked.
        for line in _note_integrity_lines(note):
            y = _draw_pdf_wrapped_text(c, y, line, x=60, font="Courier", size=7, leading=9)
        y -= 4
        linked = note.get('linked_files') or []
        if linked:
            # A linked path may be a tagged-but-never-attached file (not just
            # an exhibit) since 2026-09-09 - still shown, just without a
            # fabricated exhibit number, rather than silently vanishing from
            # the export the way it did before this fix.
            link_line = "Linked File(s): " + "; ".join(
                f"Exhibit {exhibit_numbers[p]} - {os.path.basename(p)}" if p in exhibit_numbers
                else f"{os.path.basename(p)} (tagged, not an exhibit)" for p in linked)
            y = _draw_pdf_wrapped_text(c, y, link_line, x=60, font="Helvetica-Oblique", size=8, leading=10)
            y -= 2
        for att in note.get('attachments', []):
            file_path = safe_path(att.get('path', ''))
            if file_path and os.path.exists(file_path):
                y = _embed_file_into_pdf(c, y, file_path)
            else:
                y = _draw_pdf_wrapped_text(c, y, _missing_note_attachment_line(att), x=60,
                                           font="Helvetica-Oblique", size=8, leading=10)
        y -= 10
    return y

def _format_analysis_summary(results):
    """Turns the list of {tool, summary, run_by, run_at} dicts from
    _analysis_results_for_paths() into one compact string, e.g. "Binwalk: 3
    signature(s) found (2026-08-18 13:10); Strings: 142 line(s) extracted
    (2026-08-18 12:05)". Returns None for an empty/missing list so callers
    can skip the "Analysis:" line entirely rather than rendering an empty
    one."""
    if not results:
        return None
    return "; ".join(f"{r['tool']}: {r['summary']} ({r['run_at']})" for r in results)

def _draw_pdf_attachments(c, y, urls, files, title="Exhibits", captions=None, tags_by_path=None, analysis_by_path=None, exhibit_numbers=None):
    captions = captions or {}
    tags_by_path = tags_by_path or {}
    analysis_by_path = analysis_by_path or {}
    # Looked up, not enumerated from `files` - `files` here can be a
    # per-export FILTERED subset of the case's real attachments.files list
    # (attachment_selection), and a number must stay stable against the
    # FULL list regardless of which subset any one export includes, since
    # Case Notes' "Linked Exhibit(s)" references and the Reporting gallery
    # both key off the same full-list numbering. export_report() computes
    # this dict once from the unfiltered list.
    exhibit_numbers = exhibit_numbers or {}
    if not (urls or files):
        return y

    if y < 150:
        c.showPage()
        y = 730

    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)
    y -= 20
    c.setFont("Helvetica", 10)

    if urls:
        c.drawString(50, y, "Reference Links / URLs:")
        y -= 15
        for url in urls:
            if y < 60:
                c.showPage()
                y = 750
                c.setFont("Helvetica", 10)
            # Printed in full across as many lines as it needs - cut at 110
            # characters with no marker, a printed link could point
            # somewhere that does not exist (2026-10-03).
            c.setFillColorRGB(0, 0, 0.8)
            y = _draw_pdf_wrapped_text(c, y, f"• {url}", x=60, size=10)
            c.setFillColorRGB(0, 0, 0)
            y -= 3
        y -= 5

    # Exhibit numbers are each file's 1-based position in the case's FULL,
    # order-preserved attachments.files list (not this possibly-filtered
    # `files` subset) - a deliberately simple scheme, not a
    # permanently-retired Bates number: removing an exhibit and re-exporting
    # shifts later numbers down.
    if files:
        c.setFont("Helvetica-Oblique", 7)
        c.setFillColorRGB(0.5, 0.5, 0.5)
        c.drawString(50, y, "Exhibit numbers reflect this case's current attachment order.")
        c.setFillColorRGB(0, 0, 0)
        y -= 12
        c.setFont("Helvetica", 10)

    for raw_path in files:
        file_path = safe_path(raw_path)
        if not file_path or not os.path.exists(file_path):
            continue
        category, _ext = classify_extension(os.path.basename(file_path))
        y = _embed_file_into_pdf(
            c, y, file_path, caption=captions.get(raw_path),
            exhibit_number=exhibit_numbers.get(raw_path), category=category,
            tags=tags_by_path.get(raw_path), analysis_summary=_format_analysis_summary(analysis_by_path.get(raw_path)))
    return y

# Shared by the DFIR and Police report templates below - not used by the
# Standard template, which keeps its existing journal-style Case Notes
# rendering (_draw_pdf_case_notes above) instead of a table.
# The Methodology paragraph is now DERIVED from the case (2026-09-14). It used
# to be this fixed sentence, printed unconditionally in every DFIR, Police and
# CASE/UCO export:
#
#   "source media was write-protected before connection, imaged using a
#    forensically sound bit-for-bit acquisition tool with on-the-fly or
#    post-acquisition cryptographic hashing, and the resulting image verified
#    against its recorded hash before analysis began."
#
# None of it was checked against the case. An examiner could image a drive with
# the write-block toggle off, using a tool run that recorded no hashes, never
# run Verify All - and the report they SIGN still affirmed all three. That is
# the most serious failure mode this tool has: a signed document asserting
# something the evidence does not support.
#
# What the app genuinely knows is per-event: whether acquisition hashes were
# recorded, and what the last verification run concluded. What it does NOT know
# is whether the source was write-protected at the moment it was connected -
# nothing records that per acquisition (the station's udev rule forces new block
# devices read-only by default, and Drive Management can legitimately unlock
# one, but neither fact is written to the event). So that claim is not made at
# all; the paragraph says plainly that it is outside what the record shows.
_METHODOLOGY_HASHING_PREAMBLE = (
    "This examination followed a bit-for-bit forensic acquisition and analysis workflow. "
    "The statements below are derived from this case's own acquisition record, not asserted "
    "as boilerplate."
)
_METHODOLOGY_WRITE_BLOCK_DISCLOSURE = (
    "Write-protection of the source media at the moment of connection is not recorded per "
    "acquisition by this application and is therefore neither asserted nor denied here. This "
    "station applies a udev rule that forces newly connected block devices read-only by default, "
    "and its Drive Management screen can deliberately unlock a device for writing; whether that "
    "occurred for any given item above is outside what this record can show."
)


def _build_methodology_text(events):
    """Builds the Methodology paragraph from what the case actually records.

    Returns a list of paragraphs. Counts COMPLETED acquisitions only - a failed
    or stopped job did not produce an image to hash or verify - and reports
    hashing and verification separately, because recording a hash at
    acquisition and later re-verifying against it are two different assurances
    and conflating them is what the old fixed text did."""
    completed = [e for e in (events or []) if e.get('acquisition_status') == 'COMPLETED']
    total = len(completed)
    hashed = sum(1 for e in completed if e.get('computed_verification_hashes'))

    if total == 0:
        return [_METHODOLOGY_HASHING_PREAMBLE,
                "This case contains no completed acquisitions, so no acquisition or verification "
                "statements can be made.",
                _METHODOLOGY_WRITE_BLOCK_DISCLOSURE]

    if hashed == total:
        hashing = (f"All {total} completed acquisition(s) recorded cryptographic hashes at "
                   f"acquisition time.")
    elif hashed == 0:
        hashing = (f"None of the {total} completed acquisition(s) recorded cryptographic hashes at "
                   f"acquisition time, so no image in this case can be verified against an "
                   f"acquisition-time hash.")
    else:
        hashing = (f"{hashed} of {total} completed acquisition(s) recorded cryptographic hashes at "
                   f"acquisition time; the remaining {total - hashed} did not, and cannot be "
                   f"verified against an acquisition-time hash.")
    return [_METHODOLOGY_HASHING_PREAMBLE, hashing, _METHODOLOGY_WRITE_BLOCK_DISCLOSURE]
_SIGNOFF_STATIC_TEXT = (
    "I hereby affirm that the forensic examination detailed in this report was conducted in "
    "accordance with established procedures and forensic standards. The findings presented above "
    "are a true and accurate reflection of the data recovered from the submitted evidence."
)

def _draw_pdf_timeline_table(c, y, case_notes, title="Incident Timeline"):
    """Renders case_notes as a Timestamp/Category/Description table instead
    of the Standard template's narrative-journal style (_draw_pdf_case_notes)
    - the DFIR and Police reference templates both ask for a chronological
    timeline table, and the case notes journal is this app's only source of
    examiner-authored chronological entries, so it's reused here in a
    different shape rather than collecting a second, separate timeline."""
    if y < 150:
        c.showPage()
        y = 730
    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)
    y -= 16
    c.setFont("Helvetica-Oblique", 7)
    c.setFillColorRGB(0.4, 0.4, 0.4)
    c.drawString(50, y, "Chronological entries from the examiner's case notes journal.")
    c.setFillColorRGB(0, 0, 0)
    y -= 14
    if not case_notes:
        c.setFont("Helvetica", 10)
        c.drawString(50, y, "No timeline entries recorded.")
        y -= 15
        return y

    headers = ["Timestamp", "Category", "Description"]
    xpos = [50, 160, 230]
    c.setFont("Helvetica-Bold", 8)
    for label, x in zip(headers, xpos):
        c.drawString(x, y, label)
    y -= 4
    c.line(50, y, 550, y)
    y -= 12
    c.setFont("Helvetica", 7.5)
    for note in sorted(case_notes, key=lambda n: n.get('timestamp', '')):
        if y < 60:
            c.showPage()
            y = 750
        c.setFont("Helvetica", 7.5)
        c.drawString(xpos[0], y, str(note.get('timestamp', 'N/A'))[:19])
        c.drawString(xpos[1], y, _pdf_cell(note.get('category', 'General'), 14))
        # The examiner's own words, in full.
        y = _draw_pdf_wrapped_text(c, y, note.get('text', ''), x=xpos[2], size=7.5, leading=9.5) - 2
    y -= 12
    return y

MACB_LABELS = {'M': 'Modified', 'A': 'Accessed', 'C': 'Changed', 'B': 'Created'}


def _timeline_event_label(entry):
    """"Modified, Changed" for file times, the record type's name otherwise."""
    activity = str(entry.get('activity') or '')
    if entry.get('source', 'macb') == 'macb':
        return ', '.join(MACB_LABELS.get(letter, letter) for letter in activity)
    return PARSED_ARTIFACT_TYPE_LABELS.get(activity, activity)


def _timeline_report_detail(entry):
    """The row's detail, with why it is flagged and what its time means."""
    text = str(entry.get('detail') or '')
    if entry.get('time_is'):
        text += f" (time shown: {entry['time_is']})"
    return f"{text} - {entry['flag']}" if entry.get('flag') else text


def _timeline_limit_sentences(reasons):
    """What a truncated timeline leaves out, for the reader of the report."""
    out = []
    if reasons.get('by_walk_order'):
        out.append("File times stopped at a limit while folders were still being read, so whole folders may be "
                   "missing from any part of the period shown.")
    if reasons.get('by_recency'):
        out.append("There are more file times than fit here. The most recent were kept.")
    capped = reasons.get('capped_types') or []
    if capped:
        out.append("Only the newest records of these types fit here: " + ', '.join(
            f"{PARSED_ARTIFACT_TYPE_LABELS.get(c['activity'], c['activity'])} ({c['shown']:,} of {c['total']:,})"
            for c in capped) + ". Every other type is complete.")
    return out or ["Not every event fits within the report's size limit."]


def _draw_pdf_timeline_block(c, y, events, title="Evidence Timeline", case_folder=None, include_previews=False):
    """Renders the case's evidence timeline - see _build_enriched_case_
    timeline() for how these rows are gathered (MACB + parsed_artifacts,
    dedup/status-gating/per-image budget, entity-linked counterparts,
    suspicious flags). Enriched 2026-09-08 - previously this only ever drew
    _collect_case_timeline()'s raw MACB rows, matching the interactive
    Evidence Timeline tab's OWN earlier (2026-08-25-era) state before that
    tab was itself enriched with parsed_artifacts/counterparts/suspicious
    markers/content previews on 2026-09-07; the export had quietly fallen
    behind the interactive view since. case_folder is optional (defaults to
    the pre-2026-09-08 raw-MACB-only behavior) purely as a defensive
    fallback for a caller that somehow doesn't have one - every real call
    site in this file always passes it. include_previews gates whether a
    comm-type row's actual message/note text is embedded as a wrapped
    sub-line under that row - default False, since unlike every other field
    here (which/when/who, all structural facts), raw content text leaving
    the station in a portable PDF is a real, distinct sensitivity step up
    from the same text merely being viewable on-screen within the app -
    an examiner opts in explicitly - a single station-wide setting, not a
    per-export one (Settings > Case & Reporting > Report Export Defaults >
    "Include message/note text in the exported Timeline section"; see
    export_report()'s own comment on why this couldn't live inside a
    per-template job_fields dict the way telemetry/params/hashes do).
    Unlike _draw_pdf_timeline_table()
    above (a much shorter, case-notes-sourced table reused by the DFIR/
    Police templates), this table can legitimately run to thousands of
    rows across many pages, so - deliberately, not by silently copying that
    function's behavior - the column headers are redrawn after every page
    break rather than only once at the top."""
    if y < 150:
        c.showPage()
        y = 730
    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)
    y -= 18

    if case_folder:
        timeline_events, truncated, notes, contacts_summary, reasons = _build_enriched_case_timeline(
            case_folder, events, max_total=REPORT_TIMELINE_MAX_ENTRIES, station_times=False)
    else:
        macb = _collect_case_timeline(events)
        timeline_events = [
            {**row, "detail": row["path"], "counterparts": [], "content_preview": None, "suspicious": False}
            for row in macb["events"]
        ]
        truncated = macb["truncated"]
        notes = macb["notes"]
        contacts_summary = []
        reasons = macb

    # A row's own "counterparts" is a list of correlate_contacts() keys, not
    # display names - resolved to this case's first known display name per
    # key, matching how the Relationship Graph itself labels a node; a key
    # with no resolvable name (shouldn't happen in practice, since every key
    # here came from contacts_summary in the first place) falls back to the
    # raw key rather than silently dropping the reference.
    contact_name_by_key = {
        c["key"]: (c["display_names"][0] if c.get("display_names") else c["key"])
        for c in contacts_summary if c.get("key")
    }

    headers = ["Time", "Evidence", "Event", "Detail"]
    xpos = [50, 130, 195, 330]
    widths = [78, 62, 131, PDF_RIGHT_MARGIN - 330]

    def _draw_header_row(y):
        c.setFont("Helvetica-Bold", 8)
        for label, x in zip(headers, xpos):
            c.drawString(x, y, label)
        y -= 4
        c.line(50, y, 550, y)
        y -= 12
        c.setFont("Helvetica", 7.5)
        return y

    if not timeline_events:
        c.setFont("Helvetica", 10)
        c.drawString(50, y, "No timeline data available for this case's evidence items.")
        y -= 15
    else:
        y = _draw_header_row(y)
        for entry in timeline_events:
            if y < 60:
                c.showPage()
                y = 750
                y = _draw_header_row(y)
            # Suspicious rows get a plain-ASCII "[!] " prefix rather than a
            # Unicode warning-triangle glyph, since ReportLab's built-in
            # Helvetica font has no guaranteed glyph coverage for it - the
            # HTML counterpart below uses the real Unicode glyph instead,
            # since a browser's own font stack handles that fine.
            activity_label = _timeline_event_label(entry)
            if entry.get('suspicious'):
                activity_label = '[!] ' + activity_label
            detail_text = _timeline_report_detail(entry)
            counterpart_names = [contact_name_by_key.get(k, k) for k in entry.get('counterparts', [])]
            if counterpart_names:
                detail_text = f"{detail_text} - [{', '.join(counterpart_names)}]"
            row = [format_epoch(entry.get('timestamp')) or 'N/A', entry.get('evidence_id') or 'N/A', activity_label]
            if _pdf_text_width(activity_label, "Helvetica", 7.5) > widths[2]:
                row[2] = activity_label.split(' (')[0]  # the bracketed hint goes first
            for val, x, width in zip(row, xpos, widths):
                c.drawString(x, y, _pdf_fit(val, width, "Helvetica", 7.5))
            # Redacted before wrapping, like _draw_pdf_wrapped_text().
            redactor = _ACTIVE_REDACTOR.get()
            detail_text = ' '.join((redactor(detail_text) if redactor is not None else detail_text).split())
            lines = _pdf_wrap(detail_text, widths[3], "Helvetica", 7.5) or ['']
            if len(lines) > 3:
                lines = lines[:2] + [_pdf_fit(' '.join(lines[2:]), widths[3], "Helvetica", 7.5)]
            for i, line in enumerate(lines):
                c.drawString(xpos[3], y - 9 * i, line)
            y -= 11 + 9 * (len(lines) - 1)
            if include_previews and entry.get('content_preview'):
                if y < 60:
                    c.showPage()
                    y = 750
                    y = _draw_header_row(y)
                c.setFillColorRGB(0.35, 0.35, 0.35)
                y = _draw_pdf_wrapped_text(c, y, f'    "{entry["content_preview"]}"', x=55,
                                            font="Helvetica-Oblique", size=6.5, leading=8)
                c.setFillColorRGB(0, 0, 0)
                c.setFont("Helvetica", 7.5)
        y -= 6
        if truncated:
            c.setFillColorRGB(0.4, 0.4, 0.4)
            for sentence in ["This timeline is incomplete."] + _timeline_limit_sentences(reasons):
                y = _draw_pdf_wrapped_text(c, y, sentence, font="Helvetica-Oblique", size=7.5, leading=10)
            c.setFillColorRGB(0, 0, 0)

    if notes:
        if y < 100:
            c.showPage()
            y = 750
        c.setFont("Helvetica-Bold", 8)
        c.drawString(50, y, "Notes:")
        y -= 12
        c.setFont("Helvetica-Oblique", 7)
        c.setFillColorRGB(0.4, 0.4, 0.4)
        for note in notes:
            if y < 60:
                c.showPage()
                y = 750
                c.setFont("Helvetica-Oblique", 7)
                c.setFillColorRGB(0.4, 0.4, 0.4)
            y = _draw_pdf_wrapped_text(c, y, note, x=55, font="Helvetica-Oblique", size=7, leading=10)
        c.setFillColorRGB(0, 0, 0)

    y -= 12
    return y

# event.tool -> the Debian package that provides it, for the methodology
# section's version table. A tool not listed here (built-in Python scanners,
# pip-installed tools) is shown without a package version.
_REPORT_TOOL_PACKAGES = {
    "dc3dd": "dc3dd", "dcfldd": "dcfldd", "dd": "coreutils", "plain_dd": "coreutils",
    "ddrescue": "gddrescue", "ewfacquire": "ewf-tools", "ewfexport": "ewf-tools",
    "affconvert": "afflib-tools", "photorec": "testdisk", "testdisk": "testdisk",
    "extundelete": "extundelete", "foremost": "foremost", "scalpel": "scalpel",
    "exiftool": "libimage-exiftool-perl", "binwalk": "binwalk", "clamscan": "clamav",
    "hashdeep": "hashdeep", "adb": "adb", "android_physical": "adb", "idevicebackup2": "libimobiledevice-utils",
    "ios_backup": "libimobiledevice-utils", "smartctl": "smartmontools", "ffmpeg": "ffmpeg",
    "tesseract": "tesseract-ocr", "image_conversion": "ewf-tools",
}


def _report_environment(events):
    """App version, OS, kernel and the installed package version of each tool
    this case used (2026-10-03) - "which version?" is the first question a
    reviewer asks of a method. These are read at EXPORT time, and the report
    says so: a package upgraded since an acquisition ran shows its new version.
    One dpkg-query call for all packages; nothing here can fail the export."""
    import platform
    env = {"app_version": get_app_version(), "os": None, "kernel": platform.release(), "tools": []}
    try:
        with open("/etc/os-release", "r") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    env["os"] = line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    tools = sorted({str(e.get('tool')).lower() for e in events if e.get('tool')})
    packages = sorted({_REPORT_TOOL_PACKAGES[t] for t in tools if t in _REPORT_TOOL_PACKAGES})
    versions = {}
    if packages:
        try:
            res = subprocess.run(["dpkg-query", "-W", "-f=${Package}\t${Version}\n", *packages],
                                 capture_output=True, text=True, timeout=10)
            for line in res.stdout.splitlines():
                name, _, ver = line.partition("\t")
                if ver:
                    versions[name] = ver
        except (OSError, subprocess.SubprocessError):
            pass
    for t in tools:
        pkg = _REPORT_TOOL_PACKAGES.get(t)
        if pkg:
            ver = versions.get(pkg) or "not installed / unknown"
            env["tools"].append((t.upper(), f"{pkg} {ver}"))
        else:
            env["tools"].append((t.upper(), "built into this application" if t in _BUILT_IN_REPORT_TOOLS
                                 else "version not recorded"))
    return env


_BUILT_IN_REPORT_TOOLS = {"triage_scan", "logical_acquisition", "live_collection_import", "mtp_pull",
                          "android_companion_extraction", "sqlite_dissect"}


def _environment_lines(env):
    lines = [f"pi-forensics {env['app_version'] or 'version unknown'}"
             + (f" on {env['os']}" if env['os'] else "") + (f", kernel {env['kernel']}" if env['kernel'] else "")]
    lines += [f"{name}: {ver}" for name, ver in env["tools"]]
    return lines


def _draw_pdf_methodology_tools(c, y, events, title="Forensic Methodology & Tools"):
    """Static description of this app's standard acquisition workflow, plus
    a 'tools used in this case' list derived from the distinct event.tool
    values already recorded per job - zero new data entry, zero live
    subprocess/version-check calls added to report export."""
    if y < 150:
        c.showPage()
        y = 730
    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)   # CASE/UCO names it "Tools & Configured Tools" in its contents list too
    y -= 18
    c.setFont("Helvetica", 9.5)
    for _para in _build_methodology_text(events):
        y = _draw_pdf_wrapped_text(c, y, _para)
        y -= 6
    y -= 10

    tools = sorted({tool_label(e) for e in events if e.get('tool')})
    if y < 90:
        c.showPage()
        y = 750
    c.setFont("Helvetica-Bold", 10)
    c.drawString(50, y, "Tools Used in This Case:")
    y -= 14
    y = _draw_pdf_wrapped_text(c, y, ", ".join(tools) if tools else "No acquisition/recovery tool recorded.",
                               x=60, size=10, leading=13)
    y -= 7
    if y < 100:
        c.showPage()
        y = 750
    c.setFont("Helvetica-Bold", 10)
    c.drawString(50, y, "Software Environment (as installed on this station at export time):")
    y -= 14
    for line in _environment_lines(_report_environment(events)):
        y = _draw_pdf_wrapped_text(c, y, line, x=60, font="Courier", size=8, leading=10)
    y -= 7
    return y

def _signoff_details():
    """(attestation, qualifications, export_date) for the sign-off block. The
    attestation and qualifications are station settings (Settings > Case &
    Reporting > Branding); blank falls back to the fixed affirmation. The
    report's own SHA-256 can't be printed inside the file it hashes, so the
    block says where it is recorded instead."""
    branding = (get_report_defaults() or {}).get('branding', {}) or {}
    attestation = (branding.get('attestation_text') or '').strip() or _SIGNOFF_STATIC_TEXT
    return attestation, (branding.get('examiner_qualifications') or '').strip(), time.strftime("%Y-%m-%d")


_SIGNOFF_HASH_NOTE = ("The SHA-256 of this exported file is recorded in the .sha256 file saved beside it and in "
                      "the case's chain-of-custody log (report_exported).")


def _draw_pdf_signoff(c, y, examiner, title="Sign-off & Signatures"):
    """Sign-off block - the attestation, the examiner and their qualifications,
    the export date, and blank signature/date lines."""
    if y < 150:
        c.showPage()
        y = 730
    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)
    y -= 18
    attestation, qualifications, export_date = _signoff_details()
    for para in attestation.split("\n"):
        y = _draw_pdf_wrapped_text(c, y, para, size=9.5)
    y -= 14
    y = _draw_pdf_wrapped_text(c, y, f"Examiner: {examiner}", size=10, leading=13)
    if qualifications:
        y = _draw_pdf_wrapped_text(c, y, f"Qualifications: {qualifications}", size=9, leading=12)
    y = _draw_pdf_wrapped_text(c, y, f"Report exported: {export_date}", size=9, leading=12)
    y = _draw_pdf_wrapped_text(c, y, _SIGNOFF_HASH_NOTE, font="Helvetica-Oblique", size=7.5, leading=10)
    if y < 90:
        c.showPage()
        y = 730
    c.setFont("Helvetica", 10)
    y -= 30
    c.line(50, y, 250, y)
    c.drawString(50, y - 12, "Signature")
    c.line(320, y, 520, y)
    c.drawString(320, y - 12, "Date")
    y -= 25
    return y

# --- Geolocation report section: static tile-mosaic map image + placemark table ---
# Tile math ported (not imported) from install.py's _latlon_to_tile_xy/_tile_range_for_bbox -
# this file and install.py deliberately never import from each other (separate deployment
# contexts, e.g. TOOL_INSTALLABLE_PACKAGES is already duplicated the same way), so this is a
# second, independent copy of the same standard slippy-map-tilenames formula, not a shared import.
GEO_MAP_PX_WIDTH = 480
GEO_MAP_PX_HEIGHT = 300
GEO_MAP_ZOOM_MIN = 1
GEO_MAP_ZOOM_MAX = 16
GEO_TILE_FETCH_TIMEOUT = 6
GEO_TILE_MAX_COUNT = 40
GEO_TILE_USER_AGENT = "PiForensicsSuite/1.0 (report export map; +https://github.com/n0sfs/pi-forensics)"

def _latlon_to_global_pixel(lat, lon, zoom):
    """WGS84 lat/lon -> continuous (not tile-floored) global pixel coordinates
    at a zoom level, standard OSM 256px-tile Web Mercator projection - used
    both to size/position the tile grid and to project each placemark onto
    it at the exact same scale."""
    lat = max(min(lat, 85.05112878), -85.05112878)
    lat_rad = math.radians(lat)
    n = 2 ** zoom
    x = (lon + 180.0) / 360.0 * n * 256.0
    y = (1.0 - math.log(math.tan(lat_rad) + 1.0 / math.cos(lat_rad)) / math.pi) / 2.0 * n * 256.0
    return x, y

def _choose_geo_map_zoom(placemarks):
    """Picks the highest zoom level (most detail) at which this placemark
    set's bounding box still fits within the target map image size (minus a
    small margin) - starts at the max and steps down, matching how a normal
    map viewer auto-fits a bounds. Falls back to the minimum zoom for a
    genuinely widescattered set (e.g. evidence from two continents)."""
    lats = [p['lat'] for p in placemarks]
    lons = [p['lon'] for p in placemarks]
    min_lat, max_lat = min(lats), max(lats)
    min_lon, max_lon = min(lons), max(lons)
    for zoom in range(GEO_MAP_ZOOM_MAX, GEO_MAP_ZOOM_MIN - 1, -1):
        x1, y1 = _latlon_to_global_pixel(max_lat, min_lon, zoom)
        x2, y2 = _latlon_to_global_pixel(min_lat, max_lon, zoom)
        if abs(x2 - x1) <= GEO_MAP_PX_WIDTH - 40 and abs(y2 - y1) <= GEO_MAP_PX_HEIGHT - 40:
            return zoom
    return GEO_MAP_ZOOM_MIN

# Latches off live tile fetching for the rest of one export once the network
# has demonstrably failed (2026-09-15). Each map can request up to 40 tiles at
# GEO_TILE_FETCH_TIMEOUT seconds apiece, so on an air-gapped station with a
# blackholed DNS the synchronous /api/export_report request blocked for minutes
# per KML file while every single tile timed out identically. One failure is
# enough to know the rest will fail too.
class _TileFetchBudget:
    def __init__(self):
        self.live_available = True

    def note_failure(self):
        self.live_available = False


def _fetch_osm_tile(z, x, y, budget=None):
    """Fetches one 256x256 OSM tile's raw PNG bytes.

    LOCAL CACHE FIRST, live second (order reversed 2026-09-15). An outbound
    tile request tells a third party, at export time, roughly where the
    evidence in this case is - the tile coordinates ARE the location. That is
    a meaningfully different disclosure from the interactive viewer, where an
    examiner is actively looking at a map and the station is normally online
    anyway; here it happens as a side effect of pressing Export. A station
    that ran install.py's offline tile-cache step now makes no outbound
    request at all for any area it has cached, and only falls through to the
    network for tiles it genuinely does not hold.

    Live fetches still carry a real, honest User-Agent per OSM's tile usage
    policy, and still honour the X-Blocked policy signal install.py's own bulk
    downloader detects. Returns None (never raises) when both sources come up
    empty - the map image simply leaves that tile blank, matching the
    interactive viewer's own graceful per-tile degradation."""
    # Flask's default static_folder is <app root>/static - computed directly
    # via INSTALL_DIR rather than importing the app object itself (which
    # would be a circular import: app.py -> routes.reporting -> app.py).
    local_path = os.path.join(INSTALL_DIR, 'static', 'vendor', 'offline_tiles', str(z), str(x), f"{y}.jpg")
    if os.path.exists(local_path):
        try:
            with open(local_path, 'rb') as f:
                return f.read()
        except OSError:
            pass
    if budget is not None and not budget.live_available:
        return None
    try:
        req = urllib.request.Request(
            f"https://tile.openstreetmap.org/{z}/{x}/{y}.png",
            headers={"User-Agent": GEO_TILE_USER_AGENT})
        with urllib.request.urlopen(req, timeout=GEO_TILE_FETCH_TIMEOUT) as resp:
            if not resp.headers.get("X-Blocked"):
                return resp.read()
    except Exception:
        if budget is not None:
            budget.note_failure()
    return None

def _draw_pdf_geo_map_image(c, x0, y0, placemarks):
    """Draws a static tile-mosaic map (live-fetched or offline-cache-
    fallback tiles, see _fetch_osm_tile) with small pin markers at (x0, y0)
    (bottom-left corner, PDF points) sized GEO_MAP_PX_WIDTH x
    GEO_MAP_PX_HEIGHT - a reference-quality on-page map, not a print-
    resolution figure. Each 256x256 tile is drawn individually via
    reportlab's own drawImage (which decodes the PNG via Pillow internally,
    already a working dependency in this app via existing photo-exhibit
    embedding) at its correct projected position - reportlab composites the
    mosaic on the page itself, no separate image-compositing library
    needed. Returns True if at least one tile was actually drawn, so the
    caller can fall back to a disclosed 'map imagery unavailable' note
    instead of leaving a silently blank box when every tile fetch/fallback
    came up empty (no internet, no offline cache)."""
    from reportlab.lib.utils import ImageReader

    zoom = _choose_geo_map_zoom(placemarks)
    lats = [p['lat'] for p in placemarks]
    lons = [p['lon'] for p in placemarks]
    center_px, center_py = _latlon_to_global_pixel((min(lats) + max(lats)) / 2.0, (min(lons) + max(lons)) / 2.0, zoom)
    window_left = center_px - GEO_MAP_PX_WIDTH / 2.0
    window_top = center_py - GEO_MAP_PX_HEIGHT / 2.0
    n = 2 ** zoom

    c.saveState()
    clip = c.beginPath()
    clip.rect(x0, y0, GEO_MAP_PX_WIDTH, GEO_MAP_PX_HEIGHT)
    c.clipPath(clip, stroke=0, fill=0)

    any_drawn = False
    tile_count = 0
    # One budget per map: the first live-fetch failure stops the remaining
    # tiles from each waiting out their own timeout. See _TileFetchBudget.
    tile_budget = _TileFetchBudget()
    tile_x_min = int(window_left // 256)
    tile_x_max = int((window_left + GEO_MAP_PX_WIDTH) // 256)
    tile_y_min = int(window_top // 256)
    tile_y_max = int((window_top + GEO_MAP_PX_HEIGHT) // 256)
    for tx in range(tile_x_min, tile_x_max + 1):
        for ty in range(tile_y_min, tile_y_max + 1):
            tile_count += 1
            if tile_count > GEO_TILE_MAX_COUNT or tx < 0 or ty < 0 or tx >= n or ty >= n:
                continue
            tile_bytes = _fetch_osm_tile(zoom, tx, ty, budget=tile_budget)
            if not tile_bytes:
                continue
            try:
                img = ImageReader(io.BytesIO(tile_bytes))
                draw_x = x0 + (tx * 256 - window_left)
                draw_y = y0 + (GEO_MAP_PX_HEIGHT - (ty * 256 - window_top) - 256)
                c.drawImage(img, draw_x, draw_y, width=256, height=256, mask='auto')
                any_drawn = True
            except Exception:
                continue

    if any_drawn:
        for placemark in placemarks:
            px, py = _latlon_to_global_pixel(placemark['lat'], placemark['lon'], zoom)
            mx = x0 + (px - window_left)
            my = y0 + (GEO_MAP_PX_HEIGHT - (py - window_top))
            c.setFillColorRGB(0.85, 0.15, 0.1)
            c.setStrokeColorRGB(1, 1, 1)
            c.circle(mx, my, 4, stroke=1, fill=1)

    c.restoreState()
    c.setStrokeColorRGB(0.6, 0.6, 0.6)
    c.rect(x0, y0, GEO_MAP_PX_WIDTH, GEO_MAP_PX_HEIGHT, stroke=1, fill=0)
    return any_drawn

# Per-KML-file cap on the coordinate TABLE in an exported report (2026-09-20).
#
# Measured on this station: the CASE/UCO export of a real phone case rendered
# 2,826 placemark rows, and that one section was 1,875 KB of a 2,098 KB HTML
# file - 89% of the report - while the PDF ran to 53 pages, overwhelmingly raw
# coordinates. Nothing capped or disclosed it. That is out of step with every
# other large section here: the timeline caps at CASE_TIMELINE_MAX_TOTAL_ENTRIES
# and returns truncation_reasons, and the interactive geo endpoint already caps
# at GEO_ACTIVITY_MAX_POINTS with the comment "cap, never silently truncate
# without disclosure" - the report path just reads the KML files directly and
# inherited none of it.
#
# The MAP is deliberately not capped: it is the representation that actually
# conveys a movement pattern, and a map missing two thirds of its track is
# misleading in a way a shortened table is not. The table is what makes the
# document unreadable - one row per coordinate, and in a PDF it is what turns a
# report into a coordinate dump. So the map stays complete, the table is capped,
# and the shortfall is stated in the document with a pointer to the KML, which
# is retained with the case and holds every point.
#
# Measured after this change on the same 2,826-point case: HTML 2,049 KB ->
# 1,262 KB and the PDF 53 -> 19 pages. The map payload is the bulk of what
# remains (916 KB, 332 bytes per point, of which descriptions are 54%) - a
# deliberate, disclosed cost, not an oversight. An earlier draft of this comment
# guessed "~100 bytes of JSON each"; the real figure was measured afterwards and
# is three times that.
REPORT_GEO_MAX_TABLE_ROWS = 500


def _geo_table_truncation_note(total, shown, kml_name):
    """The one wording both renderers use, so the PDF and HTML can never
    disclose this differently."""
    return (f"Showing the first {shown:,} of {total:,} coordinates. The map above plots all "
            f"{total:,}. The complete coordinate list is in the KML evidence file itself "
            f"({kml_name}), which is retained with the case.")


def _geo_map_unavailable_note(total, shown, kml_name):
    """Shown in place of the map when Leaflet did not inline into the export.

    Has to stay honest about the table alongside it: when the table is also
    capped, this is the one case where the reader can see neither the full
    track nor the full list, and telling them the table is complete would be
    worse than useless."""
    if total > shown:
        return ("Map library unavailable in this export. The coordinate table above lists the "
                f"first {shown:,} of {total:,} points; the complete list is in the KML evidence "
                f"file itself ({kml_name}), which is retained with the case.")
    return ("Map library unavailable in this export - the coordinate table above lists every "
            "point in full.")


def _no_location_files_note(insights):
    if (insights or {}).get("places"):
        return "No location files (KML) in this case. Locations from other records are mapped under Activity Analysis."
    return "No geolocation (KML) evidence with GPS placemarks found for this case."


def _draw_pdf_geolocation_block(c, y, kml_data, title="Geolocation / GPS Evidence", insights=None):
    """Renders each case KML file with >=1 valid placemark (see
    _collect_case_geolocation) as a static tile-mosaic map image with pin
    markers, followed by a Name/Latitude/Longitude/Description placemark
    table - the PDF counterpart to the live app's interactive Leaflet
    viewer. A file whose tile fetch comes up completely empty still gets
    its table, just with a disclosed note in place of the map image - the
    underlying coordinate data is never hidden behind a map that failed to
    render."""
    # The heading moves to the next page with its first map, never alone.
    if y < (GEO_MAP_PX_HEIGHT + 178 if kml_data else 150):
        c.showPage()
        y = 730
    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)
    y -= 18

    if not kml_data:
        c.setFont("Helvetica-Oblique", 9)
        c.setFillColorRGB(0.5, 0.5, 0.5)
        c.drawString(50, y, _no_location_files_note(insights))
        c.setFillColorRGB(0, 0, 0)
        y -= 14
        return y

    for entry in kml_data:
        # Name, path, map, column headings and at least one full table row
        # above the footer - the headings used to land on top of it.
        min_needed = GEO_MAP_PX_HEIGHT + 145
        if y < min_needed:
            c.showPage()
            y = 750

        c.setFont("Helvetica-Bold", 10)
        c.drawString(50, y, entry['name'])
        y -= 13
        c.setFont("Helvetica-Oblique", 7.5)
        c.setFillColorRGB(0.5, 0.5, 0.5)
        y = _draw_pdf_wrapped_text(c, y, entry['path'], font="Helvetica-Oblique", size=7.5, leading=9) - 5
        c.setFillColorRGB(0, 0, 0)

        map_y0 = y - GEO_MAP_PX_HEIGHT
        drawn = _draw_pdf_geo_map_image(c, 50, map_y0, entry['placemarks'])
        y = map_y0 - 12
        if not drawn:
            # No internet and no cached tiles: the built-in outline map.
            report_charts.location_map(GEO_MAP_PX_WIDTH, entry['placemarks'], height=GEO_MAP_PX_HEIGHT).draw(
                c, 50, map_y0 + GEO_MAP_PX_HEIGHT)
            c.setFont("Helvetica-Oblique", 7.5)
            c.setFillColorRGB(0.4, 0.4, 0.4)
            c.drawString(50, map_y0 - 9, "Street map not available when this report was made. Outline map: Natural Earth.")
            c.setFillColorRGB(0, 0, 0)
            y -= 11

        headers = ["Name", "Latitude", "Longitude", "Description"]
        # The description carries the source path and the capture time, so it
        # gets the widest column and wraps; one line cut the time off.
        xpos = [50, 160, 215, 270]

        def _draw_geo_header_row(y):
            c.setFont("Helvetica-Bold", 8)
            for label, x in zip(headers, xpos):
                c.drawString(x, y, label)
            y -= 4
            c.line(50, y, 550, y)
            y -= 12
            c.setFont("Helvetica", 7.5)
            return y

        y = _draw_geo_header_row(y)
        all_placemarks = entry['placemarks']
        shown_placemarks = all_placemarks[:REPORT_GEO_MAX_TABLE_ROWS]
        for p in shown_placemarks:
            if y < 60:
                c.showPage()
                y = 750
                y = _draw_geo_header_row(y)
            c.drawString(xpos[0], y, _pdf_fit(p['name'] or '(unnamed)', 105, "Helvetica", 7.5))
            c.drawString(xpos[1], y, f"{p['lat']:.6f}")
            c.drawString(xpos[2], y, f"{p['lon']:.6f}")
            desc = _pdf_wrap(' '.join((p['description'] or '').split()), PDF_RIGHT_MARGIN - xpos[3], "Helvetica", 7.5)
            if len(desc) > 3:
                desc = desc[:2] + [_pdf_fit(' '.join(desc[2:]), PDF_RIGHT_MARGIN - xpos[3], "Helvetica", 7.5)]
            for i, desc_line in enumerate(desc or ['']):
                c.drawString(xpos[3], y - 9 * i, desc_line)
            y -= 9 * max(1, len(desc)) + 1
        if len(all_placemarks) > len(shown_placemarks):
            if y < 60:
                c.showPage()
                y = 750
            y -= 4
            c.setFont("Helvetica-Oblique", 7.5)
            c.setFillColorRGB(0.45, 0.45, 0.45)
            # Wrapped rather than clipped: a truncation notice that is itself
            # cut off at the page margin is worse than no notice at all.
            y = _draw_pdf_wrapped_text(
                c, y, _geo_table_truncation_note(len(all_placemarks), len(shown_placemarks), entry['name']),
                font="Helvetica-Oblique", size=7.5, leading=9)
            c.setFillColorRGB(0, 0, 0)
        y -= 14

    return y

def _draw_pdf_pattern_of_life_block(c, y, case_folder, title="Pattern of Life: Contact Correlation & Location Activity", attachment_files=None):
    """Renders the case-wide Contact Correlation + Frequent Locations
    summary the interactive Pattern of Life tab already builds from
    correlate_contacts()/_collect_case_geo_activity() (2026-09-08) - the
    export's own counterpart to that tab, previously reachable only on-
    screen with no export path at all. Deliberately tables only, no map
    image or graph rendering (the existing "geolocation" section already
    covers a static map; a graph rendering has no PDF-native equivalent
    worth building for this pass) and no "Likely Home/Work" location
    labeling (see this block's own REPORT_SECTION_BLOCKS comment for why -
    that heuristic is analyst-browser-timezone-dependent and has no
    meaning server-side). Every count/tier/label here comes from the exact
    same functions the Relationship Graph and Location Activity map
    already render from, so this can never show a different picture of
    the case than what an examiner already reviewed on-screen.

    attachment_files (2026-09-09, real bug found via a 3rd review pass) -
    the case's own already-known attachments.get('files', []) list, passed
    down from export_report() (the same value its sibling "geolocation"
    section already reuses for _collect_case_geolocation()) rather than
    re-read from disk a second time inside this function. The original
    version did a second, independent case_consolidated_path()+_read_case_
    file() call here, which had two real problems: it silently returned []
    for a legacy/ad-hoc single-job report (case_consolidated_path() is
    None for that schema, even though export_report() itself already
    correctly supports exporting one), so any KML attached to that kind of
    report was invisible to Frequent Locations even though the sibling
    Geolocation section still showed it correctly; and it re-read the same
    case file a second time mid-request, a real TOCTOU risk against the
    single already-loaded snapshot every other section of this same export
    uses. Defaults to None -> [] only as a defensive fallback for a caller
    that somehow doesn't pass one; every real call site always does."""
    if y < 150:
        c.showPage()
        y = 730
    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)
    y -= 18

    correlation = correlate_contacts(case_folder)
    contacts = correlation.get("contacts", [])

    c.setFont("Helvetica-Bold", 10)
    c.drawString(50, y, "Contact Correlation")
    y -= 14
    if not contacts:
        c.setFont("Helvetica-Oblique", 9)
        c.setFillColorRGB(0.5, 0.5, 0.5)
        c.drawString(50, y, "No correlated contacts found for this case.")
        c.setFillColorRGB(0, 0, 0)
        y -= 14
    else:
        headers = ["Name / Identifier", "Tier", "Total", "In/Out", "Duration"]
        xpos = [50, 260, 320, 365, 430]

        def _draw_contact_header_row(y):
            c.setFont("Helvetica-Bold", 8)
            for label, x in zip(headers, xpos):
                c.drawString(x, y, label)
            y -= 4
            c.line(50, y, 550, y)
            y -= 12
            c.setFont("Helvetica", 7.5)
            return y

        y = _draw_contact_header_row(y)
        for contact in contacts:
            if y < 60:
                c.showPage()
                y = 750
                y = _draw_contact_header_row(y)
            identifier = contact.get("normalized_number") or contact.get("normalized_email") or ''
            names = contact.get("display_names") or []
            name_label = f"{names[0]} ({identifier})" if names and names[0] != identifier else identifier
            direction = contact.get("direction_counts", {}) or {}
            duration_s = contact.get("total_duration_seconds", 0) or 0
            duration_label = f"{int(duration_s // 60)}m" if duration_s else '--'
            row = [
                name_label[:34],
                _pdf_cell(contact.get("tier", ''), 10),
                str(contact.get("total_communications", 0)),
                f"{direction.get('incoming', 0)}/{direction.get('outgoing', 0)}",
                duration_label,
            ]
            for val, x in zip(row, xpos):
                c.drawString(x, y, val)
            y -= 11
        y -= 6

        co_occurrences = correlation.get("co_occurrences") or []
        if co_occurrences:
            if y < 80:
                c.showPage()
                y = 750
            c.setFont("Helvetica-Bold", 8)
            c.drawString(50, y, "Contacts seen communicating with each other (not the device owner):")
            y -= 12
            c.setFont("Helvetica", 7.5)
            name_by_key = {
                (c2.get("normalized_number") or c2.get("normalized_email")): (c2["display_names"][0] if c2.get("display_names") else (c2.get("normalized_number") or c2.get("normalized_email")))
                for c2 in contacts
            }
            for pair in co_occurrences[:15]:
                if y < 60:
                    c.showPage()
                    y = 750
                    c.setFont("Helvetica", 7.5)
                a, b = pair.get("contacts", [None, None])
                line = f"  {name_by_key.get(a, a)} <-> {name_by_key.get(b, b)} - {pair.get('count', 0)} shared communication(s)"
                c.drawString(50, y, line)
                y -= 10
            y -= 6

        if correlation.get("truncated"):
            c.setFont("Helvetica-Oblique", 7)
            c.setFillColorRGB(0.4, 0.4, 0.4)
            c.drawString(50, y, "Contact list truncated - not every correlated contact fit within the report's size limits.")
            c.setFillColorRGB(0, 0, 0)
            y -= 12

    # Frequent Locations - the raw ranked cluster data _collect_case_geo_
    # activity() already computes; deliberately no Home/Work labeling here
    # (see this function's own docstring).
    y -= 6
    if y < 100:
        c.showPage()
        y = 750
    c.setFont("Helvetica-Bold", 10)
    c.drawString(50, y, "Frequent Locations")
    y -= 14

    _, frequent_locations, _, _ = _collect_case_geo_activity(case_folder, attachment_files or [])

    if not frequent_locations:
        c.setFont("Helvetica-Oblique", 9)
        c.setFillColorRGB(0.5, 0.5, 0.5)
        c.drawString(50, y, "No location was returned to or stayed at long enough to list for this case.")
        c.setFillColorRGB(0, 0, 0)
        y -= 14
    else:
        # Visits moved OUT of the column grid onto its own line beneath each
        # row (2026-09-15). _format_location_visits() now returns strings like
        # "3 visits, 89 min (2,252 recordings)" - roughly 140pt at this font -
        # into a 50pt column, drawing straight over the First Seen timestamp
        # and into Last Seen. The overlapping glyphs could be misread as a
        # different date, and the HTML counterpart (a real <table>) did not
        # have the problem, so screen and PDF disagreed.
        #
        # Coordinates print at 3 decimals, not 5: these are grid-cell labels
        # rounded to GEO_ACTIVITY_CLUSTER_PRECISION (~111m), and showing five
        # implied roughly metre precision the value does not have.
        loc_headers = ["Latitude", "Longitude", "First Seen", "Last Seen"]
        loc_xpos = [50, 130, 220, 370]

        def _draw_loc_header_row(y):
            c.setFont("Helvetica-Bold", 8)
            for label, x in zip(loc_headers, loc_xpos):
                c.drawString(x, y, label)
            y -= 4
            c.line(50, y, 550, y)
            y -= 12
            c.setFont("Helvetica", 7.5)
            return y

        y = _draw_loc_header_row(y)
        for loc in frequent_locations:
            if y < 70:
                c.showPage()
                y = 750
                y = _draw_loc_header_row(y)
            row = [
                f"{loc['lat']:.3f}", f"{loc['lon']:.3f}",
                format_epoch(loc.get('first_seen')) or 'N/A',
                format_epoch(loc.get('last_seen')) or 'N/A',
            ]
            for val, x in zip(row, loc_xpos):
                c.drawString(x, y, val)
            y -= 10
            c.setFont("Helvetica", 7)
            c.setFillColorRGB(0.35, 0.35, 0.35)
            c.drawString(60, y, _format_location_visits(loc))
            c.setFillColorRGB(0, 0, 0)
            c.setFont("Helvetica", 7.5)
            y -= 11
        y -= 6
        c.setFont("Helvetica-Oblique", 7)
        c.setFillColorRGB(0.4, 0.4, 0.4)
        c.drawString(50, y, "Coordinates are the centre of a ~111m grid cell, not a measured position. "
                            "Times are this station's local time.")
        c.setFillColorRGB(0, 0, 0)
        y -= 12

    y -= 12
    return y

# Unicode text in PDFs (2026-10-02). The built-in Helvetica/Courier fonts only
# encode cp1252, so any other character - Cyrillic, Greek, Arabic, CJK, most
# emoji - in a case note, file name or contact came out as a black box or a
# blank. Text that cp1252 can carry is still drawn in the built-in font
# (unchanged output for every existing report); anything else switches to the
# DejaVu equivalent for that one string. Chinese, Japanese and Korean, which
# DejaVu lacks, come from Droid Sans Fallback (2026-12-29), and a character
# neither has is written as [U+XXXX] - visibly marked, never silently dropped.
PDF_UNICODE_FONT_DIR = '/usr/share/fonts/truetype/dejavu'
_PDF_UNICODE_FONT_FILES = {
    'Helvetica': 'DejaVuSans.ttf', 'Helvetica-Bold': 'DejaVuSans-Bold.ttf',
    'Helvetica-Oblique': 'DejaVuSans-Oblique.ttf', 'Helvetica-BoldOblique': 'DejaVuSans-BoldOblique.ttf',
    'Courier': 'DejaVuSansMono.ttf', 'Courier-Bold': 'DejaVuSansMono-Bold.ttf',
    'Courier-Oblique': 'DejaVuSansMono-Oblique.ttf', 'Courier-BoldOblique': 'DejaVuSansMono-BoldOblique.ttf',
}
# Both files come from one package; the first has no Korean syllables.
PDF_CJK_FONT_PATHS = {'CJK': '/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf',
                      'Hangul': '/usr/share/fonts-droid-fallback/truetype/DroidSansFallback.ttf'}
_pdf_unicode_fonts = None  # builtin name -> registered TTF name, filled on first use


def _pdf_unicode_font_for(builtin_name):
    global _pdf_unicode_fonts
    if _pdf_unicode_fonts is None:
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        registered = {}
        for builtin, filename in _PDF_UNICODE_FONT_FILES.items():
            path = os.path.join(PDF_UNICODE_FONT_DIR, filename)
            ttf_name = 'PIF-' + os.path.splitext(filename)[0]
            try:
                pdfmetrics.registerFont(TTFont(ttf_name, path))
                registered[builtin] = ttf_name
            except Exception:
                continue  # not installed - those strings fall back to [U+XXXX] markers
        for name, path in PDF_CJK_FONT_PATHS.items():
            try:
                font = TTFont(f'PIF-{name}', path)
                # Both files carry the same internal name, and reportlab would
                # hand back the first one's glyphs for the second.
                font.face.name = f'DroidSansFallback{name}'.encode()
                pdfmetrics.registerFont(font)
                registered[name] = f'PIF-{name}'
            except Exception:
                continue  # not installed - the same markers
        _pdf_unicode_fonts = registered
    return _pdf_unicode_fonts.get(builtin_name) or _pdf_unicode_fonts.get('Helvetica')


def _pdf_text_runs(text, builtin, mixed=False):
    """[(text, font)] as they will be drawn, left to right: one unchanged run
    when the built-in font covers it, else the Unicode font, with the Chinese,
    Japanese and Korean font for what that lacks, else [U+XXXX] markers. mixed: the text is
    part of a line that needs those fonts, so it is not drawn in the built-in."""
    if not mixed and _pdf_fits_builtin_font(text):
        return [(text, builtin)]
    text = visual_order(text)
    from reportlab.pdfbase import pdfmetrics
    fonts = [name for name in (_pdf_unicode_font_for(builtin), *(
        _pdf_unicode_fonts.get(key) for key in PDF_CJK_FONT_PATHS)) if name]
    covered = {name: pdfmetrics.getFont(name).face.charToGlyph for name in fonts}
    base = fonts[0] if fonts else builtin
    runs = []
    for ch in text:
        font = base if fonts and ch.isspace() else next((name for name in fonts if ord(ch) in covered[name]), None)
        if font is None:
            font = base
            if fonts or not _pdf_fits_builtin_font(ch):
                ch = f"[U+{ord(ch):04X}]"
        if runs and runs[-1][1] == font:
            runs[-1][0].append(ch)
        else:
            runs.append(([ch], font))
    return [(''.join(chars), font) for chars, font in runs]


def _pdf_fits_builtin_font(text):
    try:
        text.encode('cp1252')
        return True
    except UnicodeEncodeError:
        return False


# Set for the duration of one redacted export (core/redaction.py): every
# string the PDF canvas draws passes through it.
_ACTIVE_REDACTOR = contextvars.ContextVar('pif_report_redactor', default=None)


def _redact_report_inputs(redactor, header, events, case_notes, audit_entries, captions, custody_log, analysis_findings):
    """Case data with every display string redacted before the report is
    built. Events keep their file paths (the builders read images and
    timelines from them); only their descriptive fields are redacted here,
    and whatever is drawn from the rest is caught at the canvas/HTML stage."""
    header = redactor.deep(header)
    header['redacted_copy'] = True
    red_events = []
    for e in events:
        e = dict(e)
        for key in ('case_metadata', 'source_drive_telemetry'):
            if isinstance(e.get(key), dict):
                e[key] = redactor.deep(e[key])
        red_events.append(e)
    return (header, red_events, redactor.deep(case_notes), redactor.deep(audit_entries),
            redactor.deep(captions or {}), redactor.deep(custody_log), redactor.deep(analysis_findings))


def _numbered_canvas_class(header=None):
    """Returns a reportlab Canvas subclass shared by every report-template PDF
    builder: it stamps each page's footer and draws non-cp1252 text in a
    Unicode font (see PDF_UNICODE_FONT_DIR above).

    The footer reads "Case <number> - generated <time>" and "Page N of M"
    (2026-10-02; it was "Page N" alone, so a printed page that went astray
    could not be tied to its case, its export, or a missing neighbour). M is
    only known at the end, so showPage() records each page and save() stamps
    them all - the standard reportlab two-pass pattern. reportlab is imported
    here rather than at module level, matching this file's lazy-import
    convention for it."""
    from reportlab.pdfgen import canvas

    case_number = str((header or {}).get('case_number') or '').strip()
    generated = time.strftime('%Y-%m-%d %H:%M:%S %z')
    footer_left = (f"Case {case_number} - generated {generated}" if case_number and case_number != 'N/A'
                   else f"Generated {generated}")
    if (header or {}).get('redacted_copy'):
        footer_left = "REDACTED COPY - " + footer_left

    class _NumberedCanvas(canvas.Canvas):
        def __init__(self, *args, **kwargs):
            canvas.Canvas.__init__(self, *args, **kwargs)
            self._saved_page_states = []
            self._section_pages, self._contents_slots = {}, []
            self._pending_section = None
            if case_number and case_number != 'N/A':
                self.setTitle(f"Case Report - {case_number}")
            self.setCreator("Pi Forensics Suite")

        def begin_section(self, key, title):
            """The bookmark goes where the section's first words land: a
            heading that does not fit moves to the next page by itself."""
            self._pending_section = (key, title)

        def end_section(self, top=None):
            if self._pending_section:
                (key, title), self._pending_section = self._pending_section, None
                self.bookmarkPage(key, fit="XYZ", left=0, top=top or 760, zoom=0)
                self.addOutlineEntry(title, key, level=0)

        def _draw_text(self, method, x, y, text, *args, **kwargs):
            self.end_section(y + self._fontsize + 6)
            text = '' if text is None else str(text)
            redactor = _ACTIVE_REDACTOR.get()
            if redactor is not None:
                text = redactor(text)
            builtin, size = self._fontname, self._fontsize
            # Backstop for every one-line value: nothing may run off the paper,
            # and a cut is marked rather than silent.
            if method is canvas.Canvas.drawString and x < PDF_RIGHT_MARGIN:
                text = _pdf_fit(text, PDF_RIGHT_MARGIN + 12 - x, builtin, size)
            runs = _pdf_text_runs(text, builtin)
            if len(runs) == 1 and runs[0][1] == builtin:
                return method(self, x, y, runs[0][0], *args, **kwargs)
            from reportlab.pdfbase.pdfmetrics import stringWidth
            widths = [stringWidth(run, font, size) for run, font in runs]
            if method is canvas.Canvas.drawRightString:
                x -= sum(widths)
            elif method is canvas.Canvas.drawCentredString:
                x -= sum(widths) / 2
            try:
                for (run, font), run_width in zip(runs, widths):
                    self.setFont(font, size)
                    canvas.Canvas.drawString(self, x, y, run, *args, **kwargs)
                    x += run_width
            finally:
                self.setFont(builtin, size)

        def drawString(self, x, y, text, *args, **kwargs):
            return self._draw_text(canvas.Canvas.drawString, x, y, text, *args, **kwargs)

        def drawRightString(self, x, y, text, *args, **kwargs):
            return self._draw_text(canvas.Canvas.drawRightString, x, y, text, *args, **kwargs)

        def drawCentredString(self, x, y, text, *args, **kwargs):
            return self._draw_text(canvas.Canvas.drawCentredString, x, y, text, *args, **kwargs)

        def bookmarkPage(self, key, *args, **kwargs):
            # Pages are only written by save(), so reportlab's own idea of
            # "this page" is still the first one and every bookmark went there.
            from reportlab.pdfbase.pdfdoc import PDFObjectReference
            dest = canvas.Canvas.bookmarkPage(self, key, *args, **kwargs)
            number = len(self._saved_page_states) + 1
            dest.setPage(PDFObjectReference(f'Page{number}'))
            self._section_pages.setdefault(key, number)
            return dest

        def contents_line(self, y, key, title):
            """One entry of the contents list; save() adds its page number."""
            self.drawString(60, y, _pdf_fit(title, 450, "Helvetica", 10.5))
            self._contents_slots.append((key, y, min(515, 66 + _pdf_text_width(_pdf_fit(title, 450, "Helvetica", 10.5), "Helvetica", 10.5))))
            self.linkRect('', key, (50, y - 4, 550, y + 11), relative=0)

        def showPage(self):
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            if self._code:  # a page drawn on but never shown
                self.showPage()
            total = len(self._saved_page_states)
            for number, state in enumerate(self._saved_page_states, start=1):
                self.__dict__.update(state)
                self._pending_section = None
                for key, slot_y, start in self._contents_slots if number == 1 else ():
                    self.setFont("Helvetica", 10.5)
                    self.setFillColorRGB(0, 0, 0)
                    self.drawRightString(550, slot_y, str(self._section_pages.get(key, '')))
                    self.setStrokeColorRGB(0.7, 0.7, 0.7)
                    self.setLineWidth(0.6)
                    self.setDash(1, 3)
                    self.line(start, slot_y + 1, 532, slot_y + 1)
                    self.setDash()
                self.setFont("Helvetica", 8)
                self.setFillColorRGB(0.45, 0.45, 0.45)
                self.drawString(50, 30, footer_left)
                self.drawRightString(550, 30, f"Page {number} of {total}")
                self.setFillColorRGB(0, 0, 0)
                canvas.Canvas.showPage(self)
            canvas.Canvas.save(self)

    return _NumberedCanvas

def _start_pdf_report(pdf_path, header, title):
    """The canvas with the title block drawn. The station's own header text
    and logo are added to the fixed title, never in place of it."""
    from reportlab.lib.pagesizes import letter
    c = _numbered_canvas_class(header)(pdf_path, pagesize=letter)
    c.setFont("Helvetica-Bold", 16)
    c.drawString(50, 750, title)
    branding = header.get('branding', {})
    title_bottom = 740
    header_text = (branding.get('header_text') or '').strip()
    if header_text:
        c.setFont("Helvetica", 10)
        c.drawString(50, 730, _pdf_fit(header_text, 410 if branding.get('logo_path') else 500, "Helvetica", 10))
        title_bottom = 720
    logo_path = branding.get('logo_path') or ''
    if logo_path and os.path.exists(logo_path):
        try:
            from reportlab.lib.utils import ImageReader
            c.drawImage(ImageReader(logo_path), 470, 725, width=80, height=40, preserveAspectRatio=True, anchor='ne')
        except Exception:
            pass
    c.setLineWidth(1)
    c.line(50, title_bottom, 550, title_bottom)
    return c, title_bottom


NARRATIVES_OMITTED_NOTE = "Not written by the examiner, so left out: "


def _section(key, title, draw, page_break=False, written=True, contents=None):
    """One part of a report. draw(y) returns the y below it. written False
    leaves it out and names it on the contents page (2026-12-29: each empty
    heading used to be printed with "(Not provided)" under it). contents is a
    longer name for the contents list alone."""
    return {"key": key, "title": title, "draw": draw, "page_break": page_break, "written": written, "contents": contents}


def _finish_pdf_report(c, top, sections):
    """Contents list under the title, then every section, then the page
    numbers. The list is clickable, and so is the PDF's own outline."""
    shown = [s for s in sections if s["written"]]
    omitted = [s["title"] for s in sections if not s["written"]]
    y = top - 30
    c.setFont("Helvetica-Bold", 13)
    c.drawString(50, y, "Report Contents")
    y -= 22
    step = 17 if len(shown) <= 24 else 14
    for i, section in enumerate(shown, start=1):
        c.setFont("Helvetica", 10.5)
        c.contents_line(y, section["key"], f"{i}.  {section['contents'] or section['title']}")
        y -= step
    if omitted:
        y -= 4
        c.setFillColorRGB(0.4, 0.4, 0.4)
        y = _draw_pdf_wrapped_text(c, y, NARRATIVES_OMITTED_NOTE + ", ".join(omitted) + ".", x=60, size=8.5, leading=11)
        c.setFillColorRGB(0, 0, 0)
    y -= 12
    for i, section in enumerate(shown):
        if section["page_break"] and y < 745:
            c.showPage()
            y = 750
        c.begin_section(section["key"], section["title"])
        y = section["draw"](y)
        c.end_section()
    c.save()


# Registry of selectable report shapes (Settings > Case & Reporting sets a
# station default; the Export pane can override it per-export). Only used
# for display labels/descriptions and to validate incoming 'template'
# values - 'dfir'/'police' each still have their own dedicated, fixed-
# structure builder-function pair (clearer and lower-risk than forcing an
# intentionally rigid, reference-document-matched shape through a generic
# loop). 'standard' and any user-defined 'custom:<id>' template (see
# REPORT_SECTION_BLOCKS/_resolve_section_order below) share ONE
# registry-driven builder pair instead - a custom template is really just a
# saved, reordered/renamed/filtered configuration of the same building
# blocks Standard's own section checkboxes already expose.
REPORT_TEMPLATES = {
    'standard': {
        'label': 'Standard',
        'description': 'The default configurable report - toggle sections and job fields freely.',
    },
    'dfir': {
        'label': 'DFIR Report',
        'description': 'Fixed-structure incident response report: Executive Summary, Incident Timeline, Indicators of Compromise, Containment & Next Steps.',
    },
    'police': {
        'label': 'Forensics Report',
        'description': 'Fixed-structure law-enforcement examination report: Administrative Information, Evidence Collection & Chain of Custody, Sign-off & Signatures.',
    },
    'caseuco': {
        'label': 'CASE/UCO Report',
        'description': 'Fixed-structure investigation report aligned with the CASE/UCO cyber-forensic ontology (Investigation, Observable Objects, Investigative Actions, Provenance Records) - the only built-in template that also includes Geolocation/GPS evidence.',
    },
}

# The building blocks available to the Standard template and to
# user-defined custom templates (Report Template Builder, Settings > Case &
# Reporting) - a custom template is a saved, ordered subset of these with
# optional per-block title overrides. Every field below is REQUIRED (no
# .get(key, True)-style implicit default anywhere this registry is read) so
# a future 15th block that forgets a field fails loudly at import time
# instead of silently drifting what every station's default report shows.
#
#   default_title     - shown on the page (where the block has an on-page
#                        heading) and used as the Report Contents/TOC label
#                        and PDF bookmark title unless a custom template
#                        overrides it.
#   in_legacy_default  - included when a report uses the plain sections:{key:
#                        bool} dict (today's Export-modal checkboxes/Settings
#                        station defaults, i.e. no custom template selected).
#                        False for iocs/recommendations - Standard never
#                        showed these before (only DFIR did), so they stay
#                        opt-in-only via a custom template rather than
#                        silently appearing in every station's existing
#                        default export.
#   requires_events    - skipped entirely (not merely rendered empty) when
#                        the case has zero acquisition/recovery events,
#                        regardless of whether it's enabled - there is
#                        nothing to show either way.
#   force_page_break   - starts this block on a fresh page, for the long
#                        blocks that read better from the top. Every drawer
#                        guards its own pagination, so this is about reading,
#                        not about safety.
#   remappable         - whether a custom template can point this block at a
#                        different narrative field than its own default (see
#                        NARRATIVE_BLOCK_FIELD_MAP below and source_field in
#                        _resolve_section_order()) - true only for the 7
#                        free-text blocks. Every other block's content is
#                        structured data (a table, a log, a filesystem walk)
#                        that isn't something a dropdown can meaningfully
#                        rewire, so remapping is deliberately scoped to just
#                        these 7 rather than offered everywhere.
# --- Key Findings Summary and Glossary (2026-11-21, the maintainer's report extras) ---
# Key Findings Summary is a one-glance roll-up of what the case holds, built
# only from data the report already carries (events, hash verification state,
# the analysis index, exhibits) - never a judgement. Glossary explains the
# technical terms these reports use, for a non-technical reader.

REPORT_GLOSSARY = [
    ("Acquisition", "Making a copy of a device or its files for examination, without changing the original."),
    ("Chain of custody", "The record of who handled the evidence, when, and what was done with it."),
    ("Forensic image", "A complete, bit-for-bit copy of a storage device, including deleted and unused space."),
    ("Hash (SHA-256, MD5)", "A fixed-length fingerprint calculated from data. Changing even one bit of the data "
                            "gives a completely different hash, so matching hashes show the copy is unchanged."),
    ("Verification", "Recalculating an evidence file's hash later and comparing it with the hash recorded at "
                     "acquisition. A match shows the file has not changed since."),
    ("Write blocker", "Hardware or software that stops anything being written to the source device while it is "
                      "copied, so the original evidence is not altered."),
    ("Logical acquisition", "A copy of selected files and folders, rather than of the whole device."),
    ("Indicator of compromise (IOC)", "A sign that a system was attacked or misused, such as a known malicious "
                                      "file hash, web address or IP address."),
    ("Keyword hit", "A place where a searched-for word, pattern or indicator was found in the evidence."),
    ("YARA rule", "A pattern description used to find files that match known malware or other content of interest."),
    ("Parsed artifact", "A record extracted from evidence by a parser, such as a message, call, web visit or "
                        "location point."),
    ("File carving", "Recovering files from raw data by recognising their contents, without relying on the file system."),
    ("MACB timestamps", "A file's Modified, Accessed, Changed (metadata) and Born (created) times."),
    ("Exhibit", "An item attached to and referred to in this report."),
]


def _key_findings_rows(events, hash_status_by_event, findings, exhibit_count):
    """[(label, value, is_problem)] for the Key Findings Summary."""
    events = events or []
    findings = findings or {}
    incomplete = sum(1 for e in events
                     if str(e.get('acquisition_status') or 'UNKNOWN').upper() != 'COMPLETED')
    count = evidence_item_count(events)
    events = split_events(events)[0]
    items = f"{count} item(s) acquired" + (f" in {len(events)} copies" if len(events) != count else "")
    if incomplete:
        items += f", {incomplete} incomplete"
    integrity, integrity_problem = _hash_summary(events, hash_status_by_event)
    rows = [("Evidence items", items, bool(incomplete)),
            ("Integrity", integrity, integrity_problem)]
    if not findings.get('indexed'):
        rows.append(("Analysis", "No analysis tool has been run against this case.", False))
    else:
        flagged = findings.get('flagged_total') or 0
        rows.append(("Flagged by examiner", f"{flagged} item(s)", False))
        hits = findings.get('keyword_hits') or []
        hit_total = sum(h.get('count') or 0 for h in hits)
        hit_text = f"{hit_total} distinct match(es)"
        if hits:
            hit_text += " - " + ", ".join(f"{h.get('label') or h.get('category')}: {h.get('count')}" for h in hits[:6])
            if len(hits) > 6:
                hit_text += f", and {len(hits) - 6} more categories"
        rows.append(("Keyword & indicator hits", hit_text, False))
        arts = findings.get('parsed_artifacts') or []
        art_total = sum(a.get('count') or 0 for a in arts)
        art_text = f"{art_total:,} record(s)"
        if arts:
            art_text += ". Most numerous: " + ", ".join(
                f"{PARSED_ARTIFACT_TYPE_LABELS.get(a.get('artifact_type'), a.get('artifact_type'))} - {a.get('count') or 0:,}"
                for a in arts[:6])
            if len(arts) > 6:
                art_text += f", and {len(arts) - 6} more types"
        rows.append(("Parsed artifacts", art_text, False))
    rows.append(("Exhibits", f"{exhibit_count} attached", False))
    return rows


def _draw_pdf_key_findings(c, y, events, hash_status_by_event, findings, exhibit_count, title="Key Findings Summary"):
    if y < 150:
        c.showPage()
        y = 730
    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)
    y -= 18
    for label, value, problem in _key_findings_rows(events, hash_status_by_event, findings, exhibit_count):
        if y < 72:
            c.showPage()
            y = 750
        c.setFont("Helvetica-Bold", 9)
        c.drawString(50, y, label)
        if problem:
            c.setFillColorRGB(0.75, 0.0, 0.05)
        y = _draw_pdf_wrapped_text(c, y, value, x=190, size=9, leading=12)
        c.setFillColorRGB(0, 0, 0)
        y -= 4
    return y - 6


def _html_key_findings(events, hash_status_by_event, findings, exhibit_count, anchor_id=None, title="Key Findings Summary"):
    esc = html.escape
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''
    parts = [f'<h2{id_attr}>{esc(title)}</h2><table>']
    for label, value, problem in _key_findings_rows(events, hash_status_by_event, findings, exhibit_count):
        cls = ' class="hash-mismatch"' if problem else ''
        parts.append(f'<tr><th>{esc(label)}</th><td{cls}>{esc(value)}</td></tr>')
    parts.append('</table>')
    return ''.join(parts)


def _draw_pdf_glossary(c, y, title="Glossary"):
    if y < 150:
        c.showPage()
        y = 730
    y -= 15
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, title)
    y -= 18
    for term, definition in REPORT_GLOSSARY:
        if y < 84:
            c.showPage()
            y = 750
        c.setFont("Helvetica-Bold", 9)
        c.drawString(50, y, term)
        y -= 12
        y = _draw_pdf_wrapped_text(c, y, definition, x=62, size=8.5, leading=11)
        y -= 4
    return y - 6


def _html_glossary(anchor_id=None, title="Glossary"):
    esc = html.escape
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''
    rows = ''.join(f'<dt>{esc(t)}</dt><dd>{esc(d)}</dd>' for t, d in REPORT_GLOSSARY)
    return f'<h2{id_attr}>{esc(title)}</h2><dl class="glossary">{rows}</dl>'


REPORT_SECTION_BLOCKS = [
    {"key": "case_info", "default_title": "Case Information",
     "in_legacy_default": True, "requires_events": False, "force_page_break": False, "remappable": False},
    # Headline figures, what stands out and activity over time (2026-12-29).
    {"key": "overview", "default_title": "Case at a Glance",
     "in_legacy_default": True, "requires_events": False, "force_page_break": True, "remappable": False},
    {"key": "executive_summary", "default_title": "Executive Summary",
     "in_legacy_default": True, "requires_events": False, "force_page_break": False, "remappable": True},
    {"key": "objectives", "default_title": "Objectives",
     "in_legacy_default": True, "requires_events": False, "force_page_break": False, "remappable": True},
    # Opt-in roll-up of the case (2026-11-21) - see _key_findings_rows().
    {"key": "key_findings", "default_title": "Key Findings Summary",
     "in_legacy_default": True, "requires_events": False, "force_page_break": False, "remappable": False},
    {"key": "evidence_inventory", "default_title": "Evidence Inventory",
     "in_legacy_default": True, "requires_events": True, "force_page_break": False, "remappable": False},
    {"key": "acquisition_method", "default_title": "Acquisition Method",
     "in_legacy_default": True, "requires_events": True, "force_page_break": False, "remappable": False},
    {"key": "forensic_analysis", "default_title": "Forensic Analysis / Steps Taken (Case Notes)",
     "in_legacy_default": True, "requires_events": False, "force_page_break": False, "remappable": False},
    {"key": "relevant_findings", "default_title": "Relevant Findings",
     "in_legacy_default": True, "requires_events": False, "force_page_break": False, "remappable": True},
    {"key": "limitations", "default_title": "Limitations & Statement of Uncertainty",
     "in_legacy_default": True, "requires_events": False, "force_page_break": False, "remappable": True},
    {"key": "conclusion", "default_title": "Conclusion",
     "in_legacy_default": True, "requires_events": False, "force_page_break": False, "remappable": True},
    {"key": "iocs", "default_title": "Indicators of Compromise",
     "in_legacy_default": False, "requires_events": False, "force_page_break": False, "remappable": True},
    {"key": "recommendations", "default_title": "Recommendations / Next Steps",
     "in_legacy_default": False, "requires_events": False, "force_page_break": False, "remappable": True},
    {"key": "attachments", "default_title": "Exhibits",
     "in_legacy_default": True, "requires_events": False, "force_page_break": False, "remappable": False},
    # Unlike timeline/iocs/recommendations (in_legacy_default=False, custom-
    # template-only - _expand_legacy_sections_dict() unconditionally skips
    # any False-flagged block, so there is no other way for a block to be
    # checkbox-controlled on the Standard template), Geolocation deliberately
    # gets a real checkbox on the plain Export pane / Settings station
    # defaults - the actual <input> elements just start unchecked in the
    # markup, so a case with no GPS evidence doesn't grow an empty section
    # by default.
    {"key": "geolocation", "default_title": "Geolocation / GPS Evidence",
     "in_legacy_default": True, "requires_events": False, "force_page_break": False, "remappable": False},
    # Opt-in only (2026-09-08), matching timeline's own precedent - reuses
    # correlate_contacts() (Contact Correlation/Relationship Graph's own
    # data source) and _collect_case_geo_activity() (Frequent Locations'
    # own data source) so this section can never drift from what the
    # interactive Pattern of Life tab itself shows. requires_events=False,
    # unlike timeline - unlike Timeline's MACB half, nothing here depends
    # on events[] at all, only on the case's own parsed_artifacts index, so
    # a case with zero acquisition events (e.g. companion-app-only mobile
    # extraction) can still show this section. Deliberately does NOT
    # attempt the interactive tab's own "Likely Home/Work" location
    # labeling - that heuristic is explicitly computed in the ANALYST's
    # browser-local time (see renderGeoActivityMap()'s own docstring on
    # why the SUBJECT device's timezone can't be reliably known), which has
    # no meaning at all for a document rendered server-side with no browser
    # context, and reusing the STATION's own local time as a stand-in would
    # be a materially weaker, less-defensible claim baked into a portable
    # exported artifact - so this section shows the raw ranked frequent-
    # locations data (coordinates/visit counts/first-last-seen) with no
    # Home/Work inference layered on top. Does not render an actual map
    # image either - that's the existing "geolocation" section's own job;
    # an examiner wanting both enables them together in a custom template.
    # Reachable from the Standard template's own checkboxes since 2026-09-20.
    # It was previously custom-template-only, which made it the ONLY one of
    # these 18 keys with no presence in reporting.html or main.js at all - so
    # a whole top-level analysis tab (contact correlation, the relationship
    # graph, location activity) could not reach an exported report unless the
    # examiner first hand-built a custom template. The precedent cuts the
    # other way: analysis_results was given a checkbox in v1.91.0 for exactly
    # this reason. Starts UNCHECKED via LEGACY_SECTIONS_OFF_WHEN_UNSPECIFIED
    # below, like geolocation and analysis_results - a case with no comms or
    # GPS should not grow an empty section, and an existing caller that omits
    # the key must keep getting its current output.
    # Charts, maps and top lists drawn from the parsed records (2026-12-29).
    {"key": "activity_analysis", "default_title": "Activity Analysis",
     "in_legacy_default": True, "requires_events": False, "force_page_break": True, "remappable": False},
    {"key": "pattern_of_life", "default_title": "Pattern of Life: Contact Correlation & Location Activity",
     "in_legacy_default": True, "requires_events": False, "force_page_break": True, "remappable": False},
    # What the analysis tools actually found, and what the examiner flagged
    # (2026-09-16). Until this existed, NOTHING any analysis produced could
    # reach an exported report: no block carried keyword/IOC hits, parsed
    # artifacts or tagged items, so a fully analysed case exported with
    # "Relevant Findings: (Not provided)" unless the examiner retyped it all by
    # hand. Gets a real checkbox on the Standard template (in_legacy_default
    # True) but starts UNCHECKED in the markup, exactly like geolocation - a
    # case with no analysis should not grow an empty section by default, and
    # existing exports should not silently change shape.
    # requires_events False: this reads the case's own analysis index, not
    # events[], so a case with zero acquisition events (a companion-app-only
    # mobile extraction, say) can still show what was found.
    {"key": "analysis_results", "default_title": "Analysis Results",
     "in_legacy_default": True, "requires_events": False, "force_page_break": True, "remappable": False},
    {"key": "audit_trail", "default_title": "Case Activity Log (Audit Trail)",
     "in_legacy_default": True, "requires_events": False, "force_page_break": False, "remappable": False},
    {"key": "timeline", "default_title": "Evidence Timeline",
     "in_legacy_default": False, "requires_events": True, "force_page_break": True, "remappable": False},
    {"key": "custody_log", "default_title": "Physical Evidence Custody Log",
     "in_legacy_default": True, "requires_events": False, "force_page_break": False, "remappable": False},
    # The examiner's attestation and signature lines (2026-10-03). The DFIR
    # and Police templates always end with one; the Standard template had
    # none, so its reports could not be signed as exported. Opt-in, last,
    # and OFF when a caller omits it (LEGACY_SECTIONS_OFF_WHEN_UNSPECIFIED).
    # Opt-in plain-language definitions of the report's terms (2026-11-21).
    {"key": "glossary", "default_title": "Glossary",
     "in_legacy_default": True, "requires_events": False, "force_page_break": False, "remappable": False},
    {"key": "signoff", "default_title": "Sign-off & Signatures",
     "in_legacy_default": True, "requires_events": False, "force_page_break": False, "remappable": False},
]
# key -> the header dict field a remappable block draws from by default -
# also the full set of choices a custom template's Report Template Builder
# can point ANY remappable block's source_field at (see
# _custom_report_template_from_payload/_resolve_section_order below). Field
# names are header dict keys, not block keys - relevant_findings/
# recommendations differ from their own block key (findings_summary/
# recommendations_next_steps) because the underlying narrative field was
# named before this remapping feature existed and renaming it would be a
# larger, unrelated schema change.
NARRATIVE_BLOCK_FIELD_MAP = {
    "executive_summary": "executive_summary",
    "objectives": "objectives",
    "relevant_findings": "findings_summary",
    "limitations": "limitations",
    "conclusion": "conclusion",
    "iocs": "iocs",
    "recommendations": "recommendations_next_steps",
}
# Reverse lookup for populating the Report Template Builder's per-row
# dropdown with a human label instead of a raw header-field name.
NARRATIVE_FIELD_LABELS = {
    "executive_summary": "Executive Summary text",
    "objectives": "Objectives text",
    "findings_summary": "Relevant Findings text",
    "limitations": "Limitations text",
    "conclusion": "Conclusion text",
    "iocs": "Indicators of Compromise text",
    "recommendations_next_steps": "Recommendations / Next Steps text",
}
assert all(
    {"key", "default_title", "in_legacy_default", "requires_events", "force_page_break", "remappable"} <= b.keys()
    for b in REPORT_SECTION_BLOCKS
), "every REPORT_SECTION_BLOCKS entry needs all 6 fields - see the docstring above"

_REPORT_SECTION_BLOCK_MAP = {b["key"]: b for b in REPORT_SECTION_BLOCKS}

# Lightweight capability registry - documents what a "feature module" needs
# (apt packages, sudo, where its UI lives) without any dynamic loading,
# dependency isolation, or versioning machinery. Nothing in this app reads
# this dict yet; it exists to establish one consistent shape for describing
# a module's requirements, so install.py can eventually turn a module with
# real optional apt_packages into an install-time checklist item (falling
# back to the existing Settings > Tool Versions "Install" button for anyone
# who skips it - that mechanism already exists and needs no changes).
# Timeline is a deliberately light first entry: it needs no new packages
# (pytsk3/sleuthkit/libewf-dev are already required for the Sleuth Kit
# Image Browser this reuses), so this entry mostly documents linkage
# rather than driving any new install-time gating - that part of the
# pattern will actually get exercised by a future module with real
# optional dependencies (e.g. video thumbnail extraction needing ffmpeg).
FEATURE_MODULES = {
    "timeline": {
        "label": "Filesystem Timeline",
        "category": "analysis",
        "apt_packages": [],
        "needs_sudo": False,
        "ui_hooks": ["file_explorer_image_browser", "report_block:timeline"],
    },
}

# An absent key in a caller's sections dict means "include it" for every block
# that predates this set - the Export pane always sends all of them explicitly,
# so the default only ever applies to a non-UI caller. A section added AFTER
# that convention was established must not turn itself on in every existing
# caller's exports, so new checkbox-controlled blocks are listed here and
# default OFF when unmentioned (2026-09-16).
#
# Geolocation is deliberately NOT in this set: it has shipped with the
# include-when-absent default long enough that changing it now would alter
# existing non-UI callers' output, which is the exact thing this set exists to
# avoid. Its own <input> starting unchecked is what keeps it off in practice.
# Decided 2026-11-20 (tasks.md D16): keep it that way; pinned by
# tests/test_geolocation_legacy_default.py.
LEGACY_SECTIONS_OFF_WHEN_UNSPECIFIED = {"analysis_results", "pattern_of_life", "signoff", "key_findings", "glossary",
                                        "overview", "activity_analysis"}
# The same rule for a custom template saved without one of these keys
# (_custom_report_template_from_payload): an opt-in block a caller never sent
# is filled in disabled, not enabled. Only blocks added from 2026-10-03 on -
# widening it would change what re-saving an existing template produces.
CUSTOM_TEMPLATE_BLOCKS_OFF_WHEN_OMITTED = {"signoff", "key_findings", "glossary", "overview", "activity_analysis"}

def _expand_legacy_sections_dict(sections_dict):
    """Converts the plain sections:{key: bool} dict (today's Export-modal
    checkboxes / Settings station defaults, used only when no custom
    template is selected) into the canonical ordered {key, title} list
    _resolve_section_order()/the registry-driven builders consume - in
    REPORT_SECTION_BLOCKS' own fixed order, default titles only (no
    per-block custom titles are possible via this legacy checkbox path).
    'objectives' has no checkbox of its own - the single existing
    'executive_summary' checkbox continues to control both blocks together,
    unchanged from before this refactor. iocs/recommendations are always
    excluded here (in_legacy_default=False) - Standard's default output
    never showed these before this feature, only DFIR/Police did; they're
    opt-in-only via a custom template."""
    sections_dict = sections_dict or {}
    result = []
    for block in REPORT_SECTION_BLOCKS:
        if not block["in_legacy_default"]:
            continue
        legacy_key = "executive_summary" if block["key"] == "objectives" else block["key"]
        if sections_dict.get(legacy_key, legacy_key not in LEGACY_SECTIONS_OFF_WHEN_UNSPECIFIED):
            # source_field always the block's own default here - the plain
            # checkbox path has no per-section remapping capability, only a
            # saved custom template does (see _resolve_section_order below).
            result.append({"key": block["key"], "title": block["default_title"],
                            "source_field": NARRATIVE_BLOCK_FIELD_MAP.get(block["key"])})
    return result

def _resolve_section_order(mode, sections_dict, custom_record, event_count):
    """Single source of truth for 'which blocks render, in what order, with
    what title, from which underlying field' - used by both the plain
    Standard export path (mode='legacy', driven by the checkbox dict) and
    any user-defined custom template (mode='custom', driven by a saved
    runtime_config record). Also the single place that filters out blocks
    needing events the case doesn't have, so the draw loop / PDF Contents
    page / HTML TOC never need to separately re-derive that condition (see
    REPORT_SECTION_BLOCKS' requires_events docstring) - a future duplicated
    copy of this check silently drifting out of sync is exactly the
    fragility this centralizes away. source_field on each returned entry is
    only ever meaningful for a remappable block (see NARRATIVE_BLOCK_FIELD_MAP)
    - None for every other block, which the draw-loop dispatch simply
    ignores. A custom template's own source_field per section is already
    validated/defaulted at save time (_custom_report_template_from_payload),
    so this just passes it through unchanged."""
    if mode == "custom":
        raw = []
        for e in custom_record.get("sections", []):
            key = e.get("key")
            if not e.get("enabled", True) or key not in _REPORT_SECTION_BLOCK_MAP:
                continue
            block = _REPORT_SECTION_BLOCK_MAP[key]
            source_field = None
            if block["remappable"]:
                # Falls back to the block's own default field, not None, if
                # this entry has no source_field at all - covers a custom
                # template saved before this remapping feature existed,
                # which otherwise would have silently blanked every one of
                # its narrative sections the first time it was used again.
                stored = e.get("source_field")
                source_field = stored if stored in NARRATIVE_BLOCK_FIELD_MAP.values() else NARRATIVE_BLOCK_FIELD_MAP[key]
            raw.append({"key": key, "title": (e.get("title") or "").strip() or block["default_title"],
                        "source_field": source_field})
    else:
        raw = _expand_legacy_sections_dict(sections_dict)
    return [e for e in raw if not _REPORT_SECTION_BLOCK_MAP[e["key"]]["requires_events"] or event_count > 0]

def _is_written(entry, header):
    """False for a free-text section the examiner left empty."""
    return entry["key"] not in NARRATIVE_BLOCK_FIELD_MAP or bool(str(header.get(entry.get("source_field")) or '').strip())


def _resolve_template_ref(value, cfg):
    """Single source of truth for turning a 'template' string (from an
    export request or a saved station default) into what to actually
    render - used by both export_report() and settings_case_reporting(),
    which previously each had their own copy of this check (and neither
    knew about custom:<id> references at all). Returns ('standard'|'dfir'|
    'police', None) or ('custom', <template record dict>). Raises
    ValueError if value looks like a custom:<id> reference but that id
    doesn't currently exist in cfg['custom_report_templates'] - callers
    decide what that means for them (export_report() turns it into a 400
    rather than silently rendering something else; settings_case_reporting()
    catches it and stores 'standard' instead, since a station default
    should never be allowed to persist a dangling reference). Any other
    unrecognized value (missing, garbage, an old/bogus string) falls back
    to ('standard', None) silently, matching this app's existing lenient
    behavior for that case."""
    value = value or 'standard'
    if value in REPORT_TEMPLATES:
        return value, None
    if value.startswith('custom:'):
        template_id = value[len('custom:'):]
        for rec in cfg.get('custom_report_templates', []):
            if rec.get('id') == template_id:
                return 'custom', rec
        raise ValueError(f"Selected custom template '{template_id}' no longer exists.")
    return 'standard', None

def _build_pdf_report_standard(pdf_path, header, events, urls, files, audit_entries, case_notes, resolved_sections, job_fields, captions=None, tags_by_path=None, analysis_by_path=None, exhibit_numbers=None, geo_data=None, custody_log=None, case_folder=None, include_timeline_previews=False, attachment_files=None, hash_status_by_event=None, analysis_findings=None, insights=None):
    c, top = _start_pdf_report(pdf_path, header, "PI FORENSICS SUITE ACQUISITION AUDIT REPORT")
    has_exhibits = bool(urls or files)

    # Per-key dispatch table - each entry knows how to draw its own block
    # given the current y and its (possibly custom) title. Built fresh per
    # call so each closure captures this call's own header/events/etc.
    # A remappable block's lambda reads `field` (the resolved source_field
    # from _resolve_section_order() - the block's own default header key
    # unless a custom template pointed it elsewhere) instead of a hardcoded
    # header key. Every lambda takes the same (y, title, field) signature,
    # even ones that ignore `field`, so the call site below can stay a
    # single uniform dispatch[key](y, title, field) with no per-block
    # special-casing.
    dispatch = {
        "case_info": lambda y, title, field: _draw_pdf_header(c, header, title=title, y=y),
        "overview": lambda y, title, field: _draw_pdf_blocks(c, y, title, _overview_content(
            insights, events, hash_status_by_event, analysis_findings, header.get('key_events'))),
        "activity_analysis": lambda y, title, field: _draw_pdf_blocks(c, y, title, activity_blocks(insights)),
        "executive_summary": lambda y, title, field: _draw_pdf_narrative_section(c, y, title, header.get(field)),
        "objectives": lambda y, title, field: _draw_pdf_narrative_section(c, y, title, header.get(field)),
        "evidence_inventory": lambda y, title, field: _draw_pdf_evidence_inventory(c, y, events, title=title, hash_status_by_event=hash_status_by_event),
        "acquisition_method": lambda y, title, field: _draw_pdf_acquisition_method(c, y, events, job_fields, title=title),
        "forensic_analysis": lambda y, title, field: _draw_pdf_case_notes(c, y, case_notes, title=title, exhibit_numbers=exhibit_numbers),
        "relevant_findings": lambda y, title, field: _draw_pdf_narrative_section(c, y, title, header.get(field)),
        "limitations": lambda y, title, field: _draw_pdf_narrative_section(c, y, title, header.get(field)),
        "conclusion": lambda y, title, field: _draw_pdf_narrative_section(c, y, title, header.get(field)),
        "iocs": lambda y, title, field: _draw_pdf_narrative_section(c, y, title, header.get(field)),
        "recommendations": lambda y, title, field: _draw_pdf_narrative_section(c, y, title, header.get(field)),
        "attachments": lambda y, title, field: _draw_pdf_attachments(c, y, urls, files, title=title, captions=captions,
                                                                       tags_by_path=tags_by_path, analysis_by_path=analysis_by_path,
                                                                       exhibit_numbers=exhibit_numbers),
        "analysis_results": lambda y, title, field: _draw_pdf_analysis_findings(c, y, analysis_findings, title=title, insights=insights),
        "audit_trail": lambda y, title, field: _draw_pdf_audit_trail(c, y, audit_entries, title=title),
        "timeline": lambda y, title, field: _draw_pdf_timeline_block(c, y, events, title=title, case_folder=case_folder, include_previews=include_timeline_previews),
        "geolocation": lambda y, title, field: _draw_pdf_geolocation_block(c, y, geo_data or [], title=title, insights=insights),
        "pattern_of_life": lambda y, title, field: _draw_pdf_pattern_of_life_block(c, y, case_folder, title=title, attachment_files=attachment_files),
        "custody_log": lambda y, title, field: _draw_pdf_custody_log_block(c, y, custody_log or [], title=title, exhibit_numbers=exhibit_numbers),
        "signoff": lambda y, title, field: _draw_pdf_signoff(c, y, header.get('examiner'), title=title),
        "key_findings": lambda y, title, field: _draw_pdf_key_findings(c, y, events, hash_status_by_event, analysis_findings,
                                                                         len(urls or []) + len(files or []), title=title),
        "glossary": lambda y, title, field: _draw_pdf_glossary(c, y, title=title),
    }

    sections = []
    for entry in resolved_sections:
        key, title, field = entry["key"], entry["title"], entry.get("source_field")
        if key == "attachments" and not has_exhibits:
            # Matches _build_html_toc()/the HTML draw loop: both formats must
            # agree about which sections exist.
            continue
        copies = len(split_events(events)[0])
        plural = "y" if copies == 1 else "ies"
        sections.append(_section(
            key, title, functools.partial(lambda k, t, f, y: dispatch[k](y, t, f), key, title, field),
            page_break=_REPORT_SECTION_BLOCK_MAP[key]["force_page_break"], written=_is_written(entry, header),
            contents=f"{title} ({copies} cop{plural})" if key == "acquisition_method" and copies else None))
    _finish_pdf_report(c, top, sections)

def _build_pdf_report_dfir(pdf_path, header, events, urls, files, audit_entries, case_notes, captions=None, tags_by_path=None, analysis_by_path=None, exhibit_numbers=None, hash_status_by_event=None, analysis_findings=None, insights=None):
    """Fixed-structure DFIR Incident Report - no sections/job_fields dict,
    since a template's whole point is a defined shape. Reuses the same
    low-level drawing helpers the Standard template uses; only the section
    list, order, and labels differ, matching the reference DFIR report
    structure this was built against (see the plan's field-mapping table -
    most sections reuse existing narrative fields under a different label
    for this template, only Indicators of Compromise and Containment/Next
    Steps are genuinely new fields)."""
    c, top = _start_pdf_report(pdf_path, header, "DIGITAL FORENSICS AND INCIDENT RESPONSE REPORT")

    def narrative(key, title, field):
        return _section(key, title, lambda y: _draw_pdf_narrative_section(c, y, title, header.get(field)),
                        written=bool(str(header.get(field) or '').strip()))

    def evidence(y):
        # Evidence Acquired (2026-11-21): the DFIR report never listed the
        # acquired evidence or its hashes at all.
        if not events:
            return _draw_pdf_narrative_section(c, y, "Evidence Acquired & Integrity Hashing", "No acquisitions are recorded in this case.")
        return _draw_pdf_evidence_inventory(c, y, events, title="Evidence Acquired & Integrity Hashing",
                                            hash_status_by_event=hash_status_by_event)

    sections = [
        _section('case_info', "Case Information", lambda y: _draw_pdf_header(c, header, y=y)),
        _section('overview', "Case at a Glance", lambda y: _draw_pdf_blocks(c, y, "Case at a Glance", _overview_content(
            insights, events, hash_status_by_event, analysis_findings, header.get('key_events'))), page_break=True),
        narrative('exec_summary', "Executive Summary", 'executive_summary'),
        narrative('overview_scope', "Incident Overview & Scope", 'objectives'),
        _section('evidence', "Evidence Acquired & Integrity Hashing", evidence),
        _section('timeline', "Incident Timeline", lambda y: _draw_pdf_timeline_table(c, y, case_notes, title="Incident Timeline")),
        narrative('technical_analysis', "Technical Analysis & Forensic Findings", 'findings_summary'),
        _section('activity_analysis', "Activity Analysis",
                 lambda y: _draw_pdf_blocks(c, y, "Activity Analysis", activity_blocks(insights)), page_break=True),
        # The tool output behind the narrative above (2026-11-21, maintainer).
        # The Police template deliberately stays without it.
        _section('analysis_results', "Analysis Results", lambda y: _draw_pdf_analysis_findings(c, y, analysis_findings, insights=insights)),
        narrative('iocs', "Indicators of Compromise", 'iocs'),
        narrative('containment', "Containment, Eradication & Next Steps", 'recommendations_next_steps'),
    ]
    if urls or files:
        sections.append(_section('exhibits', "Exhibits", lambda y: _draw_pdf_attachments(
            c, y, urls, files, captions=captions, tags_by_path=tags_by_path, analysis_by_path=analysis_by_path,
            exhibit_numbers=exhibit_numbers)))
    sections.append(_section('audit_trail', "Audit Trail", lambda y: _draw_pdf_audit_trail(c, y, audit_entries)))
    _finish_pdf_report(c, top, sections)

def _build_pdf_report_police(pdf_path, header, events, urls, files, audit_entries, case_notes, captions=None, tags_by_path=None, analysis_by_path=None, exhibit_numbers=None, hash_status_by_event=None, custody_log=None, analysis_findings=None, insights=None):
    """Fixed-structure Forensics (Police) Report, modeled on the reference
    law-enforcement examination report. Reuses the same low-level drawing
    helpers as the other two templates - see the plan's field-mapping table
    for what's reused vs. genuinely new.

    The gap this docstring used to disclose is CLOSED (2026-09-15). It said
    the reference report's "Chain of Custody Log" - physical evidence handoffs
    between people, officer to analyst to evidence vault - was something "this
    app has no concept of", so the software Audit Trail stood in for it. That
    stopped being true when the Physical Evidence Custody Log was added: the
    app has had the real thing all along, wired into the standard and custom
    builders, and the one template an actual custody log matters most to was
    the one still substituting an activity log for it. Both are now drawn,
    each under its own accurate heading, so a reader can tell a person-to-
    person handoff from an action taken in this software."""
    c, top = _start_pdf_report(pdf_path, header, "POLICE FORENSICS INVESTIGATION REPORT")

    def narrative(key, title, field):
        return _section(key, title, lambda y: _draw_pdf_narrative_section(c, y, title, header.get(field)),
                        written=bool(str(header.get(field) or '').strip()))

    def chain_of_custody(y):
        y = _draw_pdf_evidence_inventory(c, y, events, title="Itemized Evidence & Integrity Hashing", hash_status_by_event=hash_status_by_event)
        y = _draw_pdf_custody_log_block(c, y, custody_log or [], title="Physical Evidence Custody Log", exhibit_numbers=exhibit_numbers)
        return _draw_pdf_audit_trail(c, y, audit_entries, title="Software Activity Log (actions taken in this application)")

    def written(field):
        return bool(str(header.get(field) or '').strip())

    def findings(y):
        y = _draw_pdf_timeline_table(c, y, case_notes, title="Chronological Timeline of Events")
        return _draw_pdf_narrative_section(c, y, "Artifact Analysis", header.get('findings_summary')) if written('findings_summary') else y

    def conclusion(y):
        for title, field in (("Conclusion", 'conclusion'), ("Recommendations", 'recommendations_next_steps')):
            if written(field):
                y = _draw_pdf_narrative_section(c, y, title, header.get(field))
        return y

    sections = [
        _section('admin_info', "Administrative Information", lambda y: _draw_pdf_header(c, header, title="Administrative Information", y=y)),
        _section('overview', "Case at a Glance", lambda y: _draw_pdf_blocks(c, y, "Case at a Glance", _overview_content(
            insights, events, hash_status_by_event, analysis_findings, header.get('key_events'))), page_break=True),
        narrative('exec_summary', "Executive Summary", 'executive_summary'),
        narrative('background_scope', "Case Background & Scope", 'objectives'),
        _section('evidence_coc', "Evidence Collection & Chain of Custody", chain_of_custody),
        _section('methodology', "Forensic Methodology & Tools", lambda y: _draw_pdf_methodology_tools(c, y, events)),
        _section('findings', "Detailed Findings & Analysis", findings),
        _section('activity_analysis', "Activity Analysis",
                 lambda y: _draw_pdf_blocks(c, y, "Activity Analysis", activity_blocks(insights)), page_break=True),
        _section('conclusion', "Conclusion & Summary", conclusion, written=written('conclusion') or written('recommendations_next_steps')),
        _section('signoff', "Sign-off & Signatures", lambda y: _draw_pdf_signoff(c, y, header['examiner'])),
    ]
    if urls or files:
        sections.append(_section('exhibits', "Exhibits & Appendices", lambda y: _draw_pdf_attachments(
            c, y, urls, files, captions=captions, tags_by_path=tags_by_path, analysis_by_path=analysis_by_path,
            exhibit_numbers=exhibit_numbers)))
    _finish_pdf_report(c, top, sections)

def _build_pdf_report_caseuco(pdf_path, header, events, urls, files, audit_entries, case_notes, job_fields, captions=None, tags_by_path=None, analysis_by_path=None, exhibit_numbers=None, geo_data=None, hash_status_by_event=None, analysis_findings=None, insights=None):
    """Fixed-structure report aligned with the CASE/UCO cyber-forensic
    ontology (caseontology.org) - Investigation, ObservableObject,
    InvestigativeAction, ProvenanceRecord, Analysis, Tool, Location. Reuses
    the same low-level drawing helpers as the other two fixed templates;
    every section maps onto an existing data source or shared helper, no
    new schema fields were needed - see the plan's section-mapping table.

    Two disclosed simplifications, matching the honesty already established
    for DFIR/Police: (1) the ontology models distinct Examiner/Investigator/
    Subject/Attorney roles - this app has one Examiner field, not separate
    per-role records, so "Investigation Overview" only ever shows the one
    Examiner; a station that wants Authorization/Investigation Status/Form
    captured can add them as Custom Case Fields, the same mechanism Police's
    Administrative Information already relies on. (2) "Provenance Record /
    Chain of Custody" reuses this app's Audit Trail (a software-action log),
    not a literal ProvenanceRecord graph of wasDerivedFrom/wasInformedBy
    relationships - same substitution reasoning as Police's own Chain of
    Custody section.

    Unlike DFIR/Police, this template always includes a Geolocation section
    (maps directly onto the ontology's Location module) - geo_data is
    computed unconditionally for this template in export_report(), not
    gated behind a checkbox like Standard's opt-in version.

    Pagination note: _draw_pdf_header has no internal page-break guard, but
    it's always safe here as the very first section drawn right after the
    contents page's own showPage(). _draw_pdf_acquisition_method also has
    no internal guard and is NOT first, so it needs an explicit showPage()
    immediately before it - see _draw_pdf_acquisition_method's own
    docstring for why. Every other helper below already guards its own
    pagination internally."""
    c, top = _start_pdf_report(pdf_path, header, "CASE/UCO CYBER-INVESTIGATION REPORT")

    def narrative(key, title, field):
        return _section(key, title, lambda y: _draw_pdf_narrative_section(c, y, title, header.get(field)),
                        written=bool(str(header.get(field) or '').strip()))

    sections = [
        _section('investigation_overview', "Investigation Overview", lambda y: _draw_pdf_header(c, header, title="Investigation Overview", y=y)),
        _section('overview', "Case at a Glance", lambda y: _draw_pdf_blocks(c, y, "Case at a Glance", _overview_content(
            insights, events, hash_status_by_event, analysis_findings, header.get('key_events'))), page_break=True),
        narrative('focus_scope', "Investigation Focus & Scope", 'objectives'),
        narrative('exec_summary', "Executive Summary", 'executive_summary'),
        _section('observable_objects', "Observable Objects (Digital Evidence)", lambda y: _draw_pdf_evidence_inventory(
            c, y, events, title="Observable Objects (Digital Evidence)", hash_status_by_event=hash_status_by_event)),
        _section('investigative_actions', "Investigative Actions", lambda y: _draw_pdf_acquisition_method(
            c, y, events, job_fields, title="Investigative Actions")),
        _section('analysis_findings', "Analysis & Analytic Results (Case Notes)", lambda y: _draw_pdf_case_notes(
            c, y, case_notes, title="Analysis & Analytic Results (Case Notes)", exhibit_numbers=exhibit_numbers)),
        narrative('relevant_findings', "Relevant Findings", 'findings_summary'),
        _section('activity_analysis', "Activity Analysis",
                 lambda y: _draw_pdf_blocks(c, y, "Activity Analysis", activity_blocks(insights)), page_break=True),
        _section('tools', "Tools & Configured Tools", lambda y: _draw_pdf_methodology_tools(c, y, events, title="Tools & Configured Tools")),
        _section('geolocation', "Geolocation / Location Evidence", lambda y: _draw_pdf_geolocation_block(
            c, y, geo_data or [], title="Geolocation / Location Evidence", insights=insights)),
        narrative('conclusion', "Conclusion", 'conclusion'),
        narrative('limitations', "Limitations & Data Handling Markings", 'limitations'),
        _section('provenance_coc', "Provenance Record / Chain of Custody", lambda y: _draw_pdf_audit_trail(
            c, y, audit_entries, title="Provenance Record / Chain of Custody")),
    ]
    if urls or files:
        sections.append(_section('exhibits', "Exhibits (Evidence Provenance Records)", lambda y: _draw_pdf_attachments(
            c, y, urls, files, title="Exhibits (Evidence Provenance Records)", captions=captions, tags_by_path=tags_by_path, analysis_by_path=analysis_by_path,
            exhibit_numbers=exhibit_numbers)))
    sections.append(_section('signoff', "Sign-off & Signatures", lambda y: _draw_pdf_signoff(c, y, header['examiner'])))
    _finish_pdf_report(c, top, sections)

def _embed_file_into_html(file_path, caption=None, exhibit_number=None, category=None, tags=None, analysis_summary=None):
    """HTML counterpart to _embed_file_into_pdf - shared by Exhibits (case
    attachments) and the Case Notes journal. caption is examiner-entered
    free text. exhibit_number/category/tags/analysis_summary are
    Exhibits-only enrichment - the Case Notes journal's own call never
    passes them, so they default to None and add nothing there. Every value
    is examiner/evidence-derived (filename, tag comment, analysis summary),
    so everything goes through html.escape() before interpolation, same
    discipline as every other untrusted string this app embeds into a
    report that might later be reopened in a browser."""
    esc = html.escape
    name = os.path.basename(file_path)
    ext = os.path.splitext(file_path)[1].lower()
    try:
        size = os.path.getsize(file_path)
    except OSError:
        size = 0

    heading = (f"Exhibit {exhibit_number}: " if exhibit_number else "") + esc(name) + (f" [{esc(category)}]" if category else "")
    caption_html = f'<p class="muted"><em>{esc(caption)}</em></p>' if caption else ''
    tags_html = ''
    if tags:
        tag_bits = [
            ('&#9733; ' if t.get('notable') else '') + esc(t['name']) + (f' &mdash; &quot;{esc(t["comment"])}&quot;' if t.get('comment') else '')
            for t in tags
        ]
        tags_html = f'<p class="muted"><strong>Tags:</strong> {"; ".join(tag_bits)}</p>'
    analysis_html = f'<p class="muted"><strong>Analysis:</strong> {esc(analysis_summary)}</p>' if analysis_summary else ''
    meta_html = caption_html + tags_html + analysis_html

    if ext in ATTACHMENT_IMAGE_EXT and size <= ATTACHMENT_MAX_IMAGE_EMBED_BYTES:
        mime = {
            '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png',
            '.gif': 'image/gif', '.bmp': 'image/bmp', '.webp': 'image/webp',
        }.get(ext, 'application/octet-stream')
        try:
            with open(file_path, 'rb') as imf:
                b64 = base64.b64encode(imf.read()).decode('ascii')
            return f'<div class="attach-item"><h3>{heading}</h3>{meta_html}<img src="data:{mime};base64,{b64}"></div>'
        except OSError as e:
            return f'<div class="attach-item"><h3>{heading}</h3>{meta_html}<p class="muted">Could not read image: {esc(str(e))}</p></div>'
    elif ext in ATTACHMENT_TEXT_EXT and size <= ATTACHMENT_MAX_TEXT_EMBED_BYTES:
        byte_capped = False
        try:
            with open(file_path, 'r', errors='replace') as tf:
                text_content = tf.read(ATTACHMENT_MAX_TEXT_EMBED_BYTES)
                byte_capped = bool(tf.read(1))
        except OSError as e:
            text_content = f"(could not read file: {e})"
        # Disclosed, matching the PDF renderer - see its own note. HTML has no
        # line cap (a <pre> scrolls), so only the byte cap can bite here.
        cap_html = (f'<p class="hash-mismatch">NOT THE COMPLETE FILE - larger than the '
                    f'{ATTACHMENT_MAX_TEXT_EMBED_BYTES:,}-byte embed limit, so it was read only that far. '
                    f'The original is unmodified on disk at the path above.</p>') if byte_capped else ''
        return f'<div class="attach-item"><h3>{heading}</h3>{meta_html}<pre>{esc(text_content)}</pre>{cap_html}</div>'
    else:
        size_note = f" ({size:,} bytes)" if size else ""
        return f'<div class="attach-item"><h3>{heading}</h3>{meta_html}<p class="muted mono">{esc(file_path)}{esc(size_note)}</p></div>'

def _html_timeline_table(case_notes, title="Incident Timeline", anchor_id=None):
    """HTML counterpart to _draw_pdf_timeline_table - same case_notes source,
    rendered as a table instead of the Standard template's journal style."""
    esc = html.escape
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''
    parts = [
        f'<h2{id_attr}>{esc(title)}</h2>',
        '<p class="muted">Chronological entries from the examiner\'s case notes journal.</p>',
    ]
    if not case_notes:
        parts.append('<p class="muted">No timeline entries recorded.</p>')
        return ''.join(parts)
    parts.append('<table><tr><th>Timestamp</th><th>Category</th><th>Description</th></tr>')
    for note in sorted(case_notes, key=lambda n: n.get('timestamp', '')):
        parts.append(
            f'<tr><td>{esc(str(note.get("timestamp", "N/A")))}</td>'
            f'<td>{esc(str(note.get("category", "General")))}</td>'
            f'<td>{esc(str(note.get("text", "")))}</td></tr>'
        )
    parts.append('</table>')
    return ''.join(parts)

def _html_timeline_block(events, title="Evidence Timeline", anchor_id=None, case_folder=None, include_previews=False):
    """HTML counterpart to _draw_pdf_timeline_block - see that function's
    own docstring (and _build_enriched_case_timeline()) for the 2026-09-08
    enrichment rationale and the include_previews sensitivity note. Every
    cell here goes through html.escape() regardless of source - a comm-type
    row's own "detail"/content_preview text is examiner/evidence-derived
    and this file may be reopened directly in a browser later, so unescaped
    interpolation would be a real stored-XSS surface, matching this
    exporter's existing discipline everywhere else."""
    esc = html.escape
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''

    if case_folder:
        timeline_events, truncated, notes, contacts_summary, reasons = _build_enriched_case_timeline(
            case_folder, events, max_total=REPORT_TIMELINE_MAX_ENTRIES, station_times=False)
    else:
        macb = _collect_case_timeline(events)
        timeline_events = [
            {**row, "detail": row["path"], "counterparts": [], "content_preview": None, "suspicious": False}
            for row in macb["events"]
        ]
        truncated = macb["truncated"]
        notes = macb["notes"]
        contacts_summary = []
        reasons = macb

    contact_name_by_key = {
        c["key"]: (c["display_names"][0] if c.get("display_names") else c["key"])
        for c in contacts_summary if c.get("key")
    }

    parts = [f'<h2{id_attr}>{esc(title)}</h2>']
    if not timeline_events:
        parts.append('<p class="muted">No timeline data available for this case\'s evidence items.</p>')
    else:
        parts.append('<table><tr><th>Timestamp</th><th>Activity</th><th>Evidence ID</th><th>Detail</th></tr>')
        for entry in timeline_events:
            activity_label = _timeline_event_label(entry)
            if entry.get("suspicious"):
                # A real Unicode warning-triangle glyph is fine here, unlike
                # the PDF path's own plain-ASCII "[!]" fallback - a browser's
                # font stack has broad emoji/symbol coverage, ReportLab's
                # bundled Helvetica does not.
                activity_label = '⚠ ' + activity_label
            counterpart_names = [contact_name_by_key.get(k, k) for k in entry.get("counterparts", [])]
            counterpart_html = f' <span class="muted">[{esc(", ".join(counterpart_names))}]</span>' if counterpart_names else ''
            parts.append(
                f'<tr><td class="when">{esc(format_epoch(entry.get("timestamp")) or "N/A")}</td>'
                f'<td class="when">{esc(activity_label)}</td>'
                f'<td class="id">{esc(str(entry.get("evidence_id") or "N/A"))}</td>'
                f'<td class="mono">{esc(_timeline_report_detail(entry))}{counterpart_html}</td></tr>'
            )
            if include_previews and entry.get("content_preview"):
                parts.append(
                    f'<tr><td></td><td colspan="3" class="muted"><em>"{esc(entry["content_preview"])}"</em></td></tr>'
                )
        parts.append('</table>')
        if truncated:
            parts.append(f'<p class="muted">This timeline is incomplete. {esc(" ".join(_timeline_limit_sentences(reasons)))}</p>')

    if notes:
        parts.append('<p class="muted"><strong>Notes:</strong></p><ul>')
        for note in notes:
            parts.append(f'<li class="muted">{esc(note)}</li>')
        parts.append('</ul>')

    return ''.join(parts)

# The REPO ROOT, not this file's own directory (fixed 2026-09-15). This was
# written before the app.py -> core/ + routes/ split moved this code into
# routes/, and dirname(__file__) silently became <root>/routes - so both paths
# pointed at <root>/routes/static/vendor/leaflet/, which does not exist. The
# open() below raises OSError, the except returns '', and the exported HTML
# then had no Leaflet at all: every map in it rendered as an empty bordered
# box, with no error anywhere to say why. Derived from __file__ rather than
# INSTALL_DIR for the same reason core/config.py's _REPO_ROOT is - it has to
# resolve in a bare dev checkout that never set FORENSIC_INSTALL_DIR.
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_LEAFLET_CSS_PATH = os.path.join(_REPO_ROOT, 'static', 'vendor', 'leaflet', 'leaflet.css')
_LEAFLET_JS_PATH = os.path.join(_REPO_ROOT, 'static', 'vendor', 'leaflet', 'leaflet.js')

def _html_leaflet_assets_block():
    """Inlines the vendored Leaflet library as literal <style>/<script>
    content - not a <link>/<script src> pointing at a server-relative path
    - so an exported HTML report stays genuinely self-contained and
    reopenable months later with this app's server long gone, matching
    every other embedded asset in this export (attachment images, the
    branding logo). Live OSM tile *imagery* still needs a real network
    connection at view time regardless - that part can't be vendored into a
    static file, the same already-accepted tradeoff the live in-app
    Leaflet viewer has. Only called when the Geolocation section is
    actually being rendered (see _build_html_report_standard), so every
    export that doesn't use it stays exactly as small as before this
    feature. Leaflet's own CSS references its default marker-icon PNGs via
    relative url(...) paths that won't resolve once inlined this way - not
    fixed here since _html_geolocation_block below only ever uses
    L.circleMarker pins, which never need those default icons."""
    try:
        with open(_LEAFLET_CSS_PATH, 'r', encoding='utf-8') as f:
            css = f.read()
        with open(_LEAFLET_JS_PATH, 'r', encoding='utf-8') as f:
            js = f.read()
    except OSError:
        return ''
    return f'<style>{css}</style><script>{js}</script>'

def _html_geolocation_block(kml_data, title="Geolocation / GPS Evidence", anchor_id=None, insights=None):
    """HTML counterpart to _draw_pdf_geolocation_block - a real interactive
    Leaflet map (live OSM tiles only; no offline-cache fallback attempt,
    since this exported file may be reopened completely disconnected from
    this app's own server, where a /static/vendor/offline_tiles/... URL
    wouldn't resolve anyway) per KML file, followed by the same
    Name/Latitude/Longitude/Description placemark table PDF renders.
    Placemark name/description are untrusted KML content (an examiner can
    open ANY .kml, not just one this app generated) - the table cells go
    through html.escape() like every other field in this document, and the
    popup content is built via textContent (never innerHTML) in the inline
    script below, matching this app's existing untrusted-content discipline
    for the live Leaflet viewer (escapeHtmlForPopup() in main.js)."""
    esc = html.escape
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''
    parts = [f'<h2{id_attr}>{esc(title)}</h2>']

    if not kml_data:
        parts.append(f'<p class="muted">{esc(_no_location_files_note(insights))}</p>')
        return ''.join(parts)

    for i, entry in enumerate(kml_data):
        map_id = f'geomap_{i}'
        parts.append('<div class="job">')
        parts.append(f'<h3>{esc(entry["name"])}</h3>')
        parts.append(f'<div class="muted mono">{esc(entry["path"])}</div>')
        parts.append(f'<div id="{esc(map_id)}" style="height:340px;width:100%;margin:.6em 0;border:1px solid #ccc;border-radius:6px;"></div>')

        parts.append('<table><tr><th>Name</th><th>Latitude</th><th>Longitude</th><th>Description</th></tr>')
        all_placemarks = entry['placemarks']
        shown_placemarks = all_placemarks[:REPORT_GEO_MAX_TABLE_ROWS]
        for p in shown_placemarks:
            parts.append(
                f'<tr><td>{esc(p["name"] or "(unnamed)")}</td>'
                f'<td class="mono">{p["lat"]:.6f}</td><td class="mono">{p["lon"]:.6f}</td>'
                f'<td>{esc(p["description"])}</td></tr>'
            )
        parts.append('</table>')
        if len(all_placemarks) > len(shown_placemarks):
            parts.append('<p class="muted">%s</p>' % esc(
                _geo_table_truncation_note(len(all_placemarks), len(shown_placemarks), entry['name'])))

        # Placemark data is passed to the browser as a JSON literal, not raw
        # JS interpolation - untrusted name/description text could otherwise
        # contain a literal </script> sequence that would prematurely close
        # this tag, so every '</' is escaped to '<\/' (a standard, safe fix
        # for embedding arbitrary JSON inside an inline <script> block).
        points = [{"lat": p["lat"], "lon": p["lon"], "name": p["name"], "description": p["description"]} for p in entry['placemarks']]
        points_json = json.dumps(points).replace('</', '<\\/')
        parts.append(
            '<script>(function(){'
            f'var pts={points_json};'
            f'var mapDiv=document.getElementById("{map_id}");'
            # Say WHY the box is empty rather than leaving a blank bordered
            # div. When the vendored library failed to inline (the repo-root
            # path bug above went unnoticed for exactly this reason), every
            # map in the export was a silent empty rectangle.
            #
            # The wording is chosen against the table's own truncation state
            # (2026-09-20). This used to claim unconditionally that the table
            # "lists every point in full", which capping the table turned into
            # a false statement in exactly the case where the map ALSO failed -
            # i.e. the one situation where the reader has nothing else to go on
            # and most needs to be told the truth about what is missing.
            'if(!mapDiv)return;'
            'if(typeof L==="undefined"){mapDiv.style.height="auto";mapDiv.style.padding=".8em";'
            f'mapDiv.textContent={json.dumps(_geo_map_unavailable_note(len(entry["placemarks"]), len(shown_placemarks), entry["name"]))};return;}}'
            'if(!pts.length){mapDiv.style.height="auto";mapDiv.style.padding=".8em";'
            'mapDiv.textContent="No plottable coordinates in this file.";return;}'
            'var map=L.map(mapDiv);'
            # Plain tile.openstreetmap.org host (not the deprecated {s}. sharded
            # form) per OSM's own current tile usage policy, matching the live
            # app's own _createGeoTileLayer(). referrerPolicy is set for the same
            # reason it is there - see that function's own note in main.js. Note
            # this exported report still can't guarantee real imagery: opened from
            # a file:// path it sends no Referer at all regardless of this policy,
            # and a browser can't send a User-Agent naming this app, so OSM may
            # legitimately serve its "Access blocked" placeholder. The placemark
            # table rendered alongside every map in this export carries the real
            # coordinates either way, so the evidence itself never depends on
            # whether third-party imagery loaded.
            'L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png",'
            '{attribution:"&copy; OpenStreetMap contributors",maxZoom:19,'
            'referrerPolicy:"strict-origin-when-cross-origin"}).addTo(map);'
            'var bounds=[];'
            'pts.forEach(function(p){'
            'var m=L.circleMarker([p.lat,p.lon],{radius:7,color:"#c0392b",weight:2,fillColor:"#e74c3c",fillOpacity:0.9}).addTo(map);'
            'var div=document.createElement("div");'
            'var b=document.createElement("b");b.textContent=p.name||"(unnamed)";div.appendChild(b);'
            'div.appendChild(document.createElement("br"));'
            'var span=document.createElement("span");span.textContent=p.description||"";div.appendChild(span);'
            'm.bindPopup(div);'
            'bounds.push([p.lat,p.lon]);'
            '});'
            'if(bounds.length===1){map.setView(bounds[0],14);}else{map.fitBounds(bounds,{padding:[20,20]});}'
            'setTimeout(function(){map.invalidateSize();},50);'
            '})();</script>'
        )
        parts.append('</div>')
    return ''.join(parts)

def _html_pattern_of_life_block(case_folder, title="Pattern of Life: Contact Correlation & Location Activity", anchor_id=None, attachment_files=None):
    """HTML counterpart to _draw_pdf_pattern_of_life_block - see that
    function's own docstring for the full rationale (why no map/graph
    rendering, why no Home/Work labeling, and why attachment_files is
    passed in from export_report() rather than re-read from disk here -
    a real bug found and fixed 2026-09-09). Every value is escaped,
    matching this exporter's existing discipline everywhere else - a
    contact's own display name/identifier and a location's own name
    string are both evidence-derived (a phone's address book, a Google
    Takeout place name), not this app's own generated text."""
    esc = html.escape
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''
    parts = [f'<h2{id_attr}>{esc(title)}</h2>']

    correlation = correlate_contacts(case_folder)
    contacts = correlation.get("contacts", [])

    parts.append('<h3>Contact Correlation</h3>')
    if not contacts:
        parts.append('<p class="muted">No correlated contacts found for this case.</p>')
    else:
        parts.append('<table><tr><th>Name / Identifier</th><th>Tier</th><th>Total</th><th>In/Out</th><th>Duration</th></tr>')
        for contact in contacts:
            identifier = contact.get("normalized_number") or contact.get("normalized_email") or ''
            names = contact.get("display_names") or []
            name_label = f"{names[0]} ({identifier})" if names and names[0] != identifier else identifier
            direction = contact.get("direction_counts", {}) or {}
            duration_s = contact.get("total_duration_seconds", 0) or 0
            duration_label = f"{int(duration_s // 60)}m" if duration_s else '--'
            dup_note = ''
            if contact.get("possible_duplicate_keys"):
                dup_note = ' <span class="muted">(possible duplicate of another contact)</span>'
            in_out_label = f"{direction.get('incoming', 0)}/{direction.get('outgoing', 0)}"
            parts.append(
                f'<tr><td>{esc(name_label)}{dup_note}</td>'
                f'<td>{esc(str(contact.get("tier", "")))}</td>'
                f'<td>{esc(str(contact.get("total_communications", 0)))}</td>'
                f'<td>{esc(in_out_label)}</td>'
                f'<td>{esc(duration_label)}</td></tr>'
            )
        parts.append('</table>')

        co_occurrences = correlation.get("co_occurrences") or []
        if co_occurrences:
            name_by_key = {
                (c2.get("normalized_number") or c2.get("normalized_email")): (c2["display_names"][0] if c2.get("display_names") else (c2.get("normalized_number") or c2.get("normalized_email")))
                for c2 in contacts
            }
            parts.append('<p class="muted"><strong>Contacts seen communicating with each other (not the device owner):</strong></p><ul>')
            for pair in co_occurrences[:15]:
                a, b = pair.get("contacts", [None, None])
                parts.append(
                    f'<li class="muted">{esc(str(name_by_key.get(a, a)))} &lt;-&gt; {esc(str(name_by_key.get(b, b)))} '
                    f'- {pair.get("count", 0)} shared communication(s)</li>'
                )
            parts.append('</ul>')

        if correlation.get("truncated"):
            parts.append('<p class="muted">Contact list truncated - not every correlated contact fit within the report\'s size limits.</p>')

    parts.append('<h3>Frequent Locations</h3>')
    _, frequent_locations, _, _ = _collect_case_geo_activity(case_folder, attachment_files or [])
    if not frequent_locations:
        parts.append('<p class="muted">No location was returned to or stayed at long enough to list for this case.</p>')
    else:
        parts.append('<table><tr><th>Latitude</th><th>Longitude</th><th>Visits / time spent</th><th>First Seen</th><th>Last Seen</th></tr>')
        for loc in frequent_locations:
            parts.append(
                # 3 decimals, not 5: this is the centre of a ~111m grid cell
                # (GEO_ACTIVITY_CLUSTER_PRECISION), and printing five implied
                # roughly metre precision the value does not have. Matches the
                # PDF renderer, which was fixed first.
                f'<tr><td>{loc["lat"]:.3f}</td><td>{loc["lon"]:.3f}</td><td>{esc(_format_location_visits(loc))}</td>'
                f'<td>{esc(format_epoch(loc.get("first_seen")) or "N/A")}</td>'
                f'<td>{esc(format_epoch(loc.get("last_seen")) or "N/A")}</td></tr>'
            )
        parts.append('</table>')

    return ''.join(parts)

def _html_methodology_tools(events, anchor_id=None, title="Forensic Methodology & Tools"):
    esc = html.escape
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''
    tools = sorted({tool_label(e) for e in events if e.get('tool')})
    tools_str = ', '.join(tools) if tools else 'No acquisition/recovery tool recorded.'
    return (
        f'<h2{id_attr}>{esc(title)}</h2>'
        + ''.join(f'<p>{esc(_p)}</p>' for _p in _build_methodology_text(events))
        + f'<p><strong>Tools Used in This Case:</strong> {esc(tools_str)}</p>'
        + '<p><strong>Software Environment</strong> <span class="muted">(as installed on this station at export time)</span></p>'
        + '<pre style="font-size:0.8em;white-space:pre-wrap;">'
        + esc("\n".join(_environment_lines(_report_environment(events)))) + '</pre>'
    )

def _html_signoff(examiner, anchor_id=None, title="Sign-off & Signatures"):
    esc = html.escape
    attestation, qualifications, export_date = _signoff_details()
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''
    return (
        f'<h2{id_attr}>{esc(title)}</h2>'
        f'<p style="white-space:pre-wrap;">{esc(attestation)}</p>'
        f'<p>Examiner: {esc(str(examiner))}</p>'
        + (f'<p>Qualifications: {esc(qualifications)}</p>' if qualifications else '')
        + f'<p>Report exported: {esc(export_date)}</p>'
        f'<p class="muted" style="font-size:0.85em;">{esc(_SIGNOFF_HASH_NOTE)}</p>'
        '<div style="display:flex;gap:60px;margin-top:2em;max-width:600px;">'
        '<div style="flex:1;border-top:1px solid #333;padding-top:4px;">Signature</div>'
        '<div style="flex:1;border-top:1px solid #333;padding-top:4px;">Date</div>'
        '</div>'
    )

def _html_narrative_block(title, text, anchor_id=None):
    esc = html.escape
    text = str(text or '').strip()
    if not text:
        return ''  # named under the contents list instead, as in the PDF
    body = f'<span style="white-space:pre-wrap;">{esc(text)}</span>'
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''
    return f'<h2{id_attr}>{esc(title)}</h2><p>{body}</p>'

def _html_contents(entries):
    """entries: [(anchor, title, written)]. The PDF's contents list as links."""
    esc = html.escape
    items = ''.join(f'<li><a href="#{esc(anchor)}">{esc(title)}</a></li>' for anchor, title, written in entries if written)
    omitted = ', '.join(title for _, title, written in entries if not written)
    note = f'<p class="muted">{esc(NARRATIVES_OMITTED_NOTE + omitted)}.</p>' if omitted else ''
    return f'<nav class="toc"><h2>Report Contents</h2><ol>{items}</ol>{note}</nav>' if items or note else ''


def _build_html_toc(resolved_sections, has_exhibits, header=None):
    """The contents of a Standard or custom report, from the same resolved
    list the draw loop uses."""
    return _html_contents([("sec-" + e["key"].replace("_", "-"), e["title"], header is None or _is_written(e, header))
                           for e in resolved_sections if not (e["key"] == "attachments" and not has_exhibits)])


def _html_evidence_inventory_table(events, title="Evidence Inventory", anchor_id=None, hash_status_by_event=None):
    """HTML counterpart to _draw_pdf_evidence_inventory - shared by all
    three templates. The Police template reuses this under a different
    title ("Itemized Evidence & Integrity Hashing"). Unlike the PDF's
    fixed-width table, this format has no space constraint, so the
    Verification Status column shows the full real label/color (see
    _HASH_STATUS_META) rather than the PDF's shortened version."""
    esc = html.escape
    hash_status_by_event = hash_status_by_event or {}
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''
    summary, problem = _hash_summary(events, hash_status_by_event)
    parts = [f'<h2{id_attr}>{esc(title)}</h2>',
             f'<p class="{"hash-mismatch" if problem else "muted"}"><strong>Integrity summary:</strong> {esc(summary)}</p>',
             '<table>']
    parts.append('<tr><th>Evidence ID</th><th>Source</th><th>Model or computer</th><th>Serial</th><th>Capacity</th><th>Acquisition Hash</th><th>Verification Status</th></tr>')
    acquisitions, runs = split_events(events)
    for event in acquisitions:
        meta = event.get('case_metadata', {})
        source, model, serial, capacity = (value or 'N/A' for value in source_summary(event))
        hash_display = _pick_display_hash(event.get('computed_verification_hashes', {}))
        status, verified_at = _hash_status_entry(hash_status_by_event.get(event.get('event_id')))
        status_meta = _HASH_STATUS_META.get(status, _HASH_STATUS_UNKNOWN)
        # The date is part of the finding, not decoration - see the note in
        # compute_case_analysis_coverage(). A carried-forward result from a
        # stopped run is otherwise indistinguishable from a fresh one.
        when_html = (f'<br><span class="muted">on {esc(str(verified_at))}</span>' if verified_at else '')
        # Acquisition status on every row - see the PDF renderer's own note.
        acq_status = str(event.get('acquisition_status') or 'UNKNOWN')
        acq_failed = acq_status.upper() not in ('COMPLETED',)
        acq_html = (f'<div class="hash-mismatch"><strong>{esc(tool_label(event))}: {esc(acq_status)}</strong> - this image is '
                    f'INCOMPLETE and must not be treated as a full copy of the source.</div>'
                    if acq_failed else
                    f'<div class="muted">{esc(tool_label(event))}: {esc(acq_status)}</div>')
        parts.append(
            f'<tr><td class="id">{esc(str(meta.get("evidence_id", "N/A")))}{acq_html}</td>'
            f'<td class="short">{esc(source)}</td>'
            f'<td>{esc(model)}</td>'
            f'<td class="short">{esc(serial)}</td>'
            f'<td class="short">{esc(capacity)}</td>'
            f'<td class="mono">{esc(str(hash_display))}</td>'
            f'<td><span class="{esc(status_meta["html_class"])}">{esc(status_meta["html_label"])}</span>{when_html}</td></tr>'
        )
    parts.append('</table>')
    if runs:
        parts.append(f'<h3>{esc(_RUNS_TITLE)}</h3><ul>')
        for e in runs:
            check = _hash_status_entry(hash_status_by_event.get(e.get('event_id')))
            bad = ' class="hash-mismatch"' if check[0] in ('mismatch', 'missing_file') else ''
            parts.append(f'<li{bad}>{esc(str((e.get("case_metadata") or {}).get("evidence_id") or "N/A"))}: {esc(run_line(e, *check))}</li>')
        parts.append('</ul>')
    return ''.join(parts)

def _html_exhibits_block(urls, files, anchor_id=None, title="Exhibits", captions=None, tags_by_path=None, analysis_by_path=None, exhibit_numbers=None):
    """HTML counterpart to _draw_pdf_attachments - shared by all three
    templates' Exhibits section. Caller already checks whether there's
    anything to show (urls or files) before calling this."""
    captions = captions or {}
    tags_by_path = tags_by_path or {}
    analysis_by_path = analysis_by_path or {}
    # Looked up against the case's FULL attachments.files list, not
    # enumerated from `files` (a possibly-filtered per-export subset) - see
    # the matching comment in _draw_pdf_attachments.
    exhibit_numbers = exhibit_numbers or {}
    esc = html.escape
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''
    parts = [f'<h2{id_attr}>{esc(title)}</h2>']
    if urls:
        parts.append('<p><strong>Reference Links / URLs:</strong></p><ul>')
        for url in urls:
            # Only http/https/ftp/mailto become live links (2026-09-15).
            # html.escape() stops attribute breakout but not the SCHEME, so a
            # reference URL saved as "javascript:..." became a clickable link
            # that runs script in whoever opens the exported report. These
            # values are examiner-entered rather than evidence-derived, so it
            # is not the classic hostile-input path - but an exported report is
            # a file handed to prosecutors, defence and courts, and it should
            # not be capable of executing anything. Anything else still
            # appears in full, as plain text, so nothing is hidden.
            text = str(url)
            if _REPORT_SAFE_URL_SCHEME_RE.match(text):
                parts.append(f'<li><a href="{esc(text)}">{esc(text)}</a></li>')
            else:
                parts.append(f'<li class="mono">{esc(text)} '
                             f'<span class="muted">(not linked - unrecognised URL scheme)</span></li>')
        parts.append('</ul>')
    if files:
        parts.append('<p class="muted"><em>Exhibit numbers reflect this case\'s current attachment order.</em></p>')
    for raw_path in files:
        file_path = safe_path(raw_path)
        if not file_path or not os.path.exists(file_path):
            continue
        category, _ext = classify_extension(os.path.basename(file_path))
        parts.append(_embed_file_into_html(
            file_path, caption=captions.get(raw_path), exhibit_number=exhibit_numbers.get(raw_path), category=category,
            tags=tags_by_path.get(raw_path), analysis_summary=_format_analysis_summary(analysis_by_path.get(raw_path))))
    return ''.join(parts)

def _html_audit_trail_block(audit_entries, anchor_id=None, title="Case Activity Log (Audit Trail)"):
    """HTML counterpart to _draw_pdf_audit_trail - shared by all three
    templates. The Police template used to reuse this under the title "Chain
    of Custody / Activity Log", standing in for a physical custody log this
    app was said not to have. It does have one, and as of 2026-09-15 the
    Police template draws BOTH - this block is titled "Software Activity Log"
    there, and _html_custody_log_block renders the real handoffs beside it."""
    esc = html.escape
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''
    parts = [f'<h2{id_attr}>{esc(title)}</h2>']
    total = getattr(audit_entries, 'total_matched', len(audit_entries or []))
    if audit_entries and total > len(audit_entries):
        parts.append(f'<p class="muted">Showing the most recent {len(audit_entries)} of {total} entries for this '
                     f'case - the full log is in Settings &gt; Security (Station Audit Log).</p>')
    if audit_entries:
        parts.append('<table><tr><th>Timestamp</th><th>Action</th><th>Details</th></tr>')
        for when, action, lines, repeats in _audit_groups(audit_entries):
            details_html = ''.join(
                f'<div class="{"step" if line.startswith(" ") else ""}">{esc(line.strip())}</div>' for line in lines)
            action = esc(action).replace('_', '_<wbr>') + esc(repeats)
            parts.append(f'<tr><td class="when">{esc(when)}</td><td class="id">{action}</td><td>{details_html}</td></tr>')
        parts.append('</table>')
    else:
        parts.append('<p class="muted">No activity log entries found for this case.</p>')
    return ''.join(parts)

def _html_analysis_findings_block(findings, anchor_id=None, title="Analysis Results", insights=None):
    """What this app's own analysis tools found, and what the examiner flagged
    (2026-09-16). See collect_case_analysis_findings() for why this had no
    report section at all until now.

    Three tables, in the order an examiner needs them: what was FLAGGED (a
    human judgement, and the reason the rest was read), then automated keyword/
    IOC hits, then how many records each parser extracted. Every cap is stated
    in the document; a summary that looks complete is the failure worth
    avoiding here."""
    esc = html.escape
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''
    parts = [f'<h2{id_attr}>{esc(title)}</h2>']
    findings = findings or {}

    if not findings.get('indexed'):
        parts.append('<p class="muted">No analysis index exists for this case, so no scan results, '
                     'parsed artifacts or flagged items can be reported. This means no analysis tool '
                     'has been run against this case - not that a tool was run and found nothing.</p>')
        return ''.join(parts)

    flagged = findings.get('flagged') or []
    flagged_total = findings.get('flagged_total', len(flagged))
    parts.append('<h3>Flagged Items</h3>')
    if flagged:
        if flagged_total > len(flagged):
            parts.append(f'<p class="muted">Showing {len(flagged)} of {flagged_total} flagged item(s) - '
                         f'items marked notable are listed first.</p>')
        parts.append('<table><tr><th>Tag</th><th>Item</th><th>Examiner\'s Note</th>'
                     '<th>Flagged By</th><th>When</th></tr>')
        for item in flagged:
            tag_cell = esc(str(item.get('tag', '')))
            if item.get('notable'):
                tag_cell = f'<strong class="hash-mismatch">{tag_cell}</strong>'
            name = item.get('name') or os.path.basename(item.get('path') or '') or '--'
            path = item.get('path') or ''
            item_cell = esc(str(name))
            if path:
                item_cell += f'<br><span class="muted">{esc(path)}</span>'
            parts.append(
                '<tr><td>' + tag_cell + '</td>'
                '<td>' + item_cell + '</td>'
                '<td>' + esc(str(item.get('comment') or '')) + '</td>'
                '<td>' + esc(str(item.get('tagged_by') or '')) + '</td>'
                '<td>' + esc(str(item.get('tagged_at') or '')) + '</td></tr>'
            )
        parts.append('</table>')
    else:
        parts.append('<p class="muted">No items were flagged by the examiner in this case.</p>')

    hits = findings.get('keyword_hits') or []
    parts.append('<h3>Keyword &amp; Indicator Hits</h3>')
    if hits:
        parts.append('<p class="muted">Counts are of distinct matches recorded in this case\'s '
                     'analysis index. These are pattern matches, not confirmed findings - each one '
                     'still needs an examiner to look at it in context.</p>')
        parts.append('<table><tr><th>Category</th><th>Matches</th><th>Examples</th></tr>')
        for hit in hits:
            samples = ', '.join(str(s) for s in (hit.get('samples') or []))
            if hit.get('samples_truncated'):
                samples += f" ... ({hit.get('count', 0)} total, first {len(hit.get('samples') or [])} shown)"
            parts.append(
                '<tr><td>' + esc(str(hit.get('label') or hit.get('category', ''))) + '</td>'
                '<td>' + esc(str(hit.get('count', 0))) + '</td>'
                '<td>' + esc(samples) + '</td></tr>'
            )
        parts.append('</table>')
    else:
        parts.append('<p class="muted">No keyword or indicator matches were recorded for this case.</p>')

    artifacts = findings.get('parsed_artifacts') or []
    parts.append('<h3>Parsed Artifacts</h3>')
    if artifacts and insights:
        parts.append(_html_table(_artifact_type_table(insights)))
    elif artifacts:
        parts.append('<table><tr><th>Artifact Type</th><th>Records</th></tr>')
        for art in artifacts:
            label = PARSED_ARTIFACT_TYPE_LABELS.get(art.get('artifact_type'), art.get('artifact_type', ''))
            parts.append('<tr><td>' + esc(str(label)) + '</td><td>'
                         + esc(str(art.get('count', 0))) + '</td></tr>')
        parts.append('</table>')
    else:
        parts.append('<p class="muted">No artifacts have been parsed into this case\'s index.</p>')

    return ''.join(parts)

def _html_custody_log_block(custody_log, anchor_id=None, title="Physical Evidence Custody Log", exhibit_numbers=None):
    """HTML counterpart to _draw_pdf_custody_log_block - see that function
    for the from/to-custodian, append-only physical-handoff shape this
    renders (distinct from the software Audit Trail above), and for what
    exhibit_numbers resolves (2026-09-09, item 8 of the investigation-
    workflow backlog)."""
    esc = html.escape
    exhibit_numbers = exhibit_numbers or {}
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''
    parts = [f'<h2{id_attr}>{esc(title)}</h2>']
    if custody_log:
        parts.append('<table><tr><th>Handed Over</th><th>From</th><th>To</th><th>Items</th><th>Reason</th><th>Method</th><th>Notes</th><th>Logged</th></tr>')
        for entry in custody_log:
            parts.append(
                '<tr><td>' + esc(str(entry.get('occurred_at') or entry.get('timestamp', ''))) + '</td>'
                '<td>' + esc(str(entry.get('from_custodian', ''))) + '</td>'
                '<td>' + esc(str(entry.get('to_custodian', ''))) + '</td>'
                '<td>' + esc(_custody_items(entry, exhibit_numbers)) + '</td>'
                '<td>' + esc(str(entry.get('reason', ''))) + '</td>'
                '<td>' + esc(str(entry.get('method', ''))) + '</td>'
                '<td>' + esc(str(entry.get('notes', ''))) + '</td>'
                '<td>' + esc(" ".join(filter(None, [str(entry.get('logged_by') or ''), str(entry.get('timestamp', ''))]))) + '</td></tr>'
            )
        parts.append('</table>')
    else:
        parts.append('<p class="muted">No custody log entries recorded for this case.</p>')
    return ''.join(parts)

def _html_report_style_block():
    """Shared CSS for all three report-template HTML builders below - one
    definition, so restyling the report format doesn't mean editing it in
    three places."""
    return (
        '<style>'
        'body{font-family:Arial,Helvetica,sans-serif;color:#111;max-width:900px;margin:2em auto;padding:0 1em;overflow-wrap:break-word;}'
        'h1{font-size:1.4em;border-bottom:2px solid #333;padding-bottom:.3em;}'
        'h2{font-size:1.15em;margin-top:1.6em;border-bottom:1px solid #999;padding-bottom:.2em;}'
        'h3{font-size:1em;margin:.8em 0 .3em;}'
        'table{border-collapse:collapse;width:100%;margin:.4em 0;}'
        'td,th{border:1px solid #ccc;padding:4px 8px;text-align:left;font-size:.9em;vertical-align:top;}'
        # A hash, path or unbroken name wraps in its cell instead of pushing the
        # page wider than the screen or the paper (2026-12-29).
        'td{overflow-wrap:anywhere;}'
        # Room for an ordinary ID, serial or date, so it is not split mid-word.
        'td.short{min-width:5.5em;}td.id{min-width:7.5em;}td.when{min-width:9.5em;}'
        '@media screen and (max-width:640px){table{display:block;overflow-x:auto;}}'
        '.job{margin-top:1.2em;padding:.8em;border:1px solid #ccc;border-radius:6px;}'
        '.muted{color:#666;font-size:.85em;}'
        '.step{margin-left:1em;}'
        '.mono{font-family:"Courier New",monospace;}'
        '.hash-ok{color:#0a7d2c;font-weight:bold;}'
        '.hash-mismatch{color:#b00020;font-weight:bold;}'
        'dl.glossary dt{font-weight:bold;margin-top:8px;}dl.glossary dd{margin:2px 0 0 16px;}'
        '.hash-warn{color:#8a5a00;font-weight:bold;}'
        '.hash-muted{color:#666;}'
        '.attach-item{margin-top:1em;padding:.7em;border:1px solid #ddd;border-radius:6px;}'
        '.attach-item img{max-width:100%;border:1px solid #ccc;display:block;margin-top:.4em;}'
        '.attach-item pre{background:#f5f5f5;padding:.6em;overflow-x:auto;white-space:pre-wrap;word-break:break-word;font-size:.8em;margin-top:.4em;}'
        '.branding-header{display:flex;justify-content:space-between;align-items:flex-start;gap:1em;border-bottom:2px solid #333;padding-bottom:.3em;}'
        '.branding-header h1{border-bottom:none;padding-bottom:0;margin:0;}'
        '.branding-header img{max-height:50px;max-width:160px;}'
        '.branding-subtitle{color:#444;font-size:.9em;margin:.2em 0 1em;}'
        '.toc{background:#f7f7f7;border:1px solid #ddd;border-radius:6px;padding:.8em 1.2em;margin:1em 0;}'
        '.toc h2{margin-top:0;font-size:1em;border-bottom:none;padding-bottom:0;}'
        '.toc ol{margin:.3em 0 0;padding-left:1.4em;}'
        '.toc li{margin:.25em 0;}'
        '.toc a{color:#1a4d8f;text-decoration:none;}'
        '.toc a:hover{text-decoration:underline;}'
        'figure{margin:1.2em 0;}figure h3,figure p{margin:0 0 .3em;}figure svg{margin-top:.4em;}'
        'svg.chart{display:block;width:100%;height:auto;font-family:Arial,Helvetica,sans-serif;}svg.narrow{display:none;}'
        'svg.chart path:hover,svg.chart circle:hover{filter:brightness(.85);}'
        'ul.facts{list-style:none;padding:0;margin:.4em 0;}'
        'ul.facts li{border-left:4px solid #c2c2c2;padding:.15em 0 .15em .7em;margin:.35em 0;}'
        'ul.facts li.warn{border-color:#fbb315;}ul.facts li.bad{border-color:#dc3c3d;font-weight:bold;}'
        'td.num,th.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap;}'
        'td.date{white-space:nowrap;}'
        'tr.group th{background:#f1f3f5;}'
        'table.data thead th,table.long>tbody>tr:first-child>th{background:#e9ecef;}'
        '.tools{display:flex;flex-wrap:wrap;gap:.5em;align-items:center;margin:.5em 0;font-size:.85em;}'
        '.tools input,.tools button{font:inherit;padding:.45em .6em;border:1px solid #8a8a8a;border-radius:4px;background:#fff;color:#111;}'
        '.tools input{flex:1 1 12em;max-width:20em;}.tools button{cursor:pointer;}'
        '@media screen and (max-width:640px){svg.wide{display:none;}svg.narrow{display:block;}td{min-width:5em;}}'
        '@media screen and (min-width:641px){table.data thead th,table.long>tbody>tr:first-child>th{position:sticky;top:0;}}'
        '@media print{body{max-width:none;margin:0;}.tools{display:none;}figure,.job,.attach-item,tr{break-inside:avoid;}'
        'h2,h3{break-after:avoid;}thead{display:table-header-group;}}'
        '</style>'
    )


def _html_report_script_block():
    """A filter box and a CSV button for every long table. The report reads
    the same without it, and it asks nothing of any server."""
    return """<script>(function(){
document.querySelectorAll('table').forEach(function(table,n){
  var rows=[].slice.call(table.rows),head=rows[0];
  if(rows.length<16||!head||head.querySelector('td'))return;
  table.classList.add('long');
  var body=rows.slice(1),bar=document.createElement('div'),box=document.createElement('input'),
      save=document.createElement('button'),count=document.createElement('span');
  bar.className='tools';box.type='search';box.placeholder='Filter this table';box.setAttribute('aria-label','Filter this table');
  save.type='button';save.textContent='Save as CSV';count.setAttribute('role','status');
  bar.appendChild(box);bar.appendChild(save);bar.appendChild(count);table.parentNode.insertBefore(bar,table);
  function data(){return body.filter(function(r){return !r.classList.contains('group');});}
  function show(){
    var words=box.value.toLowerCase().split(/\\s+/).filter(Boolean),shown=0,group=null,any=false;
    body.forEach(function(r){
      if(r.classList.contains('group')){if(group)group.hidden=!any;group=r;any=false;return;}
      var text=r.textContent.toLowerCase(),ok=words.every(function(w){return text.indexOf(w)>=0;});
      r.hidden=!ok;if(ok){shown++;any=true;}
    });
    if(group)group.hidden=!any;
    count.textContent=shown.toLocaleString()+' of '+data().length.toLocaleString()+' rows';
  }
  box.addEventListener('input',show);show();
  save.addEventListener('click',function(){
    function cell(c){var v=c.innerText.trim();if(/^[=+@\\t]|^-(?![\\d.])/.test(v))v="'"+v;return '"'+v.replace(/"/g,'""')+'"';}
    var out=[head].concat(data().filter(function(r){return !r.hidden;}));
    var csv='\\ufeff'+out.map(function(r){return [].map.call(r.cells,cell).join(',');}).join('\\r\\n');
    var a=document.createElement('a');a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));
    var h=table;while(h&&!/^H[123]$/.test(h.tagName))h=h.previousElementSibling||h.parentElement;
    a.download=((h?h.textContent:'table').replace(/[^A-Za-z0-9]+/g,'_').replace(/^_|_$/g,'')||'table')+'.csv';
    document.body.appendChild(a);a.click();a.remove();
  });
});})();</script>"""

# Schemes an exported report is willing to make CLICKABLE. Deliberately an
# allowlist, not a javascript:-blocklist - data:, vbscript: and any future
# scheme are equally unwanted in a document handed to third parties, and an
# allowlist does not need updating to keep excluding them.
_REPORT_SAFE_URL_SCHEME_RE = re.compile(r'^(?:https?|ftps?|mailto):', re.IGNORECASE)


def _html_report_branding_header(header, title):
    """Renders the branding-header block (fixed template title + station's
    optional added subtitle/logo from Settings > Case & Reporting) - shared
    by all three HTML builders, only the title text differs per template."""
    esc = html.escape
    branding = header.get('branding', {})
    logo_path = branding.get('logo_path') or ''
    logo_html = ''
    if logo_path and os.path.exists(logo_path):
        ext = os.path.splitext(logo_path)[1].lower()
        mime = {
            '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png',
            '.gif': 'image/gif', '.bmp': 'image/bmp', '.webp': 'image/webp',
        }.get(ext, 'application/octet-stream')
        try:
            with open(logo_path, 'rb') as lf:
                logo_b64 = base64.b64encode(lf.read()).decode('ascii')
            logo_html = f'<img src="data:{mime};base64,{logo_b64}" alt="station logo">'
        except OSError:
            logo_html = ''
    parts = [f'<div class="branding-header"><h1>{esc(title)}</h1>{logo_html}</div>']
    header_text = (branding.get('header_text') or '').strip()
    if header_text:
        parts.append(f'<div class="branding-subtitle">{esc(header_text)}</div>')
    # One statement covering every timestamp in the document, in every HTML
    # template at once (this block is shared by all three) - see
    # _report_timezone_label() for why the report has to name its own zone.
    parts.append(f'<p class="muted">{esc(header.get("clock_note") or _report_clock_sentence([]))}</p>')
    return ''.join(parts)

def _html_case_info_block(header, event_count, anchor_id=None, title="Case Information"):
    esc = html.escape
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''
    parts = [f'<h2{id_attr}>{esc(title)}</h2><table>']
    parts.append(f'<tr><th>Case Number</th><td>{esc(str(header["case_number"]))}</td><th>Examiner</th><td>{esc(str(header["examiner"]))}</td></tr>')
    parts.append(f'<tr><th>Status</th><td>{esc(str(header.get("case_status", "Open")))}</td><th>Evidence Items</th><td>{event_count}</td></tr>')
    parts.append(f'<tr><th>Created</th><td colspan="3">{esc(str(header["created_at"]))}</td></tr>')
    parts.append(f'<tr><th>Notes</th><td colspan="3">{esc(str(header["notes"] or "None"))}</td></tr>')
    for field in header.get('custom_fields', []):
        parts.append(f'<tr><th>{esc(str(field["label"]))}</th><td colspan="3">{esc(str(field["value"]))}</td></tr>')
    parts.append('</table>')
    return ''.join(parts)

def _html_facts(facts):
    rows = ''.join(f'<tr><th>{html.escape(label)}</th><td>{html.escape(value)}</td></tr>' for label, value in facts)
    return f'<table>{rows}</table>'


def _html_acquisition_method(events, job_fields, anchor_id=None):
    """HTML counterpart to _draw_pdf_acquisition_method - no title param,
    since (matching the PDF side) there's no single on-page heading for
    this block, only per-event headings; the anchor lands on the first
    event's div."""
    esc = html.escape
    parts = []
    for i, event in enumerate(split_events(events)[0]):
        meta = event.get('case_metadata', {})
        anchor_attr = f' id="{esc(anchor_id)}"' if (i == 0 and anchor_id) else ''
        parts.append(f'<div class="job"{anchor_attr}>')
        parts.append(f'<h2>Evidence Item {esc(str(meta.get("evidence_id", "N/A")))}: {esc(tool_label(event))}</h2>')

        if job_fields.get('telemetry', True):
            facts = source_facts(event, _format_smart_status)
            parts.append('<h3>Source</h3>')
            parts.append(_html_facts(facts) if facts else
                         '<p class="muted">Nothing about the source was recorded for this job.</p>')

        if job_fields.get('params', True):
            parts.append('<h3>How It Was Copied</h3>' + _html_facts(method_facts(event)))

        if job_fields.get('hashes', True):
            hashes = event.get('computed_verification_hashes', {})
            parts.append('<h3>Verification Hashes</h3><table>')
            if hashes:
                for k, v in hashes.items():
                    parts.append(f'<tr><th>{esc(k.upper())}</th><td class="mono">{esc(str(v))}</td></tr>')
            else:
                parts.append('<tr><td colspan="2" class="muted">No hashes recorded.</td></tr>')
            parts.append('</table>')

        parts.append('</div>')
    return ''.join(parts)

def _note_integrity_lines(note):
    """The note's current SHA-256 and each version an edit replaced, oldest
    first - shared by the PDF and HTML renderers so they can't disagree."""
    lines = []
    if note.get('content_hash'):
        lines.append(f"SHA-256: {note['content_hash']}")
    for i, prev in enumerate(note.get('edit_history') or [], 1):
        when = prev.get('edited_at') or note.get('timestamp') or 'original'
        lines.append(f"Version {i} ({when}) SHA-256: {prev.get('content_hash') or 'not recorded'}")
        lines.append(f"  text: {prev.get('text') or ''}")
    return lines


def _missing_note_attachment_line(att):
    """A note attachment that can't be found at export time is said so, not
    dropped - otherwise the note reads as if it never had one (2026-10-03)."""
    name = os.path.basename(str(att.get('path') or att.get('name') or '?'))
    return f"(attachment not found at export time: {name})"


def _html_case_notes_block(case_notes, anchor_id=None, title="Forensic Analysis / Steps Taken (Case Notes)", exhibit_numbers=None):
    exhibit_numbers = exhibit_numbers or {}
    esc = html.escape
    id_attr = f' id="{esc(anchor_id)}"' if anchor_id else ''
    parts = [f'<h2{id_attr}>{esc(title)}</h2>']
    parts.append('<p class="muted">Chronological case notes, each with a local SHA-256 integrity hash (tamper-evidence only, not a legal timestamp authority).</p>')
    if not case_notes:
        parts.append('<p class="muted">No case notes recorded.</p>')
    for note in case_notes:
        parts.append('<div class="job">')
        author = esc(str(note.get('author') or 'unknown'))
        parts.append(f'<h3>[{esc(str(note.get("category", "General")))}] {esc(str(note.get("timestamp", "")))} &mdash; {author}</h3>')
        if note.get('edited_at'):
            parts.append(f'<div class="muted">(edited {esc(str(note["edited_at"]))})</div>')
        parts.append(f'<p style="white-space:pre-wrap;">{esc(str(note.get("text", "")))}</p>')
        integrity = _note_integrity_lines(note)
        if integrity:
            parts.append('<pre class="muted" style="font-size:0.75em;white-space:pre-wrap;">'
                         + esc("\n".join(integrity)) + '</pre>')
        linked = note.get('linked_files') or []
        if linked:
            # See _draw_pdf_case_notes()'s identical comment - a linked path
            # may be tagged-but-unattached (2026-09-09), not just an exhibit.
            link_bits = [
                f'Exhibit {exhibit_numbers[p]} &mdash; {esc(os.path.basename(p))}' if p in exhibit_numbers
                else f'{esc(os.path.basename(p))} (tagged, not an exhibit)' for p in linked]
            parts.append(f'<p class="muted"><strong>Linked File(s):</strong> {"; ".join(link_bits)}</p>')
        for att in note.get('attachments', []):
            file_path = safe_path(att.get('path', ''))
            if file_path and os.path.exists(file_path):
                parts.append(_embed_file_into_html(file_path))
            else:
                parts.append(f'<p class="muted"><em>{esc(_missing_note_attachment_line(att))}</em></p>')
        parts.append('</div>')
    return ''.join(parts)

def _build_html_report_standard(header, events, urls, files, audit_entries, case_notes, resolved_sections, job_fields, captions=None, tags_by_path=None, analysis_by_path=None, exhibit_numbers=None, geo_data=None, custody_log=None, case_folder=None, include_timeline_previews=False, attachment_files=None, hash_status_by_event=None, analysis_findings=None, insights=None):
    """Self-contained HTML report - every value is escaped since it may
    contain examiner-entered text or evidence-derived strings (filenames,
    device paths) that this file could later be reopened/served from disk.
    resolved_sections (see _resolve_section_order) is the already-filtered,
    already-ordered {key, title} list this registry-driven loop dispatches
    over - shared with the PDF builder's own version of this same loop."""
    esc = html.escape
    has_exhibits = bool(urls or files)
    # The vendored Leaflet library is only inlined into <head> when the
    # Geolocation section is both selected AND actually has real placemark
    # data to render - every export that doesn't use it stays exactly as
    # small as before this feature (see _html_leaflet_assets_block).
    needs_leaflet = bool(geo_data) and any(e["key"] == "geolocation" for e in resolved_sections)
    parts = [
        '<!doctype html><html><head><meta charset="utf-8">',
        f'<title>Case Report - {esc(str(header["case_number"]))}</title>',
        _html_report_style_block(),
        _html_leaflet_assets_block() if needs_leaflet else '',
        '</head><body>',
        _html_report_branding_header(header, "Pi Forensics Suite Acquisition Audit Report"),
    ]

    parts.append(_build_html_toc(resolved_sections, has_exhibits, header))

    # See the PDF builder's own dispatch dict for why every lambda takes a
    # uniform (anchor, title, field) signature even when it ignores `field`.
    dispatch = {
        "case_info": lambda anchor, title, field: _html_case_info_block(header, evidence_item_count(events), anchor_id=anchor, title=title),
        "overview": lambda anchor, title, field: _html_blocks(title, _overview_content(
            insights, events, hash_status_by_event, analysis_findings, header.get('key_events')), anchor),
        "activity_analysis": lambda anchor, title, field: _html_blocks(title, activity_blocks(insights), anchor),
        "executive_summary": lambda anchor, title, field: _html_narrative_block(title, header.get(field), anchor),
        "objectives": lambda anchor, title, field: _html_narrative_block(title, header.get(field), anchor),
        "evidence_inventory": lambda anchor, title, field: _html_evidence_inventory_table(events, title=title, anchor_id=anchor, hash_status_by_event=hash_status_by_event),
        "acquisition_method": lambda anchor, title, field: _html_acquisition_method(events, job_fields, anchor_id=anchor),
        "forensic_analysis": lambda anchor, title, field: _html_case_notes_block(case_notes, anchor_id=anchor, title=title, exhibit_numbers=exhibit_numbers),
        "relevant_findings": lambda anchor, title, field: _html_narrative_block(title, header.get(field), anchor),
        "limitations": lambda anchor, title, field: _html_narrative_block(title, header.get(field), anchor),
        "conclusion": lambda anchor, title, field: _html_narrative_block(title, header.get(field), anchor),
        "iocs": lambda anchor, title, field: _html_narrative_block(title, header.get(field), anchor),
        "recommendations": lambda anchor, title, field: _html_narrative_block(title, header.get(field), anchor),
        "attachments": lambda anchor, title, field: _html_exhibits_block(urls, files, anchor_id=anchor, title=title, captions=captions,
                                                                           tags_by_path=tags_by_path, analysis_by_path=analysis_by_path,
                                                                           exhibit_numbers=exhibit_numbers),
        "analysis_results": lambda anchor, title, field: _html_analysis_findings_block(analysis_findings, anchor_id=anchor, title=title, insights=insights),
        "audit_trail": lambda anchor, title, field: _html_audit_trail_block(audit_entries, anchor_id=anchor, title=title),
        "timeline": lambda anchor, title, field: _html_timeline_block(events, title=title, anchor_id=anchor, case_folder=case_folder, include_previews=include_timeline_previews),
        "geolocation": lambda anchor, title, field: _html_geolocation_block(geo_data or [], title=title, anchor_id=anchor, insights=insights),
        "pattern_of_life": lambda anchor, title, field: _html_pattern_of_life_block(case_folder, title=title, anchor_id=anchor, attachment_files=attachment_files),
        "custody_log": lambda anchor, title, field: _html_custody_log_block(custody_log or [], anchor_id=anchor, title=title, exhibit_numbers=exhibit_numbers),
        "signoff": lambda anchor, title, field: _html_signoff(header.get('examiner'), anchor_id=anchor, title=title),
        "key_findings": lambda anchor, title, field: _html_key_findings(events, hash_status_by_event, analysis_findings,
                                                                          len(urls or []) + len(files or []), anchor_id=anchor, title=title),
        "glossary": lambda anchor, title, field: _html_glossary(anchor_id=anchor, title=title),
    }

    for entry in resolved_sections:
        key, title = entry["key"], entry["title"]
        if key == "attachments" and not has_exhibits:
            continue
        anchor = "sec-" + key.replace("_", "-")
        parts.append(dispatch[key](anchor, title, entry.get("source_field")))

    parts.append(_html_report_script_block() + '</body></html>')
    return ''.join(parts)

def _build_html_report_dfir(header, events, urls, files, audit_entries, case_notes, captions=None, tags_by_path=None, analysis_by_path=None, exhibit_numbers=None, hash_status_by_event=None, analysis_findings=None, insights=None):
    """HTML counterpart to _build_pdf_report_dfir - same fixed section list,
    same reused data sources, see that function's docstring."""
    esc = html.escape
    has_exhibits = bool(urls or files)
    has = lambda field: bool(str(header.get(field) or '').strip())
    written = {'sec-exec-summary': has('executive_summary'), 'sec-overview-scope': has('objectives'), 'sec-technical-analysis': has('findings_summary'), 'sec-iocs': has('iocs'), 'sec-containment': has('recommendations_next_steps')}
    toc_entries = [
        ('sec-case-info', 'Case Information'),
        ('sec-overview', 'Case at a Glance'), ('sec-exec-summary', 'Executive Summary'),
        ('sec-overview-scope', 'Incident Overview &amp; Scope'),
        ('sec-evidence', 'Evidence Acquired &amp; Integrity Hashing'), ('sec-timeline', 'Incident Timeline'),
        ('sec-technical-analysis', 'Technical Analysis &amp; Forensic Findings'),
        ('sec-activity', 'Activity Analysis'),
        ('sec-analysis-results', 'Analysis Results'),
        ('sec-iocs', 'Indicators of Compromise'),
        ('sec-containment', 'Containment, Eradication &amp; Next Steps'),
    ]
    if has_exhibits:
        toc_entries.append(('sec-exhibits', 'Exhibits'))
    toc_entries.append(('sec-audit-trail', 'Audit Trail'))
    contents = _html_contents([(a, html.unescape(t), written.get(a, True)) for a, t in toc_entries])

    parts = [
        '<!doctype html><html><head><meta charset="utf-8">',
        f'<title>DFIR Report - {esc(str(header["case_number"]))}</title>',
        _html_report_style_block(),
        '</head><body>',
        _html_report_branding_header(header, "Digital Forensics and Incident Response Report"),
        contents,
    ]

    parts.append('<h2 id="sec-case-info">Case Information</h2><table>')
    parts.append(f'<tr><th>Case Number</th><td>{esc(str(header["case_number"]))}</td><th>Examiner</th><td>{esc(str(header["examiner"]))}</td></tr>')
    parts.append(f'<tr><th>Status</th><td colspan="3">{esc(str(header.get("case_status", "Open")))}</td></tr>')
    parts.append(f'<tr><th>Created</th><td colspan="3">{esc(str(header["created_at"]))}</td></tr>')
    for field in header.get('custom_fields', []):
        parts.append(f'<tr><th>{esc(str(field["label"]))}</th><td colspan="3">{esc(str(field["value"]))}</td></tr>')
    parts.append('</table>')

    parts.append(_html_blocks("Case at a Glance", _overview_content(
        insights, events, hash_status_by_event, analysis_findings, header.get('key_events')), 'sec-overview'))
    parts.append(_html_narrative_block('Executive Summary', header.get('executive_summary'), 'sec-exec-summary'))
    parts.append(_html_narrative_block('Incident Overview & Scope', header.get('objectives'), 'sec-overview-scope'))
    if events:
        parts.append(_html_evidence_inventory_table(events, title="Evidence Acquired & Integrity Hashing", anchor_id='sec-evidence',
                                                    hash_status_by_event=hash_status_by_event))
    else:
        parts.append(_html_narrative_block('Evidence Acquired & Integrity Hashing', "No acquisitions are recorded in this case.", 'sec-evidence'))
    parts.append(_html_timeline_table(case_notes, title="Incident Timeline", anchor_id='sec-timeline'))
    parts.append(_html_narrative_block('Technical Analysis & Forensic Findings', header.get('findings_summary'), 'sec-technical-analysis'))
    parts.append(_html_blocks("Activity Analysis", activity_blocks(insights), 'sec-activity'))
    parts.append(_html_analysis_findings_block(analysis_findings, anchor_id='sec-analysis-results', insights=insights))
    parts.append(_html_narrative_block('Indicators of Compromise', header.get('iocs'), 'sec-iocs'))
    parts.append(_html_narrative_block('Containment, Eradication & Next Steps', header.get('recommendations_next_steps'), 'sec-containment'))

    if has_exhibits:
        parts.append(_html_exhibits_block(urls, files, anchor_id='sec-exhibits', captions=captions,
                                           tags_by_path=tags_by_path, analysis_by_path=analysis_by_path, exhibit_numbers=exhibit_numbers))

    parts.append(_html_audit_trail_block(audit_entries, anchor_id='sec-audit-trail'))

    parts.append(_html_report_script_block() + '</body></html>')
    return ''.join(parts)

def _build_html_report_police(header, events, urls, files, audit_entries, case_notes, captions=None, tags_by_path=None, analysis_by_path=None, exhibit_numbers=None, hash_status_by_event=None, custody_log=None, analysis_findings=None, insights=None):
    """HTML counterpart to _build_pdf_report_police - same fixed section
    list, same reused data sources, and (since 2026-09-15) the same real
    Physical Evidence Custody Log alongside the software Activity Log rather
    than the latter standing in for the former. See that function's docstring."""
    esc = html.escape
    has_exhibits = bool(urls or files)
    has = lambda field: bool(str(header.get(field) or '').strip())
    written = {'sec-exec-summary': has('executive_summary'), 'sec-background-scope': has('objectives'), 'sec-conclusion': has('conclusion') or has('recommendations_next_steps')}
    toc_entries = [
        ('sec-admin-info', 'Administrative Information'),
        ('sec-overview', 'Case at a Glance'), ('sec-exec-summary', 'Executive Summary'),
        ('sec-background-scope', 'Case Background &amp; Scope'),
        ('sec-evidence-coc', 'Evidence Collection &amp; Chain of Custody'),
        ('sec-methodology', 'Forensic Methodology &amp; Tools'),
        ('sec-findings', 'Detailed Findings &amp; Analysis'),
        ('sec-activity', 'Activity Analysis'),
        ('sec-conclusion', 'Conclusion &amp; Summary'),
        ('sec-signoff', 'Sign-off &amp; Signatures'),
    ]
    if has_exhibits:
        toc_entries.append(('sec-exhibits', 'Exhibits &amp; Appendices'))
    contents = _html_contents([(a, html.unescape(t), written.get(a, True)) for a, t in toc_entries])

    parts = [
        '<!doctype html><html><head><meta charset="utf-8">',
        f'<title>Police Forensics Report - {esc(str(header["case_number"]))}</title>',
        _html_report_style_block(),
        '</head><body>',
        _html_report_branding_header(header, "Police Forensics Investigation Report"),
        contents,
    ]

    parts.append('<h2 id="sec-admin-info">Administrative Information</h2><table>')
    parts.append(f'<tr><th>Case Number</th><td>{esc(str(header["case_number"]))}</td><th>Examiner</th><td>{esc(str(header["examiner"]))}</td></tr>')
    parts.append(f'<tr><th>Status</th><td colspan="3">{esc(str(header.get("case_status", "Open")))}</td></tr>')
    parts.append(f'<tr><th>Created</th><td colspan="3">{esc(str(header["created_at"]))}</td></tr>')
    for field in header.get('custom_fields', []):
        parts.append(f'<tr><th>{esc(str(field["label"]))}</th><td colspan="3">{esc(str(field["value"]))}</td></tr>')
    parts.append('</table>')

    parts.append(_html_blocks("Case at a Glance", _overview_content(
        insights, events, hash_status_by_event, analysis_findings, header.get('key_events')), 'sec-overview'))
    parts.append(_html_narrative_block('Executive Summary', header.get('executive_summary'), 'sec-exec-summary'))
    parts.append(_html_narrative_block('Case Background & Scope', header.get('objectives'), 'sec-background-scope'))

    parts.append(f'<h2 id="sec-evidence-coc">Evidence Collection &amp; Chain of Custody</h2>')
    if events:
        parts.append(_html_evidence_inventory_table(events, title="Itemized Evidence & Integrity Hashing", hash_status_by_event=hash_status_by_event))
    parts.append(_html_custody_log_block(custody_log or [], title="Physical Evidence Custody Log",
                                         exhibit_numbers=exhibit_numbers))
    parts.append(_html_audit_trail_block(audit_entries, title="Software Activity Log (actions taken in this application)"))

    parts.append(_html_methodology_tools(events, anchor_id='sec-methodology'))

    parts.append(f'<h2 id="sec-findings">Detailed Findings &amp; Analysis</h2>')
    parts.append(_html_timeline_table(case_notes, title="Chronological Timeline of Events"))
    parts.append(_html_narrative_block('Artifact Analysis', header.get('findings_summary')))

    parts.append(_html_blocks("Activity Analysis", activity_blocks(insights), 'sec-activity'))
    if written['sec-conclusion']:
        parts.append('<h2 id="sec-conclusion">Conclusion &amp; Summary</h2>')
    parts.append(_html_narrative_block('Conclusion', header.get('conclusion')))
    parts.append(_html_narrative_block('Recommendations', header.get('recommendations_next_steps')))

    parts.append(_html_signoff(header['examiner'], anchor_id='sec-signoff'))

    if has_exhibits:
        parts.append(_html_exhibits_block(urls, files, anchor_id='sec-exhibits', captions=captions,
                                           tags_by_path=tags_by_path, analysis_by_path=analysis_by_path, exhibit_numbers=exhibit_numbers))

    parts.append(_html_report_script_block() + '</body></html>')
    return ''.join(parts)

def _build_html_report_caseuco(header, events, urls, files, audit_entries, case_notes, job_fields, captions=None, tags_by_path=None, analysis_by_path=None, exhibit_numbers=None, geo_data=None, hash_status_by_event=None, analysis_findings=None, insights=None):
    """HTML counterpart to _build_pdf_report_caseuco - same fixed section
    list, same reused data sources, same disclosed role/provenance
    simplifications, see that function's docstring.

    Deliberate departure from DFIR/Police's HTML builders: reuses
    _html_case_info_block() wholesale for "Investigation Overview" instead
    of hand-inlining a stripped-down case-info table like they do - this
    template's Investigation Overview benefits from that helper's existing
    Notes row (investigation description) and Evidence Items count, and
    reusing it outright is less code than a third hand-inlined copy of the
    same loop."""
    esc = html.escape
    has_exhibits = bool(urls or files)
    has = lambda field: bool(str(header.get(field) or '').strip())
    written = {'sec-focus-scope': has('objectives'), 'sec-exec-summary': has('executive_summary'), 'sec-relevant-findings': has('findings_summary'), 'sec-conclusion': has('conclusion'), 'sec-limitations': has('limitations')}
    toc_entries = [
        ('sec-investigation-overview', 'Investigation Overview'),
        ('sec-overview', 'Case at a Glance'),
        ('sec-focus-scope', 'Investigation Focus &amp; Scope'),
        ('sec-exec-summary', 'Executive Summary'),
        ('sec-observable-objects', 'Observable Objects (Digital Evidence)'),
        ('sec-investigative-actions', 'Investigative Actions'),
        ('sec-analysis-findings', 'Analysis &amp; Analytic Results (Case Notes)'),
        ('sec-relevant-findings', 'Relevant Findings'),
        ('sec-activity', 'Activity Analysis'),
        ('sec-tools', 'Tools &amp; Configured Tools'),
        ('sec-geolocation', 'Geolocation / Location Evidence'),
        ('sec-conclusion', 'Conclusion'),
        ('sec-limitations', 'Limitations &amp; Data Handling Markings'),
        ('sec-provenance-coc', 'Provenance Record / Chain of Custody'),
    ]
    if has_exhibits:
        toc_entries.append(('sec-exhibits', 'Exhibits (Evidence Provenance Records)'))
    toc_entries.append(('sec-signoff', 'Sign-off &amp; Signatures'))
    contents = _html_contents([(a, html.unescape(t), written.get(a, True)) for a, t in toc_entries])

    # Only inlined when this export actually has real placemark data to
    # render - every export that doesn't use it stays exactly as small as
    # before, matching _build_html_report_standard's own condition.
    needs_leaflet = bool(geo_data)

    parts = [
        '<!doctype html><html><head><meta charset="utf-8">',
        f'<title>CASE/UCO Report - {esc(str(header["case_number"]))}</title>',
        _html_report_style_block(),
        _html_leaflet_assets_block() if needs_leaflet else '',
        '</head><body>',
        _html_report_branding_header(header, "CASE/UCO Cyber-Investigation Report"),
        contents,
    ]

    parts.append(_html_case_info_block(header, evidence_item_count(events), anchor_id='sec-investigation-overview', title="Investigation Overview"))
    parts.append(_html_blocks("Case at a Glance", _overview_content(
        insights, events, hash_status_by_event, analysis_findings, header.get('key_events')), 'sec-overview'))
    parts.append(_html_narrative_block('Investigation Focus & Scope', header.get('objectives'), 'sec-focus-scope'))
    parts.append(_html_narrative_block('Executive Summary', header.get('executive_summary'), 'sec-exec-summary'))
    parts.append(_html_evidence_inventory_table(events, title="Observable Objects (Digital Evidence)", anchor_id='sec-observable-objects', hash_status_by_event=hash_status_by_event))
    parts.append(f'<h2 id="sec-investigative-actions">Investigative Actions</h2>')
    parts.append(_html_acquisition_method(events, job_fields))
    parts.append(_html_case_notes_block(case_notes, anchor_id='sec-analysis-findings', title="Analysis & Analytic Results (Case Notes)", exhibit_numbers=exhibit_numbers))
    parts.append(_html_narrative_block('Relevant Findings', header.get('findings_summary'), 'sec-relevant-findings'))
    parts.append(_html_blocks("Activity Analysis", activity_blocks(insights), 'sec-activity'))
    parts.append(_html_methodology_tools(events, anchor_id='sec-tools', title='Tools & Configured Tools'))
    parts.append(_html_geolocation_block(geo_data or [], title="Geolocation / Location Evidence", anchor_id='sec-geolocation', insights=insights))
    parts.append(_html_narrative_block('Conclusion', header.get('conclusion'), 'sec-conclusion'))
    parts.append(_html_narrative_block('Limitations & Data Handling Markings', header.get('limitations'), 'sec-limitations'))
    parts.append(_html_audit_trail_block(audit_entries, anchor_id='sec-provenance-coc', title="Provenance Record / Chain of Custody"))

    if has_exhibits:
        parts.append(_html_exhibits_block(urls, files, anchor_id='sec-exhibits', title="Exhibits (Evidence Provenance Records)", captions=captions,
                                           tags_by_path=tags_by_path, analysis_by_path=analysis_by_path, exhibit_numbers=exhibit_numbers))

    parts.append(_html_signoff(header['examiner'], anchor_id='sec-signoff'))

    parts.append(_html_report_script_block() + '</body></html>')
    return ''.join(parts)

# --- Previous exports (2026-10-03) ---
# Every export is already its own timestamped file with a .sha256 sidecar
# (see export_report below); these list them and re-check one against its
# sidecar, answering "which version did I send, and is it unchanged?".

def _report_export_files(report_file):
    """The exported PDF/HTML/JSON/CSV files of one case report, newest first."""
    stem = os.path.basename(report_file.rsplit('.json', 1)[0]) + '_'
    folder = os.path.dirname(report_file)
    out = []
    for name in os.listdir(folder):
        if name.startswith(stem) and name.endswith(('.pdf', '.html', '.json', '.csv')) and name[len(stem):len(stem) + 1].isdigit():
            path = os.path.join(folder, name)
            try:
                st = os.stat(path)
            except OSError:
                continue
            out.append({"name": name, "path": path, "size": st.st_size,
                        "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
                        "has_sidecar": os.path.isfile(path + '.sha256')})
    return sorted(out, key=lambda e: e["name"], reverse=True)


def _read_sidecar_digest(path):
    """The digest recorded in path's .sha256 sidecar, or None."""
    try:
        with open(path + '.sha256', 'r', encoding='utf-8') as f:
            first = f.read(200).split()
        return first[0].lower() if first and re.fullmatch(r'[0-9a-fA-F]{64}', first[0]) else None
    except OSError:
        return None


@reporting_bp.route('/api/report_exports', methods=['GET'])
@requires_auth
@requires_permission('reporting')
def list_report_exports():
    report_file = safe_path(request.args.get('report_path'))
    if not report_file or not os.path.isfile(report_file):
        return jsonify({"success": False, "error": "Report file not found or outside the permitted evidence directory."}), 404
    try:
        files = _report_export_files(report_file)
    except OSError as e:
        # Unreadable is not "no exports" - say which.
        return jsonify({"success": False, "error": f"Could not list this case's folder: {e}"}), 503
    for entry in files:
        entry["sha256"] = _read_sidecar_digest(entry["path"])
    return jsonify({"success": True, "exports": files})


@reporting_bp.route('/api/report_exports/verify', methods=['POST'])
@requires_auth
@requires_permission('reporting')
def verify_report_export():
    req = request.get_json() or {}
    path = safe_path(req.get('path'))
    report_file = safe_path(req.get('report_path'))
    if not path or not report_file or not any(e["path"] == path for e in _report_export_files(report_file)):
        return jsonify({"success": False, "error": "Not an export of this report."}), 400
    recorded = _read_sidecar_digest(path)
    if not recorded:
        return jsonify({"success": False, "error": "This export has no readable .sha256 file to check against."}), 409
    h = hashlib.sha256()
    try:
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b''):
                h.update(chunk)
    except OSError as e:
        return jsonify({"success": False, "error": f"Could not read the export: {e}"}), 503
    actual = h.hexdigest()
    match = actual == recorded
    log_chain_of_custody("report_export_verified", {"file": path, "recorded_sha256": recorded,
                                                    "computed_sha256": actual, "match": match})
    return jsonify({"success": True, "match": match, "recorded": recorded, "computed": actual})


def _save_versioned_export(report_file, case_folder, content_bytes, ext, name_suffix=''):
    """Writes one export beside the case file as <case>_<stamp>[_n]<suffix><ext>,
    never overwriting (O_EXCL), with a sha256sum-format sidecar, and tags both
    as case artifacts. Returns (path, sha256). Shared by the PDF/HTML export
    and, since 2026-11-20, the JSON/CSV exports (which used to be browser-only
    downloads with no station copy, no sidecar and no custody entry)."""
    stem = report_file.rsplit('.json', 1)[0] + '_' + time.strftime('%Y%m%d-%H%M%S')
    out_path, n = stem + name_suffix + ext, 1
    while True:
        try:
            fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            break
        except FileExistsError:
            n += 1
            out_path = f"{stem}_{n}{name_suffix}{ext}"
    with os.fdopen(fd, 'wb') as f:
        f.write(content_bytes)
        f.flush()
        os.fsync(f.fileno())

    # A report-level integrity hash - computed over the exported file's
    # actual bytes (already in memory, the same bytes just written to
    # disk above), not the source case JSON, so it verifies the specific
    # PDF/HTML artifact an examiner hands off, not just the data behind
    # it. Written as a standard sha256sum-format sidecar file (so
    # `sha256sum -c` works directly against it later) and also returned
    # as a response header so the examiner sees it immediately, not only
    # by going and finding the sidecar file afterward.
    digest = hashlib.sha256(content_bytes).hexdigest()
    with open(out_path + '.sha256', 'w') as f:
        f.write(f"{digest}  {os.path.basename(out_path)}\n")
    _auto_tag_case_artifact(case_folder, out_path)
    _auto_tag_case_artifact(case_folder, out_path + '.sha256')
    return out_path, digest


@reporting_bp.route('/api/report_exports/save_client_export', methods=['POST'])
@requires_auth
@requires_permission('reporting')
def save_client_export():
    """Keeps a station copy of a Raw JSON or Evidence Inventory CSV export
    (2026-11-20). Both are built in the browser from the on-disk case file and
    used to exist only as a download: no copy in the case folder, no .sha256,
    no custody entry, absent from Previous exports. The browser sends the exact
    text it is about to download, so the hash recorded here is the hash of the
    file the examiner hands over."""
    req = request.get_json() or {}
    report_file = safe_path(req.get('report_path'))
    if not report_file or not os.path.isfile(report_file):
        return jsonify({"success": False, "error": "Report file not found or outside the permitted evidence directory."}), 404
    fmt = req.get('format')
    if fmt not in ('json', 'csv'):
        return jsonify({"success": False, "error": "format must be 'json' or 'csv'."}), 400
    content = req.get('content')
    if not isinstance(content, str) or not content:
        return jsonify({"success": False, "error": "Nothing to save."}), 400
    case_folder = os.path.dirname(report_file)
    try:
        out_path, digest = _save_versioned_export(
            report_file, case_folder, content.encode('utf-8'),
            '.json' if fmt == 'json' else '.csv', '' if fmt == 'json' else '_evidence_inventory')
    except OSError as e:
        return jsonify({"success": False, "error": f"Could not save the export: {friendly_error(e)}"}), 503
    log_chain_of_custody("report_exported", {"case_folder": case_folder, "format": fmt,
                                             "template": None, "file": out_path, "sha256": digest})
    return jsonify({"success": True, "filename": os.path.basename(out_path), "sha256": digest})


@reporting_bp.route('/api/report_exports/download', methods=['GET'])
@requires_auth
@requires_permission('reporting')
def download_report_export():
    """A saved export, downloaded again (2026-11-20). Previous exports listed
    and verified each file but offered no way to get it back off the station
    - only re-exporting, which makes a NEW file with a new hash. Only a file
    that _report_export_files() lists for this report can be served, and the
    download is written to the custody log like the original export was."""
    path = safe_path(request.args.get('path'))
    report_file = safe_path(request.args.get('report_path'))
    if not path or not report_file or not os.path.isfile(report_file):
        return jsonify({"success": False, "error": "Not an export of this report."}), 400
    try:
        listed = any(e["path"] == path for e in _report_export_files(report_file))
    except OSError as e:
        return jsonify({"success": False, "error": f"Could not list this case's folder: {friendly_error(e)}"}), 503
    if not listed or os.path.islink(path):
        return jsonify({"success": False, "error": "Not an export of this report."}), 400
    digest = _read_sidecar_digest(path)
    log_chain_of_custody("report_export_downloaded", {"case_folder": os.path.dirname(report_file),
                                                      "file": path, "sha256": digest})
    resp = send_file(path, as_attachment=True, download_name=os.path.basename(path))
    if digest:
        resp.headers['X-Report-Sha256'] = digest
    return resp


def _collect_report_insights(case_folder, events, attachment_files):
    """core/report_insights.py with this module's own timeline categories,
    warnings, place names and location clustering, so a report never counts
    or names something differently from the screens."""
    if not case_consolidated_path(case_folder):
        return None
    return build_report_insights(
        case_folder, [str((e.get('case_metadata') or {}).get('evidence_id')) for e in events],
        _collect_case_geo_activity(case_folder, attachment_files), _timeline_row_category, _timeline_flag,
        sorted(CASE_TIMELINE_FLAGGABLE_TYPES),
        _frequent_locations, _format_location_visits,
        lambda kind: PARSED_ARTIFACT_TYPE_LABELS.get(kind, kind.replace('_', ' ')), time.time(),
        [((e.get('case_metadata') or {}).get('evidence_id'), (e.get('source_drive_telemetry') or {}).get('serial_number'))
         for e in split_events(events)[0]])


@reporting_bp.route('/api/export_report', methods=['POST'])
@requires_auth
@requires_permission('reporting')
def export_report():
    req = request.get_json() or {}
    report_file = safe_path(req.get('report_path'))
    if not report_file or not os.path.exists(report_file):
        return jsonify({"error": "Report file not found or outside the permitted evidence directory."}), 404

    fmt = req.get('format', 'pdf')
    if fmt not in ('pdf', 'html'):
        return jsonify({"error": "format must be 'pdf' or 'html'."}), 400

    cfg = load_runtime_config()
    report_defaults = cfg.get('report_defaults', {})
    requested_event_ids = req.get('event_ids')
    attachment_selection = req.get('attachment_selection')
    # Whether to embed a comm-type Timeline row's own actual message/note
    # text (2026-09-08) - a station-wide setting, not a per-request/per-
    # template one: the Timeline section itself has no per-export UI at all
    # (it's in_legacy_default: False, only ever reachable through a saved
    # custom template's own always-on/off block toggle), and threading this
    # through a custom template's own stored job_fields dict would be a
    # dead end anyway - _custom_report_template_from_payload() only ever
    # persists its 3 known keys (telemetry/params/hashes), silently
    # stripping anything else, and the Report Template Builder has no UI to
    # set a per-template job_fields value in the first place. A single
    # always-off-by-default station setting (Settings > Case & Reporting >
    # Report Export Defaults) is the one level of control that actually
    # reaches every template capable of rendering Timeline at all.
    include_timeline_previews = bool(report_defaults.get('include_timeline_previews', False))

    # Falls back to the station's configured default template the same way
    # sections/job_fields below fall back to their own station defaults. A
    # custom:<id> reference that doesn't resolve is a hard error (400), not
    # a silent substitution - re-rendering a report under a materially
    # different structure than what was explicitly requested is exactly the
    # kind of surprise this app avoids elsewhere (case-folder collisions are
    # a 409, never an auto-rename).
    template_value = req.get('template') or report_defaults.get('template') or 'standard'
    # An ad-hoc, not-yet-saved section list from the Report Template
    # Builder's own "Preview" button - lets an examiner see what a template
    # would actually produce while still editing it, without forcing a save
    # first (matching this app's existing Export-pane preview philosophy:
    # preview never mutates saved state). Deliberately preview-only - a
    # real (non-preview) export always has to trace to a named, saved
    # template (built-in or custom:<id>), never an ephemeral one-off
    # editor state, so the resulting artifact's provenance is always
    # reproducible from what's actually on disk.
    custom_sections_override = req.get('custom_sections') if req.get('preview') else None
    if custom_sections_override is not None:
        template, custom_record = 'custom', {
            "sections": custom_sections_override,
            "job_fields": {"telemetry": True, "params": True, "hashes": True},
        }
    else:
        try:
            template, custom_record = _resolve_template_ref(template_value, cfg)
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

    # sections/job_fields (the Export modal's checkboxes / station defaults)
    # only ever apply to the 'standard' template - reading them regardless
    # of which template is selected let stale, CSS-hidden-but-still-checked
    # checkbox state leak into a custom-template export. DFIR/Police never
    # used these at all; 'custom' sources its own section list/job_fields
    # exclusively from the saved template record instead.
    if template == 'standard':
        sections = req.get('sections') or report_defaults.get('sections') or {}
        job_fields = req.get('job_fields') or report_defaults.get('job_fields') or {}
    elif template == 'custom':
        sections = None
        job_fields = custom_record.get('job_fields') or {}
    else:
        sections = None
        job_fields = {}

    try:
        with open(report_file, 'r') as f:
            data = json.load(f)
    except Exception as e:
        return jsonify({"error": f"Could not read report: {e}"}), 500

    # Custom-field *definitions* are station-wide; a case's custom-field
    # *values* live on the case record itself (top-level for consolidated,
    # nested under case_metadata for legacy - same split every other
    # per-case field already uses). Join the two here into simple
    # label/value pairs so the drawing functions don't need to know
    # anything about where definitions are stored - empty values are
    # skipped rather than rendered blank.
    field_defs = get_custom_case_fields()

    def _custom_field_pairs(values_dict):
        values_dict = values_dict or {}
        return [
            {"label": f["label"], "value": values_dict[f["key"]]}
            for f in field_defs
            if values_dict.get(f["key"])
        ]

    # A consolidated case file (has "events") exposes a case-level header +
    # a filterable list of job events; a legacy single-job report (no
    # "events" key - either never migrated, or a genuine no-case ad-hoc job)
    # is always treated as its own single, always-included event.
    if isinstance(data.get('events'), list):
        all_events = data['events']
        # An explicit empty list selects nothing - it used to mean "all".
        if requested_event_ids is not None:
            events = [e for e in all_events if e.get('event_id') in requested_event_ids]
        else:
            events = all_events
        header = {
            "case_number": data.get('case_number', 'N/A'),
            # Multiple Examiner Names per Case (item 7 of the investigation-
            # workflow backlog): a case-level examiners list is preferred
            # and joined; falls back to the original singular field for
            # every case recorded before this shipped.
            "examiner": derive_examiner_display(data.get('examiners'), data.get('examiner')),
            "notes": data.get('notes', ''),
            "case_status": data.get('case_status') or 'Open',
            "created_at": data.get('created_at', 'N/A'),
            "custom_fields": _custom_field_pairs(data.get('custom_fields')),
            "executive_summary": data.get('executive_summary', ''),
            "objectives": data.get('objectives', ''),
            "findings_summary": data.get('findings_summary', ''),
            "limitations": data.get('limitations', ''),
            "conclusion": data.get('conclusion', ''),
            "iocs": data.get('iocs', ''),
            "recommendations_next_steps": data.get('recommendations_next_steps', ''),
        }
        attachments = data.get('attachments', {})
    else:
        events = [data]
        meta = data.get('case_metadata', {})
        header = {
            "case_number": meta.get('case_number', 'N/A'),
            "examiner": derive_examiner_display(meta.get('examiners'), meta.get('examiner')),
            "notes": meta.get('notes', ''),
            "case_status": meta.get('case_status') or 'Open',
            "created_at": data.get('timestamp_start', 'N/A'),
            "custom_fields": _custom_field_pairs(meta.get('custom_fields')),
            "executive_summary": meta.get('executive_summary', ''),
            "objectives": meta.get('objectives', ''),
            "findings_summary": meta.get('findings_summary', ''),
            "limitations": meta.get('limitations', ''),
            "conclusion": meta.get('conclusion', ''),
            "iocs": meta.get('iocs', ''),
            "recommendations_next_steps": meta.get('recommendations_next_steps', ''),
        }
        attachments = data.get('attachments', {})

    # case_notes is top-level in both schemas (same precedent as
    # attachments) - not nested under case_metadata for the legacy branch.
    case_notes = data.get('case_notes', [])
    # custody_log is top-level in both schemas too, same precedent as
    # case_notes/attachments - a case written before this feature existed
    # simply has no key, so this must always fall back to [].
    custody_log = data.get('custody_log', [])

    # Examiner-entered per-attachment captions, keyed by the same path string
    # used in attachments['files'] - looked up at render time regardless of
    # whether a file came from the full explicit list or a per-export
    # checked subset (attachment_selection.files below), since it's a
    # superset lookup table either way.
    captions = attachments.get('file_captions', {})

    header["branding"] = report_defaults.get('branding', {})

    # attachment_selection lets the export modal pick a subset of
    # explicitly-attached files/URLs plus any extra files discovered in the
    # case folder (via /api/cases/discover_files) that weren't necessarily
    # added through the "Add File Attachment" flow. If the caller doesn't
    # supply one, fall back to everything in the report's own attachments
    # dict (today's behavior, and the sane default for non-UI callers).
    if attachment_selection is not None:
        sel_urls = attachment_selection.get('urls') or []
        sel_files = attachment_selection.get('files') or []
    else:
        sel_urls = attachments.get('reference_urls', [])
        sel_files = attachments.get('files', [])
        if not sel_files and attachments.get('image_path'):
            sel_files = [attachments.get('image_path')]
    # Every attachment path is opened and inlined by the renderers, so each
    # one is confined to the evidence root like any other client-supplied
    # path (2026-10-03) - a crafted selection could otherwise embed e.g. the
    # station's runtime_config.json into a preview.
    sel_files = [p for p in sel_files if isinstance(p, str) and safe_path(p)]

    # DFIR/Police always include an Audit Trail section (part of their
    # fixed structure); for 'standard'/'custom', consult the same resolved
    # block list the draw loop itself will use, so this can never drift
    # from what the export actually renders.
    resolved_sections = None
    if template in ('standard', 'custom'):
        mode = 'legacy' if template == 'standard' else 'custom'
        resolved_sections = _resolve_section_order(mode, sections, custom_record, len(events))
        needs_audit_trail = any(e['key'] == 'audit_trail' for e in resolved_sections)
    else:
        needs_audit_trail = True
    # A custom template with no Exhibits block renders none of the files the
    # examiner checked in the export pane (2026-11-20) - it used to drop them
    # without a word. The export still runs (the template is the examiner's
    # choice); the response says what was left out.
    report_notice = None
    if (template == 'custom' and sel_files and resolved_sections is not None
            and not any(e['key'] == 'attachments' for e in resolved_sections)):
        report_notice = (f"This template has no Exhibits section, so the {len(sel_files)} checked file(s) "
                         "are not in the report. Add an Exhibits block to the template to include them.")

    audit_entries = []
    if needs_audit_trail and header['case_number'] not in (None, '', 'N/A'):
        audit_entries = _case_history_entries(header['case_number'], limit=500,
                                              case_folder=os.path.dirname(report_file))

    # Unified evidence-item enrichment - tags and persisted analysis results
    # for whichever files this particular export actually includes
    # (sel_files), plus exhibit numbers derived from the case's FULL
    # attachments list (not sel_files) so a number stays stable regardless
    # of which subset any one export selects - see the matching comment on
    # _draw_pdf_attachments/_html_exhibits_block. case_folder here is just
    # this report's own containing directory; both helpers gracefully
    # return {} if it isn't actually a real, indexed, consolidated case.
    case_folder = os.path.dirname(report_file)
    tags_by_path = _tags_for_paths(case_folder, sel_files)
    analysis_by_path = _analysis_results_for_paths(case_folder, sel_files)
    exhibit_numbers = {p: i for i, p in enumerate(attachments.get('files', []), start=1)}

    # Verify All Evidence's own hash-verification status, per acquisition
    # event - reuses the exact same status-derivation logic Reporting's own
    # Coverage tab already relies on (compute_case_analysis_coverage(),
    # which reads last_verification + computed_verification_hashes), so
    # the Evidence Inventory section can never show a different
    # verification picture than what the examiner already reviewed
    # on-screen. Gracefully {} for a legacy/not-yet-consolidated case, or
    # one with no completed events - _draw_pdf_evidence_inventory/
    # _html_evidence_inventory_table both fall back to an honest "Not
    # Checked" for any event with no entry here, same "compute once before
    # dispatch" pattern as tags_by_path/analysis_by_path/exhibit_numbers
    # above. DFIR's own template never shows Evidence Inventory at all, so
    # this is only ever threaded into the Standard/Police/CASE-UCO builders.
    # Now carries WHEN each result was produced, not only what it said - a
    # verification carried forward from an earlier run is otherwise
    # indistinguishable in the report from one minutes old. See the note in
    # compute_case_analysis_coverage().
    hash_status_by_event = {
        item["event_id"]: (item["hash_status"], item.get("hash_verified_at"))
        for item in compute_case_analysis_coverage(
            case_folder, case_data=data if case_consolidated_path(case_folder) == report_file else None)["items"]
    }

    header["clock_note"] = _report_clock_sentence(events)
    header["key_events"] = _key_event_rows(
        data.get('timeline_key_events'), {str((e.get('case_metadata') or {}).get('evidence_id')) for e in events}, include_timeline_previews)

    # Geolocation section data (KML files + parsed placemarks) - walked/
    # parsed when the section is either always-on (the caseuco template,
    # which has no opt-out checkbox - Geolocation is a fixed part of its
    # structure, mapping onto the ontology's Location module) or reachable
    # and selected (standard/custom templates via their checkbox; DFIR/
    # Police never include it at all, matching their fixed structure), same
    # "compute once before dispatch" pattern as tags_by_path/
    # analysis_by_path/exhibit_numbers above.
    geo_data = None
    if template == 'caseuco' or (resolved_sections is not None and any(e['key'] == 'geolocation' for e in resolved_sections)):
        geo_data = _collect_case_geolocation(case_folder, attachments.get('files', []))

    # Analysis Results section data (2026-09-16) - same "compute once, only
    # when the section is actually selected" pattern as geo_data above, so a
    # case with a large analysis index costs nothing on an export that doesn't
    # include this section. The standard/custom templates have it when selected,
    # and of the fixed templates DFIR always does (2026-11-21); Police and
    # CASE/UCO keep their own documented structures without it.
    analysis_findings = None
    wanted = {e['key'] for e in resolved_sections} if resolved_sections is not None else {'overview', 'activity_analysis', 'analysis_results'}
    if wanted & {'analysis_results', 'key_findings', 'overview'}:
        analysis_findings = collect_case_analysis_findings(case_folder)
    # Metrics, charts and maps (2026-12-29), limited to the exported items.
    insights = None
    if wanted & {'overview', 'activity_analysis', 'analysis_results'}:
        insights = _collect_report_insights(case_folder, events, attachments.get('files', []))

    # preview=True renders the exact same document a real export would
    # produce, but returns it inline (no Content-Disposition, so a browser
    # shows it in an iframe rather than downloading it) and skips writing
    # anything to disk - no out_path write, no .sha256 sidecar. Every other
    # part of this route above (template resolution, sections, event
    # filtering, attachment selection, tags/analysis/exhibit numbers,
    # geolocation data) is identical for both modes.
    preview = bool(req.get('preview'))

    # Redaction at export (2026-11-21) - see core/redaction.py.
    try:
        redactor = Redactor.from_request(req.get('redaction'))
    except RedactionError as e:
        return jsonify({"error": str(e)}), 400
    if redactor:
        insights = redactor.deep(insights)
        header, events, case_notes, audit_entries, captions, custody_log, analysis_findings = _redact_report_inputs(
            redactor, header, events, case_notes, audit_entries, captions, custody_log, analysis_findings)
    redactor_token = _ACTIVE_REDACTOR.set(redactor)

    try:
        pdf_buf = io.BytesIO() if fmt == 'pdf' else None
        html_content = None

        if template == 'dfir':
            if fmt == 'html':
                html_content = _build_html_report_dfir(header, events, sel_urls, sel_files, audit_entries, case_notes, captions=captions,
                                                         tags_by_path=tags_by_path, analysis_by_path=analysis_by_path, exhibit_numbers=exhibit_numbers,
                                                         hash_status_by_event=hash_status_by_event, analysis_findings=analysis_findings, insights=insights)
            else:
                _build_pdf_report_dfir(pdf_buf, header, events, sel_urls, sel_files, audit_entries, case_notes, captions=captions,
                                        tags_by_path=tags_by_path, analysis_by_path=analysis_by_path, exhibit_numbers=exhibit_numbers,
                                        hash_status_by_event=hash_status_by_event, analysis_findings=analysis_findings, insights=insights)
        elif template == 'police':
            if fmt == 'html':
                html_content = _build_html_report_police(header, events, sel_urls, sel_files, audit_entries, case_notes, captions=captions,
                                                           tags_by_path=tags_by_path, analysis_by_path=analysis_by_path, exhibit_numbers=exhibit_numbers,
                                                           hash_status_by_event=hash_status_by_event, custody_log=custody_log, analysis_findings=analysis_findings, insights=insights)
            else:
                _build_pdf_report_police(pdf_buf, header, events, sel_urls, sel_files, audit_entries, case_notes, captions=captions,
                                          tags_by_path=tags_by_path, analysis_by_path=analysis_by_path, exhibit_numbers=exhibit_numbers,
                                          hash_status_by_event=hash_status_by_event, custody_log=custody_log, analysis_findings=analysis_findings, insights=insights)
        elif template == 'caseuco':
            if fmt == 'html':
                html_content = _build_html_report_caseuco(header, events, sel_urls, sel_files, audit_entries, case_notes, job_fields, captions=captions,
                                                            tags_by_path=tags_by_path, analysis_by_path=analysis_by_path, exhibit_numbers=exhibit_numbers, geo_data=geo_data,
                                                            hash_status_by_event=hash_status_by_event, analysis_findings=analysis_findings, insights=insights)
            else:
                _build_pdf_report_caseuco(pdf_buf, header, events, sel_urls, sel_files, audit_entries, case_notes, job_fields, captions=captions,
                                           tags_by_path=tags_by_path, analysis_by_path=analysis_by_path, exhibit_numbers=exhibit_numbers, geo_data=geo_data,
                                           hash_status_by_event=hash_status_by_event, analysis_findings=analysis_findings, insights=insights)
        elif fmt == 'html':
            html_content = _build_html_report_standard(header, events, sel_urls, sel_files, audit_entries, case_notes, resolved_sections, job_fields, captions=captions,
                                                         tags_by_path=tags_by_path, analysis_by_path=analysis_by_path, exhibit_numbers=exhibit_numbers, geo_data=geo_data, custody_log=custody_log,
                                                         case_folder=case_folder, include_timeline_previews=include_timeline_previews, attachment_files=attachments.get('files', []),
                                                         hash_status_by_event=hash_status_by_event, analysis_findings=analysis_findings, insights=insights)
        else:
            _build_pdf_report_standard(pdf_buf, header, events, sel_urls, sel_files, audit_entries, case_notes, resolved_sections, job_fields, captions=captions,
                                        tags_by_path=tags_by_path, analysis_by_path=analysis_by_path, exhibit_numbers=exhibit_numbers, geo_data=geo_data, custody_log=custody_log,
                                        case_folder=case_folder, include_timeline_previews=include_timeline_previews, attachment_files=attachments.get('files', []),
                                        hash_status_by_event=hash_status_by_event, analysis_findings=analysis_findings, insights=insights)

        if fmt == 'html' and redactor:
            html_content = redactor.html_document(html_content).replace(
                '<body>', '<body><div class="hash-mismatch" style="border:2px solid #b00020;padding:6px 10px;'
                          'margin-bottom:12px;">REDACTED COPY - names, numbers and other details have been '
                          'replaced with ' + REDACTION_MARK + '. Embedded images are not redacted.</div>', 1)

        if fmt == 'html':
            content_bytes = html_content.encode('utf-8')
            mimetype = 'text/html; charset=utf-8'
        else:
            content_bytes = pdf_buf.getvalue()
            mimetype = 'application/pdf'

        if preview:
            resp = Response(content_bytes, mimetype=mimetype)
            if report_notice:
                resp.headers['X-Report-Notice'] = report_notice
            if redactor:
                resp.headers['X-Report-Redactions'] = str(redactor.count)
            return resp

        # Versioned, never overwritten (2026-09-27 review): every export used
        # to replace <case>.pdf and its .sha256, so a report already handed
        # to a reviewer - and the hash they were given - vanished from the
        # station on the next export. Created exclusively (O_EXCL); the
        # download is served from the same in-memory bytes that were hashed,
        # so two overlapping exports can't hand one request the other's file.
        out_path, digest = _save_versioned_export(report_file, case_folder, content_bytes,
                                                  '.html' if fmt == 'html' else '.pdf',
                                                  name_suffix='_REDACTED' if redactor else '')
        # The file and the digest that was issued, so the custody log alone can
        # say which report (and which hash) went out when. A redacted export
        # records how it was redacted, never the terms themselves.
        custody = {"case_folder": case_folder, "format": fmt,
                   "template": template_value, "file": out_path, "sha256": digest}
        if redactor:
            custody["redaction"] = redactor.summary()
        log_chain_of_custody("report_exported", custody)

        resp = send_file(io.BytesIO(content_bytes), as_attachment=True,
                         download_name=os.path.basename(out_path), mimetype=mimetype)
        resp.headers['X-Report-Sha256'] = digest
        # The saved file's own timestamped name, so the browser copy keeps the name its .sha256
        # sidecar records (it used to be renamed to <case>.pdf, which never matched the sidecar).
        resp.headers['X-Report-Filename'] = os.path.basename(out_path)
        if report_notice:
            resp.headers['X-Report-Notice'] = report_notice
        if redactor:
            resp.headers['X-Report-Redactions'] = str(redactor.count)
        return resp
    except Exception as e:
        return jsonify({"error": f"Report export failed: {friendly_error(e)}"}), 500
    finally:
        _ACTIVE_REDACTOR.reset(redactor_token)
