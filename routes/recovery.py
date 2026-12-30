"""File Recovery: PhotoRec, extundelete, foremost, scalpel, the built-in
triage scanner, and TestDisk's read-only partition analysis.

testdisk_analyze() is pulled out of a foreign location in the original
app.py (it physically sat inside the File Explorer/analysis-tools
block, far from the other 5 recovery routes) - the first "pull one
route out of a foreign block" extraction in this refactor, a rehearsal
for two similar clusters reporting.py will need in a later step.

Part of the app.py -> core/ + routes/ split. See the dated CLAUDE.md
entry for this refactor.
"""
import glob
import os
import time
import subprocess
import threading

from flask import Blueprint, jsonify, request

from core.image_io import is_ewf, media_size, open_media
from core.evidence_ids import resolve_evidence_id
from core.output_hashes import record_output_hashes
from core.write_block import source_write_block_problem
from core.priv import priv_argv
from core.auth import requires_auth, requires_permission
from core.paths import (safe_path, log_chain_of_custody, is_valid_block_device, sanitize_case_slug,
                        case_status_blocking_new_work, is_bulk_tool_output_dir,
                        case_consolidated_path, destination_is_on_source_device)
from core.config import EVIDENCE_ROOT, SCALPEL_CONF_PATH
from core.jobs import (mark_job_slot_claimed, 
    job_lock, current_job, update_job, snapshot_job, poll_directory_size,
    _stream_subprocess, clear_active_proc, reclaim_ownership,
    build_report_target, write_initial_report, _write_report,
    fsync_confirm_directory_tree,
)
from core.case_index_db import (scan_chunk_matches, 
    TRIAGE_PATTERNS, TRIAGE_MAX_MATCHES_PER_CATEGORY,
    build_scan_patterns, resolve_scan_category_label, scan_match_is_reportable,
    case_index_db_path, _case_index_connect,
)

recovery_bp = Blueprint('recovery', __name__)

# Upper bound on how many files a folder-sourced triage scan will read
# (2026-09-16). Generous on purpose: a real Android pull on this project's own
# station is ~3,000 files and is exactly the case folder scanning was added
# for, so the cap has to sit well above that rather than quietly truncating the
# common case. Hitting it is reported in the job log AND recorded in the job
# report, because a partial scan that looks complete is the failure mode worth
# guarding against.
TRIAGE_FOLDER_MAX_FILES = 50000


def _confirm_recovery_output_or_fail(dest_dir, tool_label, append_log):
    """Shared post-carve write-confirmation for PhotoRec/extundelete/
    foremost/scalpel (2026-09-06). All four are external subprocess-based
    tools writing directly to dest_dir - unlike Logical Acquisition/MTP
    pull/Live Collection Import (which copy files through this app's own
    Python loop, where a per-file fsync fits naturally inline), there's no
    per-file write loop of this app's own to add fsync-confirmation into
    here. This runs fsync_confirm_directory_tree() as a post-hoc gate
    right before the tool's own successful exit code is trusted, closing
    the same real NFS-async-writeback gap the rest of this app's
    acquisition paths were fixed for the same day.

    A directory hitting fsync_confirm_directory_tree()'s own safety cap is
    logged as a disclosed limitation, not treated as a failure - a real,
    successful PhotoRec/foremost/scalpel carve routinely recovers well
    past that cap's file count, and reporting a job Failed purely because
    it produced MORE recovered files than this check is willing to look
    at would be a false negative worse than not checking at all.

    Returns True if it's safe to report Completed, False if the caller
    should report Failed instead (the reason is already logged either
    way)."""
    result = fsync_confirm_directory_tree(dest_dir)
    if result["capped"]:
        append_log(f"[!] {tool_label} recovered more than {result['files_checked']} files - this app's "
                   f"own post-recovery write-confirmation check has a safety cap and could not verify "
                   f"every single one, so completeness beyond that point isn't independently confirmed "
                   f"(a disclosed limit of the check itself, not a sign anything is actually wrong).")
    if result["files_checked"] == 0:
        return True  # nothing recovered - no output to confirm, not a write failure
    if result["all_confirmed"]:
        return True
    examples = ", ".join(result["failed_examples"][:5])
    append_log(f"[-] {result['files_failed']} of {result['files_checked']} recovered file(s) could not "
               f"have their write confirmed (e.g. {examples}) - this can happen if the destination "
               f"storage had a write interruption during the recovery. Retry it.")
    return False


def _hash_recovered_files(report_data, dest_dir, append_log):
    """Lists every recovered file with its SHA-256 (2026-12-30), so a file
    altered after the recovery can be told from one that was not. The tools
    write as root, so ownership comes back first. A folder is not hashed after
    Stop, and an empty one has nothing to list."""
    if snapshot_job()["status"] == "Stopped" or not os.path.isdir(dest_dir):
        return
    reclaim_ownership(dest_dir)
    record_output_hashes(report_data, dest_dir, append_log)


def execution_worker_photorec(source, dest_dir, report_file_path, report_data):
    """
    PhotoRec file-carving recovery. Only ever reads from `source` and writes
    recovered files to `dest_dir` - never writes back to the source, unlike
    TestDisk's partition-repair mode (which this project deliberately does
    NOT expose, since rewriting a partition table is a write to the
    evidence, conflicting with the write-blocking this whole app is built
    around).

    Scripted-mode syntax is per CGSecurity's own docs (cgsecurity.org/
    testdisk_doc/scripted_run.html): partition_none treats the source as a
    single unpartitioned blob to search (appropriate here since we already
    let the examiner point this at a specific device or a specific image
    file directly, rather than trying to auto-detect partitions).

    No detailed progress percentage is parsed from PhotoRec's output - its
    scripted-mode reporting isn't documented/stable enough to parse safely
    (unlike dc3dd's well-documented format). Progress is bytes recovered so
    far (polled from the destination directory) plus the live log, same
    conservative approach used for the mobile forensics jobs.
    """
    log_history = []

    def append_log(msg):
        if msg:
            log_history.append(msg)
            update_job(log="\n".join(log_history[-100:]))

    start_time = time.time()
    update_job(format="photorec", status="Initializing...", progress_percent=0.0,
               speed_mbps=0.0, transferred_bytes=0, total_bytes=0)

    try:
        # PhotoRec treats /d as a name PREFIX, not a folder: given dest_dir it
        # created dest_dir.1, dest_dir.2 ... BESIDE the job folder, which
        # stayed empty - so the output check below saw nothing, and a re-run
        # added dest_dir.N+1 next to the last one (2026-10-02). A prefix
        # inside the job folder keeps every recup_dir.N in it.
        cmd = [
            "sudo", "/usr/bin/photorec", "/log", "/d", os.path.join(dest_dir, "recup_dir"),
            "/cmd", source, "partition_none,options,fileopt,everything,enable,search"
        ]
        append_log(f"[*] Command: {' '.join(cmd)}")
        update_job(status="Carving Files (PhotoRec)...")

        def on_line(clean_line):
            append_log(clean_line)

        def on_poll():
            update_job(transferred_bytes=poll_directory_size(dest_dir))

        proc = _stream_subprocess(cmd, on_line, on_poll=on_poll, poll_interval=3.0)
        time.sleep(1.0)

        report_data["execution_time_seconds"] = round(time.time() - start_time, 2)
        final_size = poll_directory_size(dest_dir)

        # A distinct third outcome from the usual returncode==0/!=0 split:
        # the tool itself genuinely succeeded, but the write-confirmation
        # check found the output couldn't be trusted - tracked separately
        # so the failure branch below logs the REAL reason (already
        # emitted by _confirm_recovery_output_or_fail) instead of a
        # misleading "exited with code 0" line.
        write_confirm_failed = (
            proc.returncode == 0 and not _confirm_recovery_output_or_fail(dest_dir, "PhotoRec", append_log)
        )

        if proc.returncode == 0 and not write_confirm_failed:
            _hash_recovered_files(report_data, dest_dir, append_log)
            update_job(status="Completed Successfully", progress_percent=100.0, transferred_bytes=final_size)
            append_log(f"[+] PhotoRec recovery completed. Recovered data size: {final_size} bytes")
            report_data["acquisition_status"] = "COMPLETED"
            report_data["output_size_bytes"] = final_size
        elif snapshot_job()["status"] != "Stopped":
            update_job(status="Failed")
            if not write_confirm_failed:
                append_log(f"[-] photorec exited with code {proc.returncode}")
            report_data["acquisition_status"] = "FAILED"

        _write_report(report_file_path, report_data, append_log)

    except Exception as e:
        update_job(status="Failed")
        append_log(f"[-] Execution Exception: {str(e)}")

    finally:
        # photorec now runs via sudo for raw device access - reclaim
        # regardless of outcome, so recovered files can actually be
        # browsed/deleted/copied afterward by this unprivileged service.
        reclaim_ownership(dest_dir)
        update_job(active=False)
        clear_active_proc()


def execution_worker_extundelete(source, dest_dir, report_file_path, report_data):
    """
    extundelete recovers deleted files from ext2/3/4 filesystems by
    parsing the filesystem journal - can recover original filenames/paths
    where a normal carving tool (PhotoRec) can't, but only works on
    ext-family filesystems specifically, unlike PhotoRec's format-agnostic
    signature matching.

    Two things this tool needs that others here don't:
    - It writes to RECOVERED_FILES/ in its *working directory* - there's
      no output-path flag - so it's launched with cwd=dest_dir instead.
    - It can block on an interactive y/n safety confirmation about the
      filesystem's journal state - answered via stdin_yes rather than
      risking an indefinite hang.
    """
    log_history = []

    def append_log(msg):
        if msg:
            log_history.append(msg)
            update_job(log="\n".join(log_history[-100:]))

    start_time = time.time()
    update_job(format="extundelete", status="Initializing...", progress_percent=0.0,
               speed_mbps=0.0, transferred_bytes=0, total_bytes=0)

    try:
        os.makedirs(dest_dir, exist_ok=True)
        cmd = ["sudo", "/usr/bin/extundelete", source, "--restore-all"]
        append_log(f"[*] Command: {' '.join(cmd)} (run from {dest_dir})")
        update_job(status="Recovering Deleted Files (extundelete)...")

        def on_line(clean_line):
            append_log(clean_line)

        def on_poll():
            update_job(transferred_bytes=poll_directory_size(dest_dir))

        proc = _stream_subprocess(cmd, on_line, on_poll=on_poll, poll_interval=3.0, cwd=dest_dir, stdin_yes=True)
        time.sleep(1.0)

        report_data["execution_time_seconds"] = round(time.time() - start_time, 2)
        final_size = poll_directory_size(dest_dir)

        # See PhotoRec's identical write_confirm_failed handling above for
        # why this is tracked as a distinct third outcome rather than
        # folded into the returncode<0/>=0 split below.
        write_confirm_failed = (
            proc.returncode == 0 and not _confirm_recovery_output_or_fail(dest_dir, "extundelete", append_log)
        )

        if proc.returncode == 0 and not write_confirm_failed:
            _hash_recovered_files(report_data, dest_dir, append_log)
            update_job(status="Completed Successfully", progress_percent=100.0, transferred_bytes=final_size)
            append_log(f"[+] extundelete completed. Recovered data in {dest_dir}/RECOVERED_FILES/")
            report_data["acquisition_status"] = "COMPLETED"
            report_data["output_size_bytes"] = final_size
        elif snapshot_job()["status"] != "Stopped" and write_confirm_failed:
            update_job(status="Failed")
            report_data["acquisition_status"] = "FAILED"
        elif snapshot_job()["status"] != "Stopped":
            update_job(status="Failed")
            if proc.returncode is not None and proc.returncode < 0:
                # A negative returncode means the process was killed by a
                # signal (Python subprocess convention: -N == signal N), not
                # a clean "this isn't ext2/3/4" refusal - confirmed live
                # (2026-09-03) against a real, hand-built ext4 image:
                # extundelete 0.2.4 (the only version Debian trixie packages
                # - its own upstream has had no real release since ~2013)
                # reliably SIGSEGVs (-11) against a filesystem formatted with
                # modern ext4 features (metadata_csum/64bit/orphan_file) that
                # current mke2fs enables by default - i.e. almost any real
                # ext4 filesystem from a reasonably modern Linux install.
                # Reformatting a synthetic test image with those features
                # disabled let the exact same recovery complete successfully
                # and recover byte-identical files, confirming this is a
                # genuine extundelete/libext2fs version-compatibility gap in
                # the tool itself, not a bug in this app's own invocation of
                # it - so the guidance here is "try a different tool," not
                # "check your source path."
                append_log(f"[-] extundelete crashed (signal {-proc.returncode}) rather than exiting cleanly - "
                           f"this usually means the source uses modern ext4 features (metadata_csum/64bit) "
                           f"that this station's extundelete build (0.2.4, unmaintained since ~2013) can't "
                           f"parse. Try PhotoRec instead - it carves by file signature, not filesystem "
                           f"metadata, so it isn't affected by this.")
            else:
                append_log(f"[-] extundelete exited with code {proc.returncode} - is the source an ext2/3/4 filesystem?")
            report_data["acquisition_status"] = "FAILED"

        _write_report(report_file_path, report_data, append_log)

    except Exception as e:
        update_job(status="Failed")
        append_log(f"[-] Execution Exception: {str(e)}")

    finally:
        reclaim_ownership(dest_dir)
        update_job(active=False)
        clear_active_proc()


def execution_worker_foremost(source, dest_dir, report_file_path, report_data):
    """
    foremost - signature-based file carving, an alternative to PhotoRec.
    Older and narrower in supported types than PhotoRec, but sometimes
    faster for the common formats it does support.
    """
    log_history = []

    def append_log(msg):
        if msg:
            log_history.append(msg)
            update_job(log="\n".join(log_history[-100:]))

    start_time = time.time()
    update_job(format="foremost", status="Initializing...", progress_percent=0.0,
               speed_mbps=0.0, transferred_bytes=0, total_bytes=0)

    try:
        cmd = ["sudo", "/usr/bin/foremost", "-t", "all", "-i", source, "-o", dest_dir]
        append_log(f"[*] Command: {' '.join(cmd)}")
        update_job(status="Carving Files (foremost)...")

        def on_line(clean_line):
            append_log(clean_line)

        def on_poll():
            update_job(transferred_bytes=poll_directory_size(dest_dir))

        # foremost refuses to run if the output directory already exists -
        # unlike PhotoRec (-Z) it has no flag to force/wipe it, so this
        # must not be pre-created (matches PhotoRec's route not
        # pre-creating job_dest_dir either).
        proc = _stream_subprocess(cmd, on_line, on_poll=on_poll, poll_interval=3.0)
        time.sleep(1.0)

        report_data["execution_time_seconds"] = round(time.time() - start_time, 2)
        final_size = poll_directory_size(dest_dir)

        # See PhotoRec's identical write_confirm_failed handling above.
        write_confirm_failed = (
            proc.returncode == 0 and not _confirm_recovery_output_or_fail(dest_dir, "foremost", append_log)
        )

        if proc.returncode == 0 and not write_confirm_failed:
            _hash_recovered_files(report_data, dest_dir, append_log)
            update_job(status="Completed Successfully", progress_percent=100.0, transferred_bytes=final_size)
            append_log(f"[+] foremost completed. Recovered data size: {final_size} bytes")
            report_data["acquisition_status"] = "COMPLETED"
            report_data["output_size_bytes"] = final_size
        elif snapshot_job()["status"] != "Stopped":
            update_job(status="Failed")
            if not write_confirm_failed:
                append_log(f"[-] foremost exited with code {proc.returncode}")
            report_data["acquisition_status"] = "FAILED"

        _write_report(report_file_path, report_data, append_log)

    except Exception as e:
        update_job(status="Failed")
        append_log(f"[-] Execution Exception: {str(e)}")

    finally:
        reclaim_ownership(dest_dir)
        update_job(active=False)
        clear_active_proc()


def execution_worker_scalpel(source, dest_dir, report_file_path, report_data):
    """
    scalpel - signature-based file carving, another PhotoRec alternative,
    multithreaded so sometimes faster on larger images. Ships with every
    file signature disabled by default in its stock config - this uses a
    curated config file installed alongside this app (SCALPEL_CONF_PATH)
    covering common formats (jpg/png/gif/pdf/zip) rather than depending on
    the stock config, which would silently recover nothing if left as-is.
    """
    log_history = []

    def append_log(msg):
        if msg:
            log_history.append(msg)
            update_job(log="\n".join(log_history[-100:]))

    start_time = time.time()
    update_job(format="scalpel", status="Initializing...", progress_percent=0.0,
               speed_mbps=0.0, transferred_bytes=0, total_bytes=0)

    try:
        cmd = ["sudo", "/usr/bin/scalpel", "-c", SCALPEL_CONF_PATH, "-o", dest_dir, source]
        append_log(f"[*] Command: {' '.join(cmd)}")
        update_job(status="Carving Files (scalpel)...")

        def on_line(clean_line):
            append_log(clean_line)

        def on_poll():
            update_job(transferred_bytes=poll_directory_size(dest_dir))

        # Like foremost, scalpel refuses to run against an existing output
        # directory - must not be pre-created.
        proc = _stream_subprocess(cmd, on_line, on_poll=on_poll, poll_interval=3.0)
        time.sleep(1.0)

        report_data["execution_time_seconds"] = round(time.time() - start_time, 2)
        final_size = poll_directory_size(dest_dir)

        # See PhotoRec's identical write_confirm_failed handling above.
        write_confirm_failed = (
            proc.returncode == 0 and not _confirm_recovery_output_or_fail(dest_dir, "scalpel", append_log)
        )

        if proc.returncode == 0 and not write_confirm_failed:
            _hash_recovered_files(report_data, dest_dir, append_log)
            update_job(status="Completed Successfully", progress_percent=100.0, transferred_bytes=final_size)
            append_log(f"[+] scalpel completed. Recovered data size: {final_size} bytes")
            report_data["acquisition_status"] = "COMPLETED"
            report_data["output_size_bytes"] = final_size
        elif snapshot_job()["status"] != "Stopped":
            update_job(status="Failed")
            if not write_confirm_failed:
                append_log(f"[-] scalpel exited with code {proc.returncode}")
            report_data["acquisition_status"] = "FAILED"

        _write_report(report_file_path, report_data, append_log)

    except Exception as e:
        update_job(status="Failed")
        append_log(f"[-] Execution Exception: {str(e)}")

    finally:
        reclaim_ownership(dest_dir)
        update_job(active=False)
        clear_active_proc()




def execution_worker_triage_scan(source, dest_dir, report_file_path, report_data, total_bytes,
                                 keyword_list_ids=None, case_folder=None):
    """
    Built-in triage scan for structured data (emails, URLs, IP addresses,
    credit-card-like numbers, phone numbers) plus any examiner-selected
    keyword lists (keyword_list_ids - see build_scan_patterns()) - reads
    the source directly and regex-matches the combined pattern set against
    it, writing deduplicated results to one text file per category. No
    external tool dependency at all for the built-in categories (see
    TRIAGE_PATTERNS above for why that matters), so this can never hit a
    "package not found" wall on any system this app runs on.
    Read-only against the source.

    Honest tradeoff: this is a straightforward single-threaded Python loop,
    not a highly-optimized C/C++ scanner - noticeably slower than a
    dedicated tool on a very large (multi-TB) image. It's well suited to
    the smaller targets (USB drives, phone backups, individual files) this
    project mostly deals with; for a full scan of a very large drive,
    expect it to take a while.
    """
    log_history = []

    def append_log(msg):
        if msg:
            log_history.append(msg)
            update_job(log="\n".join(log_history[-100:]))

    start_time = time.time()
    update_job(format="triage_scan", status="Initializing...", progress_percent=0.0,
               speed_mbps=0.0, transferred_bytes=0, total_bytes=total_bytes)

    CHUNK_SIZE = 8 * 1024 * 1024  # 8 MB
    OVERLAP = 256  # bytes carried over between chunks so a match spanning a
                   # chunk boundary isn't missed

    skipped_keyword_lists = []
    patterns = build_scan_patterns(keyword_list_ids, skipped_out=skipped_keyword_lists)
    results = {name: set() for name in patterns}
    for sk in skipped_keyword_lists:
        append_log(f"[!] Keyword list '{sk.get('name') or sk['id']}' was NOT searched: {sk['reason']}.")
    if skipped_keyword_lists:
        report_data["keyword_lists_not_searched"] = skipped_keyword_lists
    truncated = {name: False for name in patterns}

    try:
        os.makedirs(dest_dir, exist_ok=True)
        append_log(f"[*] Scanning {source} for structured data (emails, URLs, IPs, card-like numbers, phone numbers)...")
        update_job(status="Scanning for Structured Data...")

        bytes_read = 0
        last_update_time = time.time()
        files_scanned = 0
        files_errored = 0
        dirs_unreadable = []
        folder_walk_capped = False
        source_read_problem = None

        def _scan_stream(stream):
            """Runs the chunk loop over ONE open stream. Returns False if the
            examiner pressed Stop, True otherwise.

            `tail` is local to this function on purpose (2026-09-16, when
            folder scanning was added): the overlap buffer exists so a match
            straddling a chunk boundary within one source isn't missed, and
            carrying it across two unrelated FILES would manufacture matches
            that exist in neither."""
            nonlocal bytes_read, last_update_time
            tail = b""

            def record(data, at_eof):
                # scan_chunk_matches() holds back a match touching the buffer
                # end (it may continue in the next chunk) and starts the carry
                # at a token boundary, so neither a prefix nor a suffix
                # fragment of a real value is recorded (2026-09-27, 2026-10-02).
                found, carry_from = scan_chunk_matches(patterns, data, at_eof, OVERLAP,
                                                       skip={n for n, t in truncated.items() if t})
                for name, val in found:
                    if truncated[name] or not scan_match_is_reportable(name, val):
                        continue
                    results[name].add(val)
                    if len(results[name]) >= TRIAGE_MAX_MATCHES_PER_CATEGORY:
                        truncated[name] = True
                        append_log(f"[!] {resolve_scan_category_label(name)}: hit the {TRIAGE_MAX_MATCHES_PER_CATEGORY}-match cap, no longer collecting new ones.")
                return data[carry_from:]

            while True:
                if snapshot_job()["status"] == "Stopped":
                    return False

                chunk = stream.read(CHUNK_SIZE)
                if not chunk:
                    if tail:
                        record(tail, at_eof=True)
                    return True

                tail = record(tail + chunk, at_eof=False)
                bytes_read += len(chunk)

                # Throttle UI updates rather than pushing on every chunk.
                if time.time() - last_update_time > 0.5:
                    updates = {"transferred_bytes": bytes_read}
                    if total_bytes > 0:
                        updates["progress_percent"] = round((bytes_read / total_bytes) * 100, 1)
                    update_job(**updates)
                    last_update_time = time.time()

        # Raw block devices need root to read directly - pipe through a
        # privileged `dd` and read its stdout instead of opening the device
        # file directly (which would hit the same permission wall dc3dd/
        # ddrescue/etc. would without sudo). An already-acquired image file
        # is owned by this account already, so a direct Python open() is
        # simpler and faster there - no privilege elevation needed.
        read_proc = None
        if is_valid_block_device(source):
            read_proc = subprocess.Popen(
                priv_argv("read-device", source, legacy=["sudo", "/usr/bin/dd", f"if={source}", f"bs={CHUNK_SIZE}"]),
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
            )
            try:
                if not _scan_stream(read_proc.stdout):
                    append_log("[!] Scan stopped by user.")
                else:
                    # "0 hits" must mean the whole device was read (2026-09-27):
                    # a failed or short read used to end "Completed, 0 matches".
                    try:
                        rc = read_proc.wait(timeout=30)
                    except subprocess.TimeoutExpired:
                        rc = None
                    if rc not in (0, None) or (total_bytes and bytes_read < total_bytes):
                        source_read_problem = (f"the device read ended early - {bytes_read:,} of "
                                               f"{total_bytes:,} bytes were scanned (reader exit {rc})")
            finally:
                try:
                    read_proc.stdout.close()
                except Exception:
                    pass
                try:
                    if read_proc.poll() is None:
                        read_proc.terminate()
                        read_proc.wait(timeout=5)
                except Exception:
                    pass  # expected if it's already root-owned via sudo - the sudo pkill below is the real cleanup
                # sudo dd runs as root - an unprivileged terminate()/kill()
                # from this process can't touch it, so also sweep it via
                # the same sudo pkill pattern used to stop other privileged
                # acquisition tools.
                # Children of THIS read's own sudo process only (-P), not a
                # command-line pattern that could match another dd reading
                # the same device (2026-09-23).
                try:
                    subprocess.run(priv_argv("kill-children", read_proc.pid,
                                             legacy=["sudo", "pkill", "-9", "-P", str(read_proc.pid)]),
                                   capture_output=True)
                except Exception:
                    pass
        elif os.path.isdir(source):
            # Folder scanning (2026-09-16). Before this, a triage scan accepted
            # only a block device or a single file, which meant no keyword list
            # could ever be run against a Logical Acquisition, a mobile pull, or
            # a Live Collection import - i.e. against most of what this app
            # actually produces. Settings' own help text still describes the
            # File Recovery tab as the one place keyword lists are selectable,
            # so this is where folder support belongs.
            # onerror: an unreadable subfolder used to be skipped without a
            # trace, so the recorded coverage claimed a complete scan.
            for root, dirs, fnames in os.walk(source, onerror=dirs_unreadable.append):
                dirs[:] = [d for d in dirs if not is_bulk_tool_output_dir(d)]
                for fname in sorted(fnames):
                    if files_scanned >= TRIAGE_FOLDER_MAX_FILES:
                        folder_walk_capped = True
                        break
                    fpath = os.path.join(root, fname)
                    if os.path.islink(fpath) or not os.path.isfile(fpath):
                        continue  # never follow a symlink out of the evidence tree
                    try:
                        with open(fpath, 'rb') as fh:
                            stopped = not _scan_stream(fh)
                    except OSError as e:
                        files_errored += 1
                        append_log(f"[!] Could not read {fpath}: {e}")
                        continue
                    files_scanned += 1
                    if stopped:
                        append_log("[!] Scan stopped by user.")
                        break
                else:
                    continue
                break
            append_log(f"[*] Scanned {files_scanned} file(s) under this folder"
                       + (f", {files_errored} unreadable" if files_errored else "")
                       + (f", {len(dirs_unreadable)} subfolder(s) could not be listed" if dirs_unreadable else "") + ".")
            for err in dirs_unreadable[:10]:
                append_log(f"[!] Could not list {getattr(err, 'filename', '?')}: {getattr(err, 'strerror', err)}")
            if folder_walk_capped:
                append_log(f"[!] Stopped after {TRIAGE_FOLDER_MAX_FILES} files - this folder holds more "
                           f"than this scan will read, so the result is NOT a complete view of it.")
        else:
            with open_media(source) as source_stream:
                if not _scan_stream(source_stream):
                    append_log("[!] Scan stopped by user.")

        update_job(transferred_bytes=bytes_read)

        total_hits = 0
        for name, matches in results.items():
            out_path = os.path.join(dest_dir, f"{name}.txt")
            with open(out_path, 'w') as out_f:
                for val in sorted(matches):
                    out_f.write(val.decode('utf-8', errors='replace') + "\n")
            total_hits += len(matches)
            note = " (capped)" if truncated[name] else ""
            append_log(f"[+] {resolve_scan_category_label(name)}: {len(matches)} unique match(es){note} -> {out_path}")

        # Record the hits into the case's own analysis index (2026-09-16).
        # File Explorer's quick scan and the in-image scan have always done
        # this; THIS worker - the only one that can use keyword lists, and the
        # one an examiner reaches for to scan a whole device or folder - never
        # did. Its results lived only in the .txt files it writes, so they
        # never reached File Views' Keyword Hits tree, the case Overview's
        # counts, or (now) the exported report's Analysis Results section. The
        # most thorough scan in the app was the one whose findings went
        # nowhere. Same shape as quick_triage_scan()'s own block, best-effort:
        # a failed index write must never turn a completed scan into a failure.
        if case_folder and total_hits:
            index_db_path = case_index_db_path(case_folder)
            if index_db_path:
                found_at = time.strftime("%Y-%m-%d %H:%M:%S")
                hit_rows = [
                    ('real_fs', None, None, None, source, name, val.decode('utf-8', errors='replace'), found_at)
                    for name, matches in results.items() for val in matches
                ]
                try:
                    conn = _case_index_connect(index_db_path)
                    conn.executemany(
                        "INSERT INTO triage_hits (source_type, image_path, fs_offset, inode, path, category, value, found_at) "
                        "VALUES (?,?,?,?,?,?,?,?)", hit_rows)
                    conn.commit()
                    conn.close()
                    append_log(f"[+] Indexed {len(hit_rows)} hit(s) into this case's analysis index - they now "
                               f"appear in File Views, the case Overview and the exported report.")
                except Exception as e:
                    append_log(f"[!] Scan results were written to {dest_dir}, but could not be added to the "
                               f"case's analysis index ({e}) - they will not appear in File Views or the report.")

        report_data["execution_time_seconds"] = round(time.time() - start_time, 2)
        report_data["triage_summary"] = {name: len(matches) for name, matches in results.items()}
        if os.path.isdir(source):
            # Recorded, not just logged - a folder scan's coverage is part of
            # what the result means, and an examiner reading the report later
            # cannot see the job log.
            report_data["triage_scan_coverage"] = {
                "files_scanned": files_scanned,
                "files_unreadable": files_errored,
                "folders_unreadable": len(dirs_unreadable),
                "file_limit_reached": folder_walk_capped,
            }

        if snapshot_job()["status"] == "Stopped":
            report_data["acquisition_status"] = "STOPPED"
        elif source_read_problem:
            update_job(status="Failed")
            append_log(f"[-] Incomplete scan: {source_read_problem}. The {total_hits} match(es) found are real, "
                       f"but the rest of the device was never searched.")
            report_data["acquisition_status"] = "FAILED"
            report_data["error"] = f"Incomplete scan: {source_read_problem}"
        else:
            update_job(status="Completed Successfully", progress_percent=100.0)
            append_log(f"[+] Triage scan completed. {total_hits} total unique matches across all categories.")
            report_data["acquisition_status"] = "COMPLETED"

        _write_report(report_file_path, report_data, append_log)

    except Exception as e:
        update_job(status="Failed")
        append_log(f"[-] Execution Exception: {str(e)}")
        # Never leave the report at IN_PROGRESS after a crash (2026-09-27).
        report_data["acquisition_status"] = "FAILED"
        report_data["error"] = str(e)
        _write_report(report_file_path, report_data, append_log)

    finally:
        update_job(active=False)
        clear_active_proc()


# The carvers read a file's raw bytes, so an E01 would be searched compressed and
# "recover" next to nothing - reported as a clean result.
E01_NOT_CARVABLE = ("This tool cannot read inside an E01 image. In File Explorer, right-click the image and choose "
                    "Convert Image Format to make a raw (.dd) copy, then recover from that copy.")


def _recovery_destination_problem(dest_path, source):
    """Why a recovery destination must be refused, or None (2026-10-09).
    Acquisition already refuses both; recovery did not, so the default `/mnt`
    (the station's own SD card when no share is mounted there) took a
    multi-hour carve until the card was full, and a destination on the very
    drive being carved overwrote the deleted data being recovered."""
    if dest_path == EVIDENCE_ROOT:
        return (f"Choose a case folder (or another folder) inside {EVIDENCE_ROOT} as the destination - "
                f"recovered files are never written straight into {EVIDENCE_ROOT}.")
    if is_valid_block_device(source) and destination_is_on_source_device(dest_path, source):
        return (f"The destination {dest_path} is on {source} itself - recovered files can never be written "
                f"onto the drive being recovered from. Choose a destination on different storage.")
    # A source drive whose write blocker is off or unconfirmed (2026-11-20);
    # image-file sources are not checked.
    return source_write_block_problem(source)


# --- File Carving / Recovery (PhotoRec) ---
@recovery_bp.route('/api/recovery/start_photorec', methods=['POST'])
@requires_auth
@requires_permission('recovery')
def start_photorec():
    with job_lock:
        if current_job["active"]:
            return jsonify({"error": "An acquisition job is already running."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    source_raw = req.get('source', '')
    dest_path = safe_path(str(req.get('destination') or EVIDENCE_ROOT).strip())
    # Refuse to land NEW evidence in a case the examiner has already
    # marked Closed/Archived (2026-09-16). Placed here rather than after
    # the `if not dest_path` check below so the insertion point is
    # identical in all 13 start routes; case_status_blocking_new_work()
    # returns None for a None path, so a genuinely bad destination still
    # falls through to that check's own 400.
    blocking_case_status = case_status_blocking_new_work(dest_path)
    if blocking_case_status:
        update_job(active=False)
        return jsonify({"error": f"This case is marked {blocking_case_status}. Re-open it from the "
                                  f"Case Manager before recording new evidence against it, or choose a "
                                  f"different destination."}), 409
    metadata = req.get('metadata', {})

    # Source can be either a whole-disk device (recovering directly from a
    # damaged drive) or an already-sandboxed image file (recovering from a
    # .dd/.img acquired earlier, e.g. after a ddrescue pass) - never an
    # arbitrary path outside EVIDENCE_ROOT either way.
    if is_valid_block_device(source_raw) and os.path.exists(source_raw):
        source = source_raw
    else:
        source = safe_path(source_raw)
        if not source or not os.path.isfile(source):
            update_job(active=False)
            return jsonify({"error": f"Source '{source_raw}' is not a recognized device or a valid image file in the permitted evidence directory."}), 400
        if is_ewf(source):
            update_job(active=False)
            return jsonify({"error": E01_NOT_CARVABLE}), 400

    if not dest_path:
        update_job(active=False)
        return jsonify({"error": "Destination path is outside the permitted evidence directory."}), 400
    _dest_problem = _recovery_destination_problem(dest_path, source)
    if _dest_problem:
        update_job(active=False)
        return jsonify({"error": _dest_problem}), 400

    # sanitize_case_slug(), not a raw metadata.get() - see the matching
    # comment in routes/acquisition.py's start_logical_acquisition() for why
    # (a review pass found this exact unguarded pattern at 9 call sites
    # across both files, all fixed the same way).
    case_num = sanitize_case_slug(metadata.get('case_number')) or 'UNASSIGNED'
    evidence_id = resolve_evidence_id(metadata, dest_path, case_num, source=source)
    base_name = f"{case_num}_{evidence_id}_photorec"
    job_dest_dir = os.path.join(dest_path, base_name)
    # Never run into an earlier run's output (2026-10-02) - including the
    # job_dest_dir.N folders PhotoRec used to create beside it.
    if os.path.lexists(job_dest_dir) or glob.glob(glob.escape(job_dest_dir) + ".[0-9]*"):
        update_job(active=False)
        return jsonify({"error": f"{job_dest_dir} (or an earlier run's {base_name}.N folder) already exists - "
                                 f"rename or move it, or change the Evidence ID, before starting. Nothing was "
                                 f"overwritten."}), 409

    try:
        os.makedirs(job_dest_dir)
    except Exception as e:
        update_job(active=False)
        return jsonify({"error": f"Destination path {job_dest_dir} is inaccessible: {str(e)}"}), 400

    update_job(
        format="photorec", progress_percent=0.0, speed_mbps=0.0,
        transferred_bytes=0, total_bytes=0, status="Initializing...",
        log=f"[*] Initializing PhotoRec recovery from {source} -> {job_dest_dir}..."
    )

    report_data = {
        "tool": "photorec",
        "case_metadata": metadata,
        "acquisition_parameters": {
            "method": "photorec (file carving)",
            "source": source,
            "output_destination": job_dest_dir,
        },
        "attachments": {"files": [], "reference_urls": []},
        "acquisition_status": "IN_PROGRESS",
        "timestamp_start": time.strftime("%Y-%m-%d %H:%M:%S")
    }
    report_target = build_report_target(dest_path, job_dest_dir, base_name)
    write_initial_report(report_target, report_data)

    thread = threading.Thread(
        target=execution_worker_photorec,
        args=(source, job_dest_dir, report_target, report_data)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("photorec_start", {"source": source, "destination": job_dest_dir})
    return jsonify({"success": True, "message": "PhotoRec recovery started."})


@recovery_bp.route('/api/recovery/start_extundelete', methods=['POST'])
@requires_auth
@requires_permission('recovery')
def start_extundelete():
    with job_lock:
        if current_job["active"]:
            return jsonify({"error": "An acquisition job is already running."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    source_raw = req.get('source', '')
    dest_path = safe_path(str(req.get('destination') or EVIDENCE_ROOT).strip())
    # Refuse to land NEW evidence in a case the examiner has already
    # marked Closed/Archived (2026-09-16). Placed here rather than after
    # the `if not dest_path` check below so the insertion point is
    # identical in all 13 start routes; case_status_blocking_new_work()
    # returns None for a None path, so a genuinely bad destination still
    # falls through to that check's own 400.
    blocking_case_status = case_status_blocking_new_work(dest_path)
    if blocking_case_status:
        update_job(active=False)
        return jsonify({"error": f"This case is marked {blocking_case_status}. Re-open it from the "
                                  f"Case Manager before recording new evidence against it, or choose a "
                                  f"different destination."}), 409
    metadata = req.get('metadata', {})

    if is_valid_block_device(source_raw) and os.path.exists(source_raw):
        source = source_raw
    else:
        source = safe_path(source_raw)
        if not source or not os.path.isfile(source):
            update_job(active=False)
            return jsonify({"error": f"Source '{source_raw}' is not a recognized device or a valid image file in the permitted evidence directory."}), 400
        if is_ewf(source):
            update_job(active=False)
            return jsonify({"error": E01_NOT_CARVABLE}), 400

    if not dest_path:
        update_job(active=False)
        return jsonify({"error": "Destination path is outside the permitted evidence directory."}), 400
    _dest_problem = _recovery_destination_problem(dest_path, source)
    if _dest_problem:
        update_job(active=False)
        return jsonify({"error": _dest_problem}), 400

    case_num = sanitize_case_slug(metadata.get('case_number')) or 'UNASSIGNED'
    evidence_id = resolve_evidence_id(metadata, dest_path, case_num, source=source)
    base_name = f"{case_num}_{evidence_id}_extundelete"
    job_dest_dir = os.path.join(dest_path, base_name)
    # extundelete writes RECOVERED_FILES/ inside it, merging into (and
    # overwriting same-named files of) an earlier run's output (2026-10-02).
    if os.path.lexists(job_dest_dir):
        update_job(active=False)
        return jsonify({"error": f"{job_dest_dir} already exists - rename or move it, or change the Evidence "
                                 f"ID, before starting. Nothing was overwritten."}), 409

    try:
        # Must pre-create (unlike foremost/scalpel below) - extundelete is
        # launched with cwd=job_dest_dir, which requires the directory to
        # already exist.
        os.makedirs(job_dest_dir)
    except Exception as e:
        update_job(active=False)
        return jsonify({"error": f"Destination path {job_dest_dir} is inaccessible: {str(e)}"}), 400

    update_job(
        format="extundelete", progress_percent=0.0, speed_mbps=0.0,
        transferred_bytes=0, total_bytes=0, status="Initializing...",
        log=f"[*] Initializing extundelete recovery from {source} -> {job_dest_dir}..."
    )

    report_data = {
        "tool": "extundelete",
        "case_metadata": metadata,
        "acquisition_parameters": {
            "method": "extundelete (ext2/3/4 journal-based deleted file recovery)",
            "source": source,
            "output_destination": job_dest_dir,
        },
        "attachments": {"files": [], "reference_urls": []},
        "acquisition_status": "IN_PROGRESS",
        "timestamp_start": time.strftime("%Y-%m-%d %H:%M:%S")
    }
    report_target = build_report_target(dest_path, job_dest_dir, base_name)
    write_initial_report(report_target, report_data)

    thread = threading.Thread(
        target=execution_worker_extundelete,
        args=(source, job_dest_dir, report_target, report_data)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("extundelete_start", {"source": source, "destination": job_dest_dir})
    return jsonify({"success": True, "message": "extundelete recovery started."})


@recovery_bp.route('/api/recovery/start_foremost', methods=['POST'])
@requires_auth
@requires_permission('recovery')
def start_foremost():
    with job_lock:
        if current_job["active"]:
            return jsonify({"error": "An acquisition job is already running."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    source_raw = req.get('source', '')
    dest_path = safe_path(str(req.get('destination') or EVIDENCE_ROOT).strip())
    # Refuse to land NEW evidence in a case the examiner has already
    # marked Closed/Archived (2026-09-16). Placed here rather than after
    # the `if not dest_path` check below so the insertion point is
    # identical in all 13 start routes; case_status_blocking_new_work()
    # returns None for a None path, so a genuinely bad destination still
    # falls through to that check's own 400.
    blocking_case_status = case_status_blocking_new_work(dest_path)
    if blocking_case_status:
        update_job(active=False)
        return jsonify({"error": f"This case is marked {blocking_case_status}. Re-open it from the "
                                  f"Case Manager before recording new evidence against it, or choose a "
                                  f"different destination."}), 409
    metadata = req.get('metadata', {})

    if is_valid_block_device(source_raw) and os.path.exists(source_raw):
        source = source_raw
    else:
        source = safe_path(source_raw)
        if not source or not os.path.isfile(source):
            update_job(active=False)
            return jsonify({"error": f"Source '{source_raw}' is not a recognized device or a valid image file in the permitted evidence directory."}), 400
        if is_ewf(source):
            update_job(active=False)
            return jsonify({"error": E01_NOT_CARVABLE}), 400

    if not dest_path:
        update_job(active=False)
        return jsonify({"error": "Destination path is outside the permitted evidence directory."}), 400
    _dest_problem = _recovery_destination_problem(dest_path, source)
    if _dest_problem:
        update_job(active=False)
        return jsonify({"error": _dest_problem}), 400

    case_num = sanitize_case_slug(metadata.get('case_number')) or 'UNASSIGNED'
    evidence_id = resolve_evidence_id(metadata, dest_path, case_num, source=source)
    base_name = f"{case_num}_{evidence_id}_foremost"
    job_dest_dir = os.path.join(dest_path, base_name)
    # Deliberately NOT pre-created - foremost refuses to run if its output
    # directory already exists. The report lives in the parent dest_path
    # instead, since job_dest_dir won't exist until foremost itself creates it.

    # Pre-check the exact collision this can't avoid otherwise (found
    # missing in a review pass) - start_logical_acquisition()/
    # start_image_conversion() (routes/acquisition.py) both already check
    # for this same class of collision and return a clear 409 before ever
    # starting a job; foremost/scalpel instead let the job start, let
    # foremost itself refuse a few seconds later, and surface only its own
    # raw stderr line buried in the job log.
    if os.path.exists(job_dest_dir):
        update_job(active=False)
        return jsonify({"error": f"{job_dest_dir} already exists - foremost refuses to run with a pre-existing output directory. Rename/remove it, or change the Evidence ID, before starting."}), 409

    update_job(
        format="foremost", progress_percent=0.0, speed_mbps=0.0,
        transferred_bytes=0, total_bytes=0, status="Initializing...",
        log=f"[*] Initializing foremost recovery from {source} -> {job_dest_dir}..."
    )

    report_data = {
        "tool": "foremost",
        "case_metadata": metadata,
        "acquisition_parameters": {
            "method": "foremost (signature-based file carving)",
            "source": source,
            "output_destination": job_dest_dir,
        },
        "attachments": {"files": [], "reference_urls": []},
        "acquisition_status": "IN_PROGRESS",
        "timestamp_start": time.strftime("%Y-%m-%d %H:%M:%S")
    }
    report_target = build_report_target(dest_path, dest_path, base_name)
    write_initial_report(report_target, report_data)

    thread = threading.Thread(
        target=execution_worker_foremost,
        args=(source, job_dest_dir, report_target, report_data)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("foremost_start", {"source": source, "destination": job_dest_dir})
    return jsonify({"success": True, "message": "foremost recovery started."})


@recovery_bp.route('/api/recovery/start_scalpel', methods=['POST'])
@requires_auth
@requires_permission('recovery')
def start_scalpel():
    with job_lock:
        if current_job["active"]:
            return jsonify({"error": "An acquisition job is already running."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    source_raw = req.get('source', '')
    dest_path = safe_path(str(req.get('destination') or EVIDENCE_ROOT).strip())
    # Refuse to land NEW evidence in a case the examiner has already
    # marked Closed/Archived (2026-09-16). Placed here rather than after
    # the `if not dest_path` check below so the insertion point is
    # identical in all 13 start routes; case_status_blocking_new_work()
    # returns None for a None path, so a genuinely bad destination still
    # falls through to that check's own 400.
    blocking_case_status = case_status_blocking_new_work(dest_path)
    if blocking_case_status:
        update_job(active=False)
        return jsonify({"error": f"This case is marked {blocking_case_status}. Re-open it from the "
                                  f"Case Manager before recording new evidence against it, or choose a "
                                  f"different destination."}), 409
    metadata = req.get('metadata', {})

    if is_valid_block_device(source_raw) and os.path.exists(source_raw):
        source = source_raw
    else:
        source = safe_path(source_raw)
        if not source or not os.path.isfile(source):
            update_job(active=False)
            return jsonify({"error": f"Source '{source_raw}' is not a recognized device or a valid image file in the permitted evidence directory."}), 400
        if is_ewf(source):
            update_job(active=False)
            return jsonify({"error": E01_NOT_CARVABLE}), 400

    if not dest_path:
        update_job(active=False)
        return jsonify({"error": "Destination path is outside the permitted evidence directory."}), 400
    _dest_problem = _recovery_destination_problem(dest_path, source)
    if _dest_problem:
        update_job(active=False)
        return jsonify({"error": _dest_problem}), 400

    case_num = sanitize_case_slug(metadata.get('case_number')) or 'UNASSIGNED'
    evidence_id = resolve_evidence_id(metadata, dest_path, case_num, source=source)
    base_name = f"{case_num}_{evidence_id}_scalpel"
    job_dest_dir = os.path.join(dest_path, base_name)
    # Deliberately NOT pre-created - same reason as foremost above.

    # Same pre-check as start_foremost() above - see its comment for why.
    if os.path.exists(job_dest_dir):
        update_job(active=False)
        return jsonify({"error": f"{job_dest_dir} already exists - scalpel refuses to run with a pre-existing output directory. Rename/remove it, or change the Evidence ID, before starting."}), 409

    update_job(
        format="scalpel", progress_percent=0.0, speed_mbps=0.0,
        transferred_bytes=0, total_bytes=0, status="Initializing...",
        log=f"[*] Initializing scalpel recovery from {source} -> {job_dest_dir}..."
    )

    report_data = {
        "tool": "scalpel",
        "case_metadata": metadata,
        "acquisition_parameters": {
            "method": "scalpel (signature-based file carving)",
            "source": source,
            "output_destination": job_dest_dir,
        },
        "attachments": {"files": [], "reference_urls": []},
        "acquisition_status": "IN_PROGRESS",
        "timestamp_start": time.strftime("%Y-%m-%d %H:%M:%S")
    }
    report_target = build_report_target(dest_path, dest_path, base_name)
    write_initial_report(report_target, report_data)

    thread = threading.Thread(
        target=execution_worker_scalpel,
        args=(source, job_dest_dir, report_target, report_data)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("scalpel_start", {"source": source, "destination": job_dest_dir})
    return jsonify({"success": True, "message": "scalpel recovery started."})


@recovery_bp.route('/api/recovery/start_triage_scan', methods=['POST'])
@requires_auth
@requires_permission('recovery')
def start_triage_scan():
    with job_lock:
        if current_job["active"]:
            return jsonify({"error": "An acquisition job is already running."}), 400
        current_job["active"] = True
        mark_job_slot_claimed()

    req = request.get_json() or {}
    source_raw = req.get('source', '')
    dest_path = safe_path(str(req.get('destination') or EVIDENCE_ROOT).strip())
    # Refuse to land NEW evidence in a case the examiner has already
    # marked Closed/Archived (2026-09-16). Placed here rather than after
    # the `if not dest_path` check below so the insertion point is
    # identical in all 13 start routes; case_status_blocking_new_work()
    # returns None for a None path, so a genuinely bad destination still
    # falls through to that check's own 400.
    blocking_case_status = case_status_blocking_new_work(dest_path)
    if blocking_case_status:
        update_job(active=False)
        return jsonify({"error": f"This case is marked {blocking_case_status}. Re-open it from the "
                                  f"Case Manager before recording new evidence against it, or choose a "
                                  f"different destination."}), 409
    metadata = req.get('metadata', {})
    keyword_list_ids = req.get('keyword_list_ids') or []

    # A FOLDER is a valid source too (2026-09-16). It previously was not, which
    # meant no keyword list could be run against a Logical Acquisition, a
    # mobile pull or a Live Collection import - most of what this app produces -
    # since this route is the only place keyword lists are selectable at all.
    # The old rejection also mis-stated the reason: a folder inside the evidence
    # store was refused as "not ... in the permitted evidence directory", which
    # reads as a sandbox/permissions problem rather than a wrong source type.
    if is_valid_block_device(source_raw) and os.path.exists(source_raw):
        source = source_raw
    else:
        source = safe_path(source_raw)
        if not source:
            update_job(active=False)
            return jsonify({"error": f"Source '{source_raw}' is not a recognized device, and is not inside "
                                     f"the permitted evidence directory."}), 400
        if not os.path.isfile(source) and not os.path.isdir(source):
            update_job(active=False)
            return jsonify({"error": f"Source '{source_raw}' does not exist - point this at a device, an "
                                     f"acquired image, a single file, or a folder of acquired files."}), 400

    if not dest_path:
        update_job(active=False)
        return jsonify({"error": "Destination path is outside the permitted evidence directory."}), 400
    _dest_problem = _recovery_destination_problem(dest_path, source)
    if _dest_problem:
        update_job(active=False)
        return jsonify({"error": _dest_problem}), 400

    case_num = sanitize_case_slug(metadata.get('case_number')) or 'UNASSIGNED'
    evidence_id = resolve_evidence_id(metadata, dest_path, case_num, source=source)
    base_name = f"{case_num}_{evidence_id}_triagescan"
    job_dest_dir = os.path.join(dest_path, base_name)
    # A second scan with the same IDs rewrote emails.txt etc. over the first
    # run's results while the case index kept the first run's rows
    # (2026-09-27) - the same never-overwrite rule as acquisitions.
    if os.path.lexists(job_dest_dir):
        update_job(active=False)
        return jsonify({"error": f"{base_name} already exists in this folder - use a different Evidence ID, or "
                                  f"choose another destination. Earlier results are never overwritten."}), 409

    total_bytes = 0
    try:
        if is_valid_block_device(source):
            res = subprocess.run(priv_argv("blockdev-getsize", source, legacy=["sudo", "/usr/sbin/blockdev", "--getsize64", source]), capture_output=True, text=True)
            if res.returncode == 0:
                total_bytes = int(res.stdout.strip())
        elif os.path.isdir(source):
            # Sized up front so the progress bar means something - bounded by
            # the same file cap the scan itself uses, so this can't become a
            # long walk of its own before the job even starts.
            seen = 0
            for root, dirs, fnames in os.walk(source):
                dirs[:] = [d for d in dirs if not is_bulk_tool_output_dir(d)]
                for fname in fnames:
                    if seen >= TRIAGE_FOLDER_MAX_FILES:
                        break
                    fpath = os.path.join(root, fname)
                    if os.path.islink(fpath) or not os.path.isfile(fpath):
                        continue
                    total_bytes += os.path.getsize(fpath)
                    seen += 1
                if seen >= TRIAGE_FOLDER_MAX_FILES:
                    break
        else:
            total_bytes = media_size(source)
    except Exception:
        pass

    update_job(
        format="triage_scan", progress_percent=0.0, speed_mbps=0.0,
        transferred_bytes=0, total_bytes=total_bytes, status="Initializing...",
        log=f"[*] Initializing triage scan of {source} -> {job_dest_dir}..."
    )

    report_data = {
        "tool": "triage_scan",
        "case_metadata": metadata,
        "acquisition_parameters": {
            "method": "built-in triage scan (emails/URLs/IPs/card-like numbers/phone numbers)",
            "source": source,
            "output_destination": job_dest_dir,
        },
        "attachments": {"files": [], "reference_urls": []},
        "acquisition_status": "IN_PROGRESS",
        "timestamp_start": time.strftime("%Y-%m-%d %H:%M:%S")
    }
    report_target = build_report_target(dest_path, dest_path, base_name)
    write_initial_report(report_target, report_data)

    thread = threading.Thread(
        target=execution_worker_triage_scan,
        # dest_path is the case folder itself whenever a case is active (every
        # tab prefills it that way); case_consolidated_path() is what decides
        # whether it really is one, so a no-case scan passes None and simply
        # doesn't index.
        args=(source, job_dest_dir, report_target, report_data, total_bytes, keyword_list_ids,
              dest_path if case_consolidated_path(dest_path) else None)
    )
    thread.daemon = True
    thread.start()

    log_chain_of_custody("triage_scan_start", {"source": source, "destination": job_dest_dir})
    return jsonify({"success": True, "message": "Triage scan started."})


# --- TestDisk: Read-Only Partition Analysis ---
@recovery_bp.route('/api/recovery/testdisk_analyze', methods=['POST'])
@requires_auth
@requires_permission('recovery')
def testdisk_analyze():
    req = request.get_json() or {}
    source_raw = req.get('source', '')
    # Not while another job runs (2026-10-02): it reads the same devices an
    # acquisition may be imaging, outside the one-job-at-a-time slot.
    if snapshot_job().get("active"):
        return jsonify({"success": False, "error": "Another job is running station-wide - wait for it to finish "
                                                   "or stop it first."}), 409

    if is_valid_block_device(source_raw) and os.path.exists(source_raw):
        source = source_raw
    else:
        source = safe_path(source_raw)
        if not source or not os.path.isfile(source):
            return jsonify({"success": False, "error": f"Source '{source_raw}' is not a recognized device or a valid image file in the permitted evidence directory."}), 400

    try:
        # -l is TestDisk's dedicated read-only partition listing flag - a
        # genuinely separate, simpler command from the /cmd scripting
        # syntax (which supports write-capable actions like rebuildbs).
        # Using -l specifically, rather than /cmd with a hand-picked
        # read-only subset of keywords, means this can never accidentally
        # grow a write action later - the flag itself is incapable of one.
        # Root only for a raw device; an image file is this account's own and
        # is read without it (2026-10-02).
        cmd = (['sudo', '/usr/bin/testdisk', '-l', source] if is_valid_block_device(source_raw)
               else ['/usr/bin/testdisk', '-l', source])
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        output = res.stdout.strip() or res.stderr.strip() or "[no output]"
        log_chain_of_custody("testdisk_analyze", {"source": source, "exit_code": res.returncode})
        if res.returncode != 0:
            # A failed listing used to come back as success with whatever it
            # printed - read as "this is the partition table".
            return jsonify({"success": False, "source": source, "output": output,
                            "error": f"testdisk failed (exit {res.returncode}) - its output is shown, but it is "
                                     f"not a partition listing."}), 500
        return jsonify({"success": True, "source": source, "output": output})
    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "error": "testdisk timed out."}), 500
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500
