"""Shared single-job state (current_job/active_proc), the generic
subprocess-streaming engine, and the per-case report-write helpers every
execution_worker_* function in routes/acquisition.py, routes/mobile.py,
and routes/recovery.py depends on.

Part of the app.py -> core/ + routes/ split - pure code motion, with one
deliberate, load-bearing fix: `active_proc` used to be a bare module-level
global, reassigned via `global active_proc; active_proc = ...` inside 9
different execution_worker_* functions' `finally` blocks and read directly
by stop_imaging() - all of which now live in different routes/*.py files.
A bare `from core.jobs import active_proc` in another module creates an
independent local name binding at import time; `global active_proc;
active_proc = None` inside a worker living in, say, routes/mobile.py would
then rebind routes.mobile's OWN attribute, never touching the real
core.jobs.active_proc - silently breaking stop_imaging()'s ability to kill
the actual running process. Fixed by never exporting `active_proc` as an
importable name at all - only get_active_proc()/set_active_proc()/
clear_active_proc() accessor functions, mirroring the existing
update_job()/snapshot_job() pattern already used for current_job. Every
caller outside this module goes through those. See the dated CLAUDE.md
entry for this refactor for the full rationale.
"""
import os
import re
import pwd
import time
import json
import uuid
import fcntl
import tempfile
import subprocess
import threading

from core.paths import case_consolidated_path
from core.priv import priv_argv, priv_available
from core.case_file import (  # re-exported: many modules import these from core.jobs
    CaseFileUnreadable, _case_file_stub, _read_case_file, read_case_file_or_stub,
    _write_case_file, case_write_lock, CaseWriteBusy, serialize_case_writes, is_case_record_path,
)

# Guards access to the shared current_job / active_proc state, which is
# written from the background acquisition thread and read/written from
# request-handling threads.
job_lock = threading.Lock()

_suppress_active_false = False  # see begin/end_suppress_active_false() below

# Stale-worker guard (2026-09-23 review). stop_imaging() releases the slot
# at once, but the stopped job's worker thread keeps running for a while
# (killing its process, hashing a partial output, fsync, writing its report)
# and then ends with update_job(active=False) + clear_active_proc(). If a new
# job had been started in the meantime, that released the NEW job's slot -
# letting a third job start alongside it - dropped its process handle so
# Stop could no longer kill it, and overwrote its live log/progress. Each
# claim bumps _slot_generation (mark_job_slot_claimed); a background thread
# remembers the generation current when it first touched the job, and once
# that generation is superseded its job-state writes are ignored. Request
# threads (pooled, reused across requests) are never gated.
_worker_generation = threading.local()


def _is_stale_worker_thread():
    """Caller must hold job_lock. Only gates background threads: every job
    worker is a fresh threading.Thread (no pools anywhere in this app), so a
    thread's first job-state write binds it to the job it belongs to. The
    main thread (tests, startup) and request threads are never gated."""
    if threading.current_thread() is threading.main_thread():
        return False
    try:
        from flask import has_request_context
        if has_request_context():
            return False
    except ImportError:
        pass
    current = current_job.get('_slot_generation', 0)
    mine = getattr(_worker_generation, 'gen', None)
    if mine is None:
        _worker_generation.gen = current
        return False
    return mine != current


def update_job(**kwargs):
    """Atomically update one or more fields of the shared current_job dict.

    While _suppress_active_false is set, an incoming active=False is
    silently dropped from this call (every other field still updates
    normally) - built for Auto Analyze (routes/auto_analyze.py), which
    needs to run several existing execution_worker_* functions
    sequentially inside ONE continuously-held job-slot claim. Each of
    those workers already ends with its own `finally: update_job
    (active=False)`, correct and unchanged for their normal standalone
    use - calling one directly from inside Auto Analyze's own job would
    otherwise release the shared slot after the first step, ending the
    whole orchestrated run early. A plain module-level bool (not
    threading.local) is safe here specifically because job_lock already
    serializes the entire app down to one active job at a time - there is
    never a second thread that could race this flag."""
    with job_lock:
        if _is_stale_worker_thread():
            # Superseded by Stop rather than by a newer job (2026-10-02
            # review): the stopped worker may still append to the log - a
            # phone extraction's device restore, a partial-output hash - and
            # release the slot when it really ends. Auto Analyze holds the
            # slot through Stop (suppression below) and its closing
            # active=False was being dropped here, so the station stayed
            # "busy" until Stop was pressed a second time. Its status and
            # progress writes are still dropped, so "Stopped" can't be
            # overwritten by "Completed Successfully".
            if not _superseded_by_stop_only():
                return
            kwargs = {k: v for k, v in kwargs.items()
                      if k == 'log' or (k == 'active' and v is False)}
            if not kwargs:
                return
        if _suppress_active_false and kwargs.get('active') is False:
            kwargs = {k: v for k, v in kwargs.items() if k != 'active'}
        # Lost-case-record warnings stay pinned to the top of the log for the
        # rest of the job: every worker rebuilds 'log' wholesale from its own
        # buffer, which would otherwise erase them on the next line.
        if getattr(_worker_generation, 'gen', None) is not None:
            # Which job these fields describe. A page polls every 2 s, so a job
            # that starts and ends between two polls is only noticed by this.
            current_job['job_seq'] = _worker_generation.gen
        warnings = current_job.get('_case_record_warnings')
        if warnings and 'log' in kwargs:
            kwargs['log'] = "\n".join(warnings) + "\n" + (kwargs['log'] or '')
        current_job.update(kwargs)
        if kwargs.get('active') is False:
            current_job.pop('_case_record_warnings', None)

def mark_job_slot_claimed():
    """Called by every start route right after it claims the job slot
    (current_job["active"] = True) - records that THIS request owns the claim,
    so app.py's release_leaked_job_slot() can hand the slot back if the
    request then dies with a 5xx before its worker starts (2026-09-23: one
    POST with "destination": null crashed after the claim and wedged the
    whole station until restart - reproduced live). Outside a request (a
    worker thread, a test calling a function directly) this is a no-op."""
    # Always called while the caller holds job_lock (right after it set
    # current_job["active"] = True), so this plain dict update is safe.
    current_job['_slot_generation'] = current_job.get('_slot_generation', 0) + 1
    try:
        from flask import g
        g._job_slot_claimed = True
        g._job_slot_generation = current_job['_slot_generation']
    except RuntimeError:
        pass


def supersede_stopped_job():
    """Called by stop_imaging() once it has marked the job Stopped: bumps the
    slot generation so the stopped worker's later status/progress writes are
    ignored (2026-09-27 review), while remembering that it was Stop - not a
    newer job - that superseded it (see _superseded_by_stop_only()). A second
    Stop on the same job leaves that record alone."""
    with job_lock:
        gen = current_job.get('_slot_generation', 0)
        if current_job.get('_stop_superseded_generation') == gen:
            return
        current_job['_stopped_generation'] = gen
        current_job['_slot_generation'] = gen + 1
        current_job['_stop_superseded_generation'] = gen + 1


def _superseded_by_stop_only():
    """Caller holds job_lock and has established this thread is stale. True
    when its job was superseded by Stop and no newer job has claimed the slot
    since - so it still owns the slot it holds."""
    mine = getattr(_worker_generation, 'gen', None)
    return (mine is not None
            and mine == current_job.get('_stopped_generation')
            and current_job.get('_slot_generation') == current_job.get('_stop_superseded_generation'))


def begin_suppress_active_false():
    global _suppress_active_false
    _suppress_active_false = True

def end_suppress_active_false():
    global _suppress_active_false
    _suppress_active_false = False

def job_stop_requested():
    """For pure-Python job workers (no subprocess for Stop to kill): True once
    the examiner pressed Stop, or a newer job has taken the slot. Checked
    between files, so a stopped walk ends within one file instead of running
    on beside the next job (stop_imaging() releases the slot at once)."""
    with job_lock:
        return current_job.get('status') == 'Stopped' or _is_stale_worker_thread()


def snapshot_job():
    """Return a consistent point-in-time copy of current_job for reading."""
    with job_lock:
        return dict(current_job)

def poll_directory_size(path):
    """Ground-truth bytes-on-disk for a file or directory tree, used as a
    progress proxy for tools that don't report a parseable percentage.
    Shared by mobile and recovery workers (routes/mobile.py,
    routes/recovery.py) - lives here rather than in either routes/*.py
    file so neither has to import it from the other."""
    try:
        if os.path.isfile(path):
            return os.path.getsize(path)
        total = 0
        for root, _dirs, files in os.walk(path):
            for f in files:
                try:
                    total += os.path.getsize(os.path.join(root, f))
                except OSError:
                    pass
        return total
    except Exception:
        return 0


def _fsync_confirm_write(path):
    """A real, live-caught gap this closes (2026-09-06, found via Android
    bugreport/backup - see routes/mobile.py's _verify_android_single_file_
    output() and its own dated CLAUDE.md entry for the full investigation):
    the writing tool's own exit code, and even its own self-reported hash
    (computed while streaming, before it closes its output file), do NOT
    guarantee the resulting bytes have actually, durably landed on this
    station's own network-mounted evidence storage. A write can go through
    Linux's own page-cache buffering and return success from every angle
    the writing tool can see, while a LATER asynchronous flush to the real
    network server silently fails - with zero error surfaced anywhere in
    that scenario. Confirmed the mechanism directly, live, on this exact
    NFS mount: an `os.fsync()` call on a freshly-written file GENUINELY
    raises a real OSError when the destination storage can't confirm the
    write (reproduced live and unprompted while researching this fix, not
    a synthetic/forced test) - fsync forces the kernel to flush any
    pending dirty pages for this file's inode NOW and wait for a real,
    definitive answer, rather than deferring it to whenever the kernel
    gets around to it. Works on a read-only file descriptor (confirmed
    directly - fsync flushes dirty pages associated with the inode itself,
    not tied to which fd's own writes produced them), so this never needs
    write access to the file. Returns (True, None) on a confirmed,
    durable write, or (False, "reason") if the storage genuinely could
    not confirm it - never raises.

    Originally routes/acquisition.py-local (built for its own dc3dd/
    dcfldd/plain-dd/E01/ddrescue/AFF path); moved here (2026-09-06) once a
    second call site (a directory-of-many-files variant, immediately
    below) was needed by routes/mobile.py and routes/recovery.py too -
    the same "shared cross-routes/*.py helper lives in core/jobs.py"
    convention poll_directory_size() above already established."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as e:
        return False, f"could not open the output file to confirm its write: {e}"
    try:
        os.fsync(fd)
        return True, None
    except OSError as e:
        return False, (f"the destination storage could not confirm this file's write completed ({e}) - "
                        "this can happen under a transient stall on network-mounted evidence storage, "
                        "even though the acquisition tool itself reported success")
    finally:
        os.close(fd)


# Same cap-then-disclose convention already used elsewhere in this app for
# an unbounded directory walk (e.g. IMAGE_HASH_MAX_FILES, LOGICAL_ACQ_MAX_
# FILES) - a phone's own DCIM folder or a PhotoRec/foremost/scalpel carve
# can legitimately produce many thousands of files, and each fsync() is a
# real syscall that can block on genuine NFS round-trip latency (confirmed
# live on this station, real multi-second-to-minutes stalls), so this
# can't be truly unbounded without risking a job that never finishes.
FSYNC_CONFIRM_TREE_MAX_FILES = 20000


def fsync_confirm_directory_tree(root_path, max_files=FSYNC_CONFIRM_TREE_MAX_FILES):
    """The many-files counterpart to _fsync_confirm_write() above - for an
    acquisition mode that writes a whole directory tree (Android `pull`,
    Logical Acquisition, a bulk file-carving tool's own carved output, Live
    Collection USB's own build/import steps) rather than one single output
    file, so a single fsync() on 'the output' has no one obvious target.

    Walks root_path and fsync-confirms every REGULAR file found (skips
    directories/symlinks/special files - nothing to durably confirm about
    those in this sense), capped at max_files so a legitimately huge tree
    can't turn one acquisition job into an unbounded one - the walk itself
    stops as soon as the cap is hit, not just the fsync loop, so this never
    silently costs more than the cap represents even in file-COUNTING time.

    Returns a dict, never raises:
        {"files_checked": int, "files_confirmed": int, "files_failed": int,
         "failed_examples": [relative_path, ...] (capped at 20),
         "capped": bool, "all_confirmed": bool}
    all_confirmed reflects only whether every file actually WALKED (up to
    the cap) confirmed cleanly - it does NOT also require the walk to be
    uncapped. Deliberate: a bulk file-carving tool (PhotoRec/foremost/
    scalpel) can legitimately, correctly recover well past this cap's own
    file count on a real, successful run, and treating "hit the cap" as
    equivalent to "a real failure" would falsely report a perfectly good
    large recovery as corrupted - worse than not checking completeness at
    all, since it would actively erode trust in a check that never found
    anything actually wrong. `capped` is exposed separately so a caller
    that wants to disclose "not every file was checked" can do so as an
    informational note, without it forcing a false failure on its own."""
    files_checked = 0
    files_confirmed = 0
    files_failed = 0
    failed_examples = []
    capped = False

    try:
        for dirpath, _dirs, filenames in os.walk(root_path):
            for name in filenames:
                if files_checked >= max_files:
                    capped = True
                    break
                full_path = os.path.join(dirpath, name)
                if not os.path.isfile(full_path) or os.path.islink(full_path):
                    continue
                files_checked += 1
                ok, _err = _fsync_confirm_write(full_path)
                if ok:
                    files_confirmed += 1
                else:
                    files_failed += 1
                    if len(failed_examples) < 20:
                        failed_examples.append(os.path.relpath(full_path, root_path))
            if capped:
                break
    except Exception:
        # A genuinely unreadable/vanished directory mid-walk - report what
        # was confirmed so far rather than losing it to an uncaught raise.
        pass

    return {
        "files_checked": files_checked,
        "files_confirmed": files_confirmed,
        "files_failed": files_failed,
        "failed_examples": failed_examples,
        "capped": capped,
        "all_confirmed": (files_failed == 0),
    }


# Global State for Live Acquisition Job
current_job = {
    "active": False,
    "format": "dd",
    "progress_percent": 0.0,
    "speed_mbps": 0.0,
    "transferred_bytes": 0,
    "total_bytes": 0,
    "status": "IDLE",
    "log": "[System initialized and idle. Ready for disk acquisition job.]"
}

# Never imported directly by other modules - see the accessor functions
# below and the module docstring for why.
active_proc = None

def get_active_proc():
    return active_proc

def set_active_proc(proc):
    global active_proc
    active_proc = proc

def clear_active_proc():
    global active_proc
    with job_lock:
        if _is_stale_worker_thread():
            return  # a stopped job's worker must not drop the NEW job's process handle
    active_proc = None

# A second tracked-process slot, added 2026-08-30 for physical/raw Android
# acquisition (routes/mobile.py's execution_worker_android_physical()) -
# the first worker in this app that chains TWO real subprocesses together
# (an `adb exec-out su -c dd` upstream source piped into a dc3dd/dcfldd
# downstream sink), rather than running exactly one. active_proc above
# keeps meaning "the dc3dd/dcfldd process" - what stop_imaging() and the
# existing progress-parsing code already expect there; this slot holds the
# upstream adb/su/dd process specifically. Same never-export-the-bare-name
# accessor discipline as active_proc, for the identical reason documented
# in this module's own docstring.
upstream_proc = None

def get_upstream_proc():
    return upstream_proc

def set_upstream_proc(proc):
    global upstream_proc
    upstream_proc = proc

def clear_upstream_proc():
    global upstream_proc
    upstream_proc = None

def _read_stream_loop(proc, on_line, on_poll=None, poll_interval=2.0):
    """Non-blockingly streams `proc`'s stdout line-by-line (ANSI-stripped)
    into on_line(clean_line) until it exits. Factored out of
    _stream_subprocess() (2026-08-30, pure extraction - no behavior change)
    so _stream_piped_subprocess() below can reuse the identical byte-
    buffer/line-split/non-blocking-fd logic without a second, drifting
    copy of it. Does NOT set/clear any active-proc slot and does NOT call
    proc.wait() - each caller still owns that, exactly as before this was
    factored out."""
    fd = proc.stdout.fileno()
    fl = fcntl.fcntl(fd, fcntl.F_GETFL)
    fcntl.fcntl(fd, fcntl.F_SETFL, fl | os.O_NONBLOCK)

    byte_buffer = b""
    last_poll = time.time()

    while True:
        time.sleep(0.1)
        try:
            raw_chunk = os.read(fd, 1024)
            if raw_chunk:
                byte_buffer += raw_chunk

                while b'\r' in byte_buffer or b'\n' in byte_buffer:
                    r_idx = byte_buffer.find(b'\r')
                    n_idx = byte_buffer.find(b'\n')
                    indices = [i for i in (r_idx, n_idx) if i != -1]
                    cut_idx = min(indices)

                    line_bytes = byte_buffer[:cut_idx]
                    byte_buffer = byte_buffer[cut_idx + 1:]

                    line_str = line_bytes.decode('utf-8', errors='ignore')
                    clean_line = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', line_str).replace('\r', '').strip()
                    if clean_line:
                        on_line(clean_line)

            elif proc.poll() is not None:
                break
        except (OSError, IOError):
            pass

        if on_poll and (time.time() - last_poll) >= poll_interval:
            try:
                on_poll()
            except Exception:
                pass
            last_poll = time.time()

# --- Direct Real-time Asynchronous Execution Engine ---
def _stream_subprocess(cmd, on_line, on_poll=None, poll_interval=2.0, cwd=None, stdin_yes=False):
    """
    Launch cmd, non-blockingly stream stdout+stderr line by line (ANSI-
    stripped) into on_line(clean_line), and return the finished Popen
    object. Sets the module-level active_proc so /api/stop_imaging can
    kill it. Shared by execution_worker (single-phase formats),
    execution_worker_aff (raw acquisition + AFF conversion phases), and
    the mobile workers.

    If on_poll is given, it's called every poll_interval seconds
    regardless of stdout activity - some tools (idevicebackup2, adb
    backup) go long stretches with no output while still working, so
    line-triggered progress alone isn't enough to show the job is alive.

    cwd: run the process in this working directory - needed for tools
    like extundelete that write output relative to their cwd rather than
    accepting an explicit output-path flag.

    stdin_yes: pipe "y\\n" to the process immediately, then close stdin -
    needed for extundelete, which can block on an interactive
    confirmation prompt about filesystem safety warnings. Without an
    explicit pipe here, stdin would be whatever the parent service
    process has (typically /dev/null under systemd), which doesn't
    reliably answer that prompt.
    """
    global active_proc
    active_proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.PIPE if stdin_yes else None,
        text=False,
        bufsize=0,
        cwd=cwd,
        preexec_fn=os.setsid
    )

    if stdin_yes:
        try:
            active_proc.stdin.write(b'y\n')
            active_proc.stdin.close()
        except Exception:
            pass

    _read_stream_loop(active_proc, on_line, on_poll, poll_interval)

    active_proc.wait()
    return active_proc

def _stream_piped_subprocess(upstream_cmd, downstream_cmd, on_line, on_poll=None, poll_interval=2.0):
    """Runs TWO chained subprocesses - upstream_cmd's stdout piped directly
    into downstream_cmd's stdin, e.g. `adb exec-out su -c "dd if=..."` (the
    remote read) piped into `sudo dc3dd of=... hash=...` (the local write +
    hash) for physical/raw Android acquisition (routes/mobile.py's
    execution_worker_android_physical()) - this app's first acquisition
    shape that genuinely needs two real subprocesses rather than one.
    active_proc continues to mean "the downstream (dc3dd/dcfldd) process" -
    unchanged from every other worker, so the existing progress-parsing/
    Stop-button code needs zero changes there; upstream_proc (see the
    accessors above) tracks the new upstream process specifically, and
    stop_imaging() (routes/acquisition.py) must kill both.

    upstream_proc's own stderr is captured SEPARATELY from the tracked
    on_line log stream (never merged into it) and returned as its own
    string - this is deliberately where `su: not found` / `Permission
    denied` / an SELinux denial will show up, and it needs to stay
    distinguishable from dc3dd's own log for the physical-Android
    failure-path messaging, not silently absorbed into the same stream a
    successful dc3dd run's progress lines also go through.

    upstream_proc.stdout.close() immediately after starting downstream_proc
    is not optional: without it, this process (the parent) still holds its
    own duplicate reference to upstream's stdout read end, so if
    downstream_proc exits early (e.g. Stop, or a write error), upstream_proc
    never sees EOF/SIGPIPE and would otherwise hang running forever instead
    of being torn down - the standard, well-documented Python subprocess
    pipe-chaining gotcha.

    Returns (downstream_proc, upstream_proc, upstream_stderr_text)."""
    global active_proc, upstream_proc
    upstream_proc = subprocess.Popen(
        upstream_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        bufsize=0,
        preexec_fn=os.setsid,
    )
    active_proc = subprocess.Popen(
        downstream_cmd,
        stdin=upstream_proc.stdout,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
        preexec_fn=os.setsid,
    )
    upstream_proc.stdout.close()

    _read_stream_loop(active_proc, on_line, on_poll, poll_interval)
    active_proc.wait()

    upstream_stderr_text = ""
    try:
        upstream_proc.wait(timeout=5)
        if upstream_proc.stderr:
            upstream_stderr_text = (upstream_proc.stderr.read() or b"").decode("utf-8", errors="ignore").strip()
    except Exception:
        pass

    return active_proc, upstream_proc, upstream_stderr_text

# --- Consolidated Per-Case Reporting ---
# A "case" started via /api/cases/create now gets exactly one JSON file
# ({slug}_case.json, at the case folder root) that every job run against
# any evidence item in that case appends an "event" to, instead of each of
# the 9 job-starting routes below writing its own separate {base}_report.json.
# No-case-active usage (a destination that isn't a real case folder) keeps
# writing the old flat per-job file, completely unchanged - see
# build_report_target(). Note this no-case flat-file path is NOT legacy and
# is not going anywhere - it is how a job run without an active case records
# itself. The genuinely legacy per-case layout (case_info.json plus scattered
# *_report.json) was removed on 2026-09-15, migration routes included.
class CaseEventTarget:
    """Marks a report write as 'append/update one event inside a case's
    consolidated file' rather than 'overwrite a standalone _report.json'."""
    __slots__ = ("case_file", "event_id")
    def __init__(self, case_file, event_id):
        self.case_file = case_file
        self.event_id = event_id

def _case_upsert_event(case_file, event_id, event_data):
    """Replaces the event matching event_id if present, else appends it -
    this is what makes a job's start-write and later complete-write update
    the SAME array entry instead of appending a duplicate."""
    with case_write_lock(case_file):
        case_record = _read_case_file(case_file)
        events = case_record.setdefault("events", [])
        events[:] = [e for e in events if e.get("event_id") != event_id]
        payload = dict(event_data)
        payload["event_id"] = event_id
        events.append(payload)
        case_record["updated_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        _write_case_file(case_file, case_record)

def build_report_target(dest_path, legacy_dir, base_name):
    """Returns a CaseEventTarget if `dest_path` is an active case folder,
    else the plain flat-file path this route would have used before this
    change existed (legacy_dir is job_dest_dir for tools that write into
    their own subfolder, dest_path itself for the rest)."""
    case_file = case_consolidated_path(dest_path)
    if case_file:
        return CaseEventTarget(case_file, uuid.uuid4().hex)
    return os.path.join(legacy_dir, f"{base_name}_report.json")

def _record_lost_case_write(report_target, phase, error):
    """A job's case record could not be written (2026-09-23). This used to be
    a bare print() to stdout, so an acquisition into a case whose JSON was
    corrupt or unreachable ran to completion and then simply never appeared
    in that case - a silent absence, the failure mode this app treats as the
    worst it has. Now: a loud line in the live job log the examiner is
    watching, and a durable chain-of-custody entry naming the job and the
    file, which survives the next job overwriting the log. Never raises -
    the job itself (possibly minutes into imaging) must not be torn down by
    a bookkeeping failure."""
    target = report_target.case_file if isinstance(report_target, CaseEventTarget) else report_target
    msg = (f"[!] CASE RECORD NOT WRITTEN ({phase}): {target} - {str(error).rstrip('.')}. This job will NOT appear "
           f"in the case until that file is readable again; note its output location from this log.")
    try:
        with job_lock:
            current_job.setdefault('_case_record_warnings', []).append(msg)
            current_job['log'] = msg + "\n" + (current_job.get('log') or '')
    except Exception:
        pass
    try:
        from core.paths import log_chain_of_custody
        log_chain_of_custody("case_record_write_failed", {
            "case_file": target, "phase": phase, "error": str(error),
            "job_format": current_job.get('format'),
        }, source_ip="-", user="system")
    except Exception as e:
        print(f"Warning: could not record the failed case write either: {e}")


_FLAT_REPORT_EXAMINER_KEYS = (
    'case_notes', 'custody_log', 'attachments', 'examiners', 'custom_fields', 'case_status', 'updated_at',
    'last_verification', 'executive_summary', 'objectives', 'findings_summary', 'limitations', 'conclusion',
    'iocs', 'recommendations_next_steps',
)


def _write_flat_report(path, report_data):
    """The no-case job report ({base}_report.json). It is editable in
    Reporting (notes, custody log, narrative), so the worker's writes MERGE
    into whatever is on disk rather than replacing it - a note added while
    the job ran used to be erased by the completion write - and go through
    the same lock and atomic replace as a case file (2026-09-27 review).
    Keys the job produces win; everything else on disk is kept. A legacy
    case_metadata block keeps the examiner's edits over the job's copy."""
    with case_write_lock(path):
        existing = _read_case_file(path) if os.path.exists(path) else {}
        if not isinstance(existing, dict):
            existing = {}
        # Only what a person adds in Reporting survives from disk - not stale
        # job keys (an old error, old hashes) from an earlier run of the same
        # name.
        merged = dict(report_data)
        for k in _FLAT_REPORT_EXAMINER_KEYS:
            if k in existing and k not in report_data:
                merged[k] = existing[k]
        if isinstance(existing.get('case_metadata'), dict) and isinstance(report_data.get('case_metadata'), dict):
            merged['case_metadata'] = {**report_data['case_metadata'], **existing['case_metadata']}
        _write_case_file(path, merged)


def write_initial_report(report_target, report_data):
    """First write at job start (status IN_PROGRESS) - mirrors what every
    route used to do with a bare open()/json.dump() against its own file."""
    try:
        if isinstance(report_target, CaseEventTarget):
            _case_upsert_event(report_target.case_file, report_target.event_id, report_data)
        else:
            _write_flat_report(report_target, report_data)
    except Exception as e:
        _record_lost_case_write(report_target, "job start", e)

def _write_report(report_target, report_data, append_log):
    """Second write at job completion (status COMPLETED/FAILED/etc) - called
    from inside the worker threads, unchanged at every call site; only the
    type of report_target (flat path vs CaseEventTarget) changed upstream."""
    try:
        if isinstance(report_target, CaseEventTarget):
            _case_upsert_event(report_target.case_file, report_target.event_id, report_data)
            append_log(f"[+] Forensic case report updated: {report_target.case_file} (event {report_target.event_id[:8]})")
        else:
            _write_flat_report(report_target, report_data)
            append_log(f"[+] Forensic case report updated: {report_target}")
    except Exception as e:
        append_log(f"[-] Warning: Failed updating report JSON: {e}")
        _record_lost_case_write(report_target, "job completion", e)

_SERVICE_ACCOUNT_NAME = pwd.getpwuid(os.getuid()).pw_name

def reclaim_ownership(path):
    """
    dc3dd/dcfldd/dd/ewfacquire/photorec/ddrescue all run via sudo (root) to
    get raw read access to the source device - their output files land
    owned by root as a side effect. Without handing ownership back, every
    later operation on those files (delete, hash verify, copy, ExifTool,
    etc.) run as this unprivileged service account would fail with
    permission denied.

    Via pif-priv's `reclaim` once installed (core/priv.py). The legacy
    `chown/chgrp -R <svc> *` grants were NOT safe as this docstring used to
    claim: the fixed target user doesn't help when the PATH is arbitrary -
    `chown -R <svc> /etc` hands the system's config to the service account
    (2026-09-23 review). The helper only accepts a path inside the evidence
    root, never the root itself, never follows symlinks.
    """
    if not path or not os.path.exists(path):
        return
    try:
        if priv_available():
            subprocess.run(priv_argv("reclaim", path, legacy=[]), capture_output=True, timeout=120)
            return
        subprocess.run(['sudo', '/bin/chown', '-R', _SERVICE_ACCOUNT_NAME, path], capture_output=True, timeout=30)
        subprocess.run(['sudo', '/bin/chgrp', '-R', _SERVICE_ACCOUNT_NAME, path], capture_output=True, timeout=30)
    except Exception as e:
        print(f"Warning: could not reclaim ownership of {path}: {e}")
