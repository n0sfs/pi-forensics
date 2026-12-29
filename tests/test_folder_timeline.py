"""_collect_case_timeline()'s folder-based candidate handling (2026-08-29) -
the fix for "an Android pull/iOS backup/Logical Acquisition has no Evidence
Timeline option" (there's no walkable disk image, only real files copied
onto a real filesystem, so this walks that folder directly via os.walk() +
os.stat() instead of pytsk3). The image-based candidate path (real disk
images via pytsk3) already has no test coverage of its own - this file only
covers the new folder-based path added alongside it, not a rewrite of the
whole function.

POSIX-gated like every other routes.reporting test in this suite:
routes.reporting imports core.jobs (pwd/fcntl) at module level, so the whole
module - not just this new logic - can't import on Windows."""
import os
import sys
import json
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

pytest.importorskip("routes.reporting", reason="routes.reporting needs core.jobs, which imports POSIX-only pwd/fcntl")

from routes.reporting import _collect_case_timeline  # noqa: E402


def _make_event(evidence_id, tool, output_destination=None, output_image_path=None,
                 status="COMPLETED", timestamp_start="2026-08-29 10:00:00"):
    params = {}
    if output_destination:
        params["output_destination"] = output_destination
    if output_image_path:
        params["output_image_path"] = output_image_path
    return {
        "tool": tool,
        "acquisition_status": status,
        "timestamp_start": timestamp_start,
        "case_metadata": {"evidence_id": evidence_id},
        "acquisition_parameters": params,
    }


def _touch(path, mtime_epoch):
    with open(path, "w") as f:
        f.write("x")
    os.utime(path, (mtime_epoch, mtime_epoch))


def _write_device_manifest(dest_path, files):
    """Writes the exact sidecar shape execution_worker_android()
    (routes/mobile.py) writes after a real adb pull - same naming
    convention _collect_case_timeline() looks for: "{dest_path}_
    device_timestamps.json", a sibling of the pull's own output folder."""
    manifest_path = f"{dest_path.rstrip(os.sep)}_device_timestamps.json"
    with open(manifest_path, "w") as f:
        json.dump({"source": "adb shell find -H /sdcard -type f -printf '%p|%T@'",
                   "captured_at": "2026-08-29 10:00:00", "files": files}, f)
    return manifest_path


def test_folder_candidate_produces_real_macb_events(evidence_root):
    """The core fix: a mobile-pull-style event with no output_image_path but
    a real output_destination folder still yields real M/A/C timeline
    entries from the files it actually copied."""
    pulled_dir = os.path.join(evidence_root, "PIXEL8A-01_android_pull")
    os.makedirs(pulled_dir)
    known_mtime = 1700000000
    _touch(os.path.join(pulled_dir, "photo.jpg"), known_mtime)

    event = _make_event("PIXEL8A-01", "android_pull", output_destination=pulled_dir)
    result = _collect_case_timeline([event])

    assert result["events"], "expected at least one MACB event from the pulled folder"
    activities = {e["activity"] for e in result["events"]}
    assert "M" in activities and "A" in activities and "C" in activities
    for e in result["events"]:
        assert e["evidence_id"] == "PIXEL8A-01"
        assert e["path"] == "/photo.jpg"
        assert e["deleted"] is False
        assert "android_pull" in e["filesystem"]
    # at least the Modified event should carry the exact mtime we set
    m_events = [e for e in result["events"] if e["activity"] == "M"]
    assert any(abs(e["timestamp"] - known_mtime) < 2 for e in m_events)


def test_output_image_path_event_is_not_also_treated_as_a_folder(evidence_root):
    """An event that already has output_image_path (a real disk image) must
    never ALSO be walked as a folder candidate, even if it happens to also
    carry an output_destination pointing at the same directory - it's
    already covered by the image-based path."""
    case_dir = os.path.join(evidence_root, "case")
    os.makedirs(case_dir)
    fake_image = os.path.join(case_dir, "USBDrive-1.dd")
    with open(fake_image, "wb") as f:
        f.write(b"not a real image, just needs to exist")

    event = _make_event("USBDrive-1", "dd", output_destination=case_dir, output_image_path=fake_image)
    result = _collect_case_timeline([event])
    # the fake image has no real filesystem pytsk3 can open, so the image
    # path correctly produces zero events + a "no recognized filesystem"
    # note - the real assertion here is that it did NOT fall through to the
    # folder-walk path and dump every file under case_dir as M/A/C events.
    assert result["events"] == []
    assert any("no recognized filesystem" in n for n in result["notes"])


def test_failed_event_folder_is_skipped(evidence_root):
    pulled_dir = os.path.join(evidence_root, "ITEM-01_android_pull")
    os.makedirs(pulled_dir)
    _touch(os.path.join(pulled_dir, "file.txt"), 1700000000)

    event = _make_event("ITEM-01", "android_pull", output_destination=pulled_dir, status="FAILED")
    result = _collect_case_timeline([event])
    assert result["events"] == []


def test_file_destination_not_directory_is_skipped(evidence_root):
    """android_backup/bugreport also set output_destination, but it's a
    single .ab/.zip FILE, not a folder - must be excluded, not crash."""
    backup_file = os.path.join(evidence_root, "ITEM-01_android_backup.ab")
    with open(backup_file, "wb") as f:
        f.write(b"fake android backup blob")

    event = _make_event("ITEM-01", "android_backup", output_destination=backup_file)
    result = _collect_case_timeline([event])
    assert result["events"] == []


def test_two_events_sharing_the_same_destination_dedup_to_the_latest(evidence_root):
    """Mirrors the disk-image path's own ddrescue-multi-pass dedup: a
    re-run mobile pull against an unchanged Case#/Evidence ID lands in the
    exact same destination folder - only the latest event should drive the
    walk, and a "superseded" note should be recorded."""
    pulled_dir = os.path.join(evidence_root, "ITEM-01_android_pull")
    os.makedirs(pulled_dir)
    _touch(os.path.join(pulled_dir, "file.txt"), 1700000000)

    earlier = _make_event("ITEM-01", "android_pull", output_destination=pulled_dir,
                           timestamp_start="2026-08-29 09:00:00")
    later = _make_event("ITEM-01", "android_pull", output_destination=pulled_dir,
                         timestamp_start="2026-08-29 10:00:00")
    result = _collect_case_timeline([earlier, later])

    assert result["events"], "the folder should still be walked exactly once"
    assert any("earlier completed acquisition pass" in n and "same output folder" in n for n in result["notes"])


def test_logical_acquisition_uses_output_container_path(evidence_root):
    """Logical Acquisition sets output_container_path, not
    output_destination - confirm the second field name is also honored."""
    logical_dir = os.path.join(evidence_root, "ITEM-01_logical")
    os.makedirs(logical_dir)
    _touch(os.path.join(logical_dir, "document.pdf"), 1700000000)

    event = _make_event("ITEM-01", "logical_acquisition", status="COMPLETED",
                         timestamp_start="2026-08-29 10:00:00")
    event["acquisition_parameters"]["output_container_path"] = logical_dir
    result = _collect_case_timeline([event])

    assert result["events"]
    assert all(e["path"] == "/document.pdf" for e in result["events"])
    assert all("logical_acquisition" in e["filesystem"] for e in result["events"])


def test_android_pull_discloses_that_adb_does_not_preserve_timestamps(evidence_root):
    """adb pull stamps the local copy time onto every file rather than
    carrying the phone's real mtime across - empirically confirmed against
    real device output (2026-08-29). Every android_pull folder candidate
    must carry an explicit disclosure note about this, so an examiner never
    mistakes the copy date for genuine on-device activity."""
    pulled_dir = os.path.join(evidence_root, "PIXEL8A-01_android_pull")
    os.makedirs(pulled_dir)
    _touch(os.path.join(pulled_dir, "photo.jpg"), 1700000000)

    event = _make_event("PIXEL8A-01", "android_pull", output_destination=pulled_dir)
    result = _collect_case_timeline([event])

    assert any("PIXEL8A-01" in n and "adb pull does not preserve" in n for n in result["notes"])


def test_logical_acquisition_gets_no_adb_disclosure_note(evidence_root):
    """The adb-specific disclosure is scoped to android_pull only -
    Logical Acquisition's own shutil.copy2() genuinely does preserve source
    mtime, so it must never carry a note implying otherwise."""
    logical_dir = os.path.join(evidence_root, "ITEM-01_logical")
    os.makedirs(logical_dir)
    _touch(os.path.join(logical_dir, "document.pdf"), 1700000000)

    event = _make_event("ITEM-01", "logical_acquisition", status="COMPLETED",
                         timestamp_start="2026-08-29 10:00:00")
    event["acquisition_parameters"]["output_container_path"] = logical_dir
    result = _collect_case_timeline([event])

    assert not any("adb pull does not preserve" in n for n in result["notes"])


def test_android_pull_with_device_manifest_uses_real_on_device_mtime(evidence_root):
    """The core of the follow-up fix: when execution_worker_android()'s own
    sidecar manifest exists for this pull, a file listed in it gets exactly
    ONE genuine 'M' event using the manifest's real captured timestamp - not
    the copy-time os.lstat() value, and not a fabricated A/C/B alongside it."""
    pulled_dir = os.path.join(evidence_root, "PIXEL8A-01_android_pull")
    os.makedirs(pulled_dir)
    copy_time = 1900000000  # the moment the file was copied - what the OLD, wrong behavior would show
    real_device_time = 1721818354  # a genuinely earlier, real on-device modification time
    _touch(os.path.join(pulled_dir, "Screenshot_20260724-102354.png"), copy_time)
    _write_device_manifest(pulled_dir, {"Screenshot_20260724-102354.png": real_device_time})

    event = _make_event("PIXEL8A-01", "android_pull", output_destination=pulled_dir)
    result = _collect_case_timeline([event])

    matching = [e for e in result["events"] if e["path"] == "/Screenshot_20260724-102354.png"]
    assert len(matching) == 1, "exactly one event for this file - no fabricated A/C/B alongside the real M"
    assert matching[0]["activity"] == "M"
    assert matching[0]["timestamp"] == real_device_time
    assert matching[0]["timestamp"] != copy_time
    assert "real device timestamp" in matching[0]["filesystem"]
    # a genuine manifest hit means the "adb pull does not preserve" note is no longer true
    assert not any("adb pull does not preserve" in n for n in result["notes"])


def test_android_pull_manifest_falls_back_per_file_when_incomplete(evidence_root):
    """A file NOT present in an otherwise-real manifest (e.g. added to the
    phone after the timestamp capture ran, before the pull finished copying
    it) falls back to copy-time for just that one file, and the folder gets
    a distinct "N file(s) have no captured..." note - not the blanket
    "adb pull does not preserve" note, since most of the folder DOES have
    real device timestamps."""
    pulled_dir = os.path.join(evidence_root, "PIXEL8A-01_android_pull")
    os.makedirs(pulled_dir)
    _touch(os.path.join(pulled_dir, "captured.jpg"), 1900000000)
    _touch(os.path.join(pulled_dir, "not_in_manifest.jpg"), 1900000001)
    _write_device_manifest(pulled_dir, {"captured.jpg": 1721818354})

    event = _make_event("PIXEL8A-01", "android_pull", output_destination=pulled_dir)
    result = _collect_case_timeline([event])

    captured_events = [e for e in result["events"] if e["path"] == "/captured.jpg"]
    fallback_events = [e for e in result["events"] if e["path"] == "/not_in_manifest.jpg"]
    assert len(captured_events) == 1 and captured_events[0]["activity"] == "M"
    assert len(fallback_events) >= 1  # copy-time M/A/C, same as the no-manifest-at-all path
    assert any("no captured on-device timestamp" in n for n in result["notes"])
    assert not any("adb pull does not preserve" in n for n in result["notes"])


def test_android_pull_with_no_manifest_file_keeps_original_fallback_behavior(evidence_root):
    """Regression guard: a pull with genuinely no manifest on disk at all
    (the common case for every pull made before this feature shipped) must
    behave byte-for-byte as it did before this whole follow-up - full
    copy-time M/A/C and the original blanket disclosure note."""
    pulled_dir = os.path.join(evidence_root, "PIXEL8A-01_android_pull")
    os.makedirs(pulled_dir)
    _touch(os.path.join(pulled_dir, "photo.jpg"), 1700000000)

    event = _make_event("PIXEL8A-01", "android_pull", output_destination=pulled_dir)
    result = _collect_case_timeline([event])

    activities = {e["activity"] for e in result["events"] if e["path"] == "/photo.jpg"}
    assert "M" in activities and "A" in activities and "C" in activities
    assert all("real filesystem" in e["filesystem"] for e in result["events"] if e["path"] == "/photo.jpg")
    assert any("adb pull does not preserve" in n for n in result["notes"])


# --- 2026-09-15: the per-source budget SHRINKS as a case grows -
# TSK_MAX_TIMELINE_ENTRIES split across every filesystem and pulled folder, so
# a second evidence item halves what the first contributes. That bound is
# deliberate (the walk streams, so a source's total is not knowable before its
# share is already being spent) but it used to be signalled only by the
# generic "this timeline was truncated" line. An examiner who added an
# evidence item and found the first one's coverage quietly halved had nothing
# to tell them why. ---
def _folder_with_files(evidence_root, name, n):
    folder = os.path.join(evidence_root, name)
    os.makedirs(folder, exist_ok=True)
    for i in range(n):
        with open(os.path.join(folder, f"f{i}.txt"), "w") as f:
            f.write("x")
    return folder


def test_a_source_that_hits_its_budget_says_so_by_name(evidence_root, monkeypatch):
    import routes.reporting as reporting
    # A budget small enough that a handful of files exceeds it. Each file
    # contributes several MACB rows, so 6 files comfortably passes 5.
    monkeypatch.setattr(reporting, "TIMELINE_MIN_PER_FS_BUDGET", 5)
    monkeypatch.setattr(reporting, "TSK_MAX_TIMELINE_ENTRIES", 5)
    folder = _folder_with_files(evidence_root, "PULLED-A", 6)

    result = _collect_case_timeline([_make_event("EV-1", "android_pull", output_destination=folder)])
    assert result["truncated"] is True
    budget_notes = [n for n in result["notes"] if "budget is shared across" in n]
    assert budget_notes, f"no budget note in {result['notes']}"
    # Attributable: names the evidence item, and shows the arithmetic.
    assert "EV-1" in budget_notes[0]
    assert "1 source(s)" in budget_notes[0]


def test_the_note_states_the_budget_is_split_across_every_source(evidence_root, monkeypatch):
    """The actual complaint: adding an evidence item reduces the first one's
    coverage. The note has to make that attributable, so the source count is
    the part that matters."""
    import routes.reporting as reporting
    monkeypatch.setattr(reporting, "TIMELINE_MIN_PER_FS_BUDGET", 2)
    monkeypatch.setattr(reporting, "TSK_MAX_TIMELINE_ENTRIES", 4)
    folder_a = _folder_with_files(evidence_root, "PULLED-B", 6)
    folder_b = _folder_with_files(evidence_root, "PULLED-C", 6)

    result = _collect_case_timeline([
        _make_event("EV-1", "android_pull", output_destination=folder_a),
        _make_event("EV-2", "android_pull", output_destination=folder_b),
    ])
    budget_notes = [n for n in result["notes"] if "budget is shared across" in n]
    assert len(budget_notes) == 2, f"expected both sources to report: {result['notes']}"
    assert all("2 source(s)" in n for n in budget_notes)
    joined = " ".join(budget_notes)
    assert "EV-1" in joined and "EV-2" in joined


def test_a_source_that_stays_under_budget_adds_no_note(evidence_root):
    """The note must mean something - it cannot appear on every export."""
    folder = _folder_with_files(evidence_root, "PULLED-SMALL", 2)
    result = _collect_case_timeline([_make_event("EV-1", "android_pull", output_destination=folder)])
    assert not [n for n in result["notes"] if "budget is shared across" in n]


# --- The case folder itself is never one evidence item's contents (2026-09-16) ---

def test_a_destination_that_is_the_case_folder_is_not_walked(evidence_root):
    """Regression from a live end-to-end walkthrough. Two completed events in
    the real 2026-CASE-01 record the case ROOT as their destination, so the
    exported Filesystem Timeline led with rows like

        2026-09-16 09:06:58  A  USBDrive-1  /2026-CASE-01_case.html
        2026-09-16 09:06:56  M  USBDrive-1  /2026-CASE-01_case.html.sha256

    - this app's own previous report export and its hash sidecar, presented as
    filesystem activity on a seized USB drive, with access times created by
    the export run that was reading them."""
    case_folder = os.path.join(evidence_root, "2026-CASE-ROOTDEST")
    os.makedirs(case_folder, exist_ok=True)
    _touch(os.path.join(case_folder, "2026-CASE-ROOTDEST_case.html"), 1756000000)
    _touch(os.path.join(case_folder, "2026-CASE-ROOTDEST_case.html.sha256"), 1756000000)

    result = _collect_case_timeline(
        [_make_event("USBDrive-1", "dd", output_destination=case_folder)],
        case_folder=case_folder,
    )
    assert result["events"] == []
    assert any("case folder itself as its destination" in n for n in result["notes"]), result["notes"]
    # And it names the item, so the omission is attributable.
    assert any("USBDrive-1" in n for n in result["notes"])


def test_a_real_evidence_subfolder_of_the_same_case_is_still_walked(evidence_root):
    """The guard must be narrow: a normal acquisition writes into its OWN
    subfolder of the case, and that is the overwhelmingly common shape."""
    case_folder = os.path.join(evidence_root, "2026-CASE-NORMAL")
    os.makedirs(case_folder, exist_ok=True)
    item_folder = os.path.join(case_folder, "2026-CASE-NORMAL_ITEM-01_logical")
    os.makedirs(item_folder, exist_ok=True)
    _touch(os.path.join(item_folder, "notes.txt"), 1756000000)

    result = _collect_case_timeline(
        [_make_event("ITEM-01", "logical_acquisition", output_destination=item_folder)],
        case_folder=case_folder,
    )
    assert result["events"], "a normal per-item folder must still produce timeline rows"
    assert all(e["evidence_id"] == "ITEM-01" for e in result["events"])
    assert not [n for n in result["notes"] if "case folder itself" in n]


def test_a_destination_containing_the_case_folder_is_not_walked(evidence_root):
    """A destination ABOVE the case folder (the evidence root itself) is the
    same failure, one level worse - it would pull in every other case."""
    case_folder = os.path.join(evidence_root, "2026-CASE-UNDER-ROOT")
    os.makedirs(case_folder, exist_ok=True)
    _touch(os.path.join(evidence_root, "unrelated.txt"), 1756000000)

    result = _collect_case_timeline(
        [_make_event("EV-1", "dd", output_destination=evidence_root)],
        case_folder=case_folder,
    )
    assert result["events"] == []


def test_a_sibling_case_folder_sharing_a_name_prefix_is_still_walked(evidence_root):
    """The containment check is separator-anchored: "2026-CASE-1" must not
    swallow "2026-CASE-12". Same trap that made one case's audit trail contain
    another's (fixed 2026-09-15 in _case_history_entries)."""
    case_folder = os.path.join(evidence_root, "2026-CASE-1")
    os.makedirs(case_folder, exist_ok=True)
    sibling = os.path.join(evidence_root, "2026-CASE-12_ITEM-01_pull")
    os.makedirs(sibling, exist_ok=True)
    _touch(os.path.join(sibling, "evidence.txt"), 1756000000)

    result = _collect_case_timeline(
        [_make_event("EV-1", "android_pull", output_destination=sibling)],
        case_folder=case_folder,
    )
    assert result["events"], "a sibling that merely shares a name prefix is not the case folder"


def test_without_a_case_folder_the_guard_does_not_fire(evidence_root):
    """Two callers legitimately have no case_folder (the non-consolidated
    export branches) - they must still get a timeline, not an empty one."""
    folder = _folder_with_files(evidence_root, "PULLED-NOCASE", 2)
    result = _collect_case_timeline([_make_event("EV-1", "android_pull", output_destination=folder)])
    assert result["events"]


def test_container_own_manifest_is_left_out_and_said_so(evidence_root):
    """tasks.md D14 (decided 2026-11-20): a Logical Acquisition / Live
    Collection container's own manifest.json/.txt are station-written, and
    Verify reading them created an access time that read as evidence
    activity. A same-named file deeper in the evidence is still listed."""
    root = os.path.join(evidence_root, "ITEM-LOG-01_logical")
    os.makedirs(os.path.join(root, "Users"))
    _touch(os.path.join(root, "manifest.json"), 1700000000)
    _touch(os.path.join(root, "manifest.txt"), 1700000000)
    _touch(os.path.join(root, "Users", "manifest.json"), 1700000000)
    _touch(os.path.join(root, "Users", "doc.txt"), 1700000000)
    event = _make_event("ITEM-LOG-01", "logical_acquisition", output_destination=root)
    event["acquisition_parameters"]["manifest_path"] = os.path.join(root, "manifest.json")

    result = _collect_case_timeline([event])
    paths = {e["path"] for e in result["events"]}
    assert paths == {"/Users/manifest.json", "/Users/doc.txt"}
    assert any("left out this station's own container manifest" in n for n in result["notes"])


def test_root_manifest_without_manifest_path_is_still_listed(evidence_root):
    """No manifest_path recorded (e.g. a phone pull that happens to contain
    a manifest.json) - nothing is excluded."""
    root = os.path.join(evidence_root, "PIXEL-02_android_pull")
    os.makedirs(root)
    _touch(os.path.join(root, "manifest.json"), 1700000000)
    result = _collect_case_timeline([_make_event("PIXEL-02", "android_pull", output_destination=root)])
    assert {e["path"] for e in result["events"]} == {"/manifest.json"}
    assert not any("container manifest" in n for n in result["notes"])


# --- Times this station set while copying (2026-12-29) ----------------------
from routes import reporting as reporting_module  # noqa: E402


def _logical_folder(evidence_root, count, tool="logical_acquisition"):
    dest = os.path.join(evidence_root, "PC-01_logical")
    os.makedirs(dest)
    for i in range(count):
        _touch(os.path.join(dest, f"f{i}.txt"), 1500000000 + i)
        os.utime(os.path.join(dest, f"f{i}.txt"), (os.stat(dest).st_ctime, 1500000000 + i))
    return _make_event("PC-01", tool, output_destination=dest, timestamp_start="2020-01-01 00:00:00")


def test_copy_times_are_marked_and_real_modified_times_are_not(evidence_root):
    events = _collect_case_timeline([_logical_folder(evidence_root, 1)])["events"]
    assert {e["activity"]: e["station_time"] for e in events} == {"M": False, "A": True, "C": True}


def test_copy_times_never_push_out_real_ones(evidence_root, monkeypatch):
    """Copy times are always the newest, so the newest-first cut kept only them."""
    monkeypatch.setattr(reporting_module, "TSK_MAX_TIMELINE_ENTRIES", 20)
    monkeypatch.setattr(reporting_module, "TIMELINE_MIN_PER_FS_BUDGET", 20)
    result = _collect_case_timeline([_logical_folder(evidence_root, 15)])
    assert sum(1 for e in result["events"] if e["activity"] == "M") == 15
    assert result["truncated"] is False


def test_every_time_from_an_adb_pull_without_a_manifest_is_a_copy_time(evidence_root):
    dest = os.path.join(evidence_root, "PHONE_android_pull")
    os.makedirs(dest)
    open(os.path.join(dest, "a.jpg"), "w").close()
    event = _make_event("PHONE", "android_pull", output_destination=dest, timestamp_start="2020-01-01 00:00:00")
    assert all(e["station_time"] for e in _collect_case_timeline([event])["events"])


def test_an_unreadable_start_time_marks_nothing(evidence_root):
    event = _logical_folder(evidence_root, 1)
    event["timestamp_start"] = "unknown"
    assert not any(e["station_time"] for e in _collect_case_timeline([event])["events"])


def test_the_report_leaves_copy_times_out_and_says_so(evidence_root):
    event = _logical_folder(evidence_root, 2)
    case_folder = os.path.join(evidence_root, "CASE")
    os.makedirs(case_folder)
    with open(os.path.join(case_folder, "CASE_case.json"), "w") as f:
        json.dump({"events": [event]}, f)
    rows, _, notes, _, _ = reporting_module._build_enriched_case_timeline(case_folder, [event], station_times=False)
    assert [r["activity"] for r in rows] == ["M", "M"]
    assert any("Left out" in n and "copied" in n for n in notes)
