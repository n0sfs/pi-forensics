"""core/case_index_db.py - the per-case SQLite analysis index's schema
seeding, the auto-tagging helper (_auto_tag_case_artifact) that report
export / hash manifest / geolocation KML export call directly whenever they
write a real file to a case folder, the self-healing backfill sweep
(_backfill_case_artifact_tags), and the one-time migration off the original
single lump 'Case Artifact' tag onto four role-specific default tags
(_migrate_legacy_case_artifact_tag)."""
import json
import os
import sqlite3

import pytest

import core.case_index_db as case_index_db


@pytest.fixture
def case_folder(evidence_root):
    """A real, minimal consolidated case folder - just enough for
    case_consolidated_path() to recognize it (a {slug}_case.json marker
    file with the right basename-derived name). Lives inside evidence_root
    (see conftest.py) since case_index_db_path()/safe_path() both sandbox
    to core.paths.EVIDENCE_ROOT - a case folder outside it is correctly
    rejected, matching every other path-accepting function in this app."""
    import pathlib
    folder = pathlib.Path(evidence_root) / "2026-CASE-TEST"
    folder.mkdir()
    (folder / "2026-CASE-TEST_case.json").write_text(json.dumps({
        "schema_version": 1, "case_number": "2026-CASE-TEST", "events": [],
    }))
    return str(folder)


def test_schema_seeds_exactly_eight_default_tags_and_is_idempotent(case_folder):
    db_path = case_index_db.case_index_db_path(case_folder)
    conn = case_index_db._case_index_connect(db_path)
    rows = conn.execute("SELECT name, is_default FROM tags ORDER BY name").fetchall()
    conn.close()
    names = {r[0] for r in rows}
    assert names == {
        "Bookmark", "Follow Up", "Notable Item",
        "Report Export", "Analysis Log / Hash", "Geolocation Export", "Backup Snapshot",
        "Case Bundle Export",
    }
    assert all(r[1] == 1 for r in rows)  # every seeded default tag is_default=1

    # Re-running the schema must not duplicate the seed rows. Since
    # 2026-09-20 _case_index_connect() memoizes per (st_dev, st_ino) and
    # skips the script on later opens, so the memo is cleared first - without
    # this the assertion below would still pass, but only because the schema
    # never ran a second time, which is not what it is meant to prove.
    case_index_db._schema_ready.clear()
    conn2 = case_index_db._case_index_connect(db_path)
    count = conn2.execute("SELECT COUNT(*) FROM tags").fetchone()[0]
    conn2.close()
    assert count == 8


def test_schema_seeds_default_tags_with_none_severity(case_folder):
    """Every default tag gets severity='none' out of the box (2026-09-09) -
    an examiner assigns a real severity deliberately, this app never
    guesses one on its own behalf."""
    db_path = case_index_db.case_index_db_path(case_folder)
    conn = case_index_db._case_index_connect(db_path)
    severities = {r[0] for r in conn.execute("SELECT severity FROM tags").fetchall()}
    conn.close()
    assert severities == {"none"}


def test_tags_severity_column_is_added_to_a_pre_existing_case_index(case_folder):
    """A case index built BEFORE this feature shipped has a `tags` table with
    no `severity` column at all - CREATE TABLE IF NOT EXISTS is a silent
    no-op against a table that already exists, so the schema script alone
    can never retrofit the column. Confirms _ensure_tags_severity_column()
    (wired into every _case_index_connect() call) genuinely adds it without
    losing any pre-existing row's data."""
    db_path = case_index_db.case_index_db_path(case_folder)
    # Build the OLD (pre-severity) tags table directly, bypassing the real
    # schema, then seed one real custom tag with real data to prove nothing
    # gets lost across the migration.
    raw = sqlite3.connect(db_path)
    raw.execute("""CREATE TABLE tags (
        id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, color TEXT NOT NULL,
        notable INTEGER NOT NULL DEFAULT 0, is_default INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL)""")
    raw.execute("INSERT INTO tags (name, color, notable, is_default, created_at) VALUES (?,?,?,?,?)",
                ("Pre-Existing Custom Tag", "danger", 1, 0, "2026-01-01 00:00:00"))
    raw.commit()
    raw.close()

    conn = case_index_db._case_index_connect(db_path)
    cols = {row[1] for row in conn.execute("PRAGMA table_info(tags)").fetchall()}
    assert "severity" in cols
    row = conn.execute("SELECT name, color, notable, severity FROM tags WHERE name=?",
                        ("Pre-Existing Custom Tag",)).fetchone()
    conn.close()
    # The pre-existing row survived the migration untouched, AND correctly
    # picked up the new column's own default value (never NULL, never an
    # error) rather than requiring the migration to guess a real severity
    # for data that predates the concept entirely.
    assert row == ("Pre-Existing Custom Tag", "danger", 1, "none")


def test_tags_severity_migration_is_idempotent(case_folder):
    """Connecting twice against an already-migrated (or freshly-created,
    already-current) case index never re-runs the ALTER TABLE - confirms
    _ensure_tags_severity_column()'s own PRAGMA table_info guard actually
    prevents a real "duplicate column name" sqlite3.OperationalError on the
    second connect, not just that it happens to work once."""
    db_path = case_index_db.case_index_db_path(case_folder)
    conn1 = case_index_db._case_index_connect(db_path)
    conn1.close()
    conn2 = case_index_db._case_index_connect(db_path)  # would raise on a naive unconditional ALTER
    count = conn2.execute("SELECT COUNT(*) FROM tags").fetchone()[0]
    conn2.close()
    assert count == 8  # unchanged - no duplicate rows, no error


def test_tags_for_paths_includes_severity(case_folder):
    """_tags_for_paths() (Reporting's own exhibit-tag-pill data source) rides
    the new column through end to end - a tag applied with a real severity
    is visible on the exhibit, not just in Manage Tags."""
    db_path = case_index_db.case_index_db_path(case_folder)
    conn = case_index_db._case_index_connect(db_path)
    conn.execute(
        "INSERT INTO tags (name, color, notable, is_default, created_at, severity) VALUES (?,?,?,?,?,?)",
        ("Confirmed Malware", "danger", 1, 0, "2026-01-01 00:00:00", "critical"))
    tag_id = conn.execute("SELECT id FROM tags WHERE name=?", ("Confirmed Malware",)).fetchone()[0]
    conn.execute(
        "INSERT INTO tagged_items (tag_id, source_type, path, name, tagged_at) VALUES (?,?,?,?,?)",
        (tag_id, "real_fs", "/mnt/evidence/malware.exe", "malware.exe", "2026-01-01 00:00:00"))
    conn.commit()
    conn.close()

    result = case_index_db._tags_for_paths(case_folder, ["/mnt/evidence/malware.exe"])
    assert result["/mnt/evidence/malware.exe"][0]["severity"] == "critical"
    assert result["/mnt/evidence/malware.exe"][0]["name"] == "Confirmed Malware"


def test_auto_tag_case_artifact_creates_a_real_row(case_folder):
    target = os.path.join(case_folder, "2026-CASE-TEST_case.pdf")
    case_index_db._auto_tag_case_artifact(case_folder, target)

    db_path = case_index_db.case_index_db_path(case_folder)
    conn = case_index_db._case_index_connect(db_path)
    row = conn.execute(
        "SELECT t.name, ti.source_type, ti.path, ti.name, ti.tagged_by "
        "FROM tagged_items ti JOIN tags t ON t.id = ti.tag_id WHERE ti.path=?",
        (target,)).fetchone()
    conn.close()
    assert row == ("Report Export", "real_fs", target, "2026-CASE-TEST_case.pdf", "system")


@pytest.mark.parametrize("filename,expected_tag", [
    ("2026-CASE-TEST_case.pdf", "Report Export"),
    ("2026-CASE-TEST_case.html", "Report Export"),
    ("2026-CASE-TEST_case_20261230-101500.json", "Report Export"),
    ("2026-CASE-TEST_USBDrive-1_hash_manifest_sha256.txt", "Analysis Log / Hash"),
    ("2026-CASE-TEST_USBDrive-1_triage_scan_report.txt", "Analysis Log / Hash"),
    ("2026-CASE-TEST_USBDrive-1_dc3dd.log", "Analysis Log / Hash"),
    ("geolocation_export.kml", "Geolocation Export"),
    ("case_info.json.pre_consolidation_backup", "Backup Snapshot"),
    ("2026-CASE-TEST_report.json.pre_restore_backup", "Backup Snapshot"),
])
def test_auto_tag_case_artifact_picks_the_correct_role_specific_tag(case_folder, filename, expected_tag):
    target = os.path.join(case_folder, filename)
    case_index_db._auto_tag_case_artifact(case_folder, target)

    db_path = case_index_db.case_index_db_path(case_folder)
    conn = case_index_db._case_index_connect(db_path)
    row = conn.execute(
        "SELECT t.name FROM tagged_items ti JOIN tags t ON t.id = ti.tag_id WHERE ti.path=?",
        (target,)).fetchone()
    conn.close()
    assert row == (expected_tag,)


@pytest.mark.parametrize("filename", ["2026-CASE-TEST_case.json", "2026-CASE-TEST_case_index.db",
                                      "2026-CASE-TEST_case_tags.json", "case_info.json"])
def test_the_case_record_itself_is_not_tagged_as_an_export(case_folder, filename):
    """A new case with no report read as "exported" in Guided Workflow."""
    target = os.path.join(case_folder, filename)
    case_index_db._auto_tag_case_artifact(case_folder, target)
    conn = case_index_db._case_index_connect(case_index_db.case_index_db_path(case_folder))
    # a tag an earlier version left behind is removed
    conn.execute("INSERT INTO tagged_items (tag_id, source_type, path, name, tagged_by, tagged_at) "
                 "SELECT id, 'real_fs', ?, ?, 'system', 'x' FROM tags WHERE name='Report Export'", (target, filename))
    conn.commit()
    case_index_db._untag_misfiled_evidence(conn, case_folder)
    assert conn.execute("SELECT COUNT(*) FROM tagged_items").fetchone()[0] == 0
    conn.close()


def test_auto_tag_case_artifact_is_a_no_op_for_an_unrecognized_filename(case_folder):
    # Not one of the four recognized roles - must not create any tagged_items
    # row, and (since nothing else has touched the DB in this test) must not
    # even create the index file.
    target = os.path.join(case_folder, "batmanlego.JPG")
    case_index_db._auto_tag_case_artifact(case_folder, target)
    db_path = case_index_db.case_index_db_path(case_folder)
    assert not os.path.isfile(db_path)


def test_auto_tag_case_artifact_does_not_duplicate_on_repeat_calls(case_folder):
    # Matches the real-world case this exists for: a report export
    # overwrites the same output filename on every re-export, so tagging it
    # again and again must stay a no-op after the first time, not pile up
    # duplicate tagged_items rows.
    target = os.path.join(case_folder, "2026-CASE-TEST_case.pdf")
    for _ in range(3):
        case_index_db._auto_tag_case_artifact(case_folder, target)

    db_path = case_index_db.case_index_db_path(case_folder)
    conn = case_index_db._case_index_connect(db_path)
    count = conn.execute("SELECT COUNT(*) FROM tagged_items WHERE path=?", (target,)).fetchone()[0]
    conn.close()
    assert count == 1


def test_auto_tag_case_artifact_is_a_silent_no_op_for_a_non_case_folder(tmp_path):
    # Not a real consolidated case (no {slug}_case.json marker) - must not
    # raise, and must not create a database file at all.
    not_a_case = tmp_path / "just_a_folder"
    not_a_case.mkdir()
    case_index_db._auto_tag_case_artifact(str(not_a_case), str(not_a_case / "whatever.txt"))
    assert not any(f.endswith('.db') for f in os.listdir(not_a_case))


def test_auto_tag_case_artifact_is_a_silent_no_op_for_none_or_empty_folder():
    # Must not raise for the "no active case" states every other best-effort
    # case-index write in this app already tolerates (see
    # _record_analysis_result's own docstring for the same contract).
    case_index_db._auto_tag_case_artifact(None, "/some/path.txt")
    case_index_db._auto_tag_case_artifact("", "/some/path.txt")


def test_two_different_files_get_two_distinct_tagged_rows(case_folder):
    a = os.path.join(case_folder, "a_hash_manifest_sha256.txt")
    b = os.path.join(case_folder, "b_geolocation_export.kml")
    case_index_db._auto_tag_case_artifact(case_folder, a)
    case_index_db._auto_tag_case_artifact(case_folder, b)

    db_path = case_index_db.case_index_db_path(case_folder)
    conn = case_index_db._case_index_connect(db_path)
    count = conn.execute("SELECT COUNT(*) FROM tagged_items").fetchone()[0]
    conn.close()
    assert count == 2


def _all_tagged_role_paths(case_folder):
    """Every path currently tagged under one of the four role-specific
    default tags (not Bookmark/Follow Up/Notable Item) - used by tests that
    only care about backfill/sweep membership, not which exact one of the
    four buckets a file landed in (see the parametrized role-mapping test
    above for that)."""
    db_path = case_index_db.case_index_db_path(case_folder)
    conn = case_index_db._case_index_connect(db_path)
    placeholders = ",".join("?" * len(case_index_db.CASE_ROLE_TAG_NAMES))
    rows = conn.execute(
        f"SELECT ti.path FROM tagged_items ti JOIN tags t ON t.id = ti.tag_id "
        f"WHERE t.name IN ({placeholders})",
        list(case_index_db.CASE_ROLE_TAG_NAMES.values())).fetchall()
    conn.close()
    return {r[0] for r in rows}


def test_backfill_tags_pre_existing_artifact_files_never_seen_by_auto_tag(case_folder):
    # The exact gap this exists to close: a report/log/kml file that landed
    # on disk (a legacy case, a manual copy, or simply predates the
    # per-write-site auto-tag call) with no _auto_tag_case_artifact() call
    # ever having run against it. Note the case_folder fixture's own
    # {slug}_case.json marker is itself a recognized report artifact - it
    # gets swept too, correctly, so this asserts membership rather than an
    # exact set.
    report = os.path.join(case_folder, "2026-CASE-TEST_case.pdf")
    hashlog = os.path.join(case_folder, "2026-CASE-TEST_USBDrive-1_hash_manifest_sha256.txt")
    kml = os.path.join(case_folder, "geolocation_export.kml")
    evidence = os.path.join(case_folder, "batmanlego.JPG")  # not a recognized artifact - must stay untagged
    for p in (report, hashlog, kml, evidence):
        with open(p, "w") as f:
            f.write("x")

    case_index_db._backfill_case_artifact_tags(case_folder)

    tagged_paths = _all_tagged_role_paths(case_folder)
    assert {report, hashlog, kml} <= tagged_paths
    assert evidence not in tagged_paths


def test_backfill_is_idempotent_and_skips_recovery_tool_output_dirs(case_folder):
    report = os.path.join(case_folder, "2026-CASE-TEST_case.pdf")
    with open(report, "w") as f:
        f.write("x")
    carved_dir = os.path.join(case_folder, "2026-CASE-TEST_ITEM-01_photorec")
    os.makedirs(carved_dir)
    # Same base name pattern classify_case_role() would otherwise match -
    # sitting inside a bulk carved-file output dir must never be swept.
    carved_lookalike = os.path.join(carved_dir, "recovered_case.pdf")
    with open(carved_lookalike, "w") as f:
        f.write("x")

    case_index_db._backfill_case_artifact_tags(case_folder)
    first_paths = _all_tagged_role_paths(case_folder)
    assert report in first_paths
    assert carved_lookalike not in first_paths

    # Re-run - a second sweep may legitimately pick up one new real artifact
    # this app itself just created (the per-case SQLite index file, which is
    # itself a recognized report artifact once it exists on disk), but must
    # never re-tag anything it already tagged, and must still never reach
    # into the carve-output dir. Clear this case_folder's own throttle entry
    # first (2026-09-01, a real performance fix - see the function's own
    # docstring) - without this, the second call below would be a silent
    # no-op (still within the same 300s throttle window as the first call),
    # which would make this test pass for the wrong reason (nothing ran a
    # second time at all) instead of genuinely proving idempotency.
    case_index_db._artifact_backfill_last_run.pop(case_folder, None)
    case_index_db._backfill_case_artifact_tags(case_folder)
    second_paths = _all_tagged_role_paths(case_folder)
    assert carved_lookalike not in second_paths
    db_path = case_index_db.case_index_db_path(case_folder)
    conn = case_index_db._case_index_connect(db_path)
    dupes = conn.execute(
        "SELECT path, COUNT(*) c FROM tagged_items GROUP BY tag_id, path HAVING c > 1").fetchall()
    conn.close()
    assert not dupes


def test_backfill_throttle_skips_a_second_sweep_within_the_window(case_folder, monkeypatch):
    # The real 2026-09-01 performance fix, proven directly: a second call
    # within _ARTIFACT_BACKFILL_INTERVAL_SECONDS must not walk the
    # filesystem again at all - confirmed here by monkeypatching os.walk
    # itself to fail loudly if it's ever called a second time, rather than
    # just asserting on the (harder-to-distinguish) end state.
    report = os.path.join(case_folder, "2026-CASE-TEST_case.pdf")
    with open(report, "w") as f:
        f.write("x")

    case_index_db._backfill_case_artifact_tags(case_folder)
    assert report in _all_tagged_role_paths(case_folder)

    real_walk = case_index_db.os.walk
    def _walk_that_fails_if_called(*a, **k):
        raise AssertionError("os.walk() was called on a throttled second sweep - the throttle didn't take effect")
    monkeypatch.setattr(case_index_db.os, "walk", _walk_that_fails_if_called)
    case_index_db._backfill_case_artifact_tags(case_folder)  # must return immediately, never reach os.walk()
    monkeypatch.setattr(case_index_db.os, "walk", real_walk)


def test_backfill_throttle_records_last_run_time_and_clearing_it_allows_a_real_second_sweep(case_folder):
    assert case_folder not in case_index_db._artifact_backfill_last_run
    case_index_db._backfill_case_artifact_tags(case_folder)
    assert case_folder in case_index_db._artifact_backfill_last_run

    new_report = os.path.join(case_folder, "2026-CASE-TEST_case.html")
    with open(new_report, "w") as f:
        f.write("x")
    # Still throttled - a file created AFTER the first sweep must not be
    # picked up by a second, still-within-the-window call.
    case_index_db._backfill_case_artifact_tags(case_folder)
    assert new_report not in _all_tagged_role_paths(case_folder)

    # Clearing the throttle entry (simulating the window having elapsed)
    # lets the next call genuinely re-sweep and pick it up.
    case_index_db._artifact_backfill_last_run.pop(case_folder, None)
    case_index_db._backfill_case_artifact_tags(case_folder)
    assert new_report in _all_tagged_role_paths(case_folder)


def test_backfill_migrates_legacy_case_artifact_tag_into_role_specific_tags(case_folder):
    # Simulates a case whose index predates the 4-way split: a lump 'Case
    # Artifact' tag with two real files tagged under it, one report-shaped
    # and one geolocation-shaped.
    report = os.path.join(case_folder, "2026-CASE-TEST_case.pdf")
    kml = os.path.join(case_folder, "geolocation_export.kml")
    db_path = case_index_db.case_index_db_path(case_folder)
    conn = case_index_db._case_index_connect(db_path)
    conn.execute("INSERT INTO tags (name, color, notable, is_default, created_at) VALUES ('Case Artifact', 'secondary', 0, 1, datetime('now'))")
    old_tag_id = conn.execute("SELECT id FROM tags WHERE name='Case Artifact'").fetchone()[0]
    for path in (report, kml):
        conn.execute(
            "INSERT INTO tagged_items (tag_id, source_type, path, name, tagged_by, tagged_at) "
            "VALUES (?, 'real_fs', ?, ?, 'system', datetime('now'))",
            (old_tag_id, path, os.path.basename(path)))
    conn.commit()
    conn.close()

    migrate_conn = case_index_db._case_index_connect(db_path)
    case_index_db._migrate_legacy_case_artifact_tag(migrate_conn)
    migrate_conn.close()

    conn = case_index_db._case_index_connect(db_path)
    remaining_old_tag = conn.execute("SELECT id FROM tags WHERE name='Case Artifact'").fetchone()
    report_tag_path = conn.execute(
        "SELECT ti.path FROM tagged_items ti JOIN tags t ON t.id=ti.tag_id WHERE t.name='Report Export'").fetchone()
    geo_tag_path = conn.execute(
        "SELECT ti.path FROM tagged_items ti JOIN tags t ON t.id=ti.tag_id WHERE t.name='Geolocation Export'").fetchone()
    conn.close()
    assert remaining_old_tag is None  # legacy tag deleted once emptied
    assert report_tag_path == (report,)
    assert geo_tag_path == (kml,)


def test_backfill_migration_drops_a_duplicate_rather_than_creating_one(case_folder):
    # A file already tagged under BOTH the legacy lump tag and its correct
    # new role-specific tag (e.g. from a partial migration, or a station
    # that ran an older build after already re-tagging manually) - the
    # migration must not leave two tagged_items rows for the same
    # (tag_id, path) once the legacy tag is folded in.
    report = os.path.join(case_folder, "2026-CASE-TEST_case.pdf")
    case_index_db._auto_tag_case_artifact(case_folder, report)  # tags it under the real 'Report Export' tag first

    db_path = case_index_db.case_index_db_path(case_folder)
    conn = case_index_db._case_index_connect(db_path)
    conn.execute("INSERT INTO tags (name, color, notable, is_default, created_at) VALUES ('Case Artifact', 'secondary', 0, 1, datetime('now'))")
    old_tag_id = conn.execute("SELECT id FROM tags WHERE name='Case Artifact'").fetchone()[0]
    conn.execute(
        "INSERT INTO tagged_items (tag_id, source_type, path, name, tagged_by, tagged_at) "
        "VALUES (?, 'real_fs', ?, ?, 'system', datetime('now'))",
        (old_tag_id, report, os.path.basename(report)))
    conn.commit()
    conn.close()

    migrate_conn = case_index_db._case_index_connect(db_path)
    case_index_db._migrate_legacy_case_artifact_tag(migrate_conn)
    migrate_conn.close()

    conn = case_index_db._case_index_connect(db_path)
    count = conn.execute(
        "SELECT COUNT(*) FROM tagged_items ti JOIN tags t ON t.id=ti.tag_id "
        "WHERE t.name='Report Export' AND ti.path=?", (report,)).fetchone()[0]
    conn.close()
    assert count == 1


def test_backfill_is_a_silent_no_op_for_a_non_case_folder(tmp_path):
    not_a_case = tmp_path / "just_a_folder"
    not_a_case.mkdir()
    (not_a_case / "whatever_case.pdf").write_text("x")
    case_index_db._backfill_case_artifact_tags(str(not_a_case))
    assert not any(f.endswith('.db') for f in os.listdir(not_a_case))


def test_backfill_is_a_silent_no_op_for_none_or_empty_folder():
    case_index_db._backfill_case_artifact_tags(None)
    case_index_db._backfill_case_artifact_tags("")


# --- _record_parsed_artifacts / _parsed_artifact_counts (core/browser_artifacts.py's write side) ---

def _sample_history_records():
    return [
        {"artifact_type": "chrome_history", "title": "Example", "url": "https://example.com",
         "value": "3 visit(s)", "timestamp": 1700000000.0, "extra": {"visit_count": 3}},
        {"artifact_type": "chrome_downloads", "title": "evidence.zip", "url": "https://example.com/evidence.zip",
         "value": "/home/user/Downloads/evidence.zip", "timestamp": 1700000100.0, "extra": {"state": "complete"}},
    ]


def test_record_parsed_artifacts_writes_real_rows(case_folder):
    identity = {"source_type": "real_fs", "image_path": None, "fs_offset": None, "inode": None,
                "path": os.path.join(case_folder, "History")}
    written = case_index_db._record_parsed_artifacts(case_folder, identity, _sample_history_records())
    assert written == 2

    db_path = case_index_db.case_index_db_path(case_folder)
    conn = case_index_db._case_index_connect(db_path)
    rows = conn.execute(
        "SELECT artifact_type, title, url, value, timestamp, extra_json FROM parsed_artifacts ORDER BY artifact_type").fetchall()
    conn.close()
    assert len(rows) == 2
    history_row = next(r for r in rows if r[0] == "chrome_history")
    assert history_row[1] == "Example"
    assert history_row[2] == "https://example.com"
    assert history_row[4] == 1700000000.0
    assert json.loads(history_row[5]) == {"visit_count": 3}


def test_record_parsed_artifacts_replaces_prior_rows_for_the_same_source(case_folder):
    identity = {"source_type": "real_fs", "image_path": None, "fs_offset": None, "inode": None,
                "path": os.path.join(case_folder, "History")}
    case_index_db._record_parsed_artifacts(case_folder, identity, _sample_history_records())
    # Re-parse with just one record (e.g. a newer, smaller History snapshot) -
    # must replace, not accumulate on top of the first pass's 2 rows.
    case_index_db._record_parsed_artifacts(case_folder, identity, _sample_history_records()[:1])

    db_path = case_index_db.case_index_db_path(case_folder)
    conn = case_index_db._case_index_connect(db_path)
    count = conn.execute("SELECT COUNT(*) FROM parsed_artifacts").fetchone()[0]
    conn.close()
    assert count == 1


def test_record_parsed_artifacts_from_different_sources_do_not_collide(case_folder):
    id_a = {"source_type": "real_fs", "path": os.path.join(case_folder, "History")}
    id_b = {"source_type": "real_fs", "path": os.path.join(case_folder, "Cookies")}
    case_index_db._record_parsed_artifacts(case_folder, id_a, _sample_history_records())
    case_index_db._record_parsed_artifacts(case_folder, id_b, [
        {"artifact_type": "chrome_cookies", "title": "session_id", "url": "example.com",
         "value": "[encrypted]", "timestamp": None, "extra": {"secure": True}},
    ])
    db_path = case_index_db.case_index_db_path(case_folder)
    conn = case_index_db._case_index_connect(db_path)
    count = conn.execute("SELECT COUNT(*) FROM parsed_artifacts").fetchone()[0]
    conn.close()
    assert count == 3  # 2 from History + 1 from Cookies, both preserved


def test_record_parsed_artifacts_is_a_silent_no_op_for_no_active_case(tmp_path):
    identity = {"source_type": "real_fs", "path": str(tmp_path / "History")}
    written = case_index_db._record_parsed_artifacts(None, identity, _sample_history_records())
    assert written == 0
    written2 = case_index_db._record_parsed_artifacts(str(tmp_path), identity, _sample_history_records())
    assert written2 == 0  # tmp_path isn't a real consolidated case


def test_parsed_artifact_counts_reflects_real_types_and_counts(case_folder):
    id_a = {"source_type": "real_fs", "path": os.path.join(case_folder, "History")}
    case_index_db._record_parsed_artifacts(case_folder, id_a, _sample_history_records())
    counts = case_index_db._parsed_artifact_counts(case_folder)
    assert counts == {"chrome_history": 1, "chrome_downloads": 1}


def test_parsed_artifact_counts_empty_dict_when_never_indexed(case_folder):
    assert case_index_db._parsed_artifact_counts(case_folder) == {}


# --- has_case_analysis_activity (the Home tab Guided Workflow's step-3 signal) ---

def _tag(is_default, count):
    return {"is_default": is_default, "count": count}


def test_has_case_analysis_activity_false_when_nothing_has_happened():
    assert case_index_db.has_case_analysis_activity(0, 0, 0, {}, []) is False


def test_has_case_analysis_activity_false_for_only_default_role_tags():
    # The exact false-positive this function exists to avoid: an acquisition
    # (or a report export) alone gets the case auto-tagged under one of the
    # four role-specific default tags (Report Export etc.) with zero real
    # analysis ever having run - that must not read as "tools were run".
    tags = [_tag(is_default=True, count=1), _tag(is_default=True, count=3)]
    assert case_index_db.has_case_analysis_activity(0, 0, 0, {}, tags) is False


@pytest.mark.parametrize("analysis_results_count,total_files,keyword_hit_total,parsed_artifact_counts,tags,label", [
    (1, 0, 0, {}, [], "a Binwalk/ClamAV/Strings/Memory-Forensics analysis_results row"),
    (0, 1, 0, {}, [], "the whole-image Triage Scan indexed at least one file"),
    (0, 0, 1, {}, [], "a keyword/Quick-Triage-Scan hit was found"),
    (0, 0, 0, {"chrome_history": 2}, [], "a browser artifact was parsed"),
    (0, 0, 0, {}, [_tag(is_default=False, count=1)], "an examiner applied a real (non-default) tag"),
])
def test_has_case_analysis_activity_true_for_each_independent_signal(
        analysis_results_count, total_files, keyword_hit_total, parsed_artifact_counts, tags, label):
    assert case_index_db.has_case_analysis_activity(
        analysis_results_count, total_files, keyword_hit_total, parsed_artifact_counts, tags) is True, label


def test_has_case_analysis_activity_false_for_a_real_tag_that_was_created_but_never_applied():
    # A custom tag can exist (created via Settings > Manage Tags) with
    # nothing tagged under it yet - count=0 - which must not count as
    # activity even though it's not one of the four default role tags.
    tags = [_tag(is_default=False, count=0)]
    assert case_index_db.has_case_analysis_activity(0, 0, 0, {}, tags) is False


# --- normalize_phone_number / correlate_contacts (Android/iOS pattern-of-life, 2026-09-04) ---

@pytest.mark.parametrize("raw,expected", [
    ("+15551234567", "5551234567"),      # E.164 US -> country code dropped
    ("(555) 123-4567", "5551234567"),    # US formatted, no country code
    ("555-123-4567", "5551234567"),
    ("5551234567", "5551234567"),        # already bare 10-digit
    ("15551234567@s.whatsapp.net", "5551234567"),  # WhatsApp JID, country-coded
    ("5551234567@s.whatsapp.net", "5551234567"),   # WhatsApp JID, no country code
])
def test_normalize_phone_number_converges_every_real_format_to_the_same_key(raw, expected):
    assert case_index_db.normalize_phone_number(raw) == expected


def test_normalize_phone_number_does_not_strip_a_non_us_country_code():
    # Only an exactly-11-digit result starting with '1' gets the leading
    # digit dropped (the real US/NANP shape) - a 12-digit international
    # number (e.g. a UK +44 number) is a genuinely different length and
    # must be left alone, not have its own leading digit wrongly treated
    # as a US country code.
    assert case_index_db.normalize_phone_number("+442079460958") == "442079460958"


@pytest.mark.parametrize("raw", [None, "", "911", "12", "g.us", "123456789012345678"])
def test_normalize_phone_number_returns_none_for_implausible_values(raw):
    assert case_index_db.normalize_phone_number(raw) is None


def _contact_record(artifact_type, title, phones=None, single_number=None):
    extra = {}
    if phones is not None:
        extra["phones"] = phones
    if single_number is not None:
        extra["number"] = single_number
    return {"artifact_type": artifact_type, "title": title, "url": "",
            "value": title, "timestamp": None, "extra": extra}


def _comm_record(artifact_type, counterpart_key, counterpart_value, timestamp=1700000000.0):
    return {"artifact_type": artifact_type, "title": "msg", "url": "",
            "value": "hello", "timestamp": timestamp, "extra": {counterpart_key: counterpart_value}}


def _identity(case_folder, path):
    return {"source_type": "real_fs", "image_path": None, "fs_offset": None, "inode": None, "path": path}


def test_correlate_contacts_resolves_sms_counterpart_despite_different_raw_formats(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "mmssms.db"),
        [_comm_record("android_sms_message", "address", "(555) 123-4567")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts_indexed_count"] == 1
    assert len(result["contacts"]) == 1
    contact = result["contacts"][0]
    assert contact["normalized_number"] == "5551234567"
    assert contact["display_names"] == ["Jane Doe"]
    assert contact["contact_sources"] == ["android_contact"]
    assert contact["communication_counts"] == {"SMS": 1}
    assert contact["total_communications"] == 1
    assert result["unresolved_communication_count"] == 0


def test_correlate_contacts_corroborates_a_number_seen_by_more_than_one_contact_source(case_folder):
    # Real, disclosed value of this correlation: a number independently
    # named "Jane Doe" by BOTH the phone's own contacts AND WhatsApp's own
    # contacts is stronger corroboration than either alone.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "wa.db"),
        [_contact_record("whatsapp_contact", "Jane W.", single_number="15551234567")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts_indexed_count"] == 1  # same normalized number, one entry
    # No communications seeded, so no aggregated "contacts" list entry -
    # this test only proves the contact-side indexing merges both sources.


def test_correlate_contacts_counts_an_unmatched_counterpart_as_unresolved_not_a_ghost_contact(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "mmssms.db"),
        [_comm_record("android_sms_message", "address", "+15559999999")])  # a different, unknown number

    result = case_index_db.correlate_contacts(case_folder)
    assert result["unresolved_communication_count"] == 1
    assert result["contacts"] == []
    # 2026-09-07: an unresolved communication is no longer JUST a bare
    # count - real detail (which number, when, via which channel) is now
    # surfaced too, found missing during a live crime-scenario test where
    # an unidentified caller right before an incident was completely
    # invisible beyond this one aggregate number.
    assert len(result["unresolved_communications"]) == 1
    lead = result["unresolved_communications"][0]
    assert lead["counterpart"] == "5559999999"
    assert lead["artifact_type"] == "android_sms_message"
    assert lead["channel"] == "SMS"
    assert lead["timestamp"] == 1700000000.0
    assert result["unresolved_communications_truncated"] is False


def test_correlate_contacts_unresolved_communications_sorted_most_recent_first(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "mmssms.db"),
        [_comm_record("android_sms_message", "address", "+15551110001", timestamp=1000.0),
         _comm_record("android_sms_message", "address", "+15551110002", timestamp=3000.0),
         _comm_record("android_sms_message", "address", "+15551110003", timestamp=2000.0)])

    result = case_index_db.correlate_contacts(case_folder)
    assert [r["counterpart"] for r in result["unresolved_communications"]] == \
        ["5551110002", "5551110003", "5551110001"]


def test_correlate_contacts_unresolved_communications_truncated_flag(case_folder):
    records = [_comm_record("android_sms_message", "address", f"+1555111{i:04d}", timestamp=float(i))
               for i in range(case_index_db.UNRESOLVED_COMM_MAX_RECORDS + 5)]
    case_index_db._record_parsed_artifacts(case_folder, _identity(case_folder, "mmssms.db"), records)

    result = case_index_db.correlate_contacts(case_folder)
    assert result["unresolved_communication_count"] == case_index_db.UNRESOLVED_COMM_MAX_RECORDS + 5
    assert len(result["unresolved_communications"]) == case_index_db.UNRESOLVED_COMM_MAX_RECORDS
    assert result["unresolved_communications_truncated"] is True


def test_correlate_contacts_unresolved_email_communication_has_no_direction(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "mail.pst"),
        [{"artifact_type": "email_message", "title": "Subject line", "url": "",
          "value": "unknown.sender@nowhere.example", "timestamp": 1700000000.0, "extra": {}}])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["unresolved_communication_count"] == 1
    lead = result["unresolved_communications"][0]
    assert lead["counterpart"] == "unknown.sender@nowhere.example"
    assert lead["artifact_type"] == "email_message"
    assert lead["channel"] == "Email"
    assert lead["direction"] is None


def test_correlate_contacts_sorts_by_total_communication_count_descending(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Busy Contact", phones=["+15551111111"]),
         _contact_record("android_contact", "Quiet Contact", phones=["+15552222222"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "mmssms.db"),
        [_comm_record("android_sms_message", "address", "+15552222222"),
         _comm_record("android_sms_message", "address", "+15551111111"),
         _comm_record("android_sms_message", "address", "+15551111111")])

    result = case_index_db.correlate_contacts(case_folder)
    assert [c["display_names"] for c in result["contacts"]] == [["Busy Contact"], ["Quiet Contact"]]
    assert result["contacts"][0]["total_communications"] == 2
    assert result["contacts"][1]["total_communications"] == 1


def _leapp_row(**cols):
    """Real leapp_*-sourced parsed_artifacts extra_json shape - a plain
    {real TSV column name: value} dict under extra["row"], exactly how
    core/leapp_tsv_utils.py's own _parse_one_tsv() actually writes it (see
    that module's docstring) - never the flat extra_json[key] shape every
    native parser uses."""
    return {"leapp_tool": "aleapp", "leapp_module": "Test Module", "row": dict(cols)}


def test_correlate_contacts_still_excludes_the_generic_leapp_module_finding_fallback_type(case_folder):
    # leapp_module_finding (the uncurated fallback bucket for any ALEAPP/
    # iLEAPP module this app hasn't individually confirmed a real phone-
    # number column for) stays genuinely excluded - only the specific,
    # individually-confirmed types in LEAPP_CONTACT_TYPES/LEAPP_COMM_TYPES
    # below are correlated now (2026-09-08), closing what was a real,
    # previously-disclosed, broader exclusion.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "leapp_unknown.tsv"),
        [{"artifact_type": "leapp_module_finding", "title": "[Unknown Module] x", "url": "",
          "value": "x", "timestamp": None, "extra": _leapp_row(**{"Some Column": "+15551234567"})}])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts_indexed_count"] == 0
    assert result["contacts"] == []


def test_correlate_contacts_leapp_sms_resolves_against_leapp_contact_with_real_confirmed_columns(case_folder):
    # Real, confirmed ALEAPP column names (contacts.py's own 'Phone
    # Number'/'Display Name'; smsmms.py's own 'Address'/'Type', where
    # 'Type' is the RAW Telephony.Sms.MESSAGE_TYPE_* int as a string, "1"
    # = incoming) - the actual regression this whole feature exists to
    # fix: an ALEAPP-only extraction (a non-rooted pull, or any iOS
    # extraction) must now correlate.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "Contacts.tsv"),
        [{"artifact_type": "leapp_contact", "title": "vnd.android.cursor.item/phone_v2", "url": "",
          "value": "x", "timestamp": None,
          "extra": _leapp_row(**{"Mimetype": "vnd.android.cursor.item/phone_v2", "Data 1": "+15551234567",
                                  "Display Name": "Jane Doe", "Phone Number": "+15551234567", "Email Address": ""})}])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "SMS Messages.tsv"),
        [{"artifact_type": "leapp_sms_message", "title": "2024-01-01 12:00:00+00:00", "url": "",
          "value": "Date: 2024-01-01 | Address: +15551234567", "timestamp": 1704110400.0,
          "extra": _leapp_row(**{"Date": "2024-01-01 12:00:00+00:00", "Type": "1", "Address": "+15551234567", "Body": "hey"})}])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts_indexed_count"] == 1
    assert len(result["contacts"]) == 1
    c = result["contacts"][0]
    assert c["display_names"] == ["Jane Doe"]
    assert c["contact_sources"] == ["leapp_contact"]
    assert c["communication_counts"] == {"SMS": 1}
    assert c["direction_counts"] == {"incoming": 1, "outgoing": 0}


def test_correlate_contacts_leapp_call_log_resolves_via_either_confirmed_module_column_name(case_folder):
    # calllog.py's own real column is 'Partner'; calllogs.py's (an
    # entirely separate, independently-authored module also mapped to
    # leapp_call_log) is 'number' - both must resolve, and calllogs.py's
    # own clean 'direction' string must classify correctly.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "leapp_whatsapp_contact.tsv"),
        [{"artifact_type": "leapp_whatsapp_contact", "title": "Bob", "url": "", "value": "x",
          "timestamp": None, "extra": _leapp_row(**{"Name": "Bob", "JID": "15559876543@s.whatsapp.net", "Number": "+15559876543"})}])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "Call Logs.tsv"),
        [{"artifact_type": "leapp_call_log", "title": "x", "url": "", "value": "x", "timestamp": 1704110400.0,
          "extra": _leapp_row(**{"from_id": "", "to_id": "", "direction": "Outgoing", "call_type": "Outgoing",
                                  "number": "+15559876543", "name": "Bob"})}])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts_indexed_count"] == 1
    c = result["contacts"][0]
    assert c["communication_counts"] == {"Call": 1}
    assert c["direction_counts"] == {"incoming": 0, "outgoing": 1}


def test_correlate_contacts_leapp_calllog_html_suffixed_type_column_never_misclassifies_direction(case_folder):
    # calllog.py's own 'Type' column real value is "Incoming <i data-
    # feather=...></i>" (an HTML icon tag appended, confirmed directly
    # against the real module source) - LEAPP_COMM_TYPES deliberately
    # never uses this column for direction at all, so a row that ONLY
    # carries it (no 'direction' column present) must stay unclassified
    # rather than a wrong/lucky prefix match.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "leapp_contacts2.tsv"),
        [{"artifact_type": "leapp_contact", "title": "x", "url": "", "value": "x", "timestamp": None,
          "extra": _leapp_row(**{"Phone Number": "+15551112222", "Display Name": "Sam"})}])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "Call logs .tsv"),
        [{"artifact_type": "leapp_call_log", "title": "x", "url": "", "value": "x", "timestamp": 1704110400.0,
          "extra": _leapp_row(**{"Partner": "+15551112222", "Type": 'Incoming <i data-feather="phone-incoming"></i>'})}])

    result = case_index_db.correlate_contacts(case_folder)
    c = result["contacts"][0]
    assert c["communication_counts"] == {"Call": 1}  # counterpart resolution still works
    assert c["direction_counts"] == {"incoming": 0, "outgoing": 0}  # but direction correctly stays unclassified


def test_correlate_contacts_leapp_mms_unions_distinct_participants_from_from_to_cc_bcc(case_folder):
    # A real, disclosed design fork from every other leapp_* comm type:
    # From/To/Cc/Bcc Address are 4 DIFFERENT real participants on one row,
    # not 4 alternative column names for the same field - all populated
    # ones must each resolve as their own separate counterpart.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "leapp_contacts3.tsv"),
        [{"artifact_type": "leapp_contact", "title": "x1", "url": "", "value": "x", "timestamp": None,
          "extra": _leapp_row(**{"Phone Number": "+15551110001", "Display Name": "Alice"})},
         {"artifact_type": "leapp_contact", "title": "x2", "url": "", "value": "x", "timestamp": None,
          "extra": _leapp_row(**{"Phone Number": "+15551110002", "Display Name": "Bob"})}])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "MMS Messages.tsv"),
        [{"artifact_type": "leapp_mms_message", "title": "x", "url": "", "value": "x", "timestamp": 1704110400.0,
          "extra": _leapp_row(**{"From Address": "+15551110001", "To Address": "+15551110002",
                                  "Direction": "Inbox", "Cc": "", "Bcc": ""})}])

    result = case_index_db.correlate_contacts(case_folder)
    by_name = {c["display_names"][0]: c for c in result["contacts"]}
    assert set(by_name.keys()) == {"Alice", "Bob"}
    assert by_name["Alice"]["communication_counts"] == {"MMS": 1}
    assert by_name["Bob"]["communication_counts"] == {"MMS": 1}
    # Both were resolved on the SAME row - a real co-occurrence.
    assert len(result["co_occurrences"]) == 1
    assert result["co_occurrences"][0]["channels"] == ["MMS"]


def test_correlate_contacts_leapp_whatsapp_message_resolves_via_either_confirmed_column_name(case_folder):
    # get_whatsapp_messages() names its counterpart column 'Recipients'
    # and direction 'Direction'; get_whatsapp_one_to_one_messages()/
    # get_whatsapp_group_messages() instead use 'Sending Party JID'/
    # 'Message Direction' - both real, independently-authored shapes must
    # resolve to the same artifact_type correctly.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "leapp_whatsapp_contact2.tsv"),
        [{"artifact_type": "leapp_whatsapp_contact", "title": "Carl", "url": "", "value": "x", "timestamp": None,
          "extra": _leapp_row(**{"Name": "Carl", "JID": "15553334444@s.whatsapp.net", "Number": "+15553334444"})}])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "whatsapp one to one messages.tsv"),
        [{"artifact_type": "leapp_whatsapp_message", "title": "x", "url": "", "value": "x", "timestamp": 1704110400.0,
          "extra": _leapp_row(**{"Sending Party JID": "15553334444@s.whatsapp.net", "Message Direction": "Incoming"})}])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts_indexed_count"] == 1
    c = result["contacts"][0]
    assert c["communication_counts"] == {"WhatsApp Message": 1}
    assert c["direction_counts"] == {"incoming": 1, "outgoing": 0}


def test_correlate_contacts_leapp_contact_never_links_a_phone_row_to_an_email_row(case_folder):
    # contacts.py's own real TSV has no contact-grouping id at all - a
    # phone-only row and an email-only row, even sharing the same Display
    # Name, must NEVER be Pass-3-merged into one contact (that would be an
    # unearned guess this source can't actually verify) - each stays its
    # own independent entry.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "leapp_contacts4.tsv"),
        [{"artifact_type": "leapp_contact", "title": "x1", "url": "", "value": "x", "timestamp": None,
          "extra": _leapp_row(**{"Phone Number": "+15551119999", "Display Name": "Dana"})},
         {"artifact_type": "leapp_contact", "title": "x2", "url": "", "value": "x", "timestamp": None,
          "extra": _leapp_row(**{"Email Address": "dana@example.com", "Display Name": "Dana"})}])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts_indexed_count"] == 1
    assert result["email_identities_indexed_count"] == 1
    # No comm rows were seeded, so neither contact ever enters by_contact/
    # by_email_contact at all (only known/known_emails, the Pass-1 pools) -
    # confirmed indirectly via a zero contacts list, still proving no
    # merge machinery fired (a real merge would require both to at least
    # be resolved against a communication first, which never happened).
    assert result["contacts"] == []


def test_correlate_contacts_returns_the_empty_shape_for_a_case_never_indexed(case_folder):
    # case_folder exists (a real consolidated case) but _record_parsed_
    # artifacts() was never called, so no analysis-index DB file exists
    # yet - must return the correctly-shaped empty result, not raise.
    result = case_index_db.correlate_contacts(case_folder)
    assert result == {"contacts_indexed_count": 0, "email_identities_indexed_count": 0,
                       "unresolved_communication_count": 0,
                       "truncated": False, "contacts": [], "frequent_contact_count": 0,
                       "frequent_cumulative_share_threshold": case_index_db.CONTACT_CORRELATION_FREQUENT_CUMULATIVE_SHARE,
                       # Added 2026-09-15 so the Relationship Graph legend can
                       # state the share the frequent group ACTUALLY holds, and
                       # name the denominator it is a share of, instead of
                       # printing the threshold as though it were a result over
                       # "this device's total communication volume" - which
                       # excludes every unresolved counterpart.
                       "frequent_min_count": case_index_db.CONTACT_CORRELATION_FREQUENT_MIN_COUNT,
                       "frequent_communication_count": 0,
                       "resolved_communication_count": 0,
                       "frequent_share_of_resolved": 0.0,
                       "co_occurrences": [], "co_occurrences_truncated": False,
                       "devices": []}


# --- 2026-09-05 fixes: companion-app + .ab-backup-sourced Android types
# were confirmed (via a real code-grounded review) to have real, correct
# extra_json shapes but were never wired into either correlation dict -
# not a deliberate scope decision like the leapp_* exclusion above, an
# unaddressed gap. ---

def _companion_contact_row(display_name, mimetype, data1, contact_id="1"):
    # contact_id defaults to a fixed value since every pre-existing caller
    # only ever seeds ONE companion contact per test - real android_
    # companion_contact rows always carry a genuine contact_id (2026-09-08's
    # own cross-row grouping pass requires it; a row with none is correctly
    # skipped, see test_correlate_contacts_companion_contact_rows_with_no_
    # contact_id_are_skipped_not_crashed below).
    return {"artifact_type": "android_companion_contact", "title": display_name, "url": "",
            "value": data1, "timestamp": None,
            "extra": {"mimetype": mimetype, "data1": data1, "contact_id": contact_id}}


def test_correlate_contacts_includes_companion_sms_contact_and_call_log_types(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "companion_contacts.json"),
        [_companion_contact_row("Jane Doe", "vnd.android.cursor.item/phone_v2", "+15551234567")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "companion_sms.json"),
        [_comm_record("android_companion_sms_message", "address", "(555) 123-4567")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "companion_calllog.json"),
        [_comm_record("android_companion_call_log_entry", "number", "555-123-4567")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts_indexed_count"] == 1
    contact = result["contacts"][0]
    assert contact["normalized_number"] == "5551234567"
    assert contact["contact_sources"] == ["android_companion_contact"]
    assert contact["communication_counts"] == {"SMS": 1, "Call": 1}
    assert contact["total_communications"] == 2
    assert result["unresolved_communication_count"] == 0


def test_correlate_contacts_companion_contact_only_treats_phone_mimetype_rows_as_a_number(case_folder):
    # A companion-contact record is one row per ContactsContract.Data item -
    # an email-type row's data1 must never be silently misread as a phone
    # number just because it shares the single_key "data1" with a real
    # phone-type row.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "companion_contacts.json"),
        [_companion_contact_row("Jane Doe", "vnd.android.cursor.item/email_v2", "jane@example.com")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts_indexed_count"] == 0
    assert result["contacts"] == []


def test_correlate_contacts_includes_native_mms_and_ab_backup_sms_mms_types(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "mmssms.db"),
        [_comm_record("android_mms_message", "counterpart", "+15551234567")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "backup1.ab"),
        [_comm_record("android_ab_sms_message", "address", "+15551234567")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "backup2.ab"),
        [{"artifact_type": "android_ab_mms_message", "title": "mms", "url": None, "value": "hi",
          "timestamp": 1700000000.0, "extra": {"addresses": ["+15551234567"]}}])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts_indexed_count"] == 1
    contact = result["contacts"][0]
    assert contact["communication_counts"] == {"MMS": 2, "SMS": 1}
    assert contact["total_communications"] == 3
    assert result["unresolved_communication_count"] == 0


def test_correlate_contacts_resolves_each_participant_of_a_group_mms_separately(case_folder):
    # A real correctness risk this fix specifically guards against: naively
    # normalize_phone_number()-ing a comma-joined "addr1, addr2" string (or
    # a genuine list) as one blob glues two real numbers into one bogus,
    # coincidentally-plausible-length digit string instead of crediting
    # each real participant.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Alice", phones=["+15551111111"]),
         _contact_record("android_contact", "Bob", phones=["+15552222222"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "mmssms.db"),
        # android_mms_message's own real comma-joined convention
        [_comm_record("android_mms_message", "counterpart", "+15551111111, +15552222222")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "backup.ab"),
        # android_ab_mms_message's own real genuine-list shape
        [{"artifact_type": "android_ab_mms_message", "title": "mms", "url": None, "value": "hi",
          "timestamp": 1700000001.0, "extra": {"addresses": ["+15551111111", "+15552222222"]}}])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts_indexed_count"] == 2
    by_number = {c["normalized_number"]: c for c in result["contacts"]}
    assert set(by_number.keys()) == {"5551111111", "5552222222"}
    # Each of the 2 comm rows credited BOTH real participants once each -
    # never one glued-together bogus number, never only the first/last.
    assert by_number["5551111111"]["total_communications"] == 2
    assert by_number["5552222222"]["total_communications"] == 2
    assert result["unresolved_communication_count"] == 0


# --- 2026-09-08: co-occurrence pairs (Relationship Graph contact-to-contact
# edges) - two contacts named on the SAME communication row (a group MMS, a
# multi-attendee calendar event) is real evidence they were in contact with
# EACH OTHER, not just individually with the device owner. ---

def test_correlate_contacts_records_co_occurrence_for_a_group_mms_row(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Alice", phones=["+15551111111"]),
         _contact_record("android_contact", "Bob", phones=["+15552222222"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "mmssms.db"),
        [_comm_record("android_mms_message", "counterpart", "+15551111111, +15552222222")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["co_occurrences_truncated"] is False
    assert len(result["co_occurrences"]) == 1
    pair = result["co_occurrences"][0]
    assert sorted(pair["contacts"]) == ["5551111111", "5552222222"]
    assert pair["count"] == 1
    assert pair["channels"] == ["MMS"]


def test_correlate_contacts_never_records_co_occurrence_for_an_ordinary_one_to_one_row(case_folder):
    # The actual correctness guarantee this feature depends on: a ROW naming
    # only one resolved participant contributes zero pairs, regardless of
    # how many OTHER known contacts exist in the case - two people each
    # separately texting the device owner is not evidence they know each
    # other.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Alice", phones=["+15551111111"]),
         _contact_record("android_contact", "Bob", phones=["+15552222222"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551111111"),
         _comm_record("android_sms_message", "address", "+15552222222")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["co_occurrences"] == []


def test_correlate_contacts_co_occurrence_count_accumulates_across_multiple_group_rows(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Alice", phones=["+15551111111"]),
         _contact_record("android_contact", "Bob", phones=["+15552222222"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "mmssms.db"),
        [_comm_record("android_mms_message", "counterpart", "+15551111111, +15552222222", timestamp=1700000000.0),
         _comm_record("android_mms_message", "counterpart", "+15551111111, +15552222222", timestamp=1700000001.0),
         _comm_record("android_mms_message", "counterpart", "+15551111111, +15552222222", timestamp=1700000002.0)])

    result = case_index_db.correlate_contacts(case_folder)
    assert len(result["co_occurrences"]) == 1
    assert result["co_occurrences"][0]["count"] == 3


def test_correlate_contacts_co_occurrence_remaps_through_the_phone_email_merge(case_folder):
    # Jane is known via a SAME-ROW phone+email contact source (triggering
    # the Pass 3 merge - her email identity folds into her phone identity).
    # A calendar event naming Jane (by email, the only identity a calendar
    # attendee is ever recorded under) and Bob (email-only, never merges)
    # as co-attendees must produce a co-occurrence pair referencing Jane's
    # FINAL phone key, not her raw, since-merged-away email key - proving
    # the remap step actually runs, not just that co-occurrence works for
    # the simpler all-phone or all-email cases above.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record_with_email("android_contact", "Jane Doe", phones=["+15551111111"], emails=["jane@example.com"]),
         _contact_record_with_email("takeout_contact", "Bob", emails=["bob@example.com"])])
    # The merge only ever happens for a phone that shows up in by_contact -
    # which only ever gets an entry once some REAL communication row
    # resolves to it (Pass 2a), not merely from being a known address-book
    # entry (Pass 1) - matching the exact fixture shape the pre-existing
    # phone/email merge test above already establishes. An ordinary,
    # unrelated 1:1 SMS row supplies that.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "mmssms.db"),
        [_comm_record("android_sms_message", "address", "+15551111111")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "calendar.json"),
        [{"artifact_type": "android_companion_calendar_event", "title": "Team Sync", "url": "",
          "value": "Team Sync", "timestamp": 1700000000.0,
          "extra": {"attendees": [{"email": "jane@example.com"}, {"email": "bob@example.com"}]}}])

    result = case_index_db.correlate_contacts(case_folder)
    by_key = {(c["normalized_number"] or c["normalized_email"]): c for c in result["contacts"]}
    assert set(by_key.keys()) == {"5551111111", "bob@example.com"}  # Jane's merged, keyed by phone - not "jane@example.com"
    assert by_key["5551111111"]["normalized_email"] == "jane@example.com"  # still carries her email, just not as the top-level key

    assert len(result["co_occurrences"]) == 1
    pair = result["co_occurrences"][0]
    assert sorted(pair["contacts"]) == ["5551111111", "bob@example.com"]
    assert pair["channels"] == ["Calendar Invite"]


# --- 2026-09-07: direction/duration extraction + relationship tiering,
# built for the new Pattern of Life relationship graph. Every value used
# below (which extra_json key, which raw values mean incoming/outgoing)
# was individually confirmed against the real parser source that writes
# it - see CONTACT_CORRELATION_COMM_TYPES's own comments in
# core/case_index_db.py for exactly where each came from. ---

def _comm_row(artifact_type, counterpart_key, counterpart_value, extra_extra=None, timestamp=1700000000.0):
    """Like _comm_record() above, but lets a test also set direction/
    duration/etc. fields in extra - _comm_record() itself only ever sets
    the one counterpart key, too narrow for these tests."""
    extra = {counterpart_key: counterpart_value}
    extra.update(extra_extra or {})
    return {"artifact_type": artifact_type, "title": "msg", "url": "",
            "value": "hello", "timestamp": timestamp, "extra": extra}


def test_classify_comm_direction_reads_the_already_resolved_string_label_for_native_types():
    spec = case_index_db.CONTACT_CORRELATION_COMM_TYPES["android_call_log"]
    assert case_index_db._classify_comm_direction(spec, {"direction": "Incoming"}) == "incoming"
    assert case_index_db._classify_comm_direction(spec, {"direction": "Outgoing"}) == "outgoing"


def test_classify_comm_direction_leaves_missed_voicemail_rejected_blocked_unclassified():
    # A call this app can't honestly call "incoming" or "outgoing" - it
    # still counts toward total_communications elsewhere, just not toward
    # direction_counts.
    spec = case_index_db.CONTACT_CORRELATION_COMM_TYPES["android_call_log"]
    for value in ("Missed", "Voicemail", "Rejected", "Blocked", "Type 99", None):
        assert case_index_db._classify_comm_direction(spec, {"direction": value}) is None


def test_classify_comm_direction_reads_the_raw_numeric_message_box_code_for_ab_backup_types():
    # android_ab_sms_message/android_ab_mms_message store the RAW int, not
    # a resolved string, under "type"/"msg_box" - confirmed the numeric
    # convention (1=incoming, {2,4}=outgoing) holds for both despite each
    # module's own differing string label at value 1 ("Received" vs
    # "Inbox") - see the module comment this test is grounded in.
    sms_spec = case_index_db.CONTACT_CORRELATION_COMM_TYPES["android_ab_sms_message"]
    assert case_index_db._classify_comm_direction(sms_spec, {"type": 1}) == "incoming"
    assert case_index_db._classify_comm_direction(sms_spec, {"type": 2}) == "outgoing"
    assert case_index_db._classify_comm_direction(sms_spec, {"type": 4}) == "outgoing"
    assert case_index_db._classify_comm_direction(sms_spec, {"type": 3}) is None  # Draft
    mms_spec = case_index_db.CONTACT_CORRELATION_COMM_TYPES["android_ab_mms_message"]
    assert case_index_db._classify_comm_direction(mms_spec, {"msg_box": 1}) == "incoming"
    assert case_index_db._classify_comm_direction(mms_spec, {"msg_box": 2}) == "outgoing"


def test_classify_comm_direction_returns_none_for_a_comm_type_with_no_direction_concept():
    # A hypothetical spec with no direction_field at all (matches how a
    # future comm type could be added without direction support yet).
    assert case_index_db._classify_comm_direction({}, {"direction": "Incoming"}) is None


def test_extract_comm_duration_seconds_reads_the_real_field_when_present():
    spec = case_index_db.CONTACT_CORRELATION_COMM_TYPES["android_call_log"]
    assert case_index_db._extract_comm_duration_seconds(spec, {"duration_seconds": 42}) == 42.0
    assert case_index_db._extract_comm_duration_seconds(spec, {"duration_seconds": "37.5"}) == 37.5


def test_extract_comm_duration_seconds_is_zero_for_a_type_with_no_duration_concept():
    # android_sms_message's own spec has no duration_field at all.
    spec = case_index_db.CONTACT_CORRELATION_COMM_TYPES["android_sms_message"]
    assert case_index_db._extract_comm_duration_seconds(spec, {"duration_seconds": 999}) == 0.0


def test_extract_comm_duration_seconds_never_raises_or_goes_negative_on_garbage():
    spec = case_index_db.CONTACT_CORRELATION_COMM_TYPES["android_call_log"]
    assert case_index_db._extract_comm_duration_seconds(spec, {"duration_seconds": None}) == 0.0
    assert case_index_db._extract_comm_duration_seconds(spec, {"duration_seconds": "not a number"}) == 0.0
    assert case_index_db._extract_comm_duration_seconds(spec, {}) == 0.0
    assert case_index_db._extract_comm_duration_seconds(spec, {"duration_seconds": -50}) == 0.0


def test_correlate_contacts_aggregates_direction_and_duration_per_contact(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "calls.db"),
        [_comm_row("android_call_log", "number", "+15551234567",
                   {"direction": "Incoming", "duration_seconds": 60}, timestamp=1700000001.0),
         _comm_row("android_call_log", "number", "+15551234567",
                   {"direction": "Outgoing", "duration_seconds": 120}, timestamp=1700000002.0),
         _comm_row("android_call_log", "number", "+15551234567",
                   {"direction": "Missed", "duration_seconds": 0}, timestamp=1700000003.0)])

    result = case_index_db.correlate_contacts(case_folder)
    contact = result["contacts"][0]
    assert contact["total_communications"] == 3
    # 2 classified (1 incoming, 1 outgoing) - the Missed call counts
    # toward the total above but not toward either direction bucket.
    assert contact["direction_counts"] == {"incoming": 1, "outgoing": 1}
    assert contact["total_duration_seconds"] == 180.0


def test_correlate_contacts_total_duration_is_zero_for_a_contact_with_only_non_call_communications(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551234567")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts"][0]["total_duration_seconds"] == 0.0


def test_correlate_contacts_tiers_a_frequent_contact_covering_the_cumulative_share(case_folder):
    # 3 contacts: 50, 30, and 5 communications (grand_total=85). The 80%
    # cumulative cut is reached at 50+30=80 (94% >= 80%), so both the
    # top-2 contacts are "frequent" (each well above the min-count floor)
    # and the 3rd, lower-volume contact is "regular" (5 > 1, not one-off).
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Alice", phones=["+15551111111"]),
         _contact_record("android_contact", "Bob", phones=["+15552222222"]),
         _contact_record("android_contact", "Carol", phones=["+15553333333"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551111111", t) for t in range(50)] +
        [_comm_record("android_sms_message", "address", "+15552222222", t) for t in range(30)] +
        [_comm_record("android_sms_message", "address", "+15553333333", t) for t in range(5)])

    result = case_index_db.correlate_contacts(case_folder)
    tiers_by_name = {c["display_names"][0]: c["tier"] for c in result["contacts"]}
    assert tiers_by_name == {"Alice": "frequent", "Bob": "frequent", "Carol": "regular"}
    assert result["frequent_contact_count"] == 2
    assert result["frequent_cumulative_share_threshold"] == 0.80
    # The share the frequent group ACTUALLY holds, added 2026-09-15. The
    # legend used to print the 0.80 threshold above as though it were this
    # measurement; here the real figure is 80/85 = 94%, not 80%.
    assert result["resolved_communication_count"] == 85
    assert result["frequent_communication_count"] == 80
    assert round(result["frequent_share_of_resolved"], 4) == round(80 / 85, 4)


def test_correlate_contacts_reports_no_frequent_share_when_the_min_count_floor_empties_the_group(case_folder):
    """The absurd output this fixes: with every contact under the min-count
    floor, the legend rendered "0 of N contact(s) - together account for ~80%
    of this device's total communication volume" - an empty group accounting
    for most of the traffic. frequent_share_of_resolved must be 0 so the UI
    can say plainly that nothing met the threshold."""
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Alice", phones=["+15551111111"]),
         _contact_record("android_contact", "Bob", phones=["+15552222222"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551111111", t) for t in range(2)] +
        [_comm_record("android_sms_message", "address", "+15552222222", t) for t in range(2)])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["frequent_contact_count"] == 0
    assert result["frequent_communication_count"] == 0
    assert result["frequent_share_of_resolved"] == 0.0
    assert result["resolved_communication_count"] == 4


def test_correlate_contacts_resolved_total_excludes_unresolved_traffic(case_folder):
    """Names the denominator the legend now has to quote. A counterpart that
    is not in the address book is not a contact here, so it cannot appear in
    resolved_communication_count - which is exactly why calling that number
    "this device's total communication volume" was wrong."""
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Alice", phones=["+15551111111"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551111111", t) for t in range(4)] +
        [_comm_record("android_sms_message", "address", "+15559999999", t) for t in range(6)])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["resolved_communication_count"] == 4
    assert result["unresolved_communication_count"] == 6


def test_correlate_contacts_tiers_exactly_one_communication_as_one_off(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Solo Contact", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551234567")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts"][0]["tier"] == "one_off"
    # The min-count floor (3) must keep a single, tiny dataset's only
    # contact from being mislabeled "frequent" purely from being
    # mathematically 100% of a trivial total - see CONTACT_CORRELATION_
    # FREQUENT_MIN_COUNT's own comment in core/case_index_db.py.
    assert result["frequent_contact_count"] == 0


def test_correlate_contacts_tiers_a_moderate_repeat_contact_as_regular_not_frequent_or_one_off(case_folder):
    # 2 communications, below the min-count-3 floor for "frequent" even
    # though it could mathematically clear the 80% cumulative share on
    # its own in a tiny dataset, and more than the single "one_off" case.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Twice Contact", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551234567", 1700000001.0),
         _comm_record("android_sms_message", "address", "+15551234567", 1700000002.0)])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts"][0]["tier"] == "regular"
    assert result["frequent_contact_count"] == 0


# --- 2026-09-07: email-address correlation (Calendar/Email sources) +
# phone/email entity linking - see correlate_contacts()'s own docstring in
# core/case_index_db.py for the full design. Every value below was
# confirmed against the real parser that writes it before being trusted,
# same discipline as the phone-based tests above. ---

def test_normalize_email_strips_mailto_prefix_and_lowercases():
    assert case_index_db.normalize_email("mailto:Jane.Doe@Example.COM") == "jane.doe@example.com"


def test_normalize_email_accepts_a_plain_bare_address():
    assert case_index_db.normalize_email("jane@example.com") == "jane@example.com"


@pytest.mark.parametrize("raw", [None, "", "not-an-email", "jane@", "@example.com", "jane example.com"])
def test_normalize_email_returns_none_for_implausible_values(raw):
    assert case_index_db.normalize_email(raw) is None


def test_extract_raw_counterpart_candidates_handles_a_genuine_list():
    assert case_index_db._extract_raw_counterpart_candidates(["+15551111111", "+15552222222"]) == \
        ["+15551111111", "+15552222222"]


def test_extract_raw_counterpart_candidates_splits_a_comma_joined_string():
    assert case_index_db._extract_raw_counterpart_candidates("+15551111111, +15552222222") == \
        ["+15551111111", "+15552222222"]


def test_extract_raw_counterpart_candidates_wraps_a_single_value():
    assert case_index_db._extract_raw_counterpart_candidates("+15551234567") == ["+15551234567"]


@pytest.mark.parametrize("raw_field", [None, "", []])
def test_extract_raw_counterpart_candidates_returns_empty_for_falsy_input(raw_field):
    assert case_index_db._extract_raw_counterpart_candidates(raw_field) == []


def test_extract_email_counterparts_parses_email_message_from_to_cc_via_rfc2822_headers():
    # A naive comma-split on a real "Display Name, Inc. <addr@example.com>"
    # header would wrongly split on the comma INSIDE the display name -
    # email.utils.getaddresses() is what correctly avoids that (this app
    # was already bitten once this session by an analogous naive-split
    # bug, MediaStore's bucket_display_name/_display_name collision).
    candidates = case_index_db._extract_email_counterparts(
        "email_message", '"Doe, Jane" <jane@example.com>',
        {"to": "Bob Smith <bob@example.com>, carol@example.com", "cc": "dave@example.com"})
    assert set(candidates) == {"jane@example.com", "bob@example.com", "carol@example.com", "dave@example.com"}


def test_extract_email_counterparts_email_message_tolerates_missing_to_cc():
    # A PST/OST-sourced email_message row has no to/cc at all (core/
    # email_utils.py never queries pypff for recipients) - must still
    # yield the From address alone, not crash on the missing keys.
    candidates = case_index_db._extract_email_counterparts("email_message", "jane@example.com", {})
    assert candidates == ["jane@example.com"]


def test_extract_email_counterparts_calendar_event_reads_attendees_and_organizer():
    candidates = case_index_db._extract_email_counterparts(
        "android_companion_calendar_event", "Team Sync",
        {"attendees": [{"email": "alice@example.com"}, {"email": "bob@example.com"}, {"no_email": True}],
         "organizer": "organizer@example.com"})
    assert set(candidates) == {"alice@example.com", "bob@example.com", "organizer@example.com"}


def test_extract_email_counterparts_calendar_event_tolerates_no_attendees_or_organizer():
    assert case_index_db._extract_email_counterparts("android_companion_calendar_event", "Solo Reminder", {}) == []


def test_extract_email_counterparts_returns_empty_for_an_unrecognized_artifact_type():
    assert case_index_db._extract_email_counterparts("android_contact", "x", {"to": "jane@example.com"}) == []


def _contact_record_with_email(artifact_type, title, phones=None, emails=None):
    extra = {}
    if phones is not None:
        extra["phones"] = phones
    if emails is not None:
        extra["emails"] = emails
    return {"artifact_type": artifact_type, "title": title, "url": "",
            "value": title, "timestamp": None, "extra": extra}


def _email_message_record(from_addr, to=None, cc=None, timestamp=1700000000.0):
    extra = {}
    if to is not None:
        extra["to"] = to
    if cc is not None:
        extra["cc"] = cc
    return {"artifact_type": "email_message", "title": from_addr, "url": "",
            "value": from_addr, "timestamp": timestamp, "extra": extra}


def test_correlate_contacts_resolves_an_email_only_contact_with_no_linked_phone(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record_with_email("android_contact", "Email Only Contact", emails=["email.only@example.com"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "emails.mbox"),
        [_email_message_record("email.only@example.com")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["email_identities_indexed_count"] == 1
    assert result["contacts_indexed_count"] == 0  # no phone identity discovered at all
    assert len(result["contacts"]) == 1
    contact = result["contacts"][0]
    assert contact["normalized_number"] is None
    assert contact["normalized_email"] == "email.only@example.com"
    assert contact["display_names"] == ["Email Only Contact"]
    assert contact["communication_counts"] == {"Email": 1}
    assert contact["total_communications"] == 1


def test_correlate_contacts_merges_phone_and_email_identity_when_the_same_contact_row_links_them(case_folder):
    # The core entity-linking guarantee: one real android_contact row
    # naming BOTH a phone and an email must collapse an SMS-side view and
    # an email-side view of that same person into ONE contact entry, not
    # two unrelated-looking ones.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record_with_email("android_contact", "Jane Doe",
                                     phones=["+15551234567"], emails=["jane@example.com"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "mmssms.db"),
        [_comm_record("android_sms_message", "address", "+15551234567")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "emails.mbox"),
        [_email_message_record("jane@example.com", timestamp=1700000001.0)])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts_indexed_count"] == 1
    assert result["email_identities_indexed_count"] == 1
    assert len(result["contacts"]) == 1  # merged into ONE entry, not two
    contact = result["contacts"][0]
    assert contact["normalized_number"] == "5551234567"
    assert contact["normalized_email"] == "jane@example.com"
    assert contact["display_names"] == ["Jane Doe"]
    assert contact["communication_counts"] == {"SMS": 1, "Email": 1}
    assert contact["total_communications"] == 2


def test_correlate_contacts_does_not_cross_link_an_email_to_an_unrelated_phone_from_a_different_row(case_folder):
    # Two SEPARATE contact-source rows: one names a phone with no email,
    # the other names an email with no phone. They must never merge just
    # because both happen to exist somewhere in the same case - only a
    # genuine SAME-ROW co-occurrence (phone_email_links) is a real link.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record_with_email("android_contact", "Phone Only", phones=["+15551111111"]),
         _contact_record_with_email("android_contact", "Email Only", emails=["separate@example.com"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "mmssms.db"),
        [_comm_record("android_sms_message", "address", "+15551111111")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "emails.mbox"),
        [_email_message_record("separate@example.com")])

    result = case_index_db.correlate_contacts(case_folder)
    assert len(result["contacts"]) == 2  # stayed separate
    identities = {(c["normalized_number"], c["normalized_email"]) for c in result["contacts"]}
    assert identities == {("5551111111", None), (None, "separate@example.com")}


def test_correlate_contacts_resolves_calendar_attendees_and_organizer_as_emails(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record_with_email("takeout_contact", "Calendar Buddy", emails=["buddy@example.com"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "calendar.json"),
        [{"artifact_type": "android_companion_calendar_event", "title": "Team Sync", "url": "",
          "value": "Team Sync", "timestamp": 1700000000.0,
          "extra": {"attendees": [{"email": "buddy@example.com"}], "organizer": "someone-else@example.com"}}])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["email_identities_indexed_count"] == 1
    assert len(result["contacts"]) == 1
    contact = result["contacts"][0]
    assert contact["normalized_email"] == "buddy@example.com"
    assert contact["communication_counts"] == {"Calendar Invite": 1}
    # someone-else@example.com is a real candidate this row names, but it
    # was never seen in any known contact source - correctly unresolved,
    # not a ghost contact, matching the phone-side unresolved convention.
    assert result["unresolved_communication_count"] == 0  # buddy@ DID resolve on this row


def test_correlate_contacts_deliberately_never_reads_email_from_whatsapp_or_a_stray_emails_key(case_folder):
    # whatsapp_contact genuinely has no email concept at all - no emails_key
    # in its own CONTACT_CORRELATION_SOURCE_TYPES spec. A companion-contact
    # phone_v2 row is grouped/read via its own dedicated mimetype-driven
    # logic (2026-09-08), which never looks at a generic "emails" key
    # either - confirm a stray "emails" key present in either row's real
    # extra_json (which neither real parser would ever actually produce) is
    # still never read, proving both exclusions are structural, not just a
    # coincidence of what real data happens to contain.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "wa.db"),
        [{"artifact_type": "whatsapp_contact", "title": "x", "url": "", "value": "x",
          "timestamp": None, "extra": {"number": "+15551234567", "emails": ["should-not-count@example.com"]}}])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "companion_contacts.json"),
        [{"artifact_type": "android_companion_contact", "title": "y", "url": "", "value": "y",
          "timestamp": None, "extra": {"mimetype": "vnd.android.cursor.item/phone_v2", "data1": "+15559999999",
                                        "contact_id": "1", "emails": ["also-should-not-count@example.com"]}}])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["email_identities_indexed_count"] == 0
    assert result["contacts_indexed_count"] == 2  # both phones DID get read correctly


# --- 2026-09-08: android_companion_contact cross-row contact_id linking,
# unconfirmed name-match suggestions, and message/content preview - closing
# real, previously-disclosed gaps from the entity-linking work above. ---

def test_correlate_contacts_links_a_companion_contacts_phone_and_email_via_shared_contact_id(case_folder):
    # The core new guarantee: two SEPARATE android_companion_contact rows
    # (one phone_v2, one email_v2) sharing the same real contact_id must
    # merge into ONE contact entry, exactly like a same-row phone+email
    # pair from android_contact/apple_contact/etc. already does.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "companion_contacts.json"),
        [_companion_contact_row("Jane Doe", "vnd.android.cursor.item/phone_v2", "+15551234567", contact_id="42"),
         _companion_contact_row("Jane Doe", "vnd.android.cursor.item/email_v2", "jane@example.com", contact_id="42")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "companion_sms.json"),
        [_comm_record("android_companion_sms_message", "address", "+15551234567")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "emails.mbox"),
        [_email_message_record("jane@example.com")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts_indexed_count"] == 1
    assert result["email_identities_indexed_count"] == 1
    assert len(result["contacts"]) == 1  # merged into ONE entry
    contact = result["contacts"][0]
    assert contact["normalized_number"] == "5551234567"
    assert contact["normalized_email"] == "jane@example.com"
    assert contact["communication_counts"] == {"SMS": 1, "Email": 1}


def test_correlate_contacts_does_not_cross_link_two_different_companion_contact_ids(case_folder):
    # Two DIFFERENT contact_id groups, each with their own phone+email,
    # must stay fully separate - the linking is per-contact_id, never
    # global across every companion-contact row in the case.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "companion_contacts.json"),
        [_companion_contact_row("Jane Doe", "vnd.android.cursor.item/phone_v2", "+15551111111", contact_id="1"),
         _companion_contact_row("Jane Doe", "vnd.android.cursor.item/email_v2", "jane@example.com", contact_id="1"),
         _companion_contact_row("Bob Smith", "vnd.android.cursor.item/phone_v2", "+15552222222", contact_id="2"),
         _companion_contact_row("Bob Smith", "vnd.android.cursor.item/email_v2", "bob@example.com", contact_id="2")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts_indexed_count"] == 2
    assert result["email_identities_indexed_count"] == 2
    # No communications seeded, so nothing appears in "contacts" (which
    # only lists contacts matched to at least one communication) - this
    # test only proves the contact-side indexing kept the two groups apart.


def test_correlate_contacts_skips_a_companion_contact_row_with_no_contact_id_rather_than_crashing(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "companion_contacts.json"),
        [{"artifact_type": "android_companion_contact", "title": "No ID", "url": "", "value": "x",
          "timestamp": None, "extra": {"mimetype": "vnd.android.cursor.item/phone_v2", "data1": "+15551234567"}}])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts_indexed_count"] == 0
    assert result["contacts"] == []


def test_correlate_contacts_flags_unconfirmed_possible_duplicates_by_matching_name(case_folder):
    # Two genuinely DIFFERENT, un-linked identities (a phone-only contact
    # and a separate email-only contact) that happen to share the exact
    # same display name - never auto-merged, but each gets the other's key
    # in its own possible_duplicate_keys as a disclosed, reviewable hint.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "takeout_contacts.json"),
        [_contact_record_with_email("takeout_contact", "Jane Doe", emails=["jane.unlinked@example.com"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551234567")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "emails.mbox"),
        [_email_message_record("jane.unlinked@example.com")])

    result = case_index_db.correlate_contacts(case_folder)
    assert len(result["contacts"]) == 2  # never auto-merged
    by_key = {c["normalized_number"] or c["normalized_email"]: c for c in result["contacts"]}
    assert by_key["5551234567"]["possible_duplicate_keys"] == ["jane.unlinked@example.com"]
    assert by_key["jane.unlinked@example.com"]["possible_duplicate_keys"] == ["5551234567"]


def test_correlate_contacts_never_flags_a_possible_duplicate_for_a_unique_name(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Unique Name", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551234567")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts"][0]["possible_duplicate_keys"] == []


def test_correlate_contacts_name_match_is_case_and_whitespace_insensitive(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "  jane   DOE  ", phones=["+15551111111"]),
         _contact_record("android_contact", "Jane Doe", phones=["+15552222222"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551111111"),
         _comm_record("android_sms_message", "address", "+15552222222")])

    result = case_index_db.correlate_contacts(case_folder)
    by_key = {c["normalized_number"]: c for c in result["contacts"]}
    assert by_key["5551111111"]["possible_duplicate_keys"] == ["5552222222"]
    assert by_key["5552222222"]["possible_duplicate_keys"] == ["5551111111"]


def test_correlate_contacts_a_pass3_merged_contact_never_flags_itself_as_a_duplicate(case_folder):
    # A phone+email pair that's ALREADY correctly merged via Pass 3 (same
    # contact-source row) must not also show up in its own possible_
    # duplicate_keys just because both its own display names match.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record_with_email("android_contact", "Jane Doe",
                                     phones=["+15551234567"], emails=["jane@example.com"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551234567")])

    result = case_index_db.correlate_contacts(case_folder)
    assert len(result["contacts"]) == 1
    assert result["contacts"][0]["possible_duplicate_keys"] == []


def test_correlate_contacts_never_flags_a_possible_duplicate_for_a_contact_with_no_merged_from_field(case_folder):
    # merged_from is a required-always-present field (2026-09-08) -
    # regression guard against it being omitted entirely for a contact
    # that's never been part of any manual merge, mirroring the same
    # always-present convention possible_duplicate_keys already has.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Solo Contact", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551234567")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts"][0]["merged_from"] == []


def _insert_contact_merge(case_folder, primary_key, merged_key, justification="Same person, different device", merged_by="tester", merged_at="2026-09-08 12:00:00"):
    db_path = case_index_db.case_index_db_path(case_folder)
    conn = case_index_db._case_index_connect(db_path)
    conn.execute(
        "INSERT INTO contact_merges (primary_key, merged_key, justification, merged_by, merged_at) VALUES (?,?,?,?,?)",
        (primary_key, merged_key, justification, merged_by, merged_at))
    conn.commit()
    conn.close()


def test_correlate_contacts_manual_merge_combines_two_separate_identities_into_one(case_folder):
    # A phone-only contact and a genuinely separate email-only contact,
    # never linked by any same-row/same-contact_id signal - a real
    # examiner merge is the only way these ever become one entry.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "takeout_contacts.json"),
        [_contact_record_with_email("takeout_contact", "J. Doe (Work)", emails=["jane.unlinked@example.com"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551234567")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "emails.mbox"),
        [_email_message_record("jane.unlinked@example.com")])

    _insert_contact_merge(case_folder, "5551234567", "jane.unlinked@example.com",
                           justification="Same handwriting on both the phone contact card and the email signature.",
                           merged_by="examiner_smith")

    result = case_index_db.correlate_contacts(case_folder)
    assert len(result["contacts"]) == 1
    merged = result["contacts"][0]
    assert merged["normalized_number"] == "5551234567"
    assert set(merged["display_names"]) == {"Jane Doe", "J. Doe (Work)"}
    assert set(merged["contact_sources"]) == {"android_contact", "takeout_contact"}
    assert merged["communication_counts"] == {"SMS": 1, "Email": 1}
    assert merged["total_communications"] == 2
    assert merged["merged_from"] == [{
        "key": "jane.unlinked@example.com",
        "display_names": ["J. Doe (Work)"],
        "justification": "Same handwriting on both the phone contact card and the email signature.",
        "merged_by": "examiner_smith",
        "merged_at": "2026-09-08 12:00:00",
    }]


def test_correlate_contacts_manual_merge_clears_the_possible_duplicate_flag_for_the_merged_pair(case_folder):
    # The exact scenario from test_correlate_contacts_flags_unconfirmed_
    # possible_duplicates_by_matching_name above, but with the manual merge
    # this feature adds actually applied - a merged-away contact must never
    # still show up flagging itself as a "possible duplicate" of the entry
    # it was just folded into.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "takeout_contacts.json"),
        [_contact_record_with_email("takeout_contact", "Jane Doe", emails=["jane.unlinked@example.com"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551234567")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "emails.mbox"),
        [_email_message_record("jane.unlinked@example.com")])

    _insert_contact_merge(case_folder, "5551234567", "jane.unlinked@example.com")

    result = case_index_db.correlate_contacts(case_folder)
    assert len(result["contacts"]) == 1
    assert result["contacts"][0]["possible_duplicate_keys"] == []


def test_correlate_contacts_manual_merge_resolves_through_an_already_pass3_auto_merged_email_key(case_folder):
    # primary_key in the merge row is an EMAIL address that Pass 3 already
    # auto-merged into its own linked phone (same contact-source row) -
    # the manual merge must resolve THROUGH that one-hop remap to the real,
    # final phone-keyed entry, not silently no-op because the literal email
    # string is no longer a top-level by_contact key.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record_with_email("android_contact", "Jane Doe",
                                     phones=["+15551111111"], emails=["jane@example.com"]),
         _contact_record("android_contact", "Unrelated Guy", phones=["+15552222222"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551111111"),
         _comm_record("android_sms_message", "address", "+15552222222")])
    # Pass 3's own same-row auto-merge only fires for an email that has a
    # REAL resolved communication of its own (by_email_contact is built
    # from comm rows, not from the contact index alone) - without this, the
    # email would never become a top-level by_contact/by_email_contact key
    # for email_key_remap to map anywhere, and this test would be exercising
    # nothing.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "emails.mbox"),
        [_email_message_record("jane@example.com")])

    # primary_key is the EMAIL (already resolved to the phone via Pass 3's
    # own same-row auto-merge), merged_key is a genuinely different contact.
    _insert_contact_merge(case_folder, "jane@example.com", "5552222222")

    result = case_index_db.correlate_contacts(case_folder)
    assert len(result["contacts"]) == 1
    merged = result["contacts"][0]
    assert merged["normalized_number"] == "5551111111"
    assert set(merged["display_names"]) == {"Jane Doe", "Unrelated Guy"}
    assert merged["total_communications"] == 3  # Jane's SMS + Email (Pass 3 auto-merge) + the manually merged Unrelated Guy's SMS
    assert merged["merged_from"] == [{
        "key": "5552222222", "display_names": ["Unrelated Guy"],
        "justification": "Same person, different device", "merged_by": "tester",
        "merged_at": "2026-09-08 12:00:00",
    }]


def test_correlate_contacts_manual_merge_of_an_already_pass3_linked_pair_is_a_harmless_noop(case_folder):
    # primary_key = the phone, merged_key = its OWN already-linked email
    # (same contact-source row - Pass 3 already unified them, and the email
    # has a real communication of its own so it genuinely becomes a
    # by_email_contact entry Pass 3 actually resolves, not just an unused
    # contact-record field). Both resolve to the identical final entity via
    # email_key_remap, so the manual-merge loop must correctly recognize
    # there's nothing left to do (resolved_primary == resolved_merged)
    # rather than try to pop an entry that's already gone.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record_with_email("android_contact", "Jane Doe",
                                     phones=["+15551234567"], emails=["jane@example.com"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551234567")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "emails.mbox"),
        [_email_message_record("jane@example.com")])

    _insert_contact_merge(case_folder, "5551234567", "jane@example.com")

    result = case_index_db.correlate_contacts(case_folder)
    assert len(result["contacts"]) == 1
    assert result["contacts"][0]["total_communications"] == 2  # 1 SMS + 1 Email, unified by Pass 3 alone
    assert result["contacts"][0]["merged_from"] == []  # nothing genuinely folded in by the MANUAL merge - Pass 3 had already unified this pair on its own


def test_correlate_contacts_manual_merge_referencing_a_key_that_no_longer_exists_is_gracefully_skipped(case_folder):
    # A contact_merges row referencing a merged_key/primary_key that isn't
    # (or is no longer) a real by_contact entry - e.g. that contact's own
    # source data was later removed - must never crash correlate_contacts(),
    # it should simply have nothing to apply.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Real Contact", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551234567")])

    _insert_contact_merge(case_folder, "5551234567", "9999999999")  # 9999999999 was never indexed

    result = case_index_db.correlate_contacts(case_folder)
    assert len(result["contacts"]) == 1
    assert result["contacts"][0]["total_communications"] == 1
    assert result["contacts"][0]["merged_from"] == []


def test_comm_content_preview_reads_value_for_ordinary_message_types():
    assert case_index_db._comm_content_preview("android_sms_message", "See you at 5", {}) == "See you at 5"
    assert case_index_db._comm_content_preview("whatsapp_message", "[Incoming, Text] hey there", {}) == \
        "[Incoming, Text] hey there"


def test_comm_content_preview_reads_body_preview_for_email_message():
    assert case_index_db._comm_content_preview("email_message", "jane@example.com",
                                                 {"body_preview": "The real email body text."}) == \
        "The real email body text."


def test_comm_content_preview_returns_none_for_call_log_types_never_a_fabricated_preview():
    for artifact_type in ("android_call_log", "mobile_call_log", "whatsapp_call_log",
                           "android_companion_call_log_entry"):
        assert case_index_db._comm_content_preview(artifact_type, "45s", {}) is None


def test_comm_content_preview_returns_none_for_falsy_or_missing_content():
    assert case_index_db._comm_content_preview("android_sms_message", "", {}) is None
    assert case_index_db._comm_content_preview("android_sms_message", None, {}) is None
    assert case_index_db._comm_content_preview("email_message", "jane@example.com", {}) is None


def test_comm_content_preview_truncates_at_the_max_char_cap():
    long_text = "x" * 900
    result = case_index_db._comm_content_preview("android_sms_message", long_text, {})
    assert len(result) == case_index_db.COMM_CONTENT_PREVIEW_MAX_CHARS


def test_correlate_contacts_samples_carry_a_real_content_preview(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551234567")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "calls.db"),
        [_comm_row("android_call_log", "number", "+15551234567", {"duration_seconds": 30}, timestamp=1700000001.0)])

    result = case_index_db.correlate_contacts(case_folder)
    samples_by_type = {s["artifact_type"]: s for s in result["contacts"][0]["samples"]}
    assert samples_by_type["android_sms_message"]["content_preview"] == "hello"  # _comm_record's own fixed body text
    assert samples_by_type["android_call_log"]["content_preview"] is None  # a call has no message content


# --- 2026-09-14: per-device attribution (device_communications / devices) -
# the Relationship Graph's multi-device redesign. A real_fs-sourced row
# (companion-app extraction, MTP pull, recovery tools) resolves back to the
# evidence_id that produced it via _build_evidence_id_resolvers(), matching
# parsed_artifacts.source_path against that acquisition's own
# acquisition_parameters.output_destination - see that helper's own
# docstring. ---
def _write_case_events(case_folder, events):
    case_file = case_index_db.case_consolidated_path(case_folder)
    with open(case_file, 'r') as f:
        data = json.load(f)
    data['events'] = events
    with open(case_file, 'w') as f:
        json.dump(data, f)


def _completed_event(evidence_id, output_destination):
    return {
        "event_id": evidence_id, "acquisition_status": "COMPLETED",
        "case_metadata": {"evidence_id": evidence_id},
        "acquisition_parameters": {"output_destination": output_destination},
    }


def test_correlate_contacts_attributes_communications_to_the_device_that_produced_them(case_folder):
    device_a_out = os.path.join(case_folder, "device_a_output")
    device_b_out = os.path.join(case_folder, "device_b_output")
    _write_case_events(case_folder, [
        _completed_event("ITEM-01", device_a_out),
        _completed_event("ITEM-02", device_b_out),
    ])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, device_a_out),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"]),
         _comm_record("android_sms_message", "address", "+15551234567")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, device_b_out),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"]),
         _comm_record("android_sms_message", "address", "+15551234567", timestamp=1700000001.0)])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["devices"] == ["ITEM-01", "ITEM-02"]
    assert len(result["contacts"]) == 1  # same real person, contacted from both devices
    contact = result["contacts"][0]
    assert contact["device_communications"] == {"ITEM-01": 1, "ITEM-02": 1}
    assert contact["total_communications"] == 2


def test_correlate_contacts_devices_empty_when_nothing_resolves(case_folder):
    # No consolidated events at all (the case_folder fixture's own default)
    # - every comm row's source_path is a bare filename that can't match
    # any acquisition's own output_destination. Must never guess a device;
    # device_communications stays an empty dict, devices stays empty.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms.db"),
        [_comm_record("android_sms_message", "address", "+15551234567")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["devices"] == []
    assert result["contacts"][0]["device_communications"] == {}


def test_correlate_contacts_device_attribution_survives_the_phone_email_merge(case_folder):
    # The Pass 3 auto-merge (same-row phone+email) must carry the email
    # side's own device_communications into the final merged phone entry,
    # not silently drop them.
    device_out = os.path.join(case_folder, "device_output")
    _write_case_events(case_folder, [_completed_event("ITEM-01", device_out)])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, device_out),
        [_contact_record_with_email("android_contact", "Jane Doe",
                                     phones=["+15551234567"], emails=["jane@example.com"]),
         _email_message_record("jane@example.com")])

    result = case_index_db.correlate_contacts(case_folder)
    assert len(result["contacts"]) == 1
    assert result["contacts"][0]["device_communications"] == {"ITEM-01": 1}


# --- 2026-09-14: detect_privacy_tools() - VPN/Tor/anonymity indicators. The
# false positive these tests exist to prevent is a real one, found against a
# genuine 544-app Pixel 8a inventory: a naive package-name search for "vpn"
# matched com.android.vpndialogs, a stock Android system component present on
# every device whether or not a VPN was ever used. ---
def _installed_app_record(package, is_system_app=False, code_path=None, version="1.0"):
    return {"artifact_type": "android_installed_app", "title": package, "url": "",
            "value": f"Version: {version}", "timestamp": None,
            "extra": {"package": package, "version_name": version,
                      "code_path": code_path if code_path is not None else f"/data/app/{package}-x==",
                      "is_system_app": is_system_app}}


def test_detect_privacy_tools_finds_a_user_installed_tor_client(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "apps"),
        [_installed_app_record("org.torproject.android"),
         _installed_app_record("com.amazon.mShop.android.shopping")])

    result = case_index_db.detect_privacy_tools(case_folder)
    assert result["app_inventory_present"] is True
    assert result["apps_scanned"] == 2
    assert [e["package"] for e in result["user_installed"]] == ["org.torproject.android"]
    assert result["user_installed"][0]["category"] == "tor"
    assert result["system_or_preloaded"] == []


def test_detect_privacy_tools_never_reports_the_stock_vpndialogs_system_package(case_folder):
    # The exact real-world false positive this function was shaped around -
    # com.android.vpndialogs is on every Android device and means nothing.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "apps"),
        [_installed_app_record("com.android.vpndialogs", is_system_app=True,
                               code_path="/system/priv-app/VpnDialogs")])

    result = case_index_db.detect_privacy_tools(case_folder)
    assert result["apps_scanned"] == 1
    assert result["user_installed"] == []
    assert result["system_or_preloaded"] == []


def test_detect_privacy_tools_buckets_a_preloaded_vpn_separately_rather_than_hiding_it(case_folder):
    # A carrier-preloaded VPN is real and must still be reported - just not as
    # a user install, which is a materially stronger signal.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "apps"),
        [_installed_app_record("com.nordvpn.android", is_system_app=True,
                               code_path="/system_ext/priv-app/NordVPN")])

    result = case_index_db.detect_privacy_tools(case_folder)
    assert result["user_installed"] == []
    assert [e["package"] for e in result["system_or_preloaded"]] == ["com.nordvpn.android"]


def test_detect_privacy_tools_treats_a_non_system_flag_under_a_system_path_as_preloaded(case_folder):
    # Observed on real hardware: OEM preloads under /system_ext carrying
    # is_system_app=false. The flag alone is not trustworthy, so a /data/app/
    # code path is required too.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "apps"),
        [_installed_app_record("com.wireguard.android", is_system_app=False,
                               code_path="/system_ext/priv-app/WireGuard")])

    result = case_index_db.detect_privacy_tools(case_folder)
    assert result["user_installed"] == []
    assert [e["package"] for e in result["system_or_preloaded"]] == ["com.wireguard.android"]


def test_detect_privacy_tools_reports_a_clean_negative_distinctly_from_never_looking(case_folder):
    # "Looked at 1 app, found nothing" must be distinguishable from "no
    # inventory was ever parsed" - the whole point of app_inventory_present.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "apps"),
        [_installed_app_record("com.amazon.mShop.android.shopping")])

    result = case_index_db.detect_privacy_tools(case_folder)
    assert result["app_inventory_present"] is True
    assert result["user_installed"] == [] and result["system_or_preloaded"] == []


# --- 2026-09-15: the scan read only android_installed_app, while the Apps
# list rendered directly above this panel merges leapp_installed_app too. A
# case holding a clean adb pull plus an iLEAPP-parsed iPhone with Onion
# Browser therefore rendered a GREEN "No VPN, Tor or anonymity-network client
# found among the 150 installed apps captured for this case" with Onion
# Browser listed immediately above it. ---
def _leapp_installed_app_record(row):
    """A LEAPP row as core/leapp_tsv_utils.py really writes one: a generic TSV
    row whose extra["row"] is the module's own column->value dict. Which
    column holds the identifier differs per module, which is why the scan
    matches any cell rather than naming a column."""
    return {"artifact_type": "leapp_installed_app", "title": list(row.values())[0],
            "url": "", "value": " | ".join(f"{k}: {v}" for k, v in row.items()),
            "timestamp": None,
            "extra": {"leapp_tool": "aleapp", "leapp_module": "installedappsVending", "row": dict(row)}}


def test_detect_privacy_tools_finds_a_tor_client_in_a_leapp_inventory(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "leapp_apps"),
        [_leapp_installed_app_record({"Bundle ID": "org.torproject.android", "Version": "13.0"}),
         _leapp_installed_app_record({"Bundle ID": "com.amazon.mShop.android.shopping", "Version": "1.2"})])

    result = case_index_db.detect_privacy_tools(case_folder)
    assert result["app_inventory_present"] is True
    assert result["apps_scanned"] == 2
    assert [e["package"] for e in result["install_source_unknown"]] == ["org.torproject.android"]
    assert result["install_source_unknown"][0]["category"] == "tor"
    # A LEAPP export records no system/user install flag, so the bucket that
    # would ASSERT one must stay empty rather than guessing either way.
    assert result["user_installed"] == []
    assert result["system_or_preloaded"] == []


def test_detect_privacy_tools_scans_both_inventories_in_one_case(case_folder):
    """The exact reported scenario: a clean Android pull alongside a LEAPP
    inventory that is not clean. The green "none found" must not render."""
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "android_apps"),
        [_installed_app_record("com.amazon.mShop.android.shopping")])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "leapp_apps"),
        [_leapp_installed_app_record({"Bundle ID": "org.torproject.android"})])

    result = case_index_db.detect_privacy_tools(case_folder)
    assert result["apps_scanned"] == 2
    assert [e["package"] for e in result["install_source_unknown"]] == ["org.torproject.android"]


def test_detect_privacy_tools_leapp_row_with_no_known_package_reports_nothing(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "leapp_apps"),
        [_leapp_installed_app_record({"Bundle ID": "com.example.notatool", "App Name": "Notes"})])

    result = case_index_db.detect_privacy_tools(case_folder)
    assert result["app_inventory_present"] is True
    assert result["install_source_unknown"] == []


def test_detect_privacy_tools_empty_case_reports_nothing_was_looked_at(case_folder):
    result = case_index_db.detect_privacy_tools(case_folder)
    assert result["app_inventory_present"] is False
    assert result["artifacts_present"] is False
    assert result["user_installed"] == []
    assert result["install_source_unknown"] == []
    assert result["onion_references"] == []


def test_detect_privacy_tools_finds_onion_addresses_in_any_artifact_type(case_folder):
    # Deliberately NOT browser-history-only - an .onion arriving by SMS is
    # just as real, and this app indexes both.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "sms"),
        [{"artifact_type": "android_companion_sms_message", "title": "msg", "url": "",
          "value": "check http://abcdefghijklmnop.onion/ later", "timestamp": 1700000000.0,
          "extra": {"address": "+15551234567"}}])

    result = case_index_db.detect_privacy_tools(case_folder)
    assert len(result["onion_references"]) == 1
    assert result["onion_references"][0]["artifact_type"] == "android_companion_sms_message"
    assert ".onion" in result["onion_references"][0]["value"]


# --- compute_case_analysis_coverage (2026-09-09, item 6 of the DFIR-
# comparison backlog - "what's been run against each evidence item, what
# hasn't") ---

def _write_case_events(case_folder, events, last_verification=None):
    """Overwrites the fixture's {slug}_case.json events[] with the given
    list, and optionally a last_verification block - the real shape
    execution_worker_verify_all_evidence() itself writes."""
    case_file = os.path.join(case_folder, os.path.basename(case_folder) + "_case.json")
    with open(case_file, "r") as f:
        data = json.load(f)
    data["events"] = events
    if last_verification is not None:
        data["last_verification"] = last_verification
    with open(case_file, "w") as f:
        json.dump(data, f)


def _append_coc_entry(coc_log_file, action, details):
    with open(coc_log_file, "a") as f:
        f.write(json.dumps({"action": action, "details": details, "timestamp": "2026-09-09T00:00:00"}) + "\n")


@pytest.fixture
def coc_log_file(tmp_path, monkeypatch):
    log_file = str(tmp_path / "chain_of_custody.log")
    monkeypatch.setattr(case_index_db.config, "COC_LOG_FILE", log_file)
    return log_file


def test_analysis_coverage_returns_empty_items_for_a_case_with_no_events(case_folder, coc_log_file):
    result = case_index_db.compute_case_analysis_coverage(case_folder)
    assert result == {"items": []}


def test_analysis_coverage_returns_empty_for_a_non_consolidated_case(evidence_root, coc_log_file):
    import pathlib
    folder = pathlib.Path(evidence_root) / "2026-CASE-LEGACY"
    folder.mkdir()
    (folder / "case_info.json").write_text(json.dumps({"case_number": "2026-CASE-LEGACY"}))
    result = case_index_db.compute_case_analysis_coverage(str(folder))
    assert result == {"items": []}


def test_analysis_coverage_excludes_non_completed_events(case_folder, coc_log_file):
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "IN_PROGRESS",
         "acquisition_parameters": {"output_image_path": "/mnt/x.dd"}},
    ])
    result = case_index_db.compute_case_analysis_coverage(case_folder)
    assert result["items"] == []


def test_analysis_coverage_excludes_events_with_no_walkable_output_path(case_folder, coc_log_file):
    """A real, completed event (e.g. a companion-app extraction) can have
    nothing on disk this dashboard can meaningfully report coverage for."""
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "android_companion_extraction",
         "acquisition_parameters": {}},
    ])
    result = case_index_db.compute_case_analysis_coverage(case_folder)
    assert result["items"] == []


def test_analysis_coverage_includes_a_logical_acquisition(case_folder, coc_log_file):
    """Regression, 2026-09-16. This function read output_image_path and
    output_destination only, so a Logical Acquisition or Live Collection
    import - both of which record output_container_path - was dropped from
    the grid entirely. Confirmed live on the station: a case whose only
    acquisition was a logical one rendered "No completed evidence items with
    a walkable output path yet - run an acquisition first" immediately after
    that acquisition succeeded."""
    container = os.path.join(case_folder, "2026-CASE-X_ITEM-01_logical")
    os.makedirs(container, exist_ok=True)
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "logical_acquisition",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {
             "output_container_path": container,
             "manifest_path": os.path.join(container, "manifest.json"),
         }},
    ])
    items = case_index_db.compute_case_analysis_coverage(case_folder)["items"]
    assert len(items) == 1
    assert items[0]["evidence_id"] == "ITEM-01"
    assert items[0]["target_path"] == container
    # Folder-shaped, so it must be offered the mobile/folder step set, not
    # the disk-image one.
    assert items[0]["kind"] == "mobile_or_folder"


def test_analysis_coverage_disk_image_steps_completed_from_real_coc_log(case_folder, coc_log_file):
    image_path = os.path.join(case_folder, "USBDrive-1.dd")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "USBDrive-1"},
         "acquisition_parameters": {"output_image_path": image_path}},
    ])
    _append_coc_entry(coc_log_file, "auto_analyze_complete", {
        "image_path": image_path,
        "results": [
            {"step": "hash_manifest", "status": "ok"},
            {"step": "registry", "status": "ok"},
            {"step": "prefetch", "status": "error"},
        ],
    })

    result = case_index_db.compute_case_analysis_coverage(case_folder)
    assert len(result["items"]) == 1
    item = result["items"][0]
    assert item["evidence_id"] == "USBDrive-1"
    assert item["kind"] == "disk_image"
    assert item["target_path"] == image_path
    assert item["steps_completed"] == ["hash_manifest", "registry"]
    # 2026-09-14: the errored step is no longer silently dropped - it was
    # genuinely attempted, which is a different state from never tried.
    assert list(item["steps_failed"]) == ["prefetch"]


# --- 2026-09-14: attempted-and-failed is its own state. This previously kept
# only status == 'ok' and discarded the rest, so a step that really was run and
# really did fail rendered identically to one never tried - contradicting the
# UI's own promise that "Not yet run" means never attempted. Confirmed live
# against a real bugreport parse that failed on dumpstate-py's upstream bug. ---
def test_analysis_coverage_reports_a_failed_step_with_its_recorded_error(case_folder, coc_log_file):
    image_path = os.path.join(case_folder, "USBDrive-1.dd")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "USBDrive-1"},
         "acquisition_parameters": {"output_image_path": image_path}},
    ])
    _append_coc_entry(coc_log_file, "auto_analyze_complete", {
        "image_path": image_path,
        "results": [{"step": "prefetch", "status": "error",
                     "detail": "IndexError('pop from empty list')"}],
    })

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_completed"] == []
    # The reason is carried through, so an examiner can see re-running is futile.
    assert "IndexError" in item["steps_failed"]["prefetch"]


def test_analysis_coverage_a_later_success_clears_an_earlier_failure(case_folder, coc_log_file):
    # Whatever went wrong was fixed and the step then produced real output -
    # the artifact exists, so it is covered, not failed.
    image_path = os.path.join(case_folder, "USBDrive-1.dd")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "USBDrive-1"},
         "acquisition_parameters": {"output_image_path": image_path}},
    ])
    _append_coc_entry(coc_log_file, "auto_analyze_complete", {
        "image_path": image_path,
        "results": [{"step": "registry", "status": "error", "detail": "hive locked"}]})
    _append_coc_entry(coc_log_file, "auto_analyze_complete", {
        "image_path": image_path,
        "results": [{"step": "registry", "status": "ok"}]})

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_completed"] == ["registry"]
    assert item["steps_failed"] == {}


def test_analysis_coverage_a_success_is_not_undone_by_a_later_failure(case_folder, coc_log_file):
    # The inverse: a step that already produced real output stays covered even
    # if a later re-run errored - the earlier artifact genuinely exists, which
    # is the stronger fact about coverage.
    image_path = os.path.join(case_folder, "USBDrive-1.dd")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "USBDrive-1"},
         "acquisition_parameters": {"output_image_path": image_path}},
    ])
    _append_coc_entry(coc_log_file, "auto_analyze_complete", {
        "image_path": image_path, "results": [{"step": "registry", "status": "ok"}]})
    _append_coc_entry(coc_log_file, "auto_analyze_complete", {
        "image_path": image_path,
        "results": [{"step": "registry", "status": "error", "detail": "transient"}]})

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_completed"] == ["registry"]
    assert item["steps_failed"] == {}


def test_analysis_coverage_reports_not_applicable_separately_from_failed(case_folder, coc_log_file):
    path = os.path.join(case_folder, "phone_pull")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "android_pull",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {"output_destination": path}},
    ])
    _append_coc_entry(coc_log_file, "auto_analyze_mobile_complete", {
        "path": path,
        "results": [{"step": "ios_backup_parse", "status": "not_applicable"},
                    {"step": "aleapp_scan", "status": "error", "detail": "boom"}]})

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_not_applicable"] == ["ios_backup_parse"]
    assert list(item["steps_failed"]) == ["aleapp_scan"]


def test_analysis_coverage_a_never_attempted_step_appears_in_no_outcome_list(case_folder, coc_log_file):
    # The whole point: absence from all three lists is what "never tried"
    # means, and it must stay distinguishable from the other states.
    image_path = os.path.join(case_folder, "USBDrive-1.dd")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "USBDrive-1"},
         "acquisition_parameters": {"output_image_path": image_path}},
    ])
    _append_coc_entry(coc_log_file, "auto_analyze_complete", {
        "image_path": image_path, "results": [{"step": "registry", "status": "ok"}]})

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_completed"] == ["registry"]
    assert item["steps_failed"] == {}
    assert item["steps_not_applicable"] == []


# --- 2026-09-14: bridging analysis_results into coverage. This app kept two
# independent records of analysis work - COC auto_analyze_* entries keyed by
# STEP KEY, and the analysis_results table keyed by human-readable TOOL LABEL -
# and coverage read only the first. An examiner who worked from the right-click
# menu instead of Auto Analyze saw "Not yet run" for work they had really done.
# Confirmed on real data first: the mobile sweep case had an 'ALEAPP (Android)'
# row against exactly the path whose coverage entry showed zero steps. ---
def _record_tool_run(case_folder, path, tool, summary):
    # run_by is passed explicitly for the same reason the real background
    # workers pass it: without it the recorder reads g, which raises outside a
    # Flask request context (see _record_analysis_result's own docstring).
    case_index_db._record_analysis_result(
        case_folder, {"source_type": "real_fs", "path": path, "name": os.path.basename(path)},
        tool, summary, "", run_by="tester")


def test_analysis_coverage_credits_a_right_click_tool_run_with_no_auto_analyze(case_folder, coc_log_file):
    path = os.path.join(case_folder, "phone_pull")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "android_pull",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {"output_destination": path}},
    ])
    _record_tool_run(case_folder, path, "ALEAPP (Android)", "scan complete - 3 HTML report file(s)")

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_completed"] == ["aleapp_scan"]


def test_analysis_coverage_reads_a_failed_tool_run_via_the_FAILED_summary_convention(case_folder, coc_log_file):
    # The convention the Volatility3/mquire routes already used, now also
    # written by the bugreport and LEAPP paths.
    path = os.path.join(case_folder, "bugreport.zip")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "android_bugreport",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {"output_destination": path}},
    ])
    _record_tool_run(case_folder, path, "Bugreport Deep Parse (dumpstate-py)",
                     "FAILED - IndexError('pop from empty list')")

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_completed"] == []
    assert "IndexError" in item["steps_failed"]["bugreport_parse"]


def test_analysis_coverage_a_tool_run_success_outranks_an_earlier_failure(case_folder, coc_log_file):
    path = os.path.join(case_folder, "phone_pull")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "android_pull",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {"output_destination": path}},
    ])
    _record_tool_run(case_folder, path, "ALEAPP (Android)", "FAILED - exited with code 1")
    _record_tool_run(case_folder, path, "ALEAPP (Android)", "scan complete - 3 HTML report file(s)")

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_completed"] == ["aleapp_scan"]
    assert item["steps_failed"] == {}


def test_analysis_coverage_ignores_a_tool_with_no_auto_analyze_equivalent(case_folder, coc_log_file):
    # Strings/OCR/Binwalk are real work but are not one of the standard steps
    # the grid asks about - force-fitting them would answer a different
    # question. They stay visible on the file itself, not here.
    path = os.path.join(case_folder, "phone_pull")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "android_pull",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {"output_destination": path}},
    ])
    _record_tool_run(case_folder, path, "Strings", "12 strings extracted")

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_completed"] == []
    assert item["steps_failed"] == {}


def test_analysis_coverage_only_credits_a_tool_run_against_the_matching_path(case_folder, coc_log_file):
    path = os.path.join(case_folder, "phone_pull")
    other = os.path.join(case_folder, "some_other_item")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "android_pull",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {"output_destination": path}},
    ])
    _record_tool_run(case_folder, other, "ALEAPP (Android)", "scan complete")

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_completed"] == []


def test_analysis_coverage_merges_coc_and_tool_run_evidence(case_folder, coc_log_file):
    # The two records each know about work the other doesn't, so coverage is
    # their union - not one replacing the other.
    path = os.path.join(case_folder, "phone_pull")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "android_pull",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {"output_destination": path}},
    ])
    _append_coc_entry(coc_log_file, "auto_analyze_mobile_complete", {
        "path": path, "results": [{"step": "hash_manifest", "status": "ok"}]})
    _record_tool_run(case_folder, path, "MVT (Mobile Verification Toolkit)", "scan complete")

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_completed"] == ["hash_manifest", "mvt_scan"]


# --- 2026-09-14: the third record of analysis work. The ~21 individual
# "*_parsed" right-click routes write neither an analysis_results row nor an
# auto_analyze_* entry - just their own chain-of-custody action - so they were
# invisible to coverage even after the tool-label bridge. Read directly here,
# which closes it for all of them without editing a single route. ---
def test_analysis_coverage_credits_an_individually_logged_parse_action(case_folder, coc_log_file):
    path = os.path.join(case_folder, "mount")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {"output_destination": path}},
    ])
    _append_coc_entry(coc_log_file, "registry_hives_parsed",
                      {"directory": path, "files_parsed": 4})

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_completed"] == ["registry"]


def test_analysis_coverage_credits_a_parse_run_against_a_subfolder_of_the_item(case_folder, coc_log_file):
    # The common real shape: an examiner right-clicks a folder INSIDE the
    # evidence item, not its root. Analysis of something within the item is
    # genuinely coverage of that item, so exact equality alone would miss
    # almost all real usage.
    path = os.path.join(case_folder, "mount")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {"output_destination": path}},
    ])
    _append_coc_entry(coc_log_file, "prefetch_files_parsed",
                      {"directory": os.path.join(path, "Windows", "Prefetch")})

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_completed"] == ["prefetch"]


def test_analysis_coverage_does_not_credit_a_parse_run_outside_the_item(case_folder, coc_log_file):
    # A sibling path that merely shares a prefix string must not be credited -
    # this is what the separator check in _path_is_within exists for.
    path = os.path.join(case_folder, "mount")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {"output_destination": path}},
    ])
    _append_coc_entry(coc_log_file, "registry_hives_parsed", {"directory": path + "_other"})

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_completed"] == []


def test_analysis_coverage_reads_the_path_key_for_single_file_parse_actions(case_folder, coc_log_file):
    # The folder-scanning routes log "directory"; the single-file ones log
    # "path". Both have to be understood.
    path = os.path.join(case_folder, "backup.ab")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "android_backup",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {"output_destination": path}},
    ])
    _append_coc_entry(coc_log_file, "android_backup_parsed", {"path": path, "encrypted": False})

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_completed"] == ["android_backup_parse"]


def test_analysis_coverage_ignores_a_parse_action_with_no_auto_analyze_step(case_folder, coc_log_file):
    # Thumbcache/sticky notes/LNK/USN have no standard step - absent from the
    # map on purpose, same reasoning as Strings and OCR.
    path = os.path.join(case_folder, "mount")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {"output_destination": path}},
    ])
    _append_coc_entry(coc_log_file, "thumbcache_parsed", {"directory": path})
    _append_coc_entry(coc_log_file, "sticky_notes_parsed", {"directory": path})

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_completed"] == []


def test_analysis_coverage_all_three_records_merge(case_folder, coc_log_file):
    # Auto Analyze, an analysis_results tool run, and an individually-logged
    # parse - three independent records, all crediting different real work.
    path = os.path.join(case_folder, "phone_pull")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "android_pull",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {"output_destination": path}},
    ])
    _append_coc_entry(coc_log_file, "auto_analyze_mobile_complete", {
        "path": path, "results": [{"step": "hash_manifest", "status": "ok"}]})
    _record_tool_run(case_folder, path, "ALEAPP (Android)", "scan complete")
    _append_coc_entry(coc_log_file, "bugreport_parsed", {"path": path, "summary": "12 sections"})

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["steps_completed"] == ["aleapp_scan", "bugreport_parse", "hash_manifest"]


def test_analysis_coverage_unions_steps_across_multiple_runs(case_folder, coc_log_file):
    """A real, common scenario: an early Auto Analyze pass covered a few
    steps, a later pass covered more - both runs' successes should be
    credited, not just the latest."""
    image_path = os.path.join(case_folder, "img.dd")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {"output_image_path": image_path}},
    ])
    _append_coc_entry(coc_log_file, "auto_analyze_complete", {
        "image_path": image_path, "results": [{"step": "hash_manifest", "status": "ok"}]})
    _append_coc_entry(coc_log_file, "auto_analyze_complete", {
        "image_path": image_path, "results": [{"step": "yara_sweep", "status": "ok"}]})

    result = case_index_db.compute_case_analysis_coverage(case_folder)
    assert result["items"][0]["steps_completed"] == ["hash_manifest", "yara_sweep"]


def test_analysis_coverage_mobile_event_reads_the_path_key_not_image_path(case_folder, coc_log_file):
    pull_folder = os.path.join(case_folder, "PIXEL8A-01_pull")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "android_pull",
         "case_metadata": {"evidence_id": "PIXEL8A-01"},
         "acquisition_parameters": {"output_destination": pull_folder}},
    ])
    # A disk-image-shaped COC entry at the SAME literal string must never
    # leak into a mobile item's coverage (and vice versa) - image_path vs
    # path really are two different identity spaces this function must not
    # blur together.
    _append_coc_entry(coc_log_file, "auto_analyze_complete", {
        "image_path": pull_folder, "results": [{"step": "registry", "status": "ok"}]})
    _append_coc_entry(coc_log_file, "auto_analyze_mobile_complete", {
        "path": pull_folder, "results": [{"step": "aleapp_scan", "status": "ok"}]})

    result = case_index_db.compute_case_analysis_coverage(case_folder)
    item = result["items"][0]
    assert item["kind"] == "mobile_or_folder"
    assert item["steps_completed"] == ["aleapp_scan"]


def test_analysis_coverage_hash_status_no_hash_recorded(case_folder, coc_log_file):
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "X"},
         "acquisition_parameters": {"output_image_path": os.path.join(case_folder, "x.dd")},
         "computed_verification_hashes": {}},
    ])
    result = case_index_db.compute_case_analysis_coverage(case_folder)
    assert result["items"][0]["hash_status"] == "no_hash_recorded"


def test_analysis_coverage_hash_status_not_yet_reverified(case_folder, coc_log_file):
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "X"},
         "acquisition_parameters": {"output_image_path": os.path.join(case_folder, "x.dd")},
         "computed_verification_hashes": {"sha256": "abc123"}},
    ])
    result = case_index_db.compute_case_analysis_coverage(case_folder)
    assert result["items"][0]["hash_status"] == "not_yet_reverified"


def test_analysis_coverage_hash_status_reflects_last_verification_result(case_folder, coc_log_file):
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "X"},
         "acquisition_parameters": {"output_image_path": os.path.join(case_folder, "x.dd")},
         "computed_verification_hashes": {"sha256": "abc123"}},
    ], last_verification={"results": [{"event_id": "e1", "status": "mismatch"}]})
    result = case_index_db.compute_case_analysis_coverage(case_folder)
    assert result["items"][0]["hash_status"] == "mismatch"


def test_analysis_coverage_tag_count_reflects_real_tags_for_paths(case_folder, coc_log_file):
    image_path = os.path.join(case_folder, "tagged.dd")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "X"},
         "acquisition_parameters": {"output_image_path": image_path}},
    ])
    conn = case_index_db._case_index_open_write(case_folder)
    tag_id = conn.execute(
        "INSERT INTO tags (name, color, notable, is_default, created_at, severity) VALUES (?,?,?,?,?,?)",
        ("Custom Test Tag", "danger", 1, 0, "2026-09-09T00:00:00", "high")).lastrowid
    conn.execute(
        "INSERT INTO tagged_items (tag_id, source_type, image_path, fs_offset, inode, path, name, tagged_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (tag_id, "real_fs", None, None, None, image_path, "tagged.dd", "2026-09-09T00:00:00"))
    conn.commit()
    conn.close()

    result = case_index_db.compute_case_analysis_coverage(case_folder)
    assert result["items"][0]["tag_count"] == 1


def test_analysis_coverage_zero_tag_count_when_nothing_tagged(case_folder, coc_log_file):
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "X"},
         "acquisition_parameters": {"output_image_path": os.path.join(case_folder, "x.dd")}},
    ])
    result = case_index_db.compute_case_analysis_coverage(case_folder)
    assert result["items"][0]["tag_count"] == 0


def test_analysis_coverage_handles_multiple_evidence_items_independently(case_folder, coc_log_file):
    img1 = os.path.join(case_folder, "img1.dd")
    img2 = os.path.join(case_folder, "img2.dd")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "ITEM-01"}, "acquisition_parameters": {"output_image_path": img1}},
        {"event_id": "e2", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "ITEM-02"}, "acquisition_parameters": {"output_image_path": img2}},
    ])
    _append_coc_entry(coc_log_file, "auto_analyze_complete", {
        "image_path": img1, "results": [{"step": "hash_manifest", "status": "ok"}]})

    result = case_index_db.compute_case_analysis_coverage(case_folder)
    by_id = {i["evidence_id"]: i for i in result["items"]}
    assert by_id["ITEM-01"]["steps_completed"] == ["hash_manifest"]
    assert by_id["ITEM-02"]["steps_completed"] == []


def test_analysis_coverage_missing_coc_log_file_is_not_an_error(case_folder, coc_log_file):
    """coc_log_file fixture points at a file that's never actually created
    - a station where nothing has been logged yet - must degrade to no
    steps known covered, never raise."""
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "X"},
         "acquisition_parameters": {"output_image_path": os.path.join(case_folder, "x.dd")}},
    ])
    assert not os.path.exists(coc_log_file)
    result = case_index_db.compute_case_analysis_coverage(case_folder)
    assert result["items"][0]["steps_completed"] == []


# --- derive_examiner_display() / Multiple Examiner Names per Case ---
# (item 7 of the investigation-workflow backlog) - the shared funnel point
# both list_case_folders() below and routes/reporting.py's export_report()
# header build use, so every reader of a case's own "who worked this"
# information agrees, regardless of which one a given case happens to
# still be missing.

def test_derive_examiner_display_prefers_a_non_empty_examiners_list():
    assert case_index_db.derive_examiner_display(["Jane Doe", "Bob Roe"], "Legacy Solo") == "Jane Doe, Bob Roe"


def test_derive_examiner_display_falls_back_to_the_legacy_singular_field_when_no_list_at_all():
    # The real, dominant shape for every case recorded before this feature
    # shipped - no "examiners" key exists on disk at all (not even an
    # empty list), so this is what most already-existing cases hit.
    assert case_index_db.derive_examiner_display(None, "Solo Examiner") == "Solo Examiner"


def test_derive_examiner_display_falls_back_when_the_list_is_present_but_empty_or_all_blank():
    assert case_index_db.derive_examiner_display([], "Solo Examiner") == "Solo Examiner"
    assert case_index_db.derive_examiner_display(["", "   "], "Solo Examiner") == "Solo Examiner"


def test_derive_examiner_display_strips_blank_entries_out_of_an_otherwise_real_list():
    assert case_index_db.derive_examiner_display(["Jane Doe", "  ", ""], "Legacy Solo") == "Jane Doe"


def test_derive_examiner_display_uses_the_caller_given_default_when_nothing_is_recorded_at_all():
    assert case_index_db.derive_examiner_display(None, None, default="--") == "--"
    assert case_index_db.derive_examiner_display([], "", default="N/A") == "N/A"


# --- ensure_examiner_recorded() - auto-populate Examiners on real case work ---
# (user-flagged live, 2026-09-10) - a note/custody-entry/tag/attach/caption
# route calls this so the acting examiner shows up without a manual "+ Add"
# in Reporting's header.

def test_ensure_examiner_recorded_adds_a_new_examiner_to_a_case_with_none_yet(case_folder):
    marker = os.path.join(case_folder, "2026-CASE-TEST_case.json")
    case_index_db.ensure_examiner_recorded(case_folder, "Jane Doe")
    with open(marker) as f:
        data = json.load(f)
    assert data["examiners"] == ["Jane Doe"]
    assert data["updated_at"]  # a real write happened


def test_ensure_examiner_recorded_appends_to_an_existing_list_without_losing_prior_entries(case_folder):
    marker = os.path.join(case_folder, "2026-CASE-TEST_case.json")
    with open(marker) as f:
        data = json.load(f)
    data["examiners"] = ["Jane Doe"]
    with open(marker, "w") as f:
        json.dump(data, f)

    case_index_db.ensure_examiner_recorded(case_folder, "Bob Roe")
    with open(marker) as f:
        data = json.load(f)
    assert data["examiners"] == ["Jane Doe", "Bob Roe"]


def test_ensure_examiner_recorded_does_not_duplicate_an_already_present_examiner_case_insensitively(case_folder):
    marker = os.path.join(case_folder, "2026-CASE-TEST_case.json")
    with open(marker) as f:
        data = json.load(f)
    data["examiners"] = ["Jane Doe"]
    data["updated_at"] = "SENTINEL-UNCHANGED"
    with open(marker, "w") as f:
        json.dump(data, f)

    case_index_db.ensure_examiner_recorded(case_folder, "jane doe")  # different case
    with open(marker) as f:
        data = json.load(f)
    assert data["examiners"] == ["Jane Doe"]  # not duplicated, original casing kept
    assert data["updated_at"] == "SENTINEL-UNCHANGED"  # a real no-op - no write at all


def test_ensure_examiner_recorded_is_a_no_op_for_none_blank_or_whitespace_username(case_folder):
    marker = os.path.join(case_folder, "2026-CASE-TEST_case.json")
    for bad_username in (None, "", "   "):
        case_index_db.ensure_examiner_recorded(case_folder, bad_username)
    with open(marker) as f:
        data = json.load(f)
    assert "examiners" not in data  # never even created the key


def test_ensure_examiner_recorded_is_a_no_op_for_the_local_kiosk_sentinel(case_folder):
    # is_local_kiosk_request()'s auth-bypass identity (core/auth.py) - every
    # physical-kiosk request shares it, so it isn't a real examiner.
    marker = os.path.join(case_folder, "2026-CASE-TEST_case.json")
    case_index_db.ensure_examiner_recorded(case_folder, "local-kiosk")
    with open(marker) as f:
        data = json.load(f)
    assert "examiners" not in data


def test_ensure_examiner_recorded_ignores_a_pre_consolidation_case_info_json(evidence_root):
    """The inverse of what this test used to assert. Legacy-case support was
    removed on 2026-09-15, so a folder whose only marker is the old
    case_info.json is no longer a case at all - and must be left completely
    untouched rather than half-updated by a function that no longer
    understands the rest of that format."""
    import pathlib
    folder = pathlib.Path(evidence_root) / "2026-CASE-LEGACY"
    folder.mkdir()
    marker = folder / "case_info.json"
    original = json.dumps({"case_number": "2026-CASE-LEGACY"})
    marker.write_text(original)

    case_index_db.ensure_examiner_recorded(str(folder), "Jane Doe")
    assert marker.read_text() == original


def test_ensure_examiner_recorded_is_a_silent_no_op_for_a_non_case_folder(tmp_path):
    # Not a real case (no {slug}_case.json marker), and
    # outside EVIDENCE_ROOT to boot - must not raise, must not write.
    not_a_case = tmp_path / "just_a_folder"
    not_a_case.mkdir()
    case_index_db.ensure_examiner_recorded(str(not_a_case), "Jane Doe")
    assert os.listdir(not_a_case) == []


def test_ensure_examiner_recorded_is_a_silent_no_op_for_none_or_empty_case_folder():
    # Must not raise for the "no active case" states every other best-effort
    # case-index write in this app already tolerates.
    case_index_db.ensure_examiner_recorded(None, "Jane Doe")
    case_index_db.ensure_examiner_recorded("", "Jane Doe")


def _redirect_evidence_root(monkeypatch, evidence_root):
    """list_case_folders() reads config.EVIDENCE_ROOT module-qualified (not
    a bare imported name) - a separate binding from core.paths.EVIDENCE_ROOT,
    which the evidence_root fixture itself patches. Same helper
    test_cross_case_search.py already uses for this identical reason."""
    import core.config as config
    monkeypatch.setattr(config, "EVIDENCE_ROOT", evidence_root)


def test_list_case_folders_shows_every_examiner_joined_for_a_real_case_with_a_multi_examiner_list(evidence_root, monkeypatch):
    _redirect_evidence_root(monkeypatch, evidence_root)
    slug = "2026-CASE-MULTI-EXAM"
    case_dir = os.path.join(evidence_root, slug)
    os.makedirs(case_dir)
    with open(os.path.join(case_dir, f"{slug}_case.json"), "w") as f:
        json.dump({
            "case_number": slug, "examiner": "First Examiner",
            "examiners": ["First Examiner", "Second Examiner"],
            "case_folder": case_dir, "created_at": "2026-01-01", "events": [],
        }, f)
    cases = case_index_db.list_case_folders()
    by_number = {c["case_number"]: c for c in cases}
    assert by_number[slug]["examiner"] == "First Examiner, Second Examiner"


def test_list_case_folders_falls_back_to_the_singular_field_for_a_case_with_no_examiners_list(evidence_root, monkeypatch):
    _redirect_evidence_root(monkeypatch, evidence_root)
    # Exactly the shape of a case recorded before this feature shipped -
    # no "examiners" key at all, only the original singular one.
    slug = "2026-CASE-LEGACY-SINGLE-EXAM"
    case_dir = os.path.join(evidence_root, slug)
    os.makedirs(case_dir)
    with open(os.path.join(case_dir, f"{slug}_case.json"), "w") as f:
        json.dump({
            "case_number": slug, "examiner": "Original Examiner",
            "case_folder": case_dir, "created_at": "2026-01-01", "events": [],
        }, f)
    cases = case_index_db.list_case_folders()
    by_number = {c["case_number"]: c for c in cases}
    assert by_number[slug]["examiner"] == "Original Examiner"


# --- 2026-09-14: device attribution matches a source path by containment, not
# only exact equality. Companion-app extraction records the exact
# output_destination, which is why exact-only matching worked when this was
# written and why the gap went unnoticed - an MTP pull or an ALEAPP-parsed
# folder records per-file paths UNDERNEATH the acquisition output, and every
# one of those was silently going unattributed to any device. ---
def test_device_attribution_credits_a_source_path_inside_the_acquisition_output(case_folder):
    pull_root = os.path.join(case_folder, "ITEM-01_android_pull")
    _write_case_events(case_folder, [_completed_event("ITEM-01", pull_root)])
    # A parser pointed at a file inside the pull, not at the pull root itself.
    inner = os.path.join(pull_root, "data", "mmssms.db")
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, inner),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"]),
         _comm_record("android_sms_message", "address", "+15551234567")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["devices"] == ["ITEM-01"]
    assert result["contacts"][0]["device_communications"] == {"ITEM-01": 1}


def test_device_attribution_prefers_the_innermost_matching_acquisition(case_folder):
    # A nested acquisition inside another's output must be credited to the one
    # that actually produced the row, not the outer directory containing it.
    outer = os.path.join(case_folder, "outer_pull")
    inner_acq = os.path.join(outer, "nested_extraction")
    _write_case_events(case_folder, [
        _completed_event("ITEM-OUTER", outer),
        _completed_event("ITEM-INNER", inner_acq),
    ])
    row_path = os.path.join(inner_acq, "data", "mmssms.db")
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, row_path),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"]),
         _comm_record("android_sms_message", "address", "+15551234567")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts"][0]["device_communications"] == {"ITEM-INNER": 1}


def test_device_attribution_does_not_credit_a_sibling_sharing_a_path_prefix(case_folder):
    # "..._pull_extra" must not be treated as living inside "..._pull".
    pull_root = os.path.join(case_folder, "ITEM-01_android_pull")
    _write_case_events(case_folder, [_completed_event("ITEM-01", pull_root)])
    sibling = pull_root + "_extra"
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, os.path.join(sibling, "mmssms.db")),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"]),
         _comm_record("android_sms_message", "address", "+15551234567")])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["devices"] == []
    assert result["contacts"][0]["device_communications"] == {}


# --- 2026-09-14: analysis with no standard-step equivalent gets its own bucket
# rather than being invisible. The grid asks "which of the STANDARD steps has
# this item had", so these must NOT be counted as steps - but an examiner who
# parsed an item's LNK files still did real work the case-wide view should
# show. ---
def test_analysis_coverage_reports_non_step_analysis_separately(case_folder, coc_log_file):
    path = os.path.join(case_folder, "mount")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {"output_destination": path}},
    ])
    _append_coc_entry(coc_log_file, "thumbcache_parsed", {"directory": path})
    _append_coc_entry(coc_log_file, "lnk_file_parsed", {"path": os.path.join(path, "x.lnk")})
    _append_coc_entry(coc_log_file, "registry_hives_parsed", {"directory": path})

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    # The standard step is still a step...
    assert item["steps_completed"] == ["registry"]
    # ...and the other two are credited without pretending to be steps.
    assert item["other_analysis"] == ["LNK Shortcuts", "Thumbcache"]


def test_non_step_analysis_respects_the_same_path_scoping(case_folder, coc_log_file):
    path = os.path.join(case_folder, "mount")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "case_metadata": {"evidence_id": "ITEM-01"},
         "acquisition_parameters": {"output_destination": path}},
    ])
    _append_coc_entry(coc_log_file, "thumbcache_parsed", {"directory": path + "_other"})

    item = case_index_db.compute_case_analysis_coverage(case_folder)["items"][0]
    assert item["other_analysis"] == []


def test_step_and_other_analysis_maps_stay_disjoint():
    """If an action ever appears in both, one of them is wrong - it would be
    counted as a standard step AND listed as extra work."""
    overlap = set(case_index_db.COC_ACTION_TO_STEP) & set(case_index_db.COC_ACTION_OTHER_ANALYSIS_LABELS)
    assert overlap == set(), f"action(s) in both maps: {overlap}"


# --- 2026-09-15: one row counts once per person. Found by a review sweep and
# confirmed directly: _extract_email_counterparts() appends attendees AND the
# organizer, and Android's Attendees table normally contains the organizer, so
# a single calendar event counted twice. The phone side had the same shape via
# two formats of one number normalizing to the same key. ---
def test_a_calendar_event_naming_someone_twice_counts_once(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts.db"),
        [_contact_record_with_email("takeout_contact", "Jane Doe", emails=["jane@example.com"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "calendar.json"),
        [{"artifact_type": "android_companion_calendar_event", "title": "Team Sync", "url": "",
          "value": "Team Sync", "timestamp": 1700000000.0,
          # Jane is both an attendee and the organizer - the normal Android shape.
          "extra": {"attendees": [{"email": "jane@example.com"}],
                    "organizer": "jane@example.com"}}])

    result = case_index_db.correlate_contacts(case_folder)
    contact = result["contacts"][0]
    assert contact["total_communications"] == 1, "one event must not count as two"
    assert contact["communication_counts"] == {"Calendar Invite": 1}


def test_one_number_in_two_formats_on_a_row_counts_once(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts.db"),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "mms.db"),
        [{"artifact_type": "android_mms_message", "title": "msg", "url": "", "value": "hi",
          "timestamp": 1700000000.0,
          # The same real person, written two ways on one row.
          "extra": {"counterpart": "+1 555 123 4567, 5551234567"}}])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts"][0]["total_communications"] == 1


def test_call_duration_is_not_doubled_by_a_duplicate_counterpart(case_folder):
    # The most damaging version: a duplicated key added the call's duration
    # twice, so "total call time" reported double the real length.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts.db"),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "calls.db"),
        [{"artifact_type": "android_call_log", "title": "call", "url": "", "value": "",
          "timestamp": 1700000000.0,
          "extra": {"number": "+1 555 123 4567, 5551234567", "duration_seconds": 30}}])

    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts"][0]["total_duration_seconds"] == 30.0


def test_two_genuinely_different_people_on_one_row_both_still_count(case_folder):
    # The dedup must not suppress a real group conversation.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts.db"),
        [_contact_record("android_contact", "Jane Doe", phones=["+15551234567"]),
         _contact_record("android_contact", "Bob Roe", phones=["+15559876543"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "mms.db"),
        [{"artifact_type": "android_mms_message", "title": "msg", "url": "", "value": "hi",
          "timestamp": 1700000000.0,
          "extra": {"counterpart": "+15551234567, +15559876543"}}])

    result = case_index_db.correlate_contacts(case_folder)
    assert sorted(c["total_communications"] for c in result["contacts"]) == [1, 1]
    # And it is still recorded as the two of them appearing together.
    assert len(result["co_occurrences"]) == 1

# --- 2026-09-15: the .onion scan was a bare '%.onion%' SQL substring test, so
# any word containing that literal sequence - ".onionrings.html" was the real
# example - was listed under a heading reading ".onion addresses in indexed
# artifacts". A Tor hidden-service reference is a real finding; a recipe page
# must not be able to manufacture one. ---
@pytest.mark.parametrize("text,expected", [
    ("http://expyuzz4wqqyqhjn.onion/", True),
    ("http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/", True),
    ("Visit facebookwkhpilnemxj7asaniu7vnjjbiltxjqhye3mhbshg7kx5tfyd.onion today", True),
    ("EXPYUZZ4WQQYQHJN.ONION", True),
    ("see expyuzz4wqqyqhjn.onion.", True),          # sentence-ending period
    ("https://www.bacon.onionrings.html", False),   # the reported false positive
    ("my.onionsoup.example.com", False),
    ("short.onion", False),                         # too short to be a hidden service
    ("ONIONADDRESS1234.ONION", False),              # '1' and '0' are not base32
    ("expyuzz4wqqyqhjn.onion.com", False),          # a clearnet host, not a hidden service
])
def test_onion_host_pattern_matches_only_real_hidden_services(text, expected):
    assert bool(case_index_db._ONION_HOST_RE.search(text)) is expected


def test_detect_privacy_tools_does_not_report_a_word_containing_dot_onion(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "history"),
        [{"artifact_type": "chrome_history", "title": "Best Onion Rings",
          "url": "https://www.bacon.onionrings.html", "value": "", "timestamp": 1700000000.0,
          "extra": {}}])
    result = case_index_db.detect_privacy_tools(case_folder)
    assert result["onion_references"] == []


def test_detect_privacy_tools_still_reports_a_real_hidden_service(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "history"),
        [{"artifact_type": "chrome_history", "title": "search",
          "url": "http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/",
          "value": "", "timestamp": 1700000000.0, "extra": {}}])
    result = case_index_db.detect_privacy_tools(case_folder)
    assert len(result["onion_references"]) == 1


def test_undated_onion_hits_are_not_the_first_to_be_cut(case_folder):
    """SQLite sorts NULL below every value, so a plain ORDER BY timestamp DESC
    put undated rows last - making them the first casualties of the row limit.
    An undated hit is not less real than a dated one."""
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "mixed"),
        [{"artifact_type": "android_sms_message", "title": "",
          "url": "", "value": "http://expyuzz4wqqyqhjn.onion/", "timestamp": None, "extra": {}},
         {"artifact_type": "chrome_history", "title": "",
          "url": "http://expyuzz4wqqyqhjn.onion/", "value": "", "timestamp": 1700000000.0,
          "extra": {}}])
    result = case_index_db.detect_privacy_tools(case_folder)
    assert len(result["onion_references"]) == 2


def test_list_case_folders_reports_an_unreadable_case_instead_of_dropping_it(evidence_root, monkeypatch):
    """2026-09-23: a corrupt case file used to vanish from the list, so the
    Case Manager said "No cases found yet" about a case it never read."""
    _redirect_evidence_root(monkeypatch, evidence_root)
    slug = "2026-CASE-CORRUPT"
    case_dir = os.path.join(evidence_root, slug)
    os.makedirs(case_dir)
    with open(os.path.join(case_dir, f"{slug}_case.json"), "w") as f:
        f.write("{not json")
    unreadable = []
    cases = case_index_db.list_case_folders(unreadable_out=unreadable)
    assert slug not in {c["case_number"] for c in cases}
    assert [u["case_folder"] for u in unreadable] == [case_dir]
    # the default call keeps the old skip-and-continue behaviour for aggregate counters
    assert case_index_db.list_case_folders() == cases


def test_list_case_folders_uses_the_real_location_not_the_stored_case_folder(evidence_root, monkeypatch):
    _redirect_evidence_root(monkeypatch, evidence_root)
    slug = "2026-CASE-COPIED"
    case_dir = os.path.join(evidence_root, slug)
    os.makedirs(case_dir)
    with open(os.path.join(case_dir, f"{slug}_case.json"), "w") as f:
        json.dump({"case_number": slug, "case_folder": "/mnt/somewhere/else/original", "events": []}, f)
    cases = case_index_db.list_case_folders()
    assert {c["case_folder"] for c in cases if c["case_number"] == slug} == {case_dir}


def test_ensure_examiner_recorded_leaves_a_corrupt_case_file_untouched(tmp_path, evidence_root):
    case_dir = os.path.join(evidence_root, "2026-CASE-BADJSON")
    os.makedirs(case_dir)
    marker = os.path.join(case_dir, "2026-CASE-BADJSON_case.json")
    with open(marker, "w") as f:
        f.write("{not json")
    case_index_db.ensure_examiner_recorded(case_dir, "alice")
    with open(marker) as f:
        assert f.read() == "{not json"


def test_detect_privacy_tools_uses_station_added_apps(case_folder, monkeypatch):
    # Settings > Case & Reporting > Privacy-Tool Apps (2026-11-21): a station
    # entry is matched like a built-in, and can't relabel a built-in.
    monkeypatch.setattr(case_index_db, "get_privacy_tool_apps", lambda: [
        {"id": "com.example.corpvpn", "label": "Corp VPN", "category": "vpn"},
        {"id": "org.torproject.android", "label": "Renamed", "category": "vpn"},
    ])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "apps"),
        [_installed_app_record("com.example.corpvpn"), _installed_app_record("org.torproject.android")])
    result = case_index_db.detect_privacy_tools(case_folder)
    found = {e["package"]: (e["label"], e["category"]) for e in result["user_installed"]}
    assert found == {"com.example.corpvpn": ("Corp VPN", "vpn"),
                     "org.torproject.android": ("Orbot (Tor proxy)", "tor")}


@pytest.mark.parametrize("action, step", [
    ("registry_hives_parsed_image", "registry"), ("macos_launchd_parsed_image", "macos_artifacts"),
    ("android_artifacts_parsed_image", "android_artifacts"), ("hash_manifest_export_image", "hash_manifest"),
    ("yara_sweep_image", "yara_sweep"), ("recover_deleted_files_image", "recover_deleted"),
])
def test_analysis_coverage_credits_work_done_inside_an_image(case_folder, coc_log_file, action, step):
    """The routes that read inside an image log "<action>_image", which no
    lookup knew, so a scan run by hand on an image never counted."""
    image = os.path.join(case_folder, "a.dd")
    _write_case_events(case_folder, [
        {"event_id": "e1", "acquisition_status": "COMPLETED", "tool": "dd",
         "acquisition_parameters": {"output_image_path": image}}])
    _append_coc_entry(coc_log_file, action, {"image_path": image})
    (item,) = case_index_db.compute_case_analysis_coverage(case_folder)["items"]
    assert item["steps_completed"] == [step]


def test_a_call_log_name_identifies_a_number_missing_from_the_address_book(case_folder):
    # The phone keeps the name it had when the call was made, so a contact
    # deleted afterwards is still named here, for calls and messages alike.
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "calllog.db"),
        [{"artifact_type": "android_call_log", "title": "Incoming - Sam", "url": "", "value": "30s",
          "timestamp": 1700000000.0,
          "extra": {"number": "5551234567", "name": "Sam", "direction": "Incoming", "duration_seconds": 30}}])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "mmssms.db"),
        [_comm_record("android_sms_message", "address", "+1 555-123-4567")])
    result = case_index_db.correlate_contacts(case_folder)
    assert [c["display_names"] for c in result["contacts"]] == [["Sam"]]
    assert result["contacts"][0]["contact_sources"] == ["android_call_log"]
    assert result["contacts"][0]["total_communications"] == 2


def test_an_address_book_name_wins_over_the_call_log_name(case_folder):
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "contacts2.db"),
        [_contact_record("android_contact", "Samantha Lee", phones=["5551234567"])])
    case_index_db._record_parsed_artifacts(
        case_folder, _identity(case_folder, "calllog.db"),
        [{"artifact_type": "android_call_log", "title": "Incoming - Sam", "url": "", "value": "30s",
          "timestamp": 1700000000.0, "extra": {"number": "5551234567", "name": "Sam"}}])
    result = case_index_db.correlate_contacts(case_folder)
    assert result["contacts"][0]["display_names"] == ["Samantha Lee"]


def test_a_logical_acquisition_record_is_attributed_to_its_evidence_item(evidence_root):
    # Logical Acquisition and Live Collection import record output_container_path,
    # not output_destination.
    folder = os.path.join(evidence_root, "2026-ATTR")
    item = os.path.join(folder, "LAPTOP-01_logical")
    os.makedirs(item)
    with open(os.path.join(folder, "2026-ATTR_case.json"), "w") as f:
        json.dump({"schema_version": 1, "case_number": "2026-ATTR", "events": [
            {"tool": "logical_acquisition", "acquisition_status": "COMPLETED",
             "case_metadata": {"evidence_id": "LAPTOP-01"},
             "acquisition_parameters": {"output_container_path": item}}]}, f)
    by_image, by_source = case_index_db._build_evidence_id_resolvers(folder)
    assert case_index_db._resolve_row_evidence_id(
        None, os.path.join(item, "C", "Users", "History"), by_image, by_source) == "LAPTOP-01"
