"""What an Auto Analyze run says it found (core/auto_analyze_steps.py)."""
from core.auto_analyze_steps import IMAGE_DEFAULT_STEPS, describe_step_result, finished_status, summarize_run


def test_each_step_says_how_much_it_found():
    assert describe_step_result({"counts": {"a": 1200, "b": 4}}) == " 1,204 records."
    assert describe_step_result({"counts": {"a": 1}}) == " 1 record."
    assert describe_step_result({"counts": {"a": 0}}) == " Nothing found."
    assert describe_step_result({"files_hashed": 1}) == " 1 file hashed."
    assert describe_step_result({"files_hashed": 6}) == " 6 files hashed."
    assert describe_step_result({"files_recovered": 2}) == " 2 deleted files recovered."
    assert describe_step_result({"points_found": 3}) == " 3 photos or videos with a location."
    assert describe_step_result({"success": True}) == ""


def test_the_run_summary_adds_up_and_names_failures():
    line = summarize_run([
        {"step": "registry", "status": "ok", "detail": {"counts": {"a": 10}}},
        {"step": "evtx", "status": "ok", "detail": {"counts": {"a": 5}}},
        {"step": "yara_sweep", "status": "skipped"},
        {"step": "browser_artifacts", "status": "error", "detail": "broken"}])
    assert line == "2 of 4 steps ran: 15 records. Did not run: browser artifacts (see the log)."
    assert finished_status([{"step": "x", "status": "error"}]).startswith("Completed with warnings - 1 step did")
    assert finished_status([{"step": "x", "status": "ok"}]) == "Completed Successfully"


def test_storage_media_gets_its_deleted_files_recovered():
    assert "recover_deleted" in IMAGE_DEFAULT_STEPS["storage"]
    assert "registry" not in IMAGE_DEFAULT_STEPS["storage"]
