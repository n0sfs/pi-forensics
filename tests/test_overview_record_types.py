"""The Overview's "Records by Type" counts (routes/case_index.py)."""
import os

from core.report_insights import BACKGROUND_TYPES
from routes.case_index import _records_by_category
from routes.reporting import CASE_TIMELINE_CATEGORIES

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_background_records_do_not_drown_the_rest():
    got = _records_by_category({
        "srum_app_usage": 16183, "registry_userassist": 88, "powershell_console_history": 3,
        "chrome_history": 5, "registry_recent_docs": 38, "file_type_mismatch": 1})
    assert got["background_records"] == 16183
    assert got["record_categories"] == [
        {"category": "Programs", "count": 91}, {"category": "Files Opened", "count": 38},
        {"category": "Web Activity", "count": 5}, {"category": "Filesystem", "count": 1}]


def test_every_record_is_counted_once():
    counts = {kind: 2 for kind in BACKGROUND_TYPES} | {"android_sms_message": 4, "something_new": 7}
    got = _records_by_category(counts)
    assert got["background_records"] + sum(c["count"] for c in got["record_categories"]) == sum(counts.values())
    assert {c["category"] for c in got["record_categories"]} <= set(CASE_TIMELINE_CATEGORIES)


def test_an_empty_case_has_nothing_to_list():
    assert _records_by_category({}) == {"record_categories": [], "background_records": 0}


def test_each_category_has_a_colour():
    with open(os.path.join(ROOT, 'static', 'js', 'main.js'), encoding='utf-8') as f:
        colours = f.read().split('const CASE_TIMELINE_CATEGORY_COLOR = {')[1].split('};')[0]
    for category in CASE_TIMELINE_CATEGORIES:
        assert f"'{category}'" in colours
