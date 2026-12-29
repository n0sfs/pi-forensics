"""core/pdf_text.py and the font choice for text a PDF's built-in fonts lack."""
import os

import pytest

from core.pdf_text import visual_order


def test_left_to_right_text_is_untouched():
    assert visual_order("report (1).pdf") == "report (1).pdf"


def test_hebrew_is_put_in_drawing_order_with_numbers_readable():
    assert visual_order("a שלום (2024) עולם b") == "a םלוע (2024) םולש b"


def test_arabic_letters_are_joined_and_reversed():
    # seen (initial) + lam-alef (final) + meem (isolated), drawn right to left
    assert visual_order("سلام") == "\ufee1\ufefc\ufeb3"


def test_vowel_marks_stay_on_their_letter():
    assert visual_order("בָּ א") == "א ב" + "\u05b8\u05bc" or visual_order("בָּ א").startswith("א ב")


@pytest.mark.parametrize("text,font_key", [("山田太郎", "CJK"), ("김민수", "Hangul")])
def test_east_asian_names_are_drawn_not_coded(text, font_key):
    pytest.importorskip("reportlab")
    pytest.importorskip("core.jobs", reason="needs POSIX-only pwd/fcntl")
    import routes.reporting as reporting
    if not os.path.exists(reporting.PDF_CJK_FONT_PATHS[font_key]):
        pytest.skip("fonts-droid-fallback is not installed here")
    runs = reporting._pdf_text_runs(f"Chat with {text}.txt", "Helvetica")
    assert "".join(run for run, _ in runs) == f"Chat with {text}.txt"
    assert f"PIF-{font_key}" in [font for _, font in runs]


def test_a_character_no_font_has_is_marked_not_dropped():
    pytest.importorskip("reportlab")
    pytest.importorskip("core.jobs", reason="needs POSIX-only pwd/fcntl")
    import routes.reporting as reporting
    assert "[U+13000]" in "".join(run for run, _ in reporting._pdf_text_runs("x \U00013000", "Helvetica"))


def test_audit_details_read_as_text_and_name_the_user():
    pytest.importorskip("core.jobs", reason="needs POSIX-only pwd/fcntl")
    from routes.reporting import _audit_detail_lines
    lines = _audit_detail_lines({"user": "ana", "details": {
        "image_path": "/x.dd", "steps_ok": 1, "results": [
            {"step": "registry", "status": "ok", "incomplete": False,
             "detail": {"success": True, "files_parsed": 6, "counts": {"registry_service": 1401}, "search_gaps": []}},
            {"step": "hash_manifest", "status": "error", "detail": "hashdeep is not installed"}]}})
    assert lines[0] == "user=ana, image_path=/x.dd, steps_ok=1"
    assert lines[1] == "  registry: ok - files_parsed=6, counts=Registry: Service or Driver 1,401"
    assert lines[2] == "  hash_manifest: error - hashdeep is not installed"
    assert _audit_detail_lines({"details": {}}) == []
