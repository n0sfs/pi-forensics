"""Round 11 (2026-12-29): report text stays on the page, exports are recognised."""
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import vshadow_utils
from core.paths import classify_case_role
from routes import reporting

WIDE = [
    'W' * 400,
    '/evidence/CASE/' + 'folder_with_a_long_name/' * 12 + 'History',
    'word ' * 200,
    'prefix ' + 'x' * 300 + ' suffix',
    '日本 ' * 80,
]


@pytest.mark.parametrize('text', WIDE)
@pytest.mark.parametrize('font,size', [('Helvetica', 9), ('Helvetica-Bold', 10), ('Courier', 7)])
def test_wrapped_lines_fit_and_lose_nothing(text, font, size):
    lines = reporting._pdf_wrap(text, 500, font, size)
    assert all(reporting._pdf_text_width(line, font, size) <= 500.01 for line in lines)
    assert re.sub(r'\s', '', ''.join(lines)) == re.sub(r'\s', '', text)


def test_prose_uses_the_full_line():
    first = reporting._pdf_wrap('word ' * 200, 500, 'Helvetica', 9)[0]
    assert reporting._pdf_text_width(first, 'Helvetica', 9) > 470


def test_fit_marks_the_cut():
    out = reporting._pdf_fit('W' * 200, 100, 'Helvetica', 10)
    assert out.endswith('…') and reporting._pdf_text_width(out, 'Helvetica', 10) <= 100
    assert reporting._pdf_fit('short', 100, 'Helvetica', 10) == 'short'


def test_canvas_never_draws_past_the_paper(tmp_path):
    from reportlab.lib.pagesizes import letter
    c = reporting._numbered_canvas_class({'case_number': 'C1'})(str(tmp_path / 'a.pdf'), pagesize=letter)
    seen = []
    base = type(c).__mro__[1]
    original = base.drawString

    def spy(self, x, y, text, *a, **k):
        seen.append((x, text, self._fontname, self._fontsize))
        return original(self, x, y, text, *a, **k)

    # The class binds canvas.Canvas.drawString at call time.
    base.drawString = spy
    try:
        c.setFont('Helvetica', 10)
        c.drawString(60, 700, 'M' * 300)
        c.drawString(340, 680, 'M' * 300)
    finally:
        base.drawString = original
    assert len(seen) == 2
    for x, text, font, size in seen:
        assert x + reporting._pdf_text_width(text, font, size) <= 563


def test_term_split_by_a_line_break_is_still_redacted(tmp_path):
    from reportlab.lib.pagesizes import letter
    c = reporting._numbered_canvas_class({})(str(tmp_path / 'r.pdf'), pagesize=letter)
    drawn = []
    c.drawString = lambda x, y, text: drawn.append(text)
    token = reporting._ACTIVE_REDACTOR.set(lambda t: t.replace('Jane Doe', '[REDACTED]'))
    try:
        reporting._draw_pdf_wrapped_text(c, 700, 'aaaa ' * 19 + 'Jane Doe ' * 40)
    finally:
        reporting._ACTIVE_REDACTOR.reset(token)
    text = ' '.join(drawn)
    assert len(drawn) > 1
    assert 'Jane' not in text and 'Doe' not in text and '[REDACTED]' in text


@pytest.mark.parametrize('name', [
    'C1_case_20261229-034507.json', 'C1_case_20261229-034507.json.sha256',
    'C1_case_20261229-034507_2.pdf', 'C1_case_20261229-034507_REDACTED.pdf',
    'C1_case_20261229-034507_2_REDACTED.html.sha256',
    'C1_case_20261229-034510_evidence_inventory.csv', 'C1_case_20261229-034510_evidence_inventory.csv.sha256',
])
def test_every_past_export_is_a_report_not_evidence(name):
    assert classify_case_role(name) == classify_case_role('C1_case_20261229-034507.pdf')


@pytest.mark.parametrize('name', ['evidence_inventory.csv', 'notes_case_.json', 'photo_REDACTED.pdf'])
def test_ordinary_files_are_not_exports(name):
    assert classify_case_role(name) != classify_case_role('C1_case_20261229-034507.pdf')


def test_no_shadow_copies_is_said_plainly(tmp_path):
    pytest.importorskip('pyvshadow')
    image = tmp_path / 'blank.dd'
    image.write_bytes(b'\0' * (1 << 20))
    result = vshadow_utils.list_shadow_copies(str(image), 0)
    assert result['success'] is False
    assert result['error'].startswith('No Volume Shadow Copies')


def test_html_report_wraps_long_values():
    css = reporting._html_report_style_block()
    assert 'td{overflow-wrap:anywhere;}' in css
