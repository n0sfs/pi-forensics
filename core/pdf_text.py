"""Right-to-left text for PDF reports.

A PDF draws characters left to right in the order it is given them, so a
Hebrew or Arabic contact name came out backwards, and Arabic letters stood
apart instead of joined. This puts them in the order they are read and picks
the joined letter shapes. It covers names, messages and file names inside a
left-to-right line; it is not a full Unicode bidirectional layout.
"""
import re
import unicodedata

_RTL = {'R', 'AL'}
_MIRROR = str.maketrans('()[]{}<>«»', ')(][}{><»«')


def _arabic_forms():
    """{letter: {'isolated'|'initial'|'medial'|'final': shaped letter}} and
    {two letters: ...} for the lam-alef pairs, from Unicode's own table."""
    forms = {}
    for code in range(0xFE70, 0xFEFD):
        kind, _, letters = unicodedata.decomposition(chr(code)).partition(' ')
        if not kind.startswith('<'):
            continue
        plain = ''.join(chr(int(part, 16)) for part in letters.split())
        if ' ' not in plain and 'ـ' not in plain:
            forms.setdefault(plain, {})[kind.strip('<>')] = chr(code)
    return forms


_FORMS = _arabic_forms()


def _is_mark(ch):
    return unicodedata.category(ch) == 'Mn'


def _shape_arabic(text):
    """Joins Arabic letters. Letters outside the table (Persian and Urdu
    extras) stay as they are."""
    out, i, joined_to_previous = [], 0, False
    letters = []
    for ch in text:  # each letter with its vowel marks
        if _is_mark(ch) and letters:
            letters[-1][1].append(ch)
        else:
            letters.append((ch, []))
    while i < len(letters):
        ch, marks = letters[i]
        step = 1
        if i + 1 < len(letters) and ch + letters[i + 1][0] in _FORMS:
            ch, marks, step = ch + letters[i + 1][0], marks + letters[i + 1][1], 2
        shapes = _FORMS.get(ch)
        following = _FORMS.get(letters[i + step][0]) if i + step < len(letters) else None
        if not shapes:
            out.append(ch + ''.join(marks))
            joined_to_previous = False
        else:
            joins_next = 'initial' in shapes and bool(following and 'final' in following)
            before = joined_to_previous and 'final' in shapes
            kind = ('medial' if joins_next else 'final') if before else ('initial' if joins_next else 'isolated')
            out.append(shapes.get(kind, ch) + ''.join(marks))
            joined_to_previous = joins_next
        i += step
    return ''.join(out)


def _reverse(text):
    """Right-to-left order, keeping vowel marks on their letter and numbers
    readable."""
    clusters = []
    for ch in text:
        if _is_mark(ch) and clusters:
            clusters[-1] += ch
        else:
            clusters.append(ch)
    flipped = ''.join(c.translate(_MIRROR) for c in reversed(clusters))
    return re.sub(r'\d[\d.,:/-]*\d', lambda m: m.group()[::-1], flipped)


def visual_order(text):
    """text with every right-to-left stretch shaped and put in drawing order."""
    if not any(unicodedata.bidirectional(ch) in _RTL for ch in text):
        return text
    kinds = [unicodedata.bidirectional(ch) for ch in text]
    out, i = [], 0
    while i < len(text):
        if kinds[i] not in _RTL:
            out.append(text[i])
            i += 1
            continue
        end = last = i
        # The stretch runs on over spaces, marks and digits, up to the last
        # right-to-left letter before a left-to-right one.
        while end < len(text) and kinds[end] != 'L':
            if kinds[end] in _RTL or (kinds[end] == 'NSM' and end == last + 1):
                last = end
            end += 1
        out.append(_reverse(_shape_arabic(text[i:last + 1])))
        i = last + 1
    return ''.join(out)
