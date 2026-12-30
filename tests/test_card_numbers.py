"""core/card_numbers.py: which digit runs are payment card numbers.
Published test numbers only."""
import pytest

from core.card_numbers import CARD_RE_BYTES, is_card_number
from core.redaction import Redactor


def _found(data):
    return [m.group(0) for m in CARD_RE_BYTES.finditer(data) if is_card_number(m.group(0))]


@pytest.mark.parametrize("card", [b"4111 1111 1111 1111", b"4111-1111-1111-1111", b"4111111111111111",
                                  b"5555555555554444", b"3782 822463 10005", b"378282246310005",
                                  b"6011111111111117", b"30569309025904"])
def test_real_card_layouts_are_found(card):
    assert _found(b"card=" + card + b";") == [card]
    assert _found(card + b" 12/27") == [card]  # the expiry date after it is not part of it


@pytest.mark.parametrize("noise", [b"{00000127-0000-0000-C000-000000000046}", b"0000000000000000", b"4444444444444444",
                                   b"20261014191205123", b"4111 1111 1111 1112", b"1234567890123456789012",
                                   b"1 2 3 4 5 6 7 8 9 10 11 12"])
def test_guids_counters_and_padding_are_not_cards(noise):
    assert _found(b" " + noise + b" ") == []


def test_redaction_removes_a_card_followed_by_its_expiry_date():
    out = Redactor([], cards=True)("paid 4111 1111 1111 1111 12/27")
    assert "4111" not in out and "12/27" in out
