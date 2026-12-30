"""Payment card numbers in evidence bytes and report text.

A bare "13 to 19 digits" rule reported GUID and registry fragments
(00000127-0000-0000-...) as card numbers, and joined a card to the digits
after it (4111 1111 1111 1111 12/27), which then failed the check digit and
was lost. This one accepts the groupings cards are printed in, or one
unbroken run, and then checks the issuer prefix and the check digit."""
import re

_CARD = (r"(?<![\w-])(?:"
         r"[2-6]\d{3}[ -]\d{4}[ -]\d{4}[ -]\d{4}(?:[ -]\d{3})?"   # 4-4-4-4, 4-4-4-4-3
         r"|3[47]\d{2}[ -]\d{6}[ -]\d{5}"                          # American Express
         r"|3[068]\d{2}[ -]\d{6}[ -]\d{4}"                         # Diners Club
         r"|[2-6]\d{12,18}"
         r")(?![\w-])")
CARD_RE = re.compile(_CARD)
# \w is ASCII-only for bytes patterns, and \d too: nothing else to adapt.
CARD_RE_BYTES = re.compile(_CARD.encode("ascii"))


def luhn_ok(digits):
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def is_card_number(value):
    """True when `value` (str or bytes) has a length its issuer uses and a
    valid check digit."""
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("ascii", "ignore")
    digits = re.sub(r"\D", "", value)
    n = len(digits)
    if digits[:2] in ("34", "37"):
        fits = n == 15
    elif digits[:1] == "4":
        fits = n in (13, 16, 19)
    elif digits[:1] == "2" or digits[:2] in ("51", "52", "53", "54", "55"):
        fits = n == 16
    elif digits[:1] == "3":
        fits = 14 <= n <= 19
    else:
        fits = 13 <= n <= 19
    # A run of one repeated digit is padding, not a card.
    return fits and len(set(digits)) > 1 and luhn_ok(digits)
