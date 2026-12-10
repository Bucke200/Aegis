"""Conservative masking of sensitive values in alert text (D-07)."""

from __future__ import annotations

import re
from collections.abc import Iterable

MASK = "[masked]"
REDACTED_VIP = "[other VIP]"

_EMAIL = re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]{2,}")
_AADHAAR_GROUPED = re.compile(r"(?<!\d)\d{4}[\s\-]\d{4}[\s\-]\d{4}(?!\d)")
_AADHAAR_PLAIN = re.compile(r"(?<!\d)\d{12}(?!\d)")
_PAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Za-z0-9])", re.IGNORECASE)
_PHONE_GENERIC = re.compile(r"(?<![\d+])\+?\(?\d[\d\s.\-()/]*\d(?!\d)")
_DIGIT_RUN = re.compile(r"(?<!\d)\d{6,}(?!\d)")

MIN_PHONE_DIGITS = 7
MAX_CONTIGUOUS_PHONE_DIGITS = 15


def _mask_phone_match(match: re.Match[str]) -> str:
    text = match.group(0)
    digits = sum(character.isdigit() for character in text)
    separated = any(not character.isdigit() and character != "+" for character in text)
    if separated:
        return MASK if digits >= MIN_PHONE_DIGITS else text
    return MASK if MIN_PHONE_DIGITS <= digits <= MAX_CONTIGUOUS_PHONE_DIGITS else text


def mask_text(text: str) -> str:
    """Mask emails, phones, Aadhaar/PAN-format strings, and long digit runs."""

    masked = _EMAIL.sub(MASK, text)
    masked = _AADHAAR_GROUPED.sub(MASK, masked)
    masked = _AADHAAR_PLAIN.sub(MASK, masked)
    masked = _PAN.sub(MASK, masked)
    masked = _PHONE_GENERIC.sub(_mask_phone_match, masked)
    return _DIGIT_RUN.sub(MASK, masked)


def redact_vip_names(text: str | None, hidden_names: Iterable[str]) -> str | None:
    """Replace the names of VIPs the reader may not see with a neutral label.

    The longest names are replaced first so a name that contains another one
    leaves no fragment behind, matches respect word boundaries so a name
    inside a longer word survives, and matching ignores case so a rendered
    name in another case is redacted too.
    """

    if not text:
        return text
    names = sorted({name.strip() for name in hidden_names if name and name.strip()}, key=len, reverse=True)
    redacted = text
    for name in names:
        redacted = re.sub(rf"(?<!\w){re.escape(name)}(?!\w)", REDACTED_VIP, redacted, flags=re.IGNORECASE)
    return redacted
