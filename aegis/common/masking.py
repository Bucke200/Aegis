"""Conservative masking of sensitive values in alert text (D-07)."""

from __future__ import annotations

import re

MASK = "[masked]"

_EMAIL = re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]{2,}")
_AADHAAR_GROUPED = re.compile(r"(?<!\d)\d{4}[\s\-]\d{4}[\s\-]\d{4}(?!\d)")
_AADHAAR_PLAIN = re.compile(r"(?<!\d)\d{12}(?!\d)")
_PAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Za-z0-9])", re.IGNORECASE)
_PHONE_GENERIC = re.compile(r"(?<![\d+])\+?\(?\d[\d \t.\-()]*\d(?!\d)")
_DIGIT_RUN = re.compile(r"(?<!\d)\d{6,}(?!\d)")


def _mask_phone_match(match: re.Match[str]) -> str:
    digits = sum(character.isdigit() for character in match.group(0))
    return MASK if 7 <= digits <= 15 else match.group(0)


def mask_text(text: str) -> str:
    """Mask emails, phones, Aadhaar/PAN-format strings, and long digit runs."""

    masked = _EMAIL.sub(MASK, text)
    masked = _AADHAAR_GROUPED.sub(MASK, masked)
    masked = _AADHAAR_PLAIN.sub(MASK, masked)
    masked = _PAN.sub(MASK, masked)
    masked = _PHONE_GENERIC.sub(_mask_phone_match, masked)
    return _DIGIT_RUN.sub(MASK, masked)
