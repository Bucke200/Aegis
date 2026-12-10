"""Conservative masking of sensitive values in alert text (D-07)."""

from __future__ import annotations

import re

MASK = "[masked]"

_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_AADHAAR_GROUPED = re.compile(r"(?<!\d)\d{4}[\s\-]\d{4}[\s\-]\d{4}(?!\d)")
_AADHAAR_PLAIN = re.compile(r"(?<!\d)\d{12}(?!\d)")
_PAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Za-z0-9])")
_PHONE_INTERNATIONAL = re.compile(r"(?<!\d)\+\d{1,3}[\s\-]?(?:[6-9]\d{4}[\s\-]?\d{5}|\d{6,14})(?!\d)")
_PHONE_GROUPED = re.compile(r"(?<!\d)[6-9]\d{4}[\s\-]\d{5}(?!\d)")
_PHONE_PLAIN = re.compile(r"(?<!\d)[6-9]\d{9}(?!\d)")
_DIGIT_RUN = re.compile(r"(?<!\d)\d{6,}(?!\d)")


def mask_text(text: str) -> str:
    """Mask emails, phones, Aadhaar/PAN-format strings, and long digit runs."""

    masked = _EMAIL.sub(MASK, text)
    masked = _AADHAAR_GROUPED.sub(MASK, masked)
    masked = _AADHAAR_PLAIN.sub(MASK, masked)
    masked = _PAN.sub(MASK, masked)
    masked = _PHONE_INTERNATIONAL.sub(MASK, masked)
    masked = _PHONE_GROUPED.sub(MASK, masked)
    masked = _PHONE_PLAIN.sub(MASK, masked)
    return _DIGIT_RUN.sub(MASK, masked)
