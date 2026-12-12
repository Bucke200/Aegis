"""Shared PII format strings for masking and leak detection.

Consumers compile these with their own flags and boundaries; masking keeps
its historical flags and order, leak detection adds validators on top.
"""

from __future__ import annotations

EMAIL_PATTERN = r"[^\s@]+@[^\s@]+\.[^\s@]{2,}"
AADHAAR_GROUPED_PATTERN = r"(?<!\d)\d{4}[\s\-]\d{4}[\s\-]\d{4}(?!\d)"
AADHAAR_PLAIN_PATTERN = r"(?<!\d)\d{12}(?!\d)"
PAN_PATTERN = r"[A-Z]{5}\d{4}[A-Z]"
INDIAN_MOBILE_PATTERN = r"(?:\+91[\s\-]?|91[\s\-]?|0[\s\-]?)?[6-9]\d{4}[\s-]?\d{5}"
PIN_PATTERN = r"[1-9]\d{5}"
