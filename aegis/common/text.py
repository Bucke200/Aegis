"""Text helpers shared by the API and the collectors.

The helpers live here so the API schemas and the collectors can both use
them without either layer importing the other.
"""

from __future__ import annotations

import unicodedata

MAX_EXTRACTED_TEXT_CHARS = 50_000


def strip_control_chars(text: str) -> str:
    """Remove C0/C1 control characters except tab, newline, and carriage return."""

    return "".join(char for char in text if unicodedata.category(char) != "Cc" or char in "\t\n\r")


def has_control_chars(text: str) -> bool:
    """Return whether the text holds a C0 or C1 control character."""

    return any(unicodedata.category(char) == "Cc" for char in text)
