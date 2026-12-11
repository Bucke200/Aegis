"""Shared confusables, leetspeak, and separator primitives for text matching."""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable, Mapping

from confusable_homoglyphs.confusables import confusables_data

LEET_MAP: dict[str, str] = {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"}
SEPARATORS = str.maketrans("", "", "_.-")


def _ascii_letter_target(entries: Iterable[Mapping[str, str]]) -> str | None:
    for entry in entries:
        candidate = entry.get("c", "")
        if len(candidate) == 1 and candidate.isascii() and candidate.isalpha():
            return candidate.lower()
    return None


def _build_confusable_table() -> dict[str, str]:
    """Fold non-ASCII sources to the ASCII letter in the package candidate list.

    The package lists undirected confusable candidates, so the ASCII letter,
    when present, is the canonical target and ASCII sources stay identity.
    Lowercase sources without an ASCII candidate fall back to their uppercase
    form's candidate; uppercase sources then derive from their lowercase form
    so case variants fold identically.
    """

    table: dict[str, str] = {}
    for source, entries in confusables_data.items():
        if len(source) != 1 or ord(source) < 128 or source != source.lower():
            continue
        target = _ascii_letter_target(entries)
        if target is not None:
            table[source] = target
    for source, _entries in confusables_data.items():
        if len(source) != 1 or ord(source) < 128 or source in table or source != source.lower():
            continue
        upper = source.upper()
        if len(upper) != 1 or upper == source:
            continue
        target = _ascii_letter_target(confusables_data.get(upper, []))
        if target is not None:
            table[source] = target
    for source, target in list(table.items()):
        upper = source.upper()
        if len(upper) == 1 and ord(upper) >= 128 and upper not in table:
            table[upper] = target
    return table


CONFUSABLE_TABLE = str.maketrans(_build_confusable_table())


def skeleton(value: str) -> str:
    """NFKC, confusables folded to Latin, lowercased, and separators stripped."""

    return unicodedata.normalize("NFKC", value).translate(CONFUSABLE_TABLE).lower().translate(SEPARATORS)
