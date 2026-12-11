"""String similarity for normalized handles and display names."""

from __future__ import annotations

from collections.abc import Sequence

from aegis.detectors.impersonation.normalize import normalize_display_name, normalize_handle


def jaro_winkler(s1: str, s2: str) -> float:
    """Jaro-Winkler similarity of the raw strings, with the 0.7 boost threshold."""

    if s1 == s2:
        return 1.0
    if not s1 or not s2:
        return 0.0
    window = max(0, max(len(s1), len(s2)) // 2 - 1)
    matched1 = [False] * len(s1)
    matched2 = [False] * len(s2)
    matches = 0
    for i, char1 in enumerate(s1):
        low = max(0, i - window)
        high = min(len(s2) - 1, i + window)
        for j in range(low, high + 1):
            if not matched2[j] and s2[j] == char1:
                matched1[i] = True
                matched2[j] = True
                matches += 1
                break
    if matches == 0:
        return 0.0
    matched_chars1 = [char for char, matched in zip(s1, matched1, strict=True) if matched]
    matched_chars2 = [char for char, matched in zip(s2, matched2, strict=True) if matched]
    mismatches = sum(1 for char1, char2 in zip(matched_chars1, matched_chars2, strict=True) if char1 != char2)
    transpositions = mismatches / 2
    jaro = (matches / len(s1) + matches / len(s2) + (matches - transpositions) / matches) / 3
    if jaro <= 0.7:
        return jaro
    prefix = 0
    for char1, char2 in zip(s1, s2, strict=False):
        if char1 != char2 or prefix == 4:
            break
        prefix += 1
    return jaro + prefix * 0.1 * (1.0 - jaro)


def normalized_levenshtein(s1: str, s2: str) -> float:
    """Levenshtein similarity of the raw strings as 1 - dist/max(len)."""

    if not s1 and not s2:
        return 1.0
    if not s1 or not s2:
        return 0.0
    if s1 == s2:
        return 1.0
    previous = list(range(len(s2) + 1))
    for i, char1 in enumerate(s1, start=1):
        current = [i]
        for j, char2 in enumerate(s2, start=1):
            substitution = previous[j - 1] + (char1 != char2)
            current.append(min(current[j - 1] + 1, previous[j] + 1, substitution))
        previous = current
    distance = previous[len(s2)]
    return 1.0 - distance / max(len(s1), len(s2))


def _similarity(normalized1: str, normalized2: str) -> float:
    if not normalized1 or not normalized2:
        return 0.0
    if normalized1 == normalized2:
        return 1.0
    return max(jaro_winkler(normalized1, normalized2), normalized_levenshtein(normalized1, normalized2))


def similarity(a: str, b: str) -> float:
    """Max of Jaro-Winkler and normalized Levenshtein after normalization."""

    return _similarity(normalize_handle(a), normalize_handle(b))


def handle_similarity(suspect: str, official_handles: Sequence[str]) -> float:
    """Best handle similarity against a sequence of official handles."""

    normalized = normalize_handle(suspect)
    return max((_similarity(normalized, normalize_handle(official)) for official in official_handles), default=0.0)


def display_name_similarity(suspect_name: str, official_names: Sequence[str]) -> float:
    """Best display-name similarity against a sequence of official names."""

    normalized = normalize_display_name(suspect_name)
    return max(
        (_similarity(normalized, normalize_display_name(official)) for official in official_names),
        default=0.0,
    )
