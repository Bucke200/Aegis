"""Handle and display-name normalization for impersonation scoring."""

from __future__ import annotations

import re
import unicodedata

from aegis.common.textnorm import CONFUSABLE_TABLE, LEET_MAP
from aegis.common.textnorm import skeleton as textnorm_skeleton

_FILLER_TOKENS = frozenset({"official", "real", "the", "india"})
_TOKEN_SPLIT = re.compile(r"[\s_.\-]+")
_TRAILING_DIGITS = re.compile(r"[0-9]+$")
_LEET_TABLE = str.maketrans(LEET_MAP)


def _normalize(value: str) -> str:
    text = unicodedata.normalize("NFKC", value).translate(CONFUSABLE_TABLE).lower()
    tokens = [token for token in _TOKEN_SPLIT.split(text.strip().lstrip("@#")) if token]
    if not tokens:
        return ""
    leet_tokens = [token.translate(_LEET_TABLE) for token in tokens]
    kept = [token for token, leet_token in zip(tokens, leet_tokens, strict=True) if leet_token not in _FILLER_TOKENS]
    if not kept:
        kept = tokens
    joined = "".join(kept)
    digits = _TRAILING_DIGITS.search(joined)
    if digits is not None and len(digits.group()) >= 2:
        joined = joined[: digits.start()]
    result = _TRAILING_DIGITS.sub("", joined.translate(_LEET_TABLE))
    if result:
        return result
    return "".join(tokens).translate(_LEET_TABLE)


def normalize_handle(value: str) -> str:
    """Normalize a handle: confusables, leet, filler tokens, and digit suffix."""

    return _normalize(value)


def normalize_display_name(value: str) -> str:
    """Normalize a display name through the same pipeline as handles."""

    return _normalize(value)


def skeleton_of(value: str) -> str:
    """Confusables skeleton without leet or filler stripping."""

    return textnorm_skeleton(value)
