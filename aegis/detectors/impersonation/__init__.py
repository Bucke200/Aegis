"""Impersonation normalization and similarity primitives."""

from aegis.detectors.impersonation.normalize import normalize_display_name, normalize_handle, skeleton_of
from aegis.detectors.impersonation.similarity import (
    display_name_similarity,
    handle_similarity,
    jaro_winkler,
    normalized_levenshtein,
    similarity,
)

__all__ = [
    "display_name_similarity",
    "handle_similarity",
    "jaro_winkler",
    "normalize_display_name",
    "normalize_handle",
    "normalized_levenshtein",
    "similarity",
    "skeleton_of",
]
