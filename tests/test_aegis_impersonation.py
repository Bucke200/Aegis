"""Tests for impersonation handle and name normalization and similarity."""

from __future__ import annotations

import pytest

from aegis.collectors.synthetic import CONFUSABLES, _homoglyph
from aegis.common.textnorm import CONFUSABLE_TABLE, LEET_MAP
from aegis.common.textnorm import skeleton as textnorm_skeleton
from aegis.detectors.impersonation.normalize import normalize_display_name, normalize_handle, skeleton_of
from aegis.detectors.impersonation.similarity import (
    display_name_similarity,
    handle_similarity,
    jaro_winkler,
    normalized_levenshtein,
    similarity,
)
from aegis.detectors.mentions import skeleton as mention_skeleton

CURATED_FOLDS = [
    ("\u0430", "a"),
    ("\u0435", "e"),
    ("\u043e", "o"),
    ("\u0440", "p"),
    ("\u0441", "c"),
    ("\u0445", "x"),
    ("\u0456", "i"),
    ("\u0458", "j"),
    ("\u0443", "y"),
    ("\u0455", "s"),
    ("\u03b1", "a"),
    ("\u03bf", "o"),
    ("\u03c1", "p"),
    ("\u03b5", "e"),
    ("\u03b9", "i"),
    ("\u03bd", "v"),
    ("\u03c4", "t"),
    ("\u03ba", "k"),
]


@pytest.mark.parametrize(("source", "target"), CURATED_FOLDS)
def test_curated_confusable_folds_are_preserved(source: str, target: str) -> None:
    assert skeleton_of(source) == target
    assert textnorm_skeleton(source) == target
    assert mention_skeleton(source) == target


@pytest.mark.parametrize(
    ("source", "target"),
    [
        ("\u0410", "a"),
        ("\u0406", "i"),
        ("\u0408", "j"),
        ("\u0391", "a"),
        ("\u0399", "i"),
        ("\u0395", "e"),
        ("\u03a4", "t"),
        ("\u039a", "k"),
    ],
)
def test_uppercase_confusable_folds_match_lowercase(source: str, target: str) -> None:
    assert skeleton_of(source) == target
    assert mention_skeleton(source) == target


def test_confusable_string_tables() -> None:
    assert skeleton_of("\u0430\u0435\u043e\u0456\u0440\u0441\u0445\u0443") == "aeoipcxy"
    assert skeleton_of("\u03b1\u03b5\u03bf\u03c1\u03c4\u03bd") == "aeoptv"
    assert "\u0430".translate(CONFUSABLE_TABLE) == "a"
    assert "\u03b5".translate(CONFUSABLE_TABLE) == "e"


def test_public_leet_map() -> None:
    assert LEET_MAP == {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"}


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("\uff41\uff45\uff4f", "aeo"),
        ("\uff41\uff53\uff48\uff41\uff3f\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45", "ashaexample"),
    ],
)
def test_fullwidth_forms_fold_via_nfkc(value: str, expected: str) -> None:
    assert skeleton_of(value) == expected
    assert normalize_handle(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("45h4", "asha"),
        ("a5h4", "asha"),
        ("5imran", "simran"),
        ("4sha_3x4mpl3", "ashaexample"),
    ],
)
def test_leetspeak_normalization(value: str, expected: str) -> None:
    assert normalize_handle(value) == expected


def test_skeleton_of_applies_no_leet_or_filler() -> None:
    assert skeleton_of("45h4_official") == "45h4official"
    assert skeleton_of("asha_official") == "ashaofficial"
    assert "asha" in skeleton_of("@\u0430sha_official")


@pytest.mark.parametrize(
    "value",
    ["asha_example", "asha.example", "asha-example", "asha example", "ASHA_EXAMPLE"],
)
def test_separator_variants(value: str) -> None:
    assert normalize_handle(value) == "ashaexample"
    assert normalize_display_name(value) == "ashaexample"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("asha_official", "asha"),
        ("asha-official", "asha"),
        ("asha.official", "asha"),
        ("asha official", "asha"),
        ("the_real_asha_official", "asha"),
        ("official_asha_india", "asha"),
        ("0fficial_asha", "asha"),
        ("asha_example_official", "ashaexample"),
    ],
)
def test_filler_tokens_stripped_any_position(value: str, expected: str) -> None:
    assert normalize_handle(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("officially_asha", "officiallyasha"),
        ("realistic_asha", "realisticasha"),
        ("theasha", "theasha"),
        ("ashaindia", "ashaindia"),
    ],
)
def test_filler_substrings_inside_tokens_are_kept(value: str, expected: str) -> None:
    assert normalize_handle(value) == expected


@pytest.mark.parametrize(
    "value",
    ["asha2024", "asha_2024", "asha99", "asha123", "asha2"],
)
def test_trailing_digit_suffixes_stripped(value: str) -> None:
    assert normalize_handle(value) == "asha"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("official", "official"),
        ("the", "the"),
        ("real_official", "realofficial"),
        ("official_99", "official99"),
        ("", ""),
        ("___", ""),
        ("   ", ""),
    ],
)
def test_empty_fallback(value: str, expected: str) -> None:
    assert normalize_handle(value) == expected


def test_devanagari_skeleton_is_identity() -> None:
    devanagari = "\u092e\u093e\u0930"
    assert skeleton_of(devanagari) == devanagari
    assert normalize_display_name(devanagari) == devanagari
    sentence = "\u092e\u093e\u0930 \u0926\u0942\u0902\u0917\u093e"
    assert skeleton_of(sentence) == sentence
    assert normalize_display_name(sentence) == "\u092e\u093e\u0930\u0926\u0942\u0902\u0917\u093e"
    assert display_name_similarity(devanagari, [devanagari]) == 1.0
    assert display_name_similarity(devanagari, ["Asha Example"]) == 0.0


def test_synthetic_homoglyph_lookalikes_match_official_handle() -> None:
    for index in range(6):
        suspect = _homoglyph("asha_example", index)
        assert handle_similarity(suspect, ["asha_example"]) == 1.0


def test_synthetic_homoglyph_swaps_match_official_handle() -> None:
    official = "oaeip_example"
    for char, replacement in CONFUSABLES.items():
        suspect = official.replace(char, replacement, 1)
        assert handle_similarity(suspect, [official]) == 1.0


def test_synthetic_official_fallback_branch_matches_official_handle() -> None:
    assert _homoglyph("xyz", 0) == "xyz_official"
    assert handle_similarity("xyz_official", ["xyz"]) == 1.0
    assert _homoglyph("rhs_ktm", 1) == "rhs_ktm_official"
    assert handle_similarity("rhs_ktm_official", ["rhs_ktm"]) == 1.0


def test_non_lookalikes_are_well_below_relevance_band() -> None:
    assert handle_similarity("zzzzqqqq", ["asha_example"]) < 0.30
    assert handle_similarity("windy_q", ["asha_example"]) < 0.30
    assert handle_similarity("random_user", ["asha_example"]) < 0.55


@pytest.mark.parametrize(
    ("s1", "s2", "expected"),
    [
        ("MARTHA", "MARHTA", 0.9611),
        ("DIXON", "DICKSONX", 0.8133),
        ("DWAYNE", "DUANE", 0.8400),
        ("AAAA", "AABB", 0.6667),
        ("", "", 1.0),
        ("", "ABC", 0.0),
        ("ABC", "", 0.0),
        ("ABC", "ABC", 1.0),
        ("ABC", "XYZ", 0.0),
        ("A", "A", 1.0),
        ("A", "B", 0.0),
    ],
)
def test_jaro_winkler_reference_values(s1: str, s2: str, expected: float) -> None:
    assert jaro_winkler(s1, s2) == pytest.approx(expected, abs=1e-4)


@pytest.mark.parametrize(
    ("s1", "s2", "expected"),
    [
        ("", "", 1.0),
        ("", "abc", 0.0),
        ("abc", "", 0.0),
        ("abc", "abc", 1.0),
        ("abc", "xyz", 0.0),
        ("kitten", "sitting", 1 - 3 / 7),
        ("flaw", "lawn", 0.5),
        ("martha", "marhta", 2 / 3),
        ("dwayne", "duane", 2 / 3),
        ("dixon", "dicksonx", 0.5),
    ],
)
def test_normalized_levenshtein_reference_values(s1: str, s2: str, expected: float) -> None:
    assert normalized_levenshtein(s1, s2) == pytest.approx(expected, abs=1e-4)


def test_metric_primitives_take_raw_strings_as_is() -> None:
    assert jaro_winkler("Asha", "asha") == pytest.approx(0.8333, abs=1e-4)
    assert normalized_levenshtein("asha_official", "asha") == pytest.approx(1 - 9 / 13, abs=1e-4)
    assert similarity("Asha_Official", "asha") == 1.0


def test_pair_similarity_boundaries() -> None:
    assert similarity("", "") == 0.0
    assert similarity("", "asha") == 0.0
    assert similarity("asha", "") == 0.0
    assert similarity("asha_example", "ASHA EXAMPLE") == 1.0
    assert handle_similarity("asha", []) == 0.0
    assert handle_similarity("", ["asha"]) == 0.0
    assert handle_similarity("asha", [""]) == 0.0
    assert display_name_similarity("asha", []) == 0.0
    assert display_name_similarity("", [""]) == 0.0


def test_handle_and_display_name_similarity_take_best_official() -> None:
    assert handle_similarity("\u0430sha_example", ["other_handle", "asha_example"]) == 1.0
    assert display_name_similarity("\u0410sha Example", ["Other Person", "Asha Example"]) == 1.0
    assert similarity("asha_official", "asha") == 1.0
