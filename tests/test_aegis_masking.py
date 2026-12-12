"""Unit tests for the conservative alert masker (D-07)."""

from __future__ import annotations

import pytest

from aegis.common.masking import mask_text, mask_text_preview, redact_vip_names


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("contact victim@example.test for details", "victim@example.test"),
        ("contact josé@mäil.example for details", "josé@mäil.example"),
        ("call 9876543210 now", "9876543210"),
        ("call 98765 43210 now", "98765 43210"),
        ("call 98765\u00a043210 now", "98765\u00a043210"),
        ("call +91 98765-43210 now", "+91 98765-43210"),
        ("call 987 654 3210 now", "987 654 3210"),
        ("call 987-654-3210 now", "987-654-3210"),
        ("call 987.654.3210 now", "987.654.3210"),
        ("call +91 987 654 3210 now", "+91 987 654 3210"),
        ("call +1 (555) 123-4567 now", "+1 (555) 123-4567"),
        ("call (555) 123-4567 now", "(555) 123-4567"),
        ("call 98765/43210 now", "98765/43210"),
        ("card 4111 1111 1111 1111 on file", "4111 1111 1111 1111"),
        ("aadhaar 1234 5678 9012 recorded", "1234 5678 9012"),
        ("aadhaar 123456789012 recorded", "123456789012"),
        ("pan ABCDE1234F on file", "ABCDE1234F"),
        ("pan abcde1234f on file", "abcde1234f"),
        ("pan AbCdE1234F on file", "AbCdE1234F"),
        ("reference 1234567 in note", "1234567"),
        ("account 555123456789 closed", "555123456789"),
    ],
)
def test_mask_text_masks_sensitive_values(text: str, secret: str) -> None:
    masked = mask_text(text)

    assert secret not in masked
    assert "[masked]" in masked


@pytest.mark.parametrize(
    "text",
    [
        "a short run 12345 in the note",
        "the year 2026 in office",
        "age 25-30 years",
        "a short separated run 123 456 here",
        "a short slashed run 123/456 here",
        "risk 0.81 in the note",
        "the word PANCAKE has no digits",
        "a pan-like token ABCDE1234 without a suffix",
        "an incomplete mail a@b here",
        "ordinary text about a protest today",
        "",
    ],
)
def test_mask_text_leaves_benign_text_unchanged(text: str) -> None:
    assert mask_text(text) == text


def test_mask_text_over_masks_date_like_digit_runs() -> None:
    assert mask_text("on 2026-10-13 we met") == "on [masked] we met"


def test_mask_text_preserves_surrounding_text() -> None:
    assert mask_text("reach 9876543210 or victim@example.test") == "reach [masked] or [masked]"


def test_mask_text_masks_secrets_fully() -> None:
    secret = "AKIA" + "TESTFAKE12345678"

    assert mask_text(f"key {secret} leaked") == "key [masked] leaked"
    assert secret not in mask_text_preview(f"key {secret} leaked")


def test_mask_text_preview_keeps_partial_previews() -> None:
    masked = mask_text_preview("call 9876543221 mail victim@example.test pan ABCPE1234F aadhaar 1234 5678 9012")

    assert masked == "call 98XXXXXX21 mail v***@example.test pan ABXXXXXX4F aadhaar 12XXXXXXXX12"


def test_mask_text_preview_masks_other_digit_runs_fully() -> None:
    assert mask_text_preview("on 2026-10-13 we met") == "on [masked] we met"
    assert mask_text_preview("card 4111 1111 1111 1111 on file") == "card [masked] on file"


def test_mask_text_preview_leaves_benign_text_unchanged() -> None:
    assert mask_text_preview("ordinary text about a protest today") == "ordinary text about a protest today"
    assert mask_text_preview("age 25-30 years") == "age 25-30 years"


def test_redact_vip_names_hides_only_the_named_vips() -> None:
    redacted = redact_vip_names("High risk 0.81; VIP: Asha Rao, Bimal Shah; reach 42.", ["Bimal Shah"])

    assert redacted is not None
    assert "Bimal Shah" not in redacted
    assert "Asha Rao" in redacted
    assert "[other VIP]" in redacted


def test_redact_vip_names_replaces_the_longest_name_first() -> None:
    redacted = redact_vip_names("VIP: Ann, Anna", ["Ann", "Anna"])

    assert redacted == "VIP: [other VIP], [other VIP]"


def test_redact_vip_names_respects_word_boundaries() -> None:
    assert redact_vip_names("Joanne called", ["Ann"]) == "Joanne called"


def test_redact_vip_names_leaves_text_without_hidden_names() -> None:
    assert redact_vip_names("nothing to hide", []) == "nothing to hide"
    assert redact_vip_names(None, ["Ann"]) is None


def test_redact_vip_names_ignores_case() -> None:
    redacted = redact_vip_names("VIP: vip alpha was targeted", ["VIP Alpha"])

    assert redacted is not None
    assert "vip alpha" not in redacted
    assert "[other VIP]" in redacted


def test_redact_vip_names_handles_metacharacters_spaces_and_unicode() -> None:
    redacted = redact_vip_names(
        "VIP: A.B (Test), Bimal Shah and Ünïcode Näme",
        ["A.B (Test)", "Bimal Shah", "Ünïcode Näme"],
    )

    assert redacted is not None
    assert "A.B (Test)" not in redacted
    assert "Bimal Shah" not in redacted
    assert "Ünïcode Näme" not in redacted
    assert redacted.count("[other VIP]") == 3


def test_redact_vip_names_matches_a_name_in_any_case() -> None:
    redacted = redact_vip_names("VIP: VIP ALPHA, vip alpha, Vip Alpha", ["Vip Alpha"])

    assert redacted is not None
    assert "VIP ALPHA" not in redacted
    assert "vip alpha" not in redacted
    assert "Vip Alpha" not in redacted
    assert redacted.count("[other VIP]") == 3


def test_redact_vip_names_keeps_a_visible_name_a_hidden_name_starts_with() -> None:
    redacted = redact_vip_names("VIP: Vip A 1a2b3c, Vip B 4d5e6f", ["Vip A", "Vip B"], ["Vip A 1a2b3c"])

    assert redacted is not None
    assert "Vip A 1a2b3c" in redacted
    assert "Vip B" not in redacted


def test_redact_vip_names_redacts_a_hidden_name_that_extends_a_visible_one() -> None:
    redacted = redact_vip_names("VIP: Ram, Ram Kumar", ["Ram Kumar"], ["Ram"])

    assert redacted is not None
    assert "Ram Kumar" not in redacted
    assert "Ram" in redacted


def test_redact_vip_names_hides_a_name_that_overlaps_a_visible_one() -> None:
    redacted = redact_vip_names("Ann Lee Park", ["Lee Park"], ["Ann Lee"])

    assert redacted is not None
    assert "Lee Park" not in redacted
    assert redacted != "Ann Lee Park"


def test_redact_vip_names_hides_a_name_that_overlaps_a_visible_surname() -> None:
    redacted = redact_vip_names("Asha Rao Kumar mentions VIP Asha Rao", ["Rao Kumar"], ["Asha Rao"])

    assert redacted is not None
    assert "Rao Kumar" not in redacted
    assert "Asha Rao" in redacted


def test_redact_vip_names_keeps_a_hidden_name_inside_a_visible_one() -> None:
    redacted = redact_vip_names("Ram Kumar Singh", ["Kumar"], ["Ram Kumar Singh"])

    assert redacted == "Ram Kumar Singh"


def test_redact_vip_names_hides_a_disjoint_name_and_keeps_the_visible_case() -> None:
    redacted = redact_vip_names("ALPHA and Beta", ["Beta"], ["Alpha"])

    assert redacted is not None
    assert "ALPHA" in redacted
    assert "Beta" not in redacted
    assert redacted == "ALPHA and [other VIP]"


def test_redact_vip_names_hides_a_dotted_i_name_written_without_the_dot() -> None:
    redacted = redact_vip_names("VIP ibrahim was cited", ["İbrahim"])

    assert redacted is not None
    assert "ibrahim" not in redacted
    assert "[other VIP]" in redacted


def test_redact_vip_names_hides_a_dotted_i_name_written_as_a_dotted_i() -> None:
    redacted = redact_vip_names("VIP İbrahim was cited", ["ibrahim"])

    assert redacted is not None
    assert "İbrahim" not in redacted
    assert "[other VIP]" in redacted


def test_redact_vip_names_hides_a_dotless_i_name_written_as_a_plain_i() -> None:
    redacted = redact_vip_names("VIP i was cited", ["ı"])

    assert redacted is not None
    assert "i was" not in redacted
    assert "[other VIP]" in redacted


def test_redact_vip_names_hides_a_plain_i_name_written_as_a_dotless_i() -> None:
    redacted = redact_vip_names("Then ı spoke", ["I"])

    assert redacted is not None
    assert "ı spoke" not in redacted
    assert "[other VIP]" in redacted
