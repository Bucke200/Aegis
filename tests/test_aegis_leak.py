"""Tests for the leak pattern detectors, validators, and masked drafts."""

from __future__ import annotations

import base64
import json
import time
import uuid

import pytest

from aegis.common.encryption import EncryptionKeyService
from aegis.common.fingerprints import Salt, hash_value, normalize_value
from aegis.common.models.enums import FingerprintKind, InputVariant
from aegis.detectors.leak import (
    LEAK_DETECTOR,
    TYPE_CONFIDENCE,
    LeakFinding,
    _verhoeff_valid,
    extract_leak_findings,
    leak_draft,
)
from aegis.pipeline.scoring import DetectorScore, ScoringConfig, VipLink, score_item, threat_types_for

VALID_AADHAAR = "234567890124"
VALID_AADHAAR_2 = "987654321096"
VALID_AADHAAR_91 = "919876543216"


def _types(text: str) -> list[str]:
    return [finding.type for finding in extract_leak_findings(text)]


def _by_type(text: str, kind: str) -> list[LeakFinding]:
    return [finding for finding in extract_leak_findings(text) if finding.type == kind]


def test_verhoeff_known_vectors() -> None:
    assert _verhoeff_valid("2363") is True
    assert _verhoeff_valid("2364") is False
    assert _by_type(VALID_AADHAAR, "aadhaar")[0].normalized == VALID_AADHAAR
    assert _by_type(VALID_AADHAAR_2, "aadhaar")[0].normalized == VALID_AADHAAR_2
    grouped = _by_type(f"aadhaar {VALID_AADHAAR[:4]} {VALID_AADHAAR[4:8]} {VALID_AADHAAR[8:]} end", "aadhaar")
    assert len(grouped) == 1
    assert grouped[0].normalized == VALID_AADHAAR
    hyphenated = _by_type(f"aadhaar {VALID_AADHAAR[:4]}-{VALID_AADHAAR[4:8]}-{VALID_AADHAAR[8:]} end", "aadhaar")
    assert len(hyphenated) == 1


def test_verhoeff_invalid_checksum_never_fires() -> None:
    mutated = VALID_AADHAAR[:-1] + str((int(VALID_AADHAAR[-1]) + 1) % 10)
    assert _types(f"aadhaar {mutated} recorded") == []
    assert _types("aadhaar 1234 5678 9012 recorded") == []


def test_verhoeff_every_single_digit_mutation_fails() -> None:
    for valid in (VALID_AADHAAR, VALID_AADHAAR_2, VALID_AADHAAR_91):
        for position, original in enumerate(valid):
            for replacement in "0123456789":
                if replacement == original:
                    continue
                mutated = valid[:position] + replacement + valid[position + 1 :]
                assert _by_type(mutated, "aadhaar") == []


def test_aadhaar_overlap_suppresses_inner_mobile() -> None:
    findings = extract_leak_findings(VALID_AADHAAR_91)
    assert [(finding.type, finding.normalized) for finding in findings] == [("aadhaar", VALID_AADHAAR_91)]


def test_91_prefixed_checksum_invalid_is_mobile_not_aadhaar() -> None:
    mutated = VALID_AADHAAR_91[:-1] + str((int(VALID_AADHAAR_91[-1]) + 1) % 10)
    assert _verhoeff_valid(mutated) is False
    findings = extract_leak_findings(mutated)
    assert _by_type(mutated, "aadhaar") == []
    assert [(finding.type, finding.normalized) for finding in findings] == [("mobile", "+919876543217")]


@pytest.mark.parametrize(
    "raw",
    [
        "9876543210",
        "+919876543210",
        "+91 9876543210",
        "+91 98765-43210",
        "91 98765 43210",
        "919876543210",
        "09876543210",
        "0 98765 43210",
        "98765-43210",
        "98765 43210",
    ],
)
def test_mobile_prefix_variants_normalize_to_e164(raw: str) -> None:
    findings = _by_type(f"call {raw} now", "mobile")
    assert len(findings) == 1
    assert findings[0].normalized == "+919876543210"
    assert findings[0].raw == raw


@pytest.mark.parametrize(
    "raw",
    [
        "5876543210",
        "1234567890",
        "987654321",
        "98765432109",
        "+91 58765 43210",
        "call 50000 00001 now",
    ],
)
def test_mobile_negatives_do_not_fire(raw: str) -> None:
    assert _by_type(raw, "mobile") == []


def test_mobile_letter_boundaries() -> None:
    assert _by_type("abc9876543210xyz", "mobile") == []
    findings = _by_type("call-9876543210", "mobile")
    assert len(findings) == 1
    assert findings[0].normalized == "+919876543210"


def test_email_contained_mobile_suppressed_in_favour_of_email() -> None:
    findings = extract_leak_findings("9876543210@example.com")
    assert [(finding.type, finding.normalized) for finding in findings] == [("email", "9876543210@example.com")]
    standalone = extract_leak_findings("9876543210")
    assert [(finding.type, finding.normalized) for finding in standalone] == [("mobile", "+919876543210")]


def test_mobile_partially_overlapping_email_follows_priority() -> None:
    # Expectation: partial (not contained) overlap keeps the existing
    # mobile > email priority, so the mobile wins and the email is suppressed.
    findings = extract_leak_findings("+91 9876543210@example.com")
    assert [(finding.type, finding.normalized) for finding in findings] == [("mobile", "+919876543210")]


def test_email_positives_and_edges() -> None:
    findings = _by_type("write to Victim.Name@Example.CO.in please", "email")
    assert len(findings) == 1
    assert findings[0].normalized == "victim.name@example.co.in"
    assert _by_type("a@b.co", "email")[0].normalized == "a@b.co"
    for text in ("a@b", "a@b.c", "user@@example.com", "user@example", "@example.com", "user@.com", "plain text"):
        assert _by_type(text, "email") == []


def test_pan_holder_type_recorded_not_gated() -> None:
    findings = _by_type("pan ABCPE1234F on file", "pan")
    assert len(findings) == 1
    assert findings[0].normalized == "ABCPE1234F"
    assert findings[0].holder_type == "P"
    unlisted = _by_type("pan ABCDE1234F on file", "pan")
    assert len(unlisted) == 1
    assert unlisted[0].holder_type is None
    lowered = _by_type("pan abcde1234f on file", "pan")
    assert lowered[0].normalized == "ABCDE1234F"
    assert _by_type("pan ABCDE12345 on file", "pan") == []
    assert _by_type("pan ABCDE123 on file", "pan") == []


def test_address_pin_plus_keyword_fires() -> None:
    findings = _by_type("Home address: 12 MG Road, Bengaluru 560001 please visit", "address")
    assert len(findings) == 1
    assert findings[0].raw.endswith("560001")
    assert "560001" in findings[0].normalized
    hinglish = _by_type("uska makaan is 12 sadak mein, 560001 area", "address")
    assert len(hinglish) == 1
    hindi = _by_type("पता: 12 सड़क नंबर 4, 560001", "address")
    assert len(hindi) == 1
    marg = _by_type("मार्ग 110001", "address")
    assert len(marg) == 1
    assert _by_type("MG Road, Bengaluru 560001", "address")[0].raw.endswith("560001")


def test_address_negatives_do_not_fire() -> None:
    assert _by_type("pin 560001", "address") == []
    assert _by_type("the price is 560001 rupees today", "address") == []
    assert _by_type("road " + "x " * 60 + "560001", "address") == []
    assert _by_type("12 MG Road, Bengaluru 012345", "address") == []
    assert _by_type("block 450000", "address") == []
    assert _by_type("flat rent 450000", "address") == []
    for generic in ("sector", "colony", "lane", "building", "floor"):
        assert _by_type(f"{generic} 450000", "address") == []


def _secret(rule: str) -> str:
    return {
        "aws_access_key_id": "AK" + "IA" + "TESTFAKE12345678",
        "github_token": "ghp_" + "aB3" * 12,
        "github_fine_grained_token": "github_pat_" + "xY9" * 8,
        "slack_token": "xox" + "b-" + "1234567890" + "-AbCdEfGhij",
        "private_key": "-" * 5 + "BEGIN " + "RSA PRIVATE KEY" + "-" * 5,
        "google_api_key": "AIza" + "Sy" + "D" * 33,
        "stripe_key": "sk" + "_live_" + "a1B2" * 6,
        "sendgrid_key": "SG." + "a" * 22 + "." + "b" * 43,
        "twilio_key": "SK" + "0123456789abcdef" * 2,
        "jwt": "eyJ" + "a" * 20 + "." + "b" * 20 + "." + "c" * 20,
    }[rule]


@pytest.mark.parametrize(
    "rule",
    [
        "aws_access_key_id",
        "github_token",
        "github_fine_grained_token",
        "slack_token",
        "private_key",
        "google_api_key",
        "stripe_key",
        "sendgrid_key",
        "twilio_key",
        "jwt",
    ],
)
def test_secret_rules_fire(rule: str) -> None:
    findings = _by_type(f"leaked credential {_secret(rule)} in post", "secret")
    assert len(findings) == 1
    assert findings[0].rule_id == rule


def test_secret_lookalikes_do_not_fire() -> None:
    benign = [
        "AKIA123",
        "ghp_" + "a" * 8,
        "xoxb-short",
        "-" * 5 + "BEGIN CERTIFICATE" + "-" * 5,
        "AIza123",
        "sk" + "_test_" + "a" * 24,
        "SG.short.parts",
        "SK1234",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "api_key=someordinaryvalue1234567890",
    ]
    for text in benign:
        assert _by_type(text, "secret") == []
    aws_session = _by_type("AS" + "IA" + "TESTFAKE12345678", "secret")
    assert len(aws_session) == 1
    assert aws_session[0].rule_id == "aws_access_key_id"
    rk_live = _by_type("rk" + "_live_" + "z9Y8" * 6, "secret")
    assert len(rk_live) == 1
    assert rk_live[0].rule_id == "stripe_key"


def test_masked_preview_shapes() -> None:
    draft = leak_draft(
        f"call 9876543210 mail victim@example.test pan ABCPE1234F aadhaar {VALID_AADHAAR}",
        salts=[Salt("t1", "s3cret")],
    )
    assert draft is not None
    by_type = {entry["type"]: entry for entry in draft.details["findings"]}
    assert by_type["mobile"]["masked"] == "+9" + "X" * 9 + "10"
    assert by_type["email"]["masked"] == "v***@example.test"
    assert by_type["pan"]["masked"] == "AB" + "X" * 6 + "4F"
    assert by_type["aadhaar"]["masked"] == "23" + "X" * 8 + "24"
    assert by_type["pan"]["holder_type"] == "P"


def test_draft_hashes_use_normalize_value_and_salts() -> None:
    draft = leak_draft("call 9876543210 now", salts=[Salt("t1", "s3cret"), Salt("t0", "old-s3cret")])
    assert draft is not None
    entry = draft.details["findings"][0]
    assert entry["hashes"] == {
        "t1": hash_value(normalize_value("+919876543210", FingerprintKind.PHONE), Salt("t1", "s3cret")),
        "t0": hash_value(normalize_value("+919876543210", FingerprintKind.PHONE), Salt("t0", "old-s3cret")),
    }


def test_draft_persists_no_raw_values() -> None:
    secret = _secret("aws_access_key_id")
    text = f"call 9876543210 mail victim@example.test pan ABCPE1234F aadhaar {VALID_AADHAAR} key {secret}"
    draft = leak_draft(text, salts=[Salt("t1", "s3cret")])
    assert draft is not None
    serialized = json.dumps({"spans": draft.spans, "details": draft.details})
    for raw in (
        "9876543210",
        "+919876543210",
        "victim@example.test",
        "ABCPE1234F",
        "abcpe1234f",
        VALID_AADHAAR,
        secret,
    ):
        assert raw not in serialized
    assert "victim" not in serialized
    assert all("text" not in span and "raw" not in span for span in draft.spans)
    for finding in extract_leak_findings(text):
        if len(finding.normalized) > 6:
            assert finding.normalized[2:-2] not in serialized
    for entry in draft.details["findings"]:
        assert set(entry["enc"]) == {"v", "kid", "n", "c"}
        assert entry["masked"]


def test_draft_encrypts_normalized_values_only() -> None:
    service = EncryptionKeyService.from_setting(
        json.dumps({"active": "k1", "keys": {"k1": base64.b64encode(bytes([3]) * 32).decode()}})
    )
    text = f"call 98765 43210 mail Victim@Example.Test secret {_secret('aws_access_key_id')}"
    draft = leak_draft(text, salts=[Salt("t1", "s3cret")], encryption=service)

    assert draft is not None
    serialized = json.dumps({"spans": draft.spans, "details": draft.details})
    for raw in ("98765 43210", "9876543210", "Victim@Example.Test", _secret("aws_access_key_id")):
        assert raw not in serialized
    decrypted = {service.decrypt(entry["enc"]) for entry in draft.details["findings"]}
    assert decrypted == {finding.normalized for finding in extract_leak_findings(text)}


def test_draft_aggregation_counts_and_max_confidence() -> None:
    text = f"call 9876543210 or +91 98765-43210 mail victim@example.test key {_secret('stripe_key')}"
    draft = leak_draft(text, salts=[Salt("t1", "s3cret")])
    assert draft is not None
    assert draft.detector == LEAK_DETECTOR
    assert draft.score == TYPE_CONFIDENCE["secret"] == 0.95
    assert draft.label == "secret"
    entries = {(entry["type"], entry.get("rule_id")): entry for entry in draft.details["findings"]}
    assert entries[("mobile", None)]["count"] == 2
    assert entries[("email", None)]["count"] == 1
    assert entries[("secret", "stripe_key")]["count"] == 1
    assert [span["category"] for span in draft.spans] == ["mobile", "mobile", "email", "secret"]


def test_draft_score_precedence_aadhaar_over_mobile() -> None:
    draft = leak_draft(f"call 9876543210 aadhaar {VALID_AADHAAR_2}", salts=[Salt("t1", "s3cret")])
    assert draft is not None
    assert draft.score == 0.90
    assert draft.label == "aadhaar"
    address_only = leak_draft("12 MG Road, Bengaluru 560001", salts=[Salt("t1", "s3cret")])
    assert address_only is not None
    assert address_only.score == 0.50
    assert address_only.label == "address"


def test_draft_none_on_benign_text() -> None:
    assert leak_draft("a lovely day, nothing to see here") is None
    assert leak_draft("") is None
    assert extract_leak_findings("") == []


def test_leak_score_integrates_with_scoring() -> None:
    draft = leak_draft("call 9876543210 now", salts=[Salt("t1", "s3cret")])
    assert draft is not None
    vip_id = uuid.uuid4()
    link = VipLink(vip_id=vip_id, sensitivity="normal", match_confidence=1.0, name="VIP")
    detection = DetectorScore(detector=draft.detector, score=draft.score, label=draft.label, details=draft.details)
    result = score_item(ScoringConfig(), [detection], [link])
    assert result.threat_class is True
    assert result.item_risk == pytest.approx(0.85 * 0.70 * 0.8, abs=0.001)
    assert "leak" in threat_types_for(result, [detection])


def test_ocr_variant_draft() -> None:
    draft = leak_draft("call 9876543210", input_variant=InputVariant.OCR_TEXT, salts=[Salt("t1", "s3cret")])
    assert draft is not None
    assert draft.input_variant is InputVariant.OCR_TEXT


def test_adversarial_text_is_fast() -> None:
    text = (
        ("9" * 40 + " ") * 400
        + ("a@b " * 3000)
        + (("a@" + "b" * 1500 + " ") * 20)
        + ("98765 road 560001 " * 2000)
        + (("eyJ" + "a" * 25 + "." + "b" * 25 + "." + "c" * 25 + " ") * 800)
    )
    assert len(text) >= 100_000
    started = time.monotonic()
    findings = extract_leak_findings(text)
    elapsed = time.monotonic() - started
    assert elapsed < 5.0
    assert findings
