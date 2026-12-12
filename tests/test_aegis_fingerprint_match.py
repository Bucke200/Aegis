"""Tests for fingerprint matching against registered VIP fingerprints (no DB)."""

from __future__ import annotations

import base64
import json
import uuid
from typing import Any

from aegis.common.encryption import EncryptionKeyService
from aegis.common.fingerprints import Salt, hash_value, normalize_value
from aegis.common.models.enums import FingerprintKind, InputVariant
from aegis.common.models.reference import SensitiveFingerprint
from aegis.detectors.fingerprint_match import (
    LEAK_FINGERPRINT_DETECTOR,
    LEAK_FINGERPRINT_MODEL_VERSION,
    match_fingerprints,
)
from aegis.detectors.leak import extract_leak_findings

CURRENT = Salt("t1", "s3cret")
PREVIOUS = Salt("t0", "old-s3cret")
VIP_A = uuid.UUID("00000000-0000-0000-0000-00000000000a")
VIP_B = uuid.UUID("00000000-0000-0000-0000-00000000000b")
VIP_C = uuid.UUID("00000000-0000-0000-0000-00000000000c")
VIP_OTHER = uuid.UUID("00000000-0000-0000-0000-00000000000d")


class _FakeScalars:
    def __init__(self, rows: list[SensitiveFingerprint]) -> None:
        self._rows = rows

    def all(self) -> list[SensitiveFingerprint]:
        return list(self._rows)


class _FakeResult:
    def __init__(self, rows: list[SensitiveFingerprint]) -> None:
        self._rows = rows

    def scalars(self) -> _FakeScalars:
        return _FakeScalars(self._rows)


class FakeSession:
    """Stand-in session returning preset fingerprint rows, counting queries."""

    def __init__(self, rows: list[SensitiveFingerprint]) -> None:
        self._rows = rows
        self.execute_calls = 0
        self.statements: list[Any] = []

    def execute(self, statement: Any) -> _FakeResult:
        self.execute_calls += 1
        self.statements.append(statement)
        return _FakeResult(self._rows)


def _row(vip_id: uuid.UUID, kind: FingerprintKind, value: str, salt: Salt = CURRENT) -> SensitiveFingerprint:
    return SensitiveFingerprint(
        vip_id=vip_id,
        kind=kind,
        salted_hash=hash_value(normalize_value(value, kind), salt),
        salt_id=salt.salt_id,
    )


def _match(text: str, rows: list[SensitiveFingerprint], *, linked: list[uuid.UUID] | None = None, salts=None):
    session = FakeSession(rows)
    result = match_fingerprints(
        session,  # type: ignore[arg-type]
        extract_leak_findings(text),
        input_variant=InputVariant.TEXT,
        linked_vip_ids=linked or [],
        salts=salts if salts is not None else [CURRENT],
    )
    return result, session


def test_phone_match_spaced_finding_against_e164_registration() -> None:
    result, session = _match(
        "call 98765 43210 now",
        [_row(VIP_A, FingerprintKind.PHONE, "+91 98765-43210")],
        linked=[VIP_A],
    )
    assert result is not None
    assert result.vip_id == VIP_A
    assert result.draft.detector == LEAK_FINGERPRINT_DETECTOR
    assert result.draft.model_version == LEAK_FINGERPRINT_MODEL_VERSION
    assert result.draft.score == 1.0
    assert result.draft.label == "mobile"
    assert result.draft.input_variant is InputVariant.TEXT
    assert result.draft.spans == [{"start": 5, "end": 16, "category": "fingerprint_match"}]
    matched = result.draft.details["matched"]
    assert len(matched) == 1
    assert {key: matched[0][key] for key in ("vip_id", "kind", "salt_id", "masked")} == {
        "vip_id": str(VIP_A),
        "kind": "phone",
        "salt_id": "t1",
        "masked": "+9" + "X" * 9 + "10",
    }
    assert set(matched[0]["enc"]) == {"v", "kid", "n", "c"}
    assert session.execute_calls == 1


def test_email_match_is_case_insensitive() -> None:
    result, _session = _match(
        "write to Victim.Name@Example.CO.in please",
        [_row(VIP_A, FingerprintKind.EMAIL, "victim.name@example.co.in")],
        linked=[VIP_A],
    )
    assert result is not None
    assert result.vip_id == VIP_A
    assert result.draft.label == "email"
    assert result.draft.details["matched"][0]["kind"] == "email"
    assert result.draft.details["matched"][0]["masked"] == "v***@example.co.in"


def test_address_match_uses_exact_token_set() -> None:
    result, _session = _match(
        "Home address: 12 MG Road, Bengaluru 560001 please visit",
        [_row(VIP_A, FingerprintKind.ADDRESS_TOKEN, "Bengaluru, 560001: Road!!")],
        linked=[VIP_A],
    )
    assert result is not None
    assert result.vip_id == VIP_A
    assert result.draft.label == "address"
    assert result.draft.details["matched"][0]["kind"] == "address_token"

    fragment, _ = _match(
        "Home address: 12 MG Road, Bengaluru 560001 please visit",
        [_row(VIP_A, FingerprintKind.ADDRESS_TOKEN, "Bengaluru 560001 Road extra")],
        linked=[VIP_A],
    )
    assert fragment is None


def test_unmatched_returns_none() -> None:
    result, session = _match(
        "call 9876543210 now",
        [_row(VIP_A, FingerprintKind.PHONE, "+919999999999")],
        linked=[VIP_A],
    )
    assert result is None
    assert session.execute_calls == 1

    result, session = _match("call 9876543210 now", [], linked=[VIP_A])
    assert result is None
    assert session.execute_calls == 1


def test_other_findings_never_match() -> None:
    text = "aadhaar 234567890124 pan ABCPE1234F key AKIA" + "TESTFAKE12345678"
    rows = [
        _row(VIP_A, FingerprintKind.OTHER, "234567890124"),
        _row(VIP_A, FingerprintKind.OTHER, "ABCPE1234F"),
        _row(VIP_A, FingerprintKind.OTHER, "AKIA" + "TESTFAKE12345678"),
    ]
    result, session = _match(text, rows, linked=[VIP_A])
    assert result is None
    assert session.execute_calls == 0


def test_other_registration_does_not_match_phone_finding() -> None:
    result, _session = _match(
        "call 9876543210 now",
        [_row(VIP_A, FingerprintKind.OTHER, "+919876543210")],
        linked=[VIP_A],
    )
    assert result is None


def test_match_via_previous_salt() -> None:
    result, _session = _match(
        "call 9876543210 now",
        [_row(VIP_A, FingerprintKind.PHONE, "+919876543210", salt=PREVIOUS)],
        linked=[VIP_A],
        salts=[CURRENT, PREVIOUS],
    )
    assert result is not None
    assert result.vip_id == VIP_A
    assert result.draft.details["matched"][0]["salt_id"] == "t0"


def test_multi_vip_primary_is_min_linked_match() -> None:
    rows = [
        _row(VIP_C, FingerprintKind.PHONE, "+919876543210"),
        _row(VIP_A, FingerprintKind.PHONE, "+919876543210"),
        _row(VIP_B, FingerprintKind.PHONE, "+919876543210"),
    ]
    result, _session = _match("call 9876543210 now", rows, linked=[VIP_C, VIP_B])
    assert result is not None
    assert result.vip_id == VIP_B
    matched = result.draft.details["matched"]
    assert [entry["vip_id"] for entry in matched] == [str(VIP_A), str(VIP_B), str(VIP_C)]


def test_multi_vip_primary_is_min_match_when_none_linked() -> None:
    rows = [
        _row(VIP_C, FingerprintKind.PHONE, "+919876543210"),
        _row(VIP_A, FingerprintKind.PHONE, "+919876543210"),
        _row(VIP_B, FingerprintKind.PHONE, "+919876543210"),
    ]
    result, _session = _match("call 9876543210 now", rows, linked=[VIP_OTHER])
    assert result is not None
    assert result.vip_id == VIP_A

    result, _session = _match("call 9876543210 now", rows, linked=[])
    assert result is not None
    assert result.vip_id == VIP_A


def test_matched_details_carry_masked_previews_only() -> None:
    text = "call 98765 43210 mail Victim.Name@Example.CO.in at 12 MG Road, Bengaluru 560001 now"
    rows = [
        _row(VIP_A, FingerprintKind.PHONE, "+919876543210"),
        _row(VIP_A, FingerprintKind.EMAIL, "victim.name@example.co.in"),
        _row(VIP_A, FingerprintKind.ADDRESS_TOKEN, "Bengaluru 560001 Road"),
    ]
    result, _session = _match(text, rows, linked=[VIP_A])
    assert result is not None
    serialized = json.dumps({"spans": result.draft.spans, "details": result.draft.details})
    for raw in (
        "98765 43210",
        "9876543210",
        "+919876543210",
        "87654321",
        "Victim.Name@Example.CO.in",
        "victim.name@example.co.in",
        "victim.name",
        "Road, Bengaluru 560001",
        "560001 bengaluru road",
        "bengaluru",
        "560001",
    ):
        assert raw not in serialized
    for entry in result.draft.details["matched"]:
        assert set(entry) == {"vip_id", "kind", "salt_id", "masked", "enc"}
        assert set(entry["enc"]) == {"v", "kid", "n", "c"}


def test_label_score_and_spans_cover_matched_findings_only() -> None:
    text = "call 98765 43210 mail victim@example.test other@mail.test now"
    rows = [
        _row(VIP_A, FingerprintKind.PHONE, "+919876543210"),
        _row(VIP_A, FingerprintKind.EMAIL, "victim@example.test"),
    ]
    result, _session = _match(text, rows, linked=[VIP_A])
    assert result is not None
    assert result.draft.score == 1.0
    assert result.draft.label == "mobile"
    assert [span["category"] for span in result.draft.spans] == ["fingerprint_match"] * 2
    assert [span["start"] for span in result.draft.spans] == [5, 22]


def test_one_batched_query_for_many_findings() -> None:
    text = "call 98765 43210 mail victim@example.test at 12 MG Road, Bengaluru 560001 now"
    rows = [
        _row(VIP_A, FingerprintKind.PHONE, "+919876543210"),
        _row(VIP_B, FingerprintKind.EMAIL, "victim@example.test"),
        _row(VIP_C, FingerprintKind.ADDRESS_TOKEN, "Bengaluru 560001 Road"),
    ]
    result, session = _match(text, rows, linked=[VIP_A], salts=[CURRENT, PREVIOUS])
    assert result is not None
    assert session.execute_calls == 1
    assert "sensitive_fingerprints" in str(session.statements[0])
    assert len(result.draft.details["matched"]) == 3


def test_matched_entries_encrypt_the_normalized_value() -> None:
    service = EncryptionKeyService.from_setting(
        json.dumps({"active": "k1", "keys": {"k1": base64.b64encode(bytes([4]) * 32).decode()}})
    )
    text = "call 98765 43210 mail Victim.Name@Example.CO.in now"
    rows = [
        _row(VIP_A, FingerprintKind.PHONE, "+919876543210"),
        _row(VIP_A, FingerprintKind.EMAIL, "victim.name@example.co.in"),
    ]
    session = FakeSession(rows)
    result = match_fingerprints(
        session,  # type: ignore[arg-type]
        extract_leak_findings(text),
        input_variant=InputVariant.TEXT,
        linked_vip_ids=[VIP_A],
        salts=[CURRENT],
        encryption=service,
    )

    assert result is not None
    serialized = json.dumps(result.draft.details)
    for raw in ("98765 43210", "9876543210", "+919876543210", "Victim.Name@Example.CO.in"):
        assert raw not in serialized
    decrypted = {service.decrypt(entry["enc"]) for entry in result.draft.details["matched"]}
    assert decrypted == {"+919876543210", "victim.name@example.co.in"}
