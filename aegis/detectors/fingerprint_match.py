"""Match extracted leak findings against registered VIP fingerprints.

Normalization and hashing reuse ``aegis.common.fingerprints`` -- the same
functions registration uses -- so a value registered through the API hashes
identically when detected in item text or OCR. Only phone, email, and
address findings are matched; aadhaar, PAN, and secret findings map to the
OTHER kind and never match, and OTHER registrations stay out of matching.
Candidate values are hashed under every active salt and looked up in one
batched tuple-IN query; plaintext never reaches the database, the details,
or logs -- matched entries carry masked previews and AES-GCM envelopes of
the normalized values only.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass

from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session

from aegis.common.encryption import EncryptionKeyService, encrypt_value, entry_aad
from aegis.common.fingerprints import (
    InvalidFingerprintError,
    Salt,
    active_salts,
    hash_value,
    normalize_value,
)
from aegis.common.models.enums import FingerprintKind, InputVariant
from aegis.common.models.reference import SensitiveFingerprint
from aegis.detectors.leak import TYPE_CONFIDENCE, LeakFinding, _masked_preview
from aegis.detectors.text import DetectionDraft

LEAK_FINGERPRINT_DETECTOR = "leak_fingerprint_match"
LEAK_FINGERPRINT_MODEL_VERSION = "leak-fingerprint-v1"

_KIND_BY_TYPE: dict[str, FingerprintKind] = {
    "mobile": FingerprintKind.PHONE,
    "email": FingerprintKind.EMAIL,
    "address": FingerprintKind.ADDRESS_TOKEN,
}


@dataclass(frozen=True)
class FingerprintMatch:
    """The single per-variant fingerprint draft and its primary victim."""

    draft: DetectionDraft
    vip_id: uuid.UUID


@dataclass(frozen=True)
class _Candidate:
    finding: LeakFinding
    kind: FingerprintKind
    salt_id: str
    salted_hash: str


def _candidates(findings: list[LeakFinding], salts: list[Salt]) -> list[_Candidate]:
    candidates: list[_Candidate] = []
    for finding in findings:
        kind = _KIND_BY_TYPE.get(finding.type)
        if kind is None:
            continue
        try:
            normalized = normalize_value(finding.normalized, kind)
        except InvalidFingerprintError:
            continue
        for salt in salts:
            candidates.append(
                _Candidate(
                    finding=finding,
                    kind=kind,
                    salt_id=salt.salt_id,
                    salted_hash=hash_value(normalized, salt),
                )
            )
    return candidates


def _build_match(
    candidates: list[_Candidate],
    rows: Iterable[SensitiveFingerprint],
    *,
    input_variant: InputVariant,
    linked_vip_ids: Iterable[uuid.UUID],
    encryption: EncryptionKeyService | None = None,
    item_id: uuid.UUID | None = None,
) -> FingerprintMatch | None:
    by_pair: dict[tuple[FingerprintKind, str], list[_Candidate]] = {}
    for candidate in candidates:
        by_pair.setdefault((candidate.kind, candidate.salted_hash), []).append(candidate)

    matched: list[tuple[_Candidate, SensitiveFingerprint]] = []
    matched_vip_ids: set[uuid.UUID] = set()
    for row in rows:
        pair_candidates = by_pair.get((row.kind, row.salted_hash))
        if not pair_candidates:
            continue
        for candidate in pair_candidates:
            matched.append((candidate, row))
            matched_vip_ids.add(row.vip_id)
    if not matched:
        return None

    linked = set(linked_vip_ids)
    primary_pool = matched_vip_ids & linked or matched_vip_ids
    vip_id = min(primary_pool, key=str)

    seen_findings: set[tuple[int, int, str]] = set()
    matched_findings: list[LeakFinding] = []
    for candidate, _row in matched:
        finding = candidate.finding
        span_key = (finding.start, finding.end, finding.type)
        if span_key not in seen_findings:
            seen_findings.add(span_key)
            matched_findings.append(finding)
    matched_findings.sort(key=lambda finding: (finding.start, finding.end, finding.type))
    spans: list[dict[str, object]] = [
        {"start": finding.start, "end": finding.end, "category": "fingerprint_match"} for finding in matched_findings
    ]
    label = max((finding.type for finding in matched_findings), key=lambda kind: TYPE_CONFIDENCE[kind])

    matched_entries: dict[tuple[str, str, str, str], dict[str, object]] = {}
    normalized_by_key: dict[tuple[str, str, str, str], str] = {}
    for candidate, row in matched:
        masked = _masked_preview(candidate.finding)
        key = (str(row.vip_id), candidate.kind.value, row.salt_id, masked)
        if key not in matched_entries:
            matched_entries[key] = {
                "vip_id": str(row.vip_id),
                "kind": candidate.kind.value,
                "salt_id": row.salt_id,
                "masked": masked,
            }
            normalized_by_key[key] = candidate.finding.normalized
    ordered_entries: list[dict[str, object]] = []
    for index, key in enumerate(sorted(matched_entries)):
        entry = matched_entries[key]
        aad = (
            entry_aad(item_id, LEAK_FINGERPRINT_DETECTOR, input_variant, index, entry["kind"])
            if item_id is not None
            else None
        )
        entry["enc"] = encrypt_value(normalized_by_key[key], encryption, aad=aad)
        ordered_entries.append(entry)

    draft = DetectionDraft(
        detector=LEAK_FINGERPRINT_DETECTOR,
        model_version=LEAK_FINGERPRINT_MODEL_VERSION,
        score=1.0,
        label=label,
        spans=spans,
        details={"matched": ordered_entries},
        input_variant=input_variant,
    )
    return FingerprintMatch(draft=draft, vip_id=vip_id)


def match_fingerprints(
    session: Session,
    findings: list[LeakFinding],
    *,
    input_variant: InputVariant,
    linked_vip_ids: Iterable[uuid.UUID],
    salts: list[Salt] | None = None,
    encryption: EncryptionKeyService | None = None,
    item_id: uuid.UUID | None = None,
) -> FingerprintMatch | None:
    """Match findings to registered fingerprints in one batched query.

    The detection row is attributed to the minimum UUID among matched VIPs
    that are linked to the item, else the minimum UUID among all matched
    VIPs; every match is listed in ``details.matched`` with a masked preview.
    """

    active = salts if salts is not None else active_salts()
    candidates = _candidates(findings, active)
    if not candidates:
        return None
    pairs = sorted(
        {(candidate.kind, candidate.salted_hash) for candidate in candidates}, key=lambda pair: (pair[0].value, pair[1])
    )
    rows = (
        session.execute(
            select(SensitiveFingerprint).where(
                tuple_(SensitiveFingerprint.kind, SensitiveFingerprint.salted_hash).in_(pairs)
            )
        )
        .scalars()
        .all()
    )
    return _build_match(
        candidates,
        rows,
        input_variant=input_variant,
        linked_vip_ids=linked_vip_ids,
        encryption=encryption,
        item_id=item_id,
    )
