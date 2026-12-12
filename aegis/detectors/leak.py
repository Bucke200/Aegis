"""Leak pattern detectors with validators, plus a vendored gitleaks subset.

Secret rule definitions are adapted from gitleaks (MIT License, see the
attribution block below); the internal ``rule_id`` values are snake_case
names mapped from the gitleaks rule names: ``aws-access-token`` ->
``aws_access_key_id`` (AKIA/ASIA forms only), ``github-access-token`` ->
``github_token``, ``github-pat`` -> ``github_fine_grained_token``,
``slack-token`` -> ``slack_token``, ``private-key`` -> ``private_key``,
``google-api-key`` -> ``google_api_key``, ``stripe-access-token`` ->
``stripe_key`` (live keys only), ``sendgrid-api-token`` -> ``sendgrid_key``,
``twilio-api-key`` -> ``twilio_key``, and ``jwt`` -> ``jwt``. There is no
binary or runtime dependency and no generic high-entropy ``key=value`` rule
(precision).

Aadhaar candidates must pass the Verhoeff checksum or they produce no
finding (a deliberate false-negative tradeoff against benign numerics); PAN
holder type is recorded but not gated. ``extract_leak_findings`` returns raw
and normalized values for in-memory use only -- WP-30 fingerprint matching
reuses them -- while ``leak_draft`` persists masked previews, salted
hashes, and AES-GCM envelopes of the normalized values only, never raw
values. Secret findings' HMACs use the OTHER
fingerprint-kind normalization (NFKC, stripped, lowercased) and are
informational only: WP-30 fingerprint matching applies to the
phone/email/address kinds (registered VIP fingerprints), secrets are not
matched against registered fingerprints, and the case-collapse of secret
HMAC inputs is accepted.

Families run in priority order (secret, aadhaar, pan, mobile, email,
address) and overlapping spans are suppressed, so a validated or prefixed
format wins over a plainer one that contains it. Exception: a mobile
finding strictly contained in an email span is suppressed in favour of the
email (two-pass acceptance), so an email whose local part is a mobile
number keeps its email fingerprint; a mobile only partially overlapping an
email span follows the normal priority (mobile wins).

The leak email pattern is a deliberate length-bounded copy of the shared
``patterns.EMAIL_PATTERN`` shape (1-64 / 1-255 / 2-63 bounds in this module
only, so one huge token cannot force quadratic backtracking); masking in
``aegis.common.masking`` keeps the shared loose pattern unchanged.

Address findings require a PIN within 80 characters of a strong address
keyword (road, street, marg, nagar, mohalla, district, society, chowk,
house/plot-no labels, address/pincode labels, and their Hindi/Hinglish
equivalents); generic words such as flat, block, floor, building, lane,
sector, and colony are not triggers on their own. This strong-keyword-only
heuristic trades recall for precision (accepted): text using only generic
words plus a PIN does not fire.

One ``leak_pattern`` detection row is stored per item and input variant
with ``vip_id=None`` (the detections unique key has no ``vip_id``), so the
row scores toward every VIP linked to the item, consistent with stage 1;
per-VIP attribution refinement for leaks is deferred (known limitation).

MIT attribution for the vendored gitleaks rule definitions
------------------------------------------------------------
Copyright (c) 2019 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

from __future__ import annotations

import bisect
import re
import unicodedata
import uuid
from dataclasses import dataclass

from aegis.common.encryption import EncryptionKeyService, encrypt_value, entry_aad
from aegis.common.fingerprints import (
    InvalidFingerprintError,
    Salt,
    active_salts,
    hash_value,
    normalize_email,
    normalize_phone,
    normalize_value,
)
from aegis.common.models.enums import FingerprintKind, InputVariant
from aegis.common.patterns import (
    AADHAAR_GROUPED_PATTERN,
    AADHAAR_PLAIN_PATTERN,
    INDIAN_MOBILE_PATTERN,
    PAN_PATTERN,
    PIN_PATTERN,
)
from aegis.detectors.text import DetectionDraft

LEAK_DETECTOR = "leak_pattern"
LEAK_MODEL_VERSION = "leak-patterns-v1"

TYPE_CONFIDENCE: dict[str, float] = {
    "secret": 0.95,
    "aadhaar": 0.90,
    "mobile": 0.85,
    "pan": 0.80,
    "email": 0.75,
    "address": 0.50,
}
_CONFIDENCE_PRIORITY = ("secret", "aadhaar", "mobile", "pan", "email", "address")
_KIND_BY_TYPE = {
    "mobile": FingerprintKind.PHONE,
    "email": FingerprintKind.EMAIL,
    "address": FingerprintKind.ADDRESS_TOKEN,
    "aadhaar": FingerprintKind.OTHER,
    "pan": FingerprintKind.OTHER,
    "secret": FingerprintKind.OTHER,
}

_PAN_HOLDER_TYPES = frozenset("PCHFATBLJG")

_EMAIL_RE = re.compile(r"[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,63}")
_AADHAAR_GROUPED_RE = re.compile(AADHAAR_GROUPED_PATTERN)
_AADHAAR_PLAIN_RE = re.compile(AADHAAR_PLAIN_PATTERN)
_PAN_RE = re.compile(rf"(?<![A-Za-z0-9]){PAN_PATTERN}(?![A-Za-z0-9])", re.IGNORECASE)
_MOBILE_RE = re.compile(rf"(?<![0-9A-Za-z]){INDIAN_MOBILE_PATTERN}(?![0-9A-Za-z])")
_PIN_RE = re.compile(rf"(?<!\d){PIN_PATTERN}(?!\d)")
_NON_DIGITS = re.compile(r"\D+")

SECRET_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,255}\b")),
    ("github_fine_grained_token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,255}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,48}\b")),
    ("private_key", re.compile(r"-{5}BEGIN [A-Z0-9 ]{0,30}PRIVATE KEY-{5}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{10,99}\b")),
    ("sendgrid_key", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{16,64}\b")),
    ("twilio_key", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,512}\.[A-Za-z0-9_-]{10,512}\.[A-Za-z0-9_-]{10,512}\b")),
)

ADDRESS_KEYWORDS: tuple[str, ...] = (
    "address",
    "road",
    "street",
    "marg",
    "nagar",
    "mohalla",
    "district",
    "society",
    "chowk",
    "house no",
    "house number",
    "plot no",
    "pincode",
    "pin code",
    "postal code",
    "pata",
    "sadak",
    "makaan",
    "\u092a\u0924\u093e",
    "\u092e\u094b\u0939\u0932\u094d\u0932\u093e",
    "\u0928\u0917\u0930",
    "\u0938\u0921\u093c\u0915",
    "\u092e\u0915\u093e\u0928",
    "\u092e\u093e\u0930\u094d\u0917",
    "\u091a\u094c\u0915",
)

_ADDRESS_GAP = 80

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 5, 1),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def _verhoeff_valid(digits: str) -> bool:
    checksum = 0
    for position, character in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[position % 8][int(character)]]
    return checksum == 0


def _word_pattern(term: str) -> re.Pattern[str]:
    escaped = re.escape(term).replace(" ", r"\s+")
    return re.compile(rf"(?<!\w){escaped}(?!\w)", re.IGNORECASE)


_ADDRESS_PATTERNS = tuple(_word_pattern(term) for term in ADDRESS_KEYWORDS)


@dataclass(frozen=True)
class LeakFinding:
    """One detected value; ``raw`` must never be persisted or logged."""

    type: str
    raw: str
    normalized: str
    start: int
    end: int
    rule_id: str | None = None
    holder_type: str | None = None


def _overlaps(finding: LeakFinding, accepted: list[LeakFinding]) -> bool:
    return any(finding.start < other.end and other.start < finding.end for other in accepted)


def _accept(candidates: list[LeakFinding], accepted: list[LeakFinding]) -> None:
    for candidate in sorted(candidates, key=lambda finding: (finding.start, -(finding.end - finding.start))):
        if not _overlaps(candidate, accepted):
            accepted.append(candidate)


def _secret_findings(normalized: str) -> list[LeakFinding]:
    candidates: list[LeakFinding] = []
    for rule_id, pattern in SECRET_RULES:
        for match in pattern.finditer(normalized):
            candidates.append(
                LeakFinding(
                    type="secret",
                    raw=match.group(0),
                    normalized=match.group(0),
                    start=match.start(),
                    end=match.end(),
                    rule_id=rule_id,
                )
            )
    return candidates


def _aadhaar_findings(normalized: str) -> list[LeakFinding]:
    candidates: list[LeakFinding] = []
    for pattern in (_AADHAAR_GROUPED_RE, _AADHAAR_PLAIN_RE):
        for match in pattern.finditer(normalized):
            digits = _NON_DIGITS.sub("", match.group(0))
            if len(digits) == 12 and _verhoeff_valid(digits):
                candidates.append(
                    LeakFinding(
                        type="aadhaar",
                        raw=match.group(0),
                        normalized=digits,
                        start=match.start(),
                        end=match.end(),
                    )
                )
    return candidates


def _pan_findings(normalized: str) -> list[LeakFinding]:
    candidates: list[LeakFinding] = []
    for match in _PAN_RE.finditer(normalized):
        value = match.group(0).upper()
        candidates.append(
            LeakFinding(
                type="pan",
                raw=match.group(0),
                normalized=value,
                start=match.start(),
                end=match.end(),
                holder_type=value[3] if value[3] in _PAN_HOLDER_TYPES else None,
            )
        )
    return candidates


def _mobile_findings(normalized: str) -> list[LeakFinding]:
    candidates: list[LeakFinding] = []
    for match in _MOBILE_RE.finditer(normalized):
        raw = match.group(0)
        digits = _NON_DIGITS.sub("", raw)
        if len(digits) < 10 or digits[-10] not in "6789":
            continue
        try:
            value = normalize_phone(raw)
        except InvalidFingerprintError:
            continue
        candidates.append(LeakFinding(type="mobile", raw=raw, normalized=value, start=match.start(), end=match.end()))
    return candidates


def _email_findings(normalized: str) -> list[LeakFinding]:
    candidates: list[LeakFinding] = []
    for match in _EMAIL_RE.finditer(normalized):
        raw = match.group(0)
        try:
            value = normalize_email(raw)
        except InvalidFingerprintError:
            continue
        candidates.append(LeakFinding(type="email", raw=raw, normalized=value, start=match.start(), end=match.end()))
    return candidates


def _address_findings(normalized: str) -> list[LeakFinding]:
    keyword_spans: list[tuple[int, int]] = []
    for pattern in _ADDRESS_PATTERNS:
        keyword_spans.extend((match.start(), match.end()) for match in pattern.finditer(normalized))
    if not keyword_spans:
        return []
    keyword_spans.sort()
    starts = [start for start, _end in keyword_spans]
    candidates: list[LeakFinding] = []
    for match in _PIN_RE.finditer(normalized):
        pin_start, pin_end = match.start(), match.end()
        index = bisect.bisect_left(starts, pin_start)
        best: tuple[int, int] | None = None
        best_gap: int | None = None
        for neighbor in (index - 1, index):
            if 0 <= neighbor < len(keyword_spans):
                kw_start, kw_end = keyword_spans[neighbor]
                gap = pin_start - kw_end if kw_end <= pin_start else kw_start - pin_end
                if best_gap is None or gap < best_gap:
                    best_gap = gap
                    best = (kw_start, kw_end)
        if best is None or best_gap is None or best_gap > _ADDRESS_GAP:
            continue
        start = min(best[0], pin_start)
        end = max(best[1], pin_end)
        raw = normalized[start:end]
        try:
            value = normalize_value(raw, FingerprintKind.ADDRESS_TOKEN)
        except InvalidFingerprintError:
            continue
        candidates.append(LeakFinding(type="address", raw=raw, normalized=value, start=start, end=end))
    return candidates


def extract_leak_findings(text: str) -> list[LeakFinding]:
    """Detect every leak family in NFKC-normalized ``text``, spans into it."""

    normalized = unicodedata.normalize("NFKC", text or "")
    if not normalized.strip():
        return []
    accepted: list[LeakFinding] = []
    emails = _email_findings(normalized)
    mobiles = [
        finding
        for finding in _mobile_findings(normalized)
        if not any(
            email.start <= finding.start
            and finding.end <= email.end
            and (email.start, email.end) != (finding.start, finding.end)
            for email in emails
        )
    ]
    _accept(_secret_findings(normalized), accepted)
    _accept(_aadhaar_findings(normalized), accepted)
    _accept(_pan_findings(normalized), accepted)
    _accept(mobiles, accepted)
    _accept(emails, accepted)
    _accept(_address_findings(normalized), accepted)
    return sorted(accepted, key=lambda finding: (finding.start, finding.end, finding.type))


def _masked_preview(finding: LeakFinding) -> str:
    value = finding.normalized
    if finding.type == "email":
        local, separator, domain = value.partition("@")
        if separator and domain:
            return f"{local[:1]}***@{domain}"
    if len(value) <= 4:
        return "XX"
    if len(value) <= 8:
        return f"{value[:1]}{'X' * max(2, len(value) - 2)}{value[-1:]}"
    return f"{value[:2]}{'X' * (len(value) - 4)}{value[-2:]}"


def leak_draft(
    text: str,
    *,
    input_variant: InputVariant = InputVariant.TEXT,
    salts: list[Salt] | None = None,
    encryption: EncryptionKeyService | None = None,
    item_id: uuid.UUID | None = None,
) -> DetectionDraft | None:
    """Build the single per-item ``leak_pattern`` draft, masked values only.

    Secret hashes use the OTHER (lowercased) normalization and are
    informational only; WP-30 matching covers phone/email/address kinds.
    """

    return leak_draft_from_findings(
        extract_leak_findings(text),
        input_variant=input_variant,
        salts=salts,
        encryption=encryption,
        item_id=item_id,
    )


def leak_draft_from_findings(
    findings: list[LeakFinding],
    *,
    input_variant: InputVariant = InputVariant.TEXT,
    salts: list[Salt] | None = None,
    encryption: EncryptionKeyService | None = None,
    item_id: uuid.UUID | None = None,
) -> DetectionDraft | None:
    if not findings:
        return None
    active = salts if salts is not None else active_salts()
    grouped: dict[tuple[str, str, str | None], dict[str, object]] = {}
    for finding in findings:
        key = (finding.type, finding.normalized, finding.rule_id)
        entry = grouped.get(key)
        if entry is None:
            hashes: dict[str, str] = {}
            try:
                normalized_value = normalize_value(finding.normalized, _KIND_BY_TYPE[finding.type])
            except InvalidFingerprintError:
                normalized_value = finding.normalized
            for salt in active:
                hashes[salt.salt_id] = hash_value(normalized_value, salt)
            entry = {
                "type": finding.type,
                "masked": _masked_preview(finding),
                "count": 0,
                "hashes": hashes,
                "_normalized": finding.normalized,
            }
            if finding.type == "secret":
                entry["rule_id"] = finding.rule_id
            if finding.type == "pan" and finding.holder_type is not None:
                entry["holder_type"] = finding.holder_type
            grouped[key] = entry
        entry["count"] = int(str(entry["count"])) + 1
    for index, entry in enumerate(grouped.values()):
        normalized = str(entry.pop("_normalized"))
        aad = entry_aad(item_id, LEAK_DETECTOR, input_variant, index, entry["type"]) if item_id is not None else None
        entry["enc"] = encrypt_value(normalized, encryption, aad=aad)
    present = {finding.type for finding in findings}
    label = max(_CONFIDENCE_PRIORITY, key=lambda kind: TYPE_CONFIDENCE[kind] if kind in present else -1.0)
    return DetectionDraft(
        detector=LEAK_DETECTOR,
        model_version=LEAK_MODEL_VERSION,
        score=TYPE_CONFIDENCE[label],
        label=label,
        spans=[{"start": finding.start, "end": finding.end, "category": finding.type} for finding in findings],
        details={"findings": list(grouped.values())},
        input_variant=input_variant,
    )
