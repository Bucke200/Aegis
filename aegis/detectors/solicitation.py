"""Solicitation patterns: cheap synchronous checks stored inert on items.

The detection is persisted on every VIP-linked item but carries no weight
on item incidents (see ``INERT_ITEM_DETECTORS`` in scoring); it only takes
effect on account incidents in WP-26. Patterns cover UPI handles against a
maintained suffix list (so ordinary emails do not match), crypto wallet
formats, bank account plus IFSC, an OTP/PIN/password lexicon in English,
Hindi, and Hinglish, and links to domains outside a linked VIP's official
domain list. A host is official when it equals a VIP domain or is a
subdomain of it (``host == domain or host.endswith("." + domain)``, both
canonicalised), so ``www.``/``blog.`` subdomains of an official domain
are not solicitation while lookalikes such as ``example.com.evil.com``
and ``evil-example.com`` are.
"""

from __future__ import annotations

import re
import unicodedata
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlparse

from aegis.common.domains import canonical_domain
from aegis.common.models.enums import InputVariant
from aegis.detectors.text import DetectionDraft

SOLICITATION_DETECTOR = "solicitation"
SOLICITATION_MODEL_VERSION = "solicitation-v1"

UPI_SUFFIXES: tuple[str, ...] = (
    "okhdfcbank",
    "okicici",
    "okaxis",
    "okbizaxis",
    "oksbi",
    "axl",
    "ybl",
    "apl",
    "paytm",
    "upi",
)
UPI_RE = re.compile(r"(?<![\w.@-])[A-Za-z0-9._]{2,64}@(" + "|".join(UPI_SUFFIXES) + r")(?![\w.-])")
ETH_RE = re.compile(r"(?<![\w])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
TRC20_RE = re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b")
BECH32_RE = re.compile(r"\bbc1[02-9ac-hj-np-z]{8,58}\b")
BTC_RE = re.compile(r"\b[13][a-km-zA-HJ-NP-Z25-9]{25,34}\b")
IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
ACCOUNT_NUMBER_RE = re.compile(r"(?<!\d)\d{9,18}(?!\d)")
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)

_UNICODE_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})

OTP_LEXICON: tuple[str, ...] = (
    "otp",
    "one-time password",
    "one time password",
    "passcode",
    "password",
    "pin",
    "verification code",
    "\u0913\u091f\u0940\u092a\u0940",
    "\u092a\u093e\u0938\u0935\u0930\u094d\u0921",
    "\u092a\u093f\u0928",
    "\u092a\u093e\u0938\u0915\u094b\u0921",
)


def _word_pattern(term: str) -> re.Pattern[str]:
    escaped = re.escape(term).replace(" ", r"\s+")
    return re.compile(rf"(?<!\w){escaped}(?!\w)", re.IGNORECASE)


_OTP_PATTERNS = tuple(_word_pattern(term) for term in OTP_LEXICON)

_LABEL_PRIORITY = ("money", "credentials", "personal_info")


@dataclass(frozen=True)
class SolicitationHit:
    kind: str
    matched_text: str
    start: int
    end: int


@dataclass(frozen=True)
class SolicitationResult:
    hits: list[SolicitationHit] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    non_official_by_vip: dict[str, list[str]] = field(default_factory=dict)

    @property
    def fired(self) -> bool:
        return bool(self.hits)

    @property
    def label(self) -> str | None:
        if not self.hits:
            return None
        kinds = {hit.kind for hit in self.hits}
        if kinds & {"upi", "crypto", "ifsc_account"}:
            return "money"
        if "credentials" in kinds:
            return "credentials"
        return "personal_info"

    def spans(self) -> list[dict[str, object]]:
        return [{"start": hit.start, "end": hit.end, "text": hit.matched_text, "kind": hit.kind} for hit in self.hits]

    def details(self) -> dict[str, object]:
        return {
            "kinds": sorted({hit.kind for hit in self.hits}),
            "hosts": list(self.hosts),
            "non_official_by_vip": {key: list(value) for key, value in self.non_official_by_vip.items()},
        }


def _canonical_host(raw_url: str) -> str | None:
    normalized = raw_url.translate(_UNICODE_DOTS).rstrip(".,;:!?)]>\"'")
    candidate = normalized if "://" in normalized else f"//{normalized}"
    host = urlparse(candidate).hostname
    if not host:
        return None
    try:
        return canonical_domain(host)
    except ValueError:
        return None


def extract_hosts(text: str) -> tuple[list[str], list[SolicitationHit]]:
    hosts: list[str] = []
    hits: list[SolicitationHit] = []
    for match in URL_RE.finditer(text):
        host = _canonical_host(match.group(0))
        if host is None:
            continue
        if host not in hosts:
            hosts.append(host)
        hits.append(
            SolicitationHit(
                kind="non_official_domain", matched_text=match.group(0), start=match.start(), end=match.end()
            )
        )
    return hosts, hits


def detect_solicitation_patterns(
    text: str,
    vip_domains: Mapping[uuid.UUID, frozenset[str]] | None = None,
) -> SolicitationResult:
    """Run every solicitation pattern over ``text`` (NFKC-normalized)."""

    normalized = unicodedata.normalize("NFKC", text or "")
    if not normalized.strip():
        return SolicitationResult()
    hits: list[SolicitationHit] = []
    for match in UPI_RE.finditer(normalized):
        hits.append(SolicitationHit("upi", match.group(0), match.start(), match.end()))
    for pattern in (ETH_RE, TRC20_RE, BECH32_RE, BTC_RE):
        for match in pattern.finditer(normalized):
            hits.append(SolicitationHit("crypto", match.group(0), match.start(), match.end()))
    ifsc_matches = list(IFSC_RE.finditer(normalized))
    if ifsc_matches and ACCOUNT_NUMBER_RE.search(normalized):
        for match in ifsc_matches:
            hits.append(SolicitationHit("ifsc_account", match.group(0), match.start(), match.end()))
    for pattern in _OTP_PATTERNS:
        for match in pattern.finditer(normalized):
            hits.append(SolicitationHit("credentials", match.group(0), match.start(), match.end()))
    hosts, domain_hits = extract_hosts(normalized)
    non_official_by_vip: dict[str, list[str]] = {}
    if hosts and vip_domains:
        for vip_id, domains in vip_domains.items():
            canonical_domains: set[str] = set()
            for domain in domains:
                try:
                    canonical_domains.add(canonical_domain(domain))
                except ValueError:
                    canonical_domains.add(domain.strip().lower().rstrip("."))
            misses = [
                host
                for host in hosts
                if not any(host == domain or host.endswith(f".{domain}") for domain in canonical_domains)
            ]
            if misses:
                non_official_by_vip[str(vip_id)] = misses
    if non_official_by_vip:
        hits.extend(domain_hits)
    hits.sort(key=lambda hit: (hit.start, hit.end, hit.kind))
    return SolicitationResult(hits=hits, hosts=hosts, non_official_by_vip=non_official_by_vip)


def solicitation_draft(
    text: str,
    vip_domains: Mapping[uuid.UUID, frozenset[str]] | None = None,
    *,
    input_variant: InputVariant = InputVariant.TEXT,
) -> DetectionDraft | None:
    result = detect_solicitation_patterns(text, vip_domains)
    if not result.fired:
        return None
    return DetectionDraft(
        detector=SOLICITATION_DETECTOR,
        model_version=SOLICITATION_MODEL_VERSION,
        score=1.0,
        label=result.label,
        spans=result.spans(),
        details=result.details(),
        input_variant=input_variant,
    )
