"""Detector adapters that make the real detectors evaluable.

``text_lexicon`` runs directly (core dependency). ``text_intent_llm`` and
``text_toxicity`` read the private caches in ``data/private/caches/`` (the
``Aegis-data`` checkout, cloned by ``make data``) so CI can evaluate them without
a GPU or model weights; a missing entry fails the run loudly.
``impersonation`` is honestly prescreen-only: the golden set is text-only
(no avatar fixtures, no negatives), so fixtures are built from the VIP
roster and the item text and the prediction is the pre-screen candidate
decision (score at threshold or alias token) with bio/avatar components
absent. Negatives are added mechanically to a private negative slice
([PRIV] follow-up in Aegis-data). ``leak_pattern`` runs the real pattern
detectors directly; the golden leak set is evaluated when present.
"""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Any

from aegis.common.config import get_settings
from aegis.common.models.enums import Source
from aegis.detectors.impersonation.normalize import normalize_handle
from aegis.detectors.impersonation.prescreen import VipPrescreenContext, prescreen_components
from aegis.detectors.intent import PROMPT_VERSION, THREAT_LABELS
from aegis.detectors.leak import extract_leak_findings
from aegis.detectors.lexicons import score_lexicon
from aegis.eval.caches import (
    DEFAULT_LLM_CACHE,
    DEFAULT_TOXICITY_CACHE,
    load_llm_cache,
    load_toxicity_cache,
    text_sha256,
)
from aegis.eval.candidates import VIP_ROSTER
from aegis.eval.detectors import Detector, Prediction, get_detectors
from aegis.eval.models import GoldenItem

TEXT_INTENT_DETECTOR = "text_intent_llm"
TEXT_LEXICON_DETECTOR = "text_lexicon"
TEXT_TOXICITY_DETECTOR = "text_toxicity"
IMPERSONATION_DETECTOR = "impersonation"
LEAK_PATTERN_DETECTOR = "leak_pattern"
THREAT_PROBABILITY_THRESHOLD = 0.5
TOXICITY_THRESHOLD = 0.5

_HANDLE_RE = re.compile(r"@([A-Za-z0-9_.]+)")


def _official_handle(name: str) -> str:
    return re.sub(r"\s+", "_", name.casefold())


def _suspect_display(text: str, name: str) -> str:
    for pattern in (rf"\bOfficial\s+{re.escape(name)}\b", rf"\breal\s+{re.escape(name)}\b"):
        match = re.search(pattern, text, re.IGNORECASE)
        if match is not None:
            return match.group(0)
    return ""


def impersonation_detector(item: GoldenItem) -> Prediction:
    """Prescreen-only candidate decision against every roster VIP."""

    names = VIP_ROSTER.get(item.language) or VIP_ROSTER["en"]
    handle_match = _HANDLE_RE.search(item.text)
    suspect_handle = handle_match.group(1) if handle_match is not None else ""
    threshold = get_settings().impersonation_prescreen_threshold
    for name in names:
        context = VipPrescreenContext(
            vip_id=uuid.uuid5(uuid.NAMESPACE_URL, f"aegis-eval-vip:{name}"),
            vip_name=name,
            aliases=(name,),
            official_handles=(_official_handle(name),),
            official_keys=frozenset(),
            verified_official_sources=frozenset(),
            alias_tokens=(normalize_handle(name),),
        )
        result = prescreen_components(
            handle=suspect_handle,
            display_name=_suspect_display(item.text, name),
            created_at_platform=None,
            followers=None,
            following=None,
            verified=None,
            source=Source.X,
            context=context,
        )
        if result.alias_token or result.prescreen_score >= threshold:
            return Prediction(fired=True)
    return Prediction(fired=False)


def threat_probability(probabilities: dict[str, Any]) -> float:
    """P(harassment) + P(violent_threat) + P(incitement) + P(doxxing)."""

    return round(sum(float(probabilities.get(label, 0.0)) for label in THREAT_LABELS), 4)


def lexicon_detector(item: GoldenItem) -> Prediction:
    result = score_lexicon(item.text, item.language)
    return Prediction(fired=result.threat_class)


def leak_detector(item: GoldenItem) -> Prediction:
    return Prediction(fired=bool(extract_leak_findings(item.text)))


def make_llm_detector(
    cache_path: Path = DEFAULT_LLM_CACHE,
    *,
    prompt_version: str = PROMPT_VERSION,
    threshold: float = THREAT_PROBABILITY_THRESHOLD,
) -> Detector:
    entries = load_llm_cache(cache_path)

    def detector(item: GoldenItem) -> Prediction:
        entry = entries.get(text_sha256(item.text))
        if entry is None:
            raise LookupError(f"no cached LLM output for {item.id}; run `aegis.eval cache --llm`")
        if entry.prompt_version != prompt_version:
            raise ValueError(f"cached prompt version {entry.prompt_version!r} does not match {prompt_version!r}")
        probabilities = entry.classification.get("intent_probs") or {}
        label = entry.classification.get("intent")
        return Prediction(
            fired=threat_probability(probabilities) >= threshold,
            label=str(label) if label else None,
        )

    return detector


def make_toxicity_detector(
    cache_path: Path = DEFAULT_TOXICITY_CACHE,
    *,
    threshold: float = TOXICITY_THRESHOLD,
) -> Detector:
    entries = load_toxicity_cache(cache_path)

    def detector(item: GoldenItem) -> Prediction:
        entry = entries.get(text_sha256(item.text))
        if entry is None:
            raise LookupError(f"no cached toxicity score for {item.id}; run `aegis.eval cache --toxicity`")
        return Prediction(fired=entry.score >= threshold)

    return detector


def build_detectors(
    *,
    llm_cache: Path = DEFAULT_LLM_CACHE,
    toxicity_cache: Path = DEFAULT_TOXICITY_CACHE,
) -> dict[str, Detector]:
    """Reference plus real detectors; cache-backed ones only when present."""

    detectors = get_detectors()
    detectors[TEXT_LEXICON_DETECTOR] = lexicon_detector
    detectors[IMPERSONATION_DETECTOR] = impersonation_detector
    detectors[LEAK_PATTERN_DETECTOR] = leak_detector
    if Path(llm_cache).exists():
        detectors[TEXT_INTENT_DETECTOR] = make_llm_detector(llm_cache)
    if Path(toxicity_cache).exists():
        detectors[TEXT_TOXICITY_DETECTOR] = make_toxicity_detector(toxicity_cache)
    return detectors
