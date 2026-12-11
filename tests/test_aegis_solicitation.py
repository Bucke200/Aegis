"""Tests for the solicitation pattern detector and its inert scoring."""

from __future__ import annotations

import os
import uuid

import pytest
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from aegis.common.models.enums import DetectionScope
from aegis.common.models.incidents import Detection
from aegis.detectors.solicitation import detect_solicitation_patterns
from aegis.detectors.text import DetectionDraft
from aegis.pipeline.scoring import (
    DetectorScore,
    ScoringConfig,
    VipLink,
    score_item,
    threat_types_for,
)

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)


def _kinds(text: str, vip_domains=None) -> set[str]:
    return {hit.kind for hit in detect_solicitation_patterns(text, vip_domains).hits}


def test_upi_positive_and_email_negatives() -> None:
    assert _kinds("pay fake.user@okhdfcbank now") == {"upi"}
    assert detect_solicitation_patterns("pay fake.user@okhdfcbank now").label == "money"
    assert _kinds("write to user@paytm.com please") == set()
    assert _kinds("write to person@gmail.com please") == set()
    assert _kinds("write to first.last@example.co.in please") == set()
    assert _kinds("write to user@okhdfcbank.com please") == set()
    assert _kinds("a@b.co") == set()


def test_crypto_formats() -> None:
    assert _kinds("send to 0x" + "a" * 40) == {"crypto"}
    assert _kinds("send to T" + "1" * 33) == {"crypto"}
    assert _kinds("send to bc1q" + "a" * 20) == {"crypto"}
    assert _kinds("send to 1" + "A" * 30) == {"crypto"}
    assert _kinds("send to 0x" + "a" * 39) == set()


def test_ifsc_requires_account_number() -> None:
    assert _kinds("SBIN0123456 account 123456789012") == {"ifsc_account"}
    assert _kinds("SBIN0123456") == set()
    assert _kinds("account 123456789012") == set()


def test_otp_lexicon_languages() -> None:
    assert _kinds("apna otp bhej do") == {"credentials"}
    assert _kinds("अपना ओटीपी भेजो") == {"credentials"}
    assert _kinds("share your password") == {"credentials"}
    assert _kinds("shipping costs are high") == set()
    assert detect_solicitation_patterns("share your password").label == "credentials"


def test_non_official_domain_canonical_forms() -> None:
    vip_id = uuid.uuid4()
    domains = {vip_id: frozenset({"official.example"})}
    evil = detect_solicitation_patterns("see https://evil.example.net/x now", domains)
    assert evil.fired
    assert evil.label == "personal_info"
    assert evil.hosts == ["evil.example.net"]
    assert evil.non_official_by_vip == {str(vip_id): ["evil.example.net"]}

    official = detect_solicitation_patterns("see https://official.example/page now", domains)
    assert not official.fired

    unicode_official = detect_solicitation_patterns("see https://official\u3002example/page now", domains)
    assert not unicode_official.fired
    assert unicode_official.hosts == ["official.example"]

    assert _kinds("no links here", domains) == set()


def test_label_priority_money_over_credentials() -> None:
    result = detect_solicitation_patterns("pay fake@okicici and share otp")
    assert result.label == "money"
    assert {hit.kind for hit in result.hits} == {"upi", "credentials"}


def test_solicitation_is_inert_for_item_scoring() -> None:
    config = ScoringConfig()
    link = VipLink(vip_id=uuid.uuid4(), sensitivity="normal", match_confidence=1.0, name="VIP")
    solicitation = DetectorScore(detector="solicitation", score=1.0, label="money")
    lexicon = DetectorScore(detector="text_lexicon", score=0.8, label="threat_verbs", details={"threat_class": True})

    only = score_item(config, [solicitation], [link])
    assert only.item_risk == 0.0
    assert only.override is None
    assert only.severity == "low"

    with_solicitation = score_item(config, [lexicon, solicitation], [link])
    without = score_item(config, [lexicon], [link])
    assert with_solicitation.item_risk == without.item_risk
    assert with_solicitation.override is None
    assert "solicitation" in threat_types_for(with_solicitation, [lexicon, solicitation])


@DB_REQUIRED
def test_prepare_persists_pattern_and_finalize_merges_stage2(db_session: Session) -> None:
    import json

    from aegis.collectors.synthetic import SyntheticConfig, generate
    from aegis.common.models.collected import Account, Item
    from aegis.common.models.enums import AliasKind, Source
    from aegis.common.models.reference import VIP, VipAlias
    from aegis.common.schemas import compute_dedup_key
    from aegis.pipeline.analysis import finalize_analysis, prepare_analysis
    from aegis.pipeline.normalizer import Normalizer

    suffix = uuid.uuid4().hex[:8]
    vip = VIP(name="Sol VIP")
    db_session.add(vip)
    db_session.flush()
    db_session.add(VipAlias(vip_id=vip.id, alias="asha example", kind=AliasKind.NAME))
    db_session.flush()
    template = generate(
        SyntheticConfig(seed=71, campaign_accounts=1, impersonators=0, leaks=0, hinglish_threats=0, criticism=0)
    )[0]
    payload = json.loads(template.model_dump_json())
    payload["platform_item_id"] = f"sol-{suffix}"
    payload["dedup_key"] = compute_dedup_key(Source.REPLAY, payload["platform_item_id"])
    payload["content"]["text"] = "asha example pay fake@okhdfcbank please"
    normalized = Normalizer().normalize(db_session, payload)
    item = db_session.get(Item, uuid.UUID(normalized.item_id))
    assert item is not None
    item_id = item.id
    account_id = item.account_id
    try:
        context = prepare_analysis(db_session, {"item_id": str(item.id)})
        assert context is not None
        rows = list(
            db_session.execute(
                select(Detection).where(Detection.item_id == item.id, Detection.detector == "solicitation")
            ).scalars()
        )
        assert len(rows) == 1
        assert rows[0].scope is DetectionScope.ITEM
        assert rows[0].score == 1.0
        assert rows[0].label == "money"

        outcome = finalize_analysis(
            db_session,
            context,
            stage2_detection=DetectionDraft(
                detector="text_intent_llm",
                model_version="fake:1",
                score=0.0,
                label="none",
                details={"solicitation": "credentials"},
            ),
        )
        assert outcome.incident_id is None
        rows = list(
            db_session.execute(
                select(Detection).where(Detection.item_id == item.id, Detection.detector == "solicitation")
            ).scalars()
        )
        assert len(rows) == 1
        assert rows[0].label == "credentials"
        assert rows[0].details["solicitation"] == "credentials"
        assert rows[0].spans
    finally:
        db_session.rollback()
        db_session.execute(delete(Detection).where(Detection.item_id == item_id))
        db_session.execute(delete(Item).where(Item.id == item_id))
        if account_id is not None:
            db_session.execute(delete(Account).where(Account.id == account_id))
        db_session.execute(delete(VIP).where(VIP.id == vip.id))
        db_session.commit()
