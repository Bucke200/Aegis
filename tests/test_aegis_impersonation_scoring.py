"""Tests for final impersonation scoring (WP-25 phase 25b)."""

from __future__ import annotations

import asyncio
import os
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from aegis.common.models.collected import Account, AccountVipScore, Item
from aegis.common.models.enums import AliasKind, DetectionScope, DiscoveredVia, ScoreState, Source
from aegis.common.models.incidents import Detection
from aegis.common.models.reference import VIP, OfficialAccount, VipAlias
from aegis.pipeline.analysis import AnalysisWorker
from aegis.pipeline.impersonation import (
    batch_recompute_vip,
    finalize_account,
    finalize_row,
    phash_similarity,
    recompute_row,
    reevaluate_threshold,
    reevaluate_vip_threshold,
    refresh_vip_components,
    vip_advisory_lock,
)
from aegis.pipeline.incidents import detector_scores

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

NOW = datetime(2026, 12, 12, tzinfo=UTC)
AVATAR = [1.0] + [0.0] * 511
BIO = [1.0] + [0.0] * 383


def test_phash_similarity() -> None:
    assert phash_similarity("0" * 16, "0" * 16) == 1.0
    assert phash_similarity("0" * 16, "1" + "0" * 15) == pytest.approx(63 / 64)
    assert phash_similarity(None, "0" * 16) == 0.0
    assert phash_similarity("nothex", "0" * 16) == 0.0


class _Db:
    def __init__(self, session: Session) -> None:
        self.session = session
        self.vip_ids: list[uuid.UUID] = []
        self.account_ids: list[uuid.UUID] = []
        self.item_ids: list[uuid.UUID] = []

    def setup(self, *, threshold: float = 0.70, parody: bool = False, with_bio: bool = True):
        suffix = uuid.uuid4().hex[:8]
        vip = VIP(name="Asha Example", impersonation_threshold=threshold)
        self.session.add(vip)
        self.session.flush()
        self.vip_ids.append(vip.id)
        self.session.add(VipAlias(vip_id=vip.id, alias="Asha Example", kind=AliasKind.NAME))
        official = OfficialAccount(
            vip_id=vip.id,
            source=Source.X,
            platform_account_id=f"official-{suffix}",
            handle="asha_example",
            display_name="Asha Example",
            bio="official bio",
            bio_embedding=BIO if with_bio else None,
            avatar_phash="f" * 16,
            avatar_embedding=AVATAR,
            verified_at=NOW,
        )
        self.session.add(official)
        account = Account(
            source=Source.X,
            platform_account_id=f"suspect-{suffix}",
            handle="asha_example",
            display_name="Asha Example",
            bio="official bio",
            avatar_url="https://cdn.example.invalid/a.png",
            avatar_phash="f" * 16,
            avatar_embedding=AVATAR,
            bio_embedding=BIO,
            self_labels=["parody"] if parody else [],
            discovered_via=DiscoveredVia.AUTHORED_ITEM,
            profile_hash=f"hash-{suffix}",
        )
        self.session.add(account)
        self.session.flush()
        self.account_ids.append(account.id)
        row = AccountVipScore(
            account_id=account.id,
            vip_id=vip.id,
            state=ScoreState.PENDING_EMBEDDINGS,
            prescreen_score=0.65,
            components={
                "handle": 1.0,
                "display_name": 1.0,
                "metadata": 1.0,
                "alias_token": True,
                "metadata_signals": {"young_account": True, "follow_ratio": True, "unverified": True},
            },
            profile_hash=account.profile_hash,
            vip_config_version=vip.config_version,
            pending_since=NOW,
        )
        self.session.add(row)
        self.session.flush()
        return vip, official, account, row

    def cleanup(self) -> None:
        self.session.rollback()
        if self.item_ids:
            self.session.execute(delete(Item).where(Item.id.in_(self.item_ids)))
        if self.account_ids:
            self.session.execute(delete(AccountVipScore).where(AccountVipScore.account_id.in_(self.account_ids)))
            self.session.execute(delete(Account).where(Account.id.in_(self.account_ids)))
        if self.vip_ids:
            self.session.execute(delete(VIP).where(VIP.id.in_(self.vip_ids)))
        self.session.commit()


def _detections(session: Session, account_id: uuid.UUID) -> list[Detection]:
    return list(
        session.execute(
            select(Detection).where(Detection.account_id == account_id, Detection.detector == "impersonation")
        ).scalars()
    )


@DB_REQUIRED
def test_threshold_crossing_emits_account_detection(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        vip, _official, account, row = db.setup()
        detection = finalize_row(db_session, row, now=NOW)
        assert db_session.get(AccountVipScore, (account.id, vip.id)).state is ScoreState.SCORED
        assert detection is not None
        assert detection.scope is DetectionScope.ACCOUNT
        assert detection.account_id == account.id
        assert detection.vip_id == vip.id
        assert detection.score == pytest.approx(1.0)
        assert detection.details["components"]["avatar"] == 1.0
        assert detection.details["components"]["bio"] == 1.0
        assert detection.details["threshold"] == 0.70
        assert detection.details["discount"] == 1.0
        db_session.flush()
        assert len(_detections(db_session, account.id)) == 1
    finally:
        db.cleanup()


@DB_REQUIRED
def test_parody_discount_keeps_score_below_threshold(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        _vip, _official, account, row = db.setup(parody=True)
        detection = finalize_row(db_session, row, now=NOW)
        assert detection is None
        stored = db_session.get(AccountVipScore, (account.id, row.vip_id))
        assert stored is not None
        assert stored.score == pytest.approx(0.5)
        assert _detections(db_session, account.id) == []
    finally:
        db.cleanup()


@DB_REQUIRED
def test_missing_official_bio_zeroes_bio_component(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        _vip, _official, account, row = db.setup(with_bio=False)
        detection = finalize_row(db_session, row, now=NOW)
        assert detection is not None
        assert detection.details["components"]["bio"] == 0.0
        assert detection.score == pytest.approx(0.9)
    finally:
        db.cleanup()


@DB_REQUIRED
def test_partial_finalize_with_lowered_threshold(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        _vip, _official, account, row = db.setup(threshold=0.60)
        detection = finalize_row(db_session, row, partial=True, now=NOW)
        assert detection is not None
        assert detection.score == pytest.approx(0.65)
        assert detection.details["state"] == "partial"
        assert detection.details["components"]["avatar"] == 0.0
    finally:
        db.cleanup()


@DB_REQUIRED
def test_finalize_account_avatar_failure_partial_then_upgrade(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        vip, _official, account, _row = db.setup()
        account.avatar_embedding = None
        account.avatar_phash = None
        db_session.flush()
        emitted = finalize_account(db_session, account.id, avatar_ready=False, bio_ready=True)
        assert emitted == 0
        stored = db_session.get(AccountVipScore, (account.id, vip.id))
        assert stored is not None
        assert stored.state is ScoreState.PARTIAL
        assert stored.score == pytest.approx(0.65)
        assert stored.components["avatar"] == 0.0
        assert stored.components["bio"] == 0.0
        assert stored.components["avatar_ready"] is False
        assert stored.components["bio_ready"] is True
        assert _detections(db_session, account.id) == []

        account.avatar_embedding = AVATAR
        account.avatar_phash = "f" * 16
        db_session.flush()
        emitted = finalize_account(db_session, account.id, avatar_ready=True, bio_ready=True)
        assert emitted == 1
        db_session.refresh(stored)
        assert stored.state is ScoreState.SCORED
        assert stored.score == pytest.approx(1.0)
        assert stored.components["avatar"] == 1.0
        assert stored.components["bio"] == 1.0
        assert stored.components["avatar_ready"] is True
        assert stored.components["bio_ready"] is True
        detections = _detections(db_session, account.id)
        assert len(detections) == 1
        assert detections[0].score == pytest.approx(1.0)
        assert detections[0].details["state"] == "scored"
    finally:
        db.cleanup()


@DB_REQUIRED
def test_finalize_account_avatar_failure_partial_with_lowered_threshold(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        vip, _official, account, _row = db.setup(threshold=0.60)
        account.avatar_embedding = None
        account.avatar_phash = None
        db_session.flush()
        emitted = finalize_account(db_session, account.id, avatar_ready=False, bio_ready=True)
        assert emitted == 1
        stored = db_session.get(AccountVipScore, (account.id, vip.id))
        assert stored is not None
        assert stored.state is ScoreState.PARTIAL
        assert stored.score == pytest.approx(0.65)
        assert stored.components["avatar"] == 0.0
        assert stored.components["bio"] == 0.0
        detections = _detections(db_session, account.id)
        assert len(detections) == 1
        assert detections[0].score == pytest.approx(0.65)
        assert detections[0].details["state"] == "partial"
    finally:
        db.cleanup()


@DB_REQUIRED
def test_finalize_account_no_avatar_url_scores_not_partial(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        vip, _official, account, _row = db.setup()
        account.avatar_url = None
        account.avatar_embedding = None
        account.avatar_phash = None
        db_session.flush()
        finalize_account(db_session, account.id, avatar_ready=True, bio_ready=True)
        stored = db_session.get(AccountVipScore, (account.id, vip.id))
        assert stored is not None
        assert stored.state is ScoreState.SCORED
        assert stored.components["avatar"] == 0.0
        assert stored.score == pytest.approx(0.75)
    finally:
        db.cleanup()


@DB_REQUIRED
def test_second_finalize_claim_loses(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        _vip, _official, account, row = db.setup()
        first = finalize_row(db_session, row, now=NOW)
        second = finalize_row(db_session, row, now=NOW)
        assert first is not None
        assert second is None
        count = db_session.execute(
            select(func.count()).select_from(Detection).where(Detection.account_id == account.id)
        ).scalar_one()
        assert count == 1
    finally:
        db.cleanup()


@DB_REQUIRED
def test_account_detection_never_feeds_item_incident(db_session: Session) -> None:
    from aegis.common.models.enums import ItemType

    db = _Db(db_session)
    try:
        _vip, _official, account, row = db.setup()
        item = Item(
            source=Source.X,
            platform_item_id=f"item-{uuid.uuid4().hex}",
            dedup_key=uuid.uuid4().hex,
            item_type=ItemType.POST,
            account_id=account.id,
            url="https://example.invalid/p",
            text="hello",
            collected_at=NOW,
            raw={},
        )
        db_session.add(item)
        db_session.flush()
        db.item_ids.append(item.id)
        finalize_row(db_session, row, now=NOW)
        db_session.flush()
        scores = detector_scores(db_session, item.id)
        assert all(score.detector != "impersonation" for score in scores)
    finally:
        db.cleanup()


@DB_REQUIRED
def test_refresh_vip_components_recomputes_from_stored_embeddings(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        vip, official, account, row = db.setup(with_bio=False)
        official.avatar_embedding = None
        official.avatar_phash = None
        db_session.flush()
        finalize_row(db_session, row, now=NOW)
        stored = db_session.get(AccountVipScore, (account.id, vip.id))
        assert stored is not None
        assert stored.score == pytest.approx(0.65)

        official.avatar_embedding = AVATAR
        official.avatar_phash = "f" * 16
        official.bio_embedding = BIO
        db_session.flush()
        jobs = refresh_vip_components(db_session, vip.id)
        assert jobs == []
        db_session.refresh(stored)
        assert stored.score == pytest.approx(0.85)
        assert len(_detections(db_session, account.id)) == 1
    finally:
        db.cleanup()


@DB_REQUIRED
def test_recompute_row_readiness_matrix(db_session: Session) -> None:
    db = _Db(db_session)
    try:

        def case(components: dict[str, object], **account_changes: object):
            _vip, _official, account, row = db.setup()
            for field, value in account_changes.items():
                setattr(account, field, value)
            row.components = dict(components)
            row.state = ScoreState.SCORED
            db_session.flush()
            job = recompute_row(db_session, row, now=NOW)
            stored = db_session.get(AccountVipScore, (account.id, row.vip_id))
            assert stored is not None
            return job, stored

        base = {"handle": 1.0, "display_name": 1.0, "metadata": 1.0, "avatar": 1.0, "bio": 1.0}

        job, stored = case({**base, "avatar_ready": False, "bio_ready": True}, avatar_embedding=None, avatar_phash=None)
        assert job is None
        assert stored.state is ScoreState.PARTIAL
        assert stored.components["avatar"] == 0.0
        assert stored.components["bio"] == 0.0

        job, stored = case({**base, "avatar_ready": False, "bio_ready": True})
        assert job is None
        assert stored.state is ScoreState.PARTIAL
        assert stored.components["avatar"] == 0.0
        assert stored.components["bio"] == 0.0

        job, stored = case(
            {**base, "avatar_ready": True, "bio_ready": True},
            avatar_embedding=None,
            avatar_phash=None,
            avatar_url=None,
            bio_embedding=None,
            bio=None,
        )
        assert job is None
        assert stored.state is ScoreState.SCORED
        assert stored.components["avatar"] == 0.0
        assert stored.components["bio"] == 0.0
        assert stored.components["avatar_ready"] is True
        assert stored.components["bio_ready"] is True

        job, stored = case(dict(base), avatar_embedding=None, avatar_phash=None, avatar_url=None)
        assert job is None
        assert stored.state is ScoreState.PARTIAL
        assert stored.components["avatar"] == 0.0
        assert stored.components["bio"] == 0.0
        assert stored.components["avatar_ready"] is False
        assert stored.components["bio_ready"] is True

        job, stored = case(
            dict(base), avatar_embedding=None, avatar_phash=None, avatar_url=None, bio_embedding=None, bio=None
        )
        assert job is None
        assert stored.state is ScoreState.PARTIAL
        assert stored.components["avatar"] == 0.0
        assert stored.components["bio"] == 0.0
        assert stored.components["avatar_ready"] is False
        assert stored.components["bio_ready"] is False

        job, stored = case(dict(base))
        assert job is None
        assert stored.state is ScoreState.SCORED
        assert stored.components["avatar"] == 1.0
        assert stored.components["bio"] == 1.0
    finally:
        db.cleanup()


@DB_REQUIRED
def test_recompute_row_stored_not_ready_stays_partial_not_pending(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        _vip, _official, account, row = db.setup()
        account.avatar_embedding = None
        account.avatar_phash = None
        account.bio_embedding = None
        assert account.avatar_url
        assert account.bio
        row.components = {
            "handle": 1.0,
            "display_name": 1.0,
            "metadata": 1.0,
            "avatar": 0.0,
            "bio": 0.0,
            "avatar_ready": False,
            "bio_ready": False,
        }
        row.state = ScoreState.PARTIAL
        db_session.flush()
        job = recompute_row(db_session, row, now=NOW)
        assert job is None
        stored = db_session.get(AccountVipScore, (account.id, row.vip_id))
        assert stored is not None
        assert stored.state is ScoreState.PARTIAL
        assert stored.components["avatar"] == 0.0
        assert stored.components["bio"] == 0.0
        assert stored.components["avatar_ready"] is False
        assert stored.components["bio_ready"] is False

        _vip2, _official2, account2, row2 = db.setup()
        account2.avatar_embedding = None
        account2.avatar_phash = None
        account2.bio_embedding = None
        assert "avatar_ready" not in (row2.components or {})
        assert "bio_ready" not in (row2.components or {})
        db_session.flush()
        legacy_job = recompute_row(db_session, row2, now=NOW)
        assert legacy_job is not None
        assert legacy_job.account_id == account2.id
        stored2 = db_session.get(AccountVipScore, (account2.id, row2.vip_id))
        assert stored2 is not None
        assert stored2.state is ScoreState.PENDING_EMBEDDINGS
    finally:
        db.cleanup()


@DB_REQUIRED
def test_recompute_row_preserves_enqueue_marker_across_pending(db_session: Session) -> None:
    from aegis.detectors.impersonation.prescreen import PROFILE_JOB_ENQUEUED_MARKER, run_prescreen

    db = _Db(db_session)
    try:
        vip, _official, account, row = db.setup()
        account.avatar_embedding = None
        account.avatar_phash = None
        account.bio_embedding = None
        assert account.avatar_url
        assert account.bio
        marker = NOW.isoformat()
        row.components = {**row.components, PROFILE_JOB_ENQUEUED_MARKER: marker}
        db_session.flush()
        job = recompute_row(db_session, row, now=NOW)
        assert job is None
        db_session.refresh(row)
        assert row.state is ScoreState.PENDING_EMBEDDINGS
        assert row.components[PROFILE_JOB_ENQUEUED_MARKER] == marker
        assert "avatar_ready" not in row.components
        assert "bio_ready" not in row.components
        outcome = run_prescreen(db_session, account, [vip.id], now=NOW)
        assert outcome.jobs == []

        stale_marker = (NOW - timedelta(seconds=120)).isoformat()
        row.components = {**row.components, PROFILE_JOB_ENQUEUED_MARKER: stale_marker}
        db_session.flush()
        stale_job = recompute_row(db_session, row, now=NOW)
        assert stale_job is not None
        assert stale_job.account_id == account.id
        db_session.refresh(row)
        assert row.state is ScoreState.PENDING_EMBEDDINGS
        assert row.components[PROFILE_JOB_ENQUEUED_MARKER] == stale_marker
    finally:
        db.cleanup()


@DB_REQUIRED
def test_finalize_row_official_clears_both_scores(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        vip, _official, account, row = db.setup()
        row.score = 0.99
        verified = OfficialAccount(
            vip_id=vip.id,
            source=account.source,
            platform_account_id=account.platform_account_id,
            handle=account.handle,
            verified_at=NOW,
        )
        db_session.add(verified)
        db_session.flush()
        assert row.prescreen_score == 0.65
        detection = finalize_row(db_session, row, now=NOW)
        assert detection is None
        db_session.refresh(row)
        assert row.state is ScoreState.SCREENED_OUT
        assert row.prescreen_score is None
        assert row.score is None
        assert row.components == {"official_exclusion": True}
        assert _detections(db_session, account.id) == []
    finally:
        db.cleanup()


@DB_REQUIRED
def test_account_embedded_consumer_finalizes_committed_rows(pg_engine) -> None:
    with Session(pg_engine) as session:
        db = _Db(session)
        vip, _official, account, _row = db.setup()
        account_id = account.id
        session.commit()
    published: list = []

    async def publish(job) -> None:
        published.append(job)

    worker = AnalysisWorker(publish_media_job=publish)
    try:
        asyncio.run(
            worker.handle_account_embedded(
                {"schema": 1, "account_id": str(account_id), "avatar_ready": True, "bio_ready": True}
            )
        )
        with Session(pg_engine) as session:
            rows = _detections(session, account_id)
            assert len(rows) == 1
            assert rows[0].score == pytest.approx(1.0)
    finally:
        with Session(pg_engine) as session:
            db.cleanup()


def test_recompute_strategy_map() -> None:
    from aegis.pipeline.analysis import recompute_strategy

    assert recompute_strategy("vip.alias_added", ["aliases"]) == "batch"
    assert recompute_strategy("vip.alias_removed", ["aliases"]) == "batch"
    assert recompute_strategy("vip.official_account_added", ["official_accounts"]) == "batch"
    assert recompute_strategy("vip.reference_media_added", ["reference_media"]) == "batch"
    assert recompute_strategy("vip.domain_added", ["domains"]) == "none"
    assert recompute_strategy("vip.updated", ["domains"]) == "none"
    assert recompute_strategy("vip.updated", ["domains", "aliases"]) == "batch"
    assert recompute_strategy("vip.updated", ["impersonation_threshold"]) == "threshold"
    assert recompute_strategy("vip.updated", ["sensitivity"]) == "none"
    assert recompute_strategy("vip.updated", ["impersonation_threshold", "sensitivity"]) == "threshold"
    assert recompute_strategy("vip.updated", ["name"]) == "batch"
    assert recompute_strategy("vip.updated", None) == "batch"
    assert recompute_strategy("vip.created", None) == "none"
    assert recompute_strategy("vip.context_keyword_added", ["context_keywords"]) == "none"
    assert recompute_strategy("vip.fingerprint_added", ["fingerprints"]) == "none"
    assert recompute_strategy("vip.monitoring_paused", ["monitoring_active"]) == "none"
    assert recompute_strategy("vip.monitoring_paused", ["impersonation_threshold", "monitoring_active"]) == "threshold"
    assert recompute_strategy("vip.updated", ["aliases", "impersonation_threshold"]) == "batch"
    assert recompute_strategy("vip.alias_added", None) == "batch"
    assert recompute_strategy("vip.domain_added", None) == "none"
    assert recompute_strategy("vip.domain_removed", ["domains"]) == "none"
    assert recompute_strategy("vip.fingerprint_added", None) == "none"


@DB_REQUIRED
def test_threshold_only_recompute_emits_for_crossers(pg_engine) -> None:
    with Session(pg_engine) as session:
        db = _Db(session)
        vip, _official, account, row = db.setup(threshold=0.70)
        row.state = ScoreState.PARTIAL
        row.score = 0.65
        row.components = {"handle": 1.0, "display_name": 1.0, "metadata": 1.0, "avatar": 0.0, "bio": 0.0}
        row.pending_since = None
        row.vip_config_version = 1
        vip.impersonation_threshold = 0.60
        vip.config_version = 2
        vip_id = vip.id
        account_id = account.id
        session.commit()

    published: list = []

    async def publish(job) -> None:
        published.append(job)

    worker = AnalysisWorker(publish_media_job=publish)
    payload = {
        "schema": 1,
        "vip_id": str(vip_id),
        "config_version": 2,
        "change": "vip.updated",
        "changed_fields": ["impersonation_threshold"],
    }
    try:
        asyncio.run(worker.handle_config_recompute(payload))
        with Session(pg_engine) as session:
            detections = _detections(session, account_id)
            assert len(detections) == 1
            assert detections[0].score == pytest.approx(0.65)
            assert detections[0].details["threshold"] == 0.60
            stored = session.get(AccountVipScore, (account_id, vip_id))
            assert stored is not None
            assert stored.vip_config_version == 2
        asyncio.run(worker.handle_config_recompute(payload))
        with Session(pg_engine) as session:
            assert len(_detections(session, account_id)) == 1
    finally:
        with Session(pg_engine) as session:
            db.cleanup()


@DB_REQUIRED
def test_batch_recompute_and_official_job_first(pg_engine) -> None:
    with Session(pg_engine) as session:
        db = _Db(session)
        vip, official, account, row = db.setup()
        row.state = ScoreState.SCORED
        row.score = 1.0
        row.pending_since = None
        row.vip_config_version = 1
        account.handle = "zzzzqqqq"
        account.display_name = "Zzz Qqq"
        official.avatar_embedding = None
        official.bio_embedding = None
        vip.config_version = 2
        vip_id = vip.id
        account_id = account.id
        official_id = official.id
        session.commit()

    published: list = []

    async def publish(job) -> None:
        published.append(job)

    worker = AnalysisWorker(publish_media_job=publish)
    payload = {"schema": 1, "vip_id": str(vip_id), "config_version": 2, "change": "vip.alias_added"}
    try:
        asyncio.run(worker.handle_config_recompute(payload))
        assert published
        assert published[0].official_account_id == official_id
        with Session(pg_engine) as session:
            stored = session.get(AccountVipScore, (account_id, vip_id))
            assert stored is not None
            assert stored.vip_config_version == 2
            assert stored.components["handle"] < 0.5
    finally:
        with Session(pg_engine) as session:
            db.cleanup()


@DB_REQUIRED
def test_lock_contention_skips_batch_then_recovers(pg_engine) -> None:
    with Session(pg_engine) as session:
        db = _Db(session)
        vip, _official, account, row = db.setup()
        row.state = ScoreState.SCORED
        row.score = 0.65
        row.vip_config_version = 1
        vip.config_version = 2
        vip_id = vip.id
        account_id = account.id
        session.commit()

    published: list = []

    async def publish(job) -> None:
        published.append(job)

    worker = AnalysisWorker(publish_media_job=publish)
    payload = {"schema": 1, "vip_id": str(vip_id), "config_version": 2, "change": "vip.alias_added"}
    try:
        with vip_advisory_lock(vip_id) as acquired:
            assert acquired is True
            asyncio.run(worker.handle_config_recompute(payload))
            with Session(pg_engine) as session:
                stored = session.get(AccountVipScore, (account_id, vip_id))
                assert stored is not None
                assert stored.vip_config_version == 1
        asyncio.run(worker.handle_config_recompute(payload))
        with Session(pg_engine) as session:
            stored = session.get(AccountVipScore, (account_id, vip_id))
            assert stored is not None
            assert stored.vip_config_version == 2
    finally:
        with Session(pg_engine) as session:
            db.cleanup()


def _three_row_setup(db: _Db) -> tuple[object, list[Account]]:
    suffix = uuid.uuid4().hex[:8]
    vip = VIP(name="Asha Example", impersonation_threshold=0.70, config_version=2)
    db.session.add(vip)
    db.session.flush()
    db.vip_ids.append(vip.id)
    db.session.add(VipAlias(vip_id=vip.id, alias="Asha Example", kind=AliasKind.NAME))
    db.session.add(
        OfficialAccount(
            vip_id=vip.id,
            source=Source.X,
            platform_account_id=f"official-{suffix}",
            handle="asha_example",
            display_name="Asha Example",
            bio="official bio",
            bio_embedding=BIO,
            avatar_phash="f" * 16,
            avatar_embedding=AVATAR,
            verified_at=NOW,
        )
    )
    accounts: list[Account] = []
    for index in range(3):
        account = Account(
            source=Source.X,
            platform_account_id=f"suspect-{suffix}-{index}",
            handle="asha_example",
            display_name="Asha Example",
            bio="official bio",
            avatar_url="https://cdn.example.invalid/a.png",
            avatar_phash="f" * 16,
            avatar_embedding=AVATAR,
            bio_embedding=BIO,
            self_labels=[],
            discovered_via=DiscoveredVia.AUTHORED_ITEM,
            profile_hash=f"hash-{suffix}-{index}",
        )
        db.session.add(account)
        db.session.flush()
        db.account_ids.append(account.id)
        accounts.append(account)
        db.session.add(
            AccountVipScore(
                account_id=account.id,
                vip_id=vip.id,
                state=ScoreState.SCORED,
                prescreen_score=0.65,
                score=0.65,
                components={"handle": 1.0, "display_name": 1.0, "metadata": 1.0, "avatar": 0.0, "bio": 0.0},
                profile_hash=account.profile_hash,
                vip_config_version=1,
                scored_at=NOW,
            )
        )
    db.session.flush()
    return vip, accounts


@DB_REQUIRED
def test_batch_recompute_marks_stale_and_stops_mid_batch(db_session: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    import aegis.pipeline.impersonation as impersonation_module
    from aegis.pipeline.impersonation_jobs import _lagging_vip_ids

    db = _Db(db_session)
    try:
        vip, accounts = _three_row_setup(db)
        calls: list[uuid.UUID] = []
        original = impersonation_module.avatar_component

        def flaky(session, account, vip_id):  # type: ignore[no-untyped-def]
            calls.append(account.id)
            if len(calls) == 2:
                raise RuntimeError("embedder boom")
            return original(session, account, vip_id)

        monkeypatch.setattr(impersonation_module, "avatar_component", flaky)
        with pytest.raises(RuntimeError, match="embedder boom"):
            batch_recompute_vip(db_session, vip.id)
        db_session.expire_all()
        states = {
            account.id: db_session.get(AccountVipScore, (account.id, vip.id)).state  # type: ignore[union-attr]
            for account in accounts
        }
        assert states[calls[0]] is ScoreState.SCORED
        assert states[calls[1]] is ScoreState.STALE
        remaining = {account.id for account in accounts} - set(calls)
        assert len(remaining) == 1
        assert states[next(iter(remaining))] is ScoreState.STALE
        assert vip.id in _lagging_vip_ids(db_session)
    finally:
        db.cleanup()


@DB_REQUIRED
def test_official_fresher_batch_crash_recovers_stale_rows(db_session: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import UTC, datetime

    import aegis.pipeline.impersonation as impersonation_module
    from aegis.pipeline.impersonation_jobs import _lagging_vip_ids

    db = _Db(db_session)
    try:
        vip, accounts = _three_row_setup(db)
        refreshed_at = datetime(2026, 1, 2, tzinfo=UTC)
        official = db_session.execute(select(OfficialAccount).where(OfficialAccount.vip_id == vip.id)).scalar_one()
        official.profile_refreshed_at = refreshed_at
        for account in accounts:
            row = db_session.get(AccountVipScore, (account.id, vip.id))
            assert row is not None
            row.vip_config_version = vip.config_version
            row.scored_at = datetime(2026, 1, 1, tzinfo=UTC)
        db_session.flush()
        assert vip.id in _lagging_vip_ids(db_session)

        calls: list[uuid.UUID] = []
        original = impersonation_module.avatar_component

        def flaky(session, account, vip_id):  # type: ignore[no-untyped-def]
            calls.append(account.id)
            if len(calls) == 2:
                raise RuntimeError("embedder boom")
            return original(session, account, vip_id)

        monkeypatch.setattr(impersonation_module, "avatar_component", flaky)
        with pytest.raises(RuntimeError, match="embedder boom"):
            batch_recompute_vip(db_session, vip.id)
        monkeypatch.undo()
        db_session.expire_all()
        states = {
            account.id: db_session.get(AccountVipScore, (account.id, vip.id)).state  # type: ignore[union-attr]
            for account in accounts
        }
        assert states[calls[0]] is ScoreState.SCORED
        assert states[calls[1]] is ScoreState.STALE
        remaining = {account.id for account in accounts} - set(calls)
        assert len(remaining) == 1
        assert states[next(iter(remaining))] is ScoreState.STALE
        assert vip.id in _lagging_vip_ids(db_session)

        batch_recompute_vip(db_session, vip.id)
        db_session.expire_all()
        for account in accounts:
            row = db_session.get(AccountVipScore, (account.id, vip.id))
            assert row is not None
            assert row.state is ScoreState.SCORED
            assert row.scored_at is not None
            assert row.scored_at >= refreshed_at
        assert vip.id not in _lagging_vip_ids(db_session)
    finally:
        db.cleanup()


@DB_REQUIRED
def test_batch_recompute_happy_path_leaves_no_stale(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        vip, accounts = _three_row_setup(db)
        batch_recompute_vip(db_session, vip.id)
        db_session.expire_all()
        for account in accounts:
            row = db_session.get(AccountVipScore, (account.id, vip.id))
            assert row is not None
            assert row.state is ScoreState.SCORED
            assert row.vip_config_version == vip.config_version
    finally:
        db.cleanup()


@DB_REQUIRED
def test_reevaluate_threshold_skips_verified_official(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        vip, _official, account, row = db.setup(threshold=0.60)
        row.state = ScoreState.SCORED
        row.score = 0.65
        row.components = {"handle": 1.0, "display_name": 1.0, "metadata": 1.0, "avatar": 0.0, "bio": 0.0}
        verified = OfficialAccount(
            vip_id=vip.id,
            source=account.source,
            platform_account_id=account.platform_account_id,
            handle=account.handle,
            verified_at=NOW,
        )
        db_session.add(verified)
        row.vip_config_version = 1
        vip.config_version = 2
        db_session.flush()
        assert reevaluate_threshold(db_session, row) is None
        assert _detections(db_session, account.id) == []
        db_session.refresh(row)
        assert row.state is ScoreState.SCREENED_OUT
        assert row.score is None
        assert row.prescreen_score is None
        assert row.components == {"official_exclusion": True}
        assert row.vip_config_version == vip.config_version

        vip2, _official2, account2, row2 = db.setup(threshold=0.60)
        row2.state = ScoreState.SCORED
        row2.score = 0.65
        row2.components = {"handle": 1.0, "display_name": 1.0, "metadata": 1.0, "avatar": 0.0, "bio": 0.0}
        unverified = OfficialAccount(
            vip_id=vip2.id,
            source=account2.source,
            platform_account_id=account2.platform_account_id,
            handle=account2.handle,
            verified_at=None,
        )
        db_session.add(unverified)
        db_session.flush()
        assert reevaluate_threshold(db_session, row2) is not None
        assert len(_detections(db_session, account2.id)) == 1
    finally:
        db.cleanup()


@DB_REQUIRED
def test_threshold_reevaluate_bumps_screened_out_versions(db_session: Session) -> None:
    from aegis.pipeline.impersonation_jobs import _lagging_vip_ids

    db = _Db(db_session)
    try:
        vip, official, account, row = db.setup(threshold=0.60)
        official.profile_refreshed_at = NOW
        row.state = ScoreState.SCORED
        row.score = 0.65
        row.components = {"handle": 1.0, "display_name": 1.0, "metadata": 1.0, "avatar": 0.0, "bio": 0.0}
        row.vip_config_version = 1
        screened_account = Account(
            source=Source.X,
            platform_account_id=f"screened-{uuid.uuid4().hex[:8]}",
            handle="zzzzqqqq",
            display_name="Zzz Qqq",
            self_labels=[],
            discovered_via=DiscoveredVia.AUTHORED_ITEM,
            profile_hash="hash-screened",
        )
        db_session.add(screened_account)
        db_session.flush()
        db.account_ids.append(screened_account.id)
        db_session.add(
            AccountVipScore(
                account_id=screened_account.id,
                vip_id=vip.id,
                state=ScoreState.SCREENED_OUT,
                prescreen_score=0.01,
                components={"handle": 0.0},
                profile_hash=screened_account.profile_hash,
                vip_config_version=1,
            )
        )
        vip.config_version = 2
        db_session.flush()
        reevaluate_vip_threshold(db_session, vip.id)
        db_session.expire_all()
        scored_row = db_session.get(AccountVipScore, (account.id, vip.id))
        screened_row = db_session.get(AccountVipScore, (screened_account.id, vip.id))
        assert scored_row is not None
        assert screened_row is not None
        assert scored_row.vip_config_version == 2
        assert screened_row.vip_config_version == 2
        assert screened_row.state is ScoreState.SCREENED_OUT
        assert vip.id not in _lagging_vip_ids(db_session)
    finally:
        db.cleanup()


@DB_REQUIRED
def test_combined_pause_and_threshold_patch_uses_threshold_only(pg_engine) -> None:
    with Session(pg_engine) as session:
        db = _Db(session)
        vip, _official, account, row = db.setup(threshold=0.70)
        row.state = ScoreState.PARTIAL
        row.score = 0.65
        row.components = {"handle": 1.0, "display_name": 1.0, "metadata": 1.0, "avatar": 0.0, "bio": 0.0}
        row.pending_since = None
        row.vip_config_version = 1
        vip.impersonation_threshold = 0.60
        vip.config_version = 2
        vip_id = vip.id
        account_id = account.id
        session.commit()

    async def publish(job) -> None:
        return None

    worker = AnalysisWorker(publish_media_job=publish)
    payload = {
        "schema": 1,
        "vip_id": str(vip_id),
        "config_version": 2,
        "change": "vip.monitoring_paused",
        "changed_fields": ["impersonation_threshold", "monitoring_active"],
    }
    try:
        asyncio.run(worker.handle_config_recompute(payload))
        with Session(pg_engine) as session:
            detections = _detections(session, account_id)
            assert len(detections) == 1
            assert detections[0].score == pytest.approx(0.65)
            assert detections[0].details["components"]["avatar"] == 0.0
            stored = session.get(AccountVipScore, (account_id, vip_id))
            assert stored is not None
            assert stored.state is ScoreState.PARTIAL
            assert stored.vip_config_version == 2
    finally:
        with Session(pg_engine) as session:
            db.cleanup()


@DB_REQUIRED
def test_official_refresh_lock_held_raises(pg_engine) -> None:
    with Session(pg_engine) as session:
        db = _Db(session)
        vip, official, _account, _row = db.setup()
        vip_id = vip.id
        official_id = official.id
        session.commit()

    async def publish(job) -> None:
        return None

    worker = AnalysisWorker(publish_media_job=publish)
    payload = {"schema": 1, "official_account_id": str(official_id), "avatar_ready": True, "bio_ready": True}
    try:
        with vip_advisory_lock(vip_id) as held:
            assert held is True
            with pytest.raises(RuntimeError, match="vip lock held"):
                asyncio.run(worker.handle_account_embedded(payload))
    finally:
        with Session(pg_engine) as session:
            db.cleanup()


def test_account_embedded_handler_propagates_db_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(account_id: uuid.UUID, *, avatar_ready: bool = True, bio_ready: bool = True) -> int:
        raise RuntimeError("db down")

    monkeypatch.setattr(AnalysisWorker, "_finalize_account_rows", staticmethod(boom))
    worker = AnalysisWorker()
    with pytest.raises(RuntimeError, match="db down"):
        asyncio.run(
            worker.handle_account_embedded(
                {"schema": 1, "account_id": str(uuid.uuid4()), "avatar_ready": True, "bio_ready": True}
            )
        )


@DB_REQUIRED
def test_vip_advisory_lock_try_acquire(pg_engine) -> None:
    vip_id = uuid.uuid4()
    with vip_advisory_lock(vip_id) as first:
        assert first is True
        with vip_advisory_lock(vip_id) as second:
            assert second is False
    with vip_advisory_lock(vip_id) as third:
        assert third is True
