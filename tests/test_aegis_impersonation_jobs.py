"""Tests for the impersonation scheduler jobs (WP-25)."""

from __future__ import annotations

import asyncio
import os
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from aegis.common.jobs import JOBS
from aegis.common.models.collected import Account, AccountVipScore
from aegis.common.models.enums import AliasKind, DiscoveredVia, ScoreState, Source
from aegis.common.models.incidents import Detection
from aegis.common.models.reference import VIP, OfficialAccount, VipAlias
from aegis.common.scheduler import Every, HourlyAt
from aegis.pipeline.impersonation_jobs import finalize_timed_out_pending, sweep_lagging_vips

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
AVATAR = [1.0] + [0.0] * 511
BIO = [1.0] + [0.0] * 383


def test_impersonation_jobs_registered() -> None:
    by_name = {job.name: job for job in JOBS}
    assert (
        by_name["impersonation.pending_timeout"].target
        == "aegis.pipeline.impersonation_jobs.finalize_timed_out_pending"
    )
    schedule = by_name["impersonation.pending_timeout"].schedule
    assert isinstance(schedule, Every)
    assert schedule.seconds == 60
    sweep = by_name["impersonation.config_sweep"]
    assert sweep.target == "aegis.pipeline.impersonation_jobs.sweep_lagging_vips"
    assert isinstance(sweep.schedule, HourlyAt)
    assert sweep.schedule.minute == 7


class _Db:
    def __init__(self, session: Session) -> None:
        self.session = session
        self.vip_ids: list[uuid.UUID] = []
        self.account_ids: list[uuid.UUID] = []

    def pending_row(
        self,
        *,
        threshold: float = 0.60,
        pending_since: datetime,
        state=ScoreState.PENDING_EMBEDDINGS,
        row_version: int = 1,
        vip_version: int = 1,
    ):
        suffix = uuid.uuid4().hex[:8]
        vip = VIP(name="Asha Example", impersonation_threshold=threshold, config_version=vip_version)
        self.session.add(vip)
        self.session.flush()
        self.vip_ids.append(vip.id)
        self.session.add(VipAlias(vip_id=vip.id, alias="Asha Example", kind=AliasKind.NAME))
        self.session.add(
            OfficialAccount(
                vip_id=vip.id,
                source=Source.X,
                platform_account_id=f"official-{suffix}",
                handle="asha_example",
                display_name="Asha Example",
                bio_embedding=BIO,
                avatar_phash="f" * 16,
                avatar_embedding=AVATAR,
                verified_at=NOW,
            )
        )
        account = Account(
            source=Source.X,
            platform_account_id=f"suspect-{suffix}",
            handle="asha_example",
            display_name="Asha Example",
            bio="official bio",
            avatar_embedding=AVATAR,
            bio_embedding=BIO,
            discovered_via=DiscoveredVia.AUTHORED_ITEM,
            profile_hash=f"hash-{suffix}",
        )
        self.session.add(account)
        self.session.flush()
        self.account_ids.append(account.id)
        row = AccountVipScore(
            account_id=account.id,
            vip_id=vip.id,
            state=state,
            prescreen_score=0.65,
            score=0.65 if state is not ScoreState.PENDING_EMBEDDINGS else None,
            components={"handle": 1.0, "display_name": 1.0, "metadata": 1.0, "avatar": 0.0, "bio": 0.0},
            profile_hash=account.profile_hash,
            vip_config_version=row_version,
            pending_since=pending_since if state is ScoreState.PENDING_EMBEDDINGS else None,
            scored_at=NOW if state is not ScoreState.PENDING_EMBEDDINGS else None,
        )
        self.session.add(row)
        self.session.flush()
        return vip, account, row

    def cleanup(self) -> None:
        self.session.rollback()
        if self.account_ids:
            self.session.execute(delete(AccountVipScore).where(AccountVipScore.account_id.in_(self.account_ids)))
            self.session.execute(delete(Account).where(Account.id.in_(self.account_ids)))
        if self.vip_ids:
            self.session.execute(delete(VIP).where(VIP.id.in_(self.vip_ids)))
        self.session.commit()


@DB_REQUIRED
def test_pending_timeout_finalizes_only_aged_rows(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        _vip, account, _row = db.pending_row(pending_since=NOW - timedelta(minutes=11))
        _vip2, _account2, fresh_row = db.pending_row(pending_since=NOW - timedelta(minutes=2))
        count = finalize_timed_out_pending(now=NOW, session=db_session)
        assert count == 1
        aged = db_session.get(AccountVipScore, (account.id, _row.vip_id))
        assert aged is not None
        assert aged.state is ScoreState.PARTIAL
        assert aged.score == pytest.approx(0.65)
        db_session.refresh(fresh_row)
        assert fresh_row.state is ScoreState.PENDING_EMBEDDINGS
        detections = list(db_session.execute(select(Detection).where(Detection.account_id == account.id)).scalars())
        assert len(detections) == 1
    finally:
        db.cleanup()


@DB_REQUIRED
def test_config_sweep_includes_official_fresher_than_rows(pg_engine) -> None:
    from aegis.pipeline.impersonation_jobs import _lagging_vip_ids

    refreshed_at = datetime(2026, 1, 2, tzinfo=UTC)
    with Session(pg_engine) as session:
        db = _Db(session)
        vip, account, row = db.pending_row(
            pending_since=None,
            state=ScoreState.SCORED,
            row_version=5,
            vip_version=5,
        )
        row.scored_at = datetime(2026, 1, 1, tzinfo=UTC)
        official = session.execute(select(OfficialAccount).where(OfficialAccount.vip_id == vip.id)).scalar_one()
        official.profile_refreshed_at = refreshed_at
        vip_id = vip.id
        account_id = account.id
        session.commit()
    published: list = []

    async def publish(job) -> None:
        published.append(job)

    try:
        with Session(pg_engine) as session:
            assert vip_id in _lagging_vip_ids(session)
        swept = asyncio.run(sweep_lagging_vips(publish_job=publish))
        assert swept >= 1
        assert published == []
        with Session(pg_engine) as session:
            stored = session.get(AccountVipScore, (account_id, vip_id))
            assert stored is not None
            assert stored.state is ScoreState.SCORED
            assert stored.scored_at is not None
            assert stored.scored_at >= refreshed_at
            assert vip_id not in _lagging_vip_ids(session)
    finally:
        with Session(pg_engine) as session:
            db.cleanup()


@DB_REQUIRED
def test_config_sweep_never_stamped_official_keeps_vip_lagging_until_stamped(pg_engine) -> None:
    from aegis.pipeline.impersonation_jobs import _lagging_vip_ids

    with Session(pg_engine) as session:
        db = _Db(session)
        vip, account, row = db.pending_row(
            pending_since=None,
            state=ScoreState.SCORED,
            row_version=5,
            vip_version=5,
        )
        row.scored_at = datetime(2026, 1, 1, tzinfo=UTC)
        official = session.execute(select(OfficialAccount).where(OfficialAccount.vip_id == vip.id)).scalar_one()
        assert official.profile_refreshed_at is None
        assert official.avatar_embedding is not None
        assert official.bio_embedding is not None
        vip_id = vip.id
        account_id = account.id
        official_id = official.id
        session.commit()
    published: list = []

    async def publish(job) -> None:
        published.append(job)

    try:
        with Session(pg_engine) as session:
            assert vip_id in _lagging_vip_ids(session)
        assert asyncio.run(sweep_lagging_vips(publish_job=publish)) >= 1
        assert published == []
        with Session(pg_engine) as session:
            stamped = session.get(OfficialAccount, official_id)
            assert stamped is not None
            assert stamped.profile_refreshed_at is not None
            stored = session.get(AccountVipScore, (account_id, vip_id))
            assert stored is not None
            assert stored.state is ScoreState.SCORED
            assert stored.scored_at is not None
            assert stored.scored_at >= stamped.profile_refreshed_at
            assert vip_id not in _lagging_vip_ids(session)
    finally:
        with Session(pg_engine) as session:
            db.cleanup()


@DB_REQUIRED
def test_config_sweep_unstampable_official_enqueues_job_without_stamping(pg_engine) -> None:
    from aegis.pipeline.impersonation_jobs import _lagging_vip_ids

    with Session(pg_engine) as session:
        db = _Db(session)
        vip, account, row = db.pending_row(
            pending_since=None,
            state=ScoreState.SCORED,
            row_version=5,
            vip_version=5,
        )
        row.scored_at = datetime(2026, 1, 1, tzinfo=UTC)
        official = session.execute(select(OfficialAccount).where(OfficialAccount.vip_id == vip.id)).scalar_one()
        official.bio = "official bio text"
        official.bio_embedding = None
        official.avatar_embedding = None
        official.avatar_phash = None
        official.profile_refreshed_at = None
        vip_id = vip.id
        official_id = official.id
        session.commit()
    published: list = []

    async def publish(job) -> None:
        published.append(job)

    try:
        assert asyncio.run(sweep_lagging_vips(publish_job=publish)) >= 1
        assert len(published) == 1
        assert published[0].official_account_id == official_id
        with Session(pg_engine) as session:
            stamped = session.get(OfficialAccount, official_id)
            assert stamped is not None
            assert stamped.profile_refreshed_at is None
            assert vip_id in _lagging_vip_ids(session)
    finally:
        with Session(pg_engine) as session:
            db.cleanup()


@DB_REQUIRED
def test_config_sweep_nothing_to_embed_official_stamps_without_job(pg_engine) -> None:
    from aegis.pipeline.impersonation_jobs import _lagging_vip_ids

    with Session(pg_engine) as session:
        db = _Db(session)
        vip, account, row = db.pending_row(
            pending_since=None,
            state=ScoreState.SCORED,
            row_version=5,
            vip_version=5,
        )
        row.scored_at = datetime(2026, 1, 1, tzinfo=UTC)
        official = session.execute(select(OfficialAccount).where(OfficialAccount.vip_id == vip.id)).scalar_one()
        official.bio = None
        official.bio_embedding = None
        official.avatar_embedding = None
        official.avatar_phash = None
        official.avatar_object_key = None
        official.profile_refreshed_at = None
        vip_id = vip.id
        account_id = account.id
        official_id = official.id
        session.commit()
    published: list = []

    async def publish(job) -> None:
        published.append(job)

    try:
        assert asyncio.run(sweep_lagging_vips(publish_job=publish)) >= 1
        assert published == []
        with Session(pg_engine) as session:
            stamped = session.get(OfficialAccount, official_id)
            assert stamped is not None
            assert stamped.profile_refreshed_at is not None
            assert vip_id not in _lagging_vip_ids(session)
            stored = session.get(AccountVipScore, (account_id, vip_id))
            assert stored is not None
            assert stored.state is ScoreState.SCORED
    finally:
        with Session(pg_engine) as session:
            db.cleanup()


@DB_REQUIRED
def test_config_sweep_capped_official_cooldown_controls_eligibility(pg_engine) -> None:
    from aegis.pipeline.impersonation_jobs import _lagging_vip_ids

    now = datetime.now(UTC)
    with Session(pg_engine) as session:
        db = _Db(session)
        fresh_vip, fresh_account, fresh_row = db.pending_row(
            pending_since=None, state=ScoreState.SCORED, row_version=5, vip_version=5
        )
        fresh_row.scored_at = datetime(2026, 1, 1, tzinfo=UTC)
        fresh_official = session.execute(
            select(OfficialAccount).where(OfficialAccount.vip_id == fresh_vip.id)
        ).scalar_one()
        fresh_official.bio = "official bio text"
        fresh_official.bio_embedding = None
        fresh_official.avatar_embedding = None
        fresh_official.embedding_failures = 3
        fresh_official.embedding_last_attempt_at = now - timedelta(hours=1)
        fresh_official.profile_refreshed_at = None

        stale_vip, _stale_account, stale_row = db.pending_row(
            pending_since=None, state=ScoreState.SCORED, row_version=5, vip_version=5
        )
        stale_row.scored_at = datetime(2026, 1, 1, tzinfo=UTC)
        stale_official = session.execute(
            select(OfficialAccount).where(OfficialAccount.vip_id == stale_vip.id)
        ).scalar_one()
        stale_official.bio = "official bio text"
        stale_official.bio_embedding = None
        stale_official.avatar_embedding = None
        stale_official.embedding_failures = 3
        stale_official.embedding_last_attempt_at = now - timedelta(hours=25)
        stale_official.profile_refreshed_at = None
        fresh_vip_id = fresh_vip.id
        stale_vip_id = stale_vip.id
        fresh_scored_at = fresh_row.scored_at
        fresh_account_id = fresh_account.id
        stale_official_id = stale_official.id
        fresh_official_id = fresh_official.id
        session.commit()
    published: list = []

    async def publish(job) -> None:
        published.append(job)

    try:
        with Session(pg_engine) as session:
            lagging = _lagging_vip_ids(session)
            assert fresh_vip_id not in lagging
            assert stale_vip_id in lagging
        asyncio.run(sweep_lagging_vips(publish_job=publish))
        assert [job.official_account_id for job in published] == [stale_official_id]
        with Session(pg_engine) as session:
            stale = session.get(OfficialAccount, stale_official_id)
            assert stale is not None
            assert stale.embedding_failures == 0
            assert stale.profile_refreshed_at is None
            fresh = session.get(OfficialAccount, fresh_official_id)
            assert fresh is not None
            assert fresh.embedding_failures == 3
            fresh_row_after = session.get(AccountVipScore, (fresh_account_id, fresh_vip_id))
            assert fresh_row_after is not None
            assert fresh_row_after.scored_at == fresh_scored_at
    finally:
        with Session(pg_engine) as session:
            db.cleanup()


@DB_REQUIRED
def test_config_sweeper_picks_up_lagging_vip(pg_engine) -> None:
    with Session(pg_engine) as session:
        db = _Db(session)
        vip, account, row = db.pending_row(
            pending_since=None,
            state=ScoreState.SCORED,
            row_version=3,
            vip_version=5,
        )
        vip_id = vip.id
        account_id = account.id
        session.commit()
    published: list = []

    async def publish(job) -> None:
        published.append(job)

    try:
        swept = asyncio.run(sweep_lagging_vips(publish_job=publish))
        assert swept >= 1
        assert published == []
        with Session(pg_engine) as session:
            stored = session.get(AccountVipScore, (account_id, vip_id))
            assert stored is not None
            assert stored.vip_config_version == 5
            assert stored.state is ScoreState.SCORED
    finally:
        with Session(pg_engine) as session:
            db.cleanup()
