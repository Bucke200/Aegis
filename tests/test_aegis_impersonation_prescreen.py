"""Tests for the impersonation pre-screen (task 13.2 phase one)."""

from __future__ import annotations

import os
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from aegis.common.models.collected import Account, AccountVipScore, Item
from aegis.common.models.enums import AliasKind, DiscoveredVia, ScoreState, Source
from aegis.common.models.reference import VIP, OfficialAccount, VipAlias
from aegis.detectors.impersonation.normalize import normalize_handle
from aegis.detectors.impersonation.prescreen import (
    PRESCREEN_CAP,
    VipPrescreenContext,
    compute_profile_hash,
    prescreen_components,
    run_prescreen,
)

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

NOW = datetime(2026, 12, 12, tzinfo=UTC)


def _context(vip_id: uuid.UUID | None = None) -> VipPrescreenContext:
    aliases = ("Asha Example", "ashaexample")
    return VipPrescreenContext(
        vip_id=vip_id or uuid.uuid4(),
        vip_name="Asha Example",
        aliases=aliases,
        official_handles=("asha_example",),
        official_keys=frozenset({(Source.X, "official-1")}),
        verified_official_sources=frozenset({Source.X}),
        alias_tokens=tuple(normalize_handle(alias) for alias in aliases),
    )


def _components(context: VipPrescreenContext, **overrides: object):
    kwargs: dict[str, object] = {
        "handle": "asha_example",
        "display_name": "Asha Example",
        "created_at_platform": NOW - timedelta(days=400),
        "followers": 1000,
        "following": 900,
        "verified": True,
        "source": Source.X,
        "now": NOW,
    }
    kwargs.update(overrides)
    return prescreen_components(context=context, **kwargs)  # type: ignore[arg-type]


def test_prescreen_cap_and_metadata_formula() -> None:
    context = _context()
    young = _components(
        context,
        created_at_platform=NOW - timedelta(days=89),
        followers=10,
        following=100,
        verified=False,
    )
    assert young.metadata_signals == {"young_account": True, "follow_ratio": True, "unverified": True}
    assert young.metadata == 1.0
    old = _components(context)
    assert old.metadata == 0.0
    unknown = _components(context, created_at_platform=None, followers=None, following=None, verified=None)
    assert unknown.metadata == 0.0
    assert pytest.approx(0.65) == PRESCREEN_CAP
    assert young.prescreen_score <= PRESCREEN_CAP


def test_prescreen_alias_token_substring_rule() -> None:
    context = _context()
    assert _components(context, handle="xxashaexamplexx", display_name="Unrelated Person").alias_token is True
    assert _components(context, handle="zzzzqq", display_name="asha example fan").alias_token is True
    assert _components(context, handle="zzzzqq", display_name="Unrelated Person").alias_token is False


def test_profile_hash_composition() -> None:
    base = compute_profile_hash(
        handle="asha_example",
        display_name="Asha Example",
        bio="hello",
        avatar_url="https://cdn.example.invalid/avatar.png?v=1&size=64",
        self_labels=[],
    )
    assert base == compute_profile_hash(
        handle="asha_example",
        display_name="Asha Example",
        bio="hello",
        avatar_url="https://cdn.example.invalid/avatar.png?v=2&size=128",
        self_labels=[],
    )
    assert base != compute_profile_hash(
        handle="asha_example",
        display_name="Asha Example",
        bio="changed bio",
        avatar_url="https://cdn.example.invalid/avatar.png?v=1",
        self_labels=[],
    )
    assert base != compute_profile_hash(
        handle="other_handle",
        display_name="Asha Example",
        bio="hello",
        avatar_url="https://cdn.example.invalid/avatar.png?v=1",
        self_labels=[],
    )
    assert base != compute_profile_hash(
        handle="asha_example",
        display_name="Asha Example",
        bio="hello",
        avatar_url="https://cdn.example.invalid/other.png?v=1",
        self_labels=[],
    )
    assert base != compute_profile_hash(
        handle="asha_example",
        display_name="Asha Example",
        bio="hello",
        avatar_url="https://cdn.example.invalid/avatar.png?v=1",
        self_labels=["parody"],
    )


def test_prescreen_naive_created_at_and_future_date_ignored() -> None:
    context = _context()
    naive = _components(context, created_at_platform=datetime(2026, 12, 11, 12, 0, 0))
    assert naive.metadata_signals["young_account"] is True
    future = _components(context, created_at_platform=NOW + timedelta(days=30))
    assert future.metadata_signals["young_account"] is False
    assert future.prescreen_score >= 0.0
    assert future.handle_similarity == 1.0


def test_prescreen_components_1000_profiles_fast() -> None:
    context = _context()
    start = time.perf_counter()
    for index in range(1000):
        prescreen_components(
            handle=f"user_{index}_asha",
            display_name=f"Asha Example {index}",
            created_at_platform=NOW - timedelta(days=30 + index),
            followers=100 + index,
            following=90 + index,
            verified=False,
            source=Source.X,
            context=context,
            now=NOW,
        )
    elapsed = time.perf_counter() - start
    assert elapsed < 1.0, f"1000 prescreens took {elapsed:.3f}s"


class _Db:
    def __init__(self, session: Session) -> None:
        self.session = session
        self.vip_ids: list[uuid.UUID] = []
        self.account_ids: list[uuid.UUID] = []

    def vip(self, *, monitoring: bool = True, threshold: float = 0.70) -> VIP:
        vip = VIP(name="Asha Example", monitoring_active=monitoring, impersonation_threshold=threshold)
        self.session.add(vip)
        self.session.flush()
        self.vip_ids.append(vip.id)
        return vip

    def alias(self, vip: VIP, alias: str = "Asha Example") -> None:
        self.session.add(VipAlias(vip_id=vip.id, alias=alias, kind=AliasKind.NAME))

    def official(
        self, vip: VIP, platform_id: str | None = None, verified: bool = True, handle: str = "asha_example"
    ) -> OfficialAccount:
        if platform_id is None:
            platform_id = f"official-{uuid.uuid4().hex[:8]}"
        row = OfficialAccount(
            vip_id=vip.id,
            source=Source.X,
            platform_account_id=platform_id,
            handle=handle,
            display_name="Asha Example",
            verified_at=NOW if verified else None,
        )
        self.session.add(row)
        self.session.flush()
        return row

    def account(self, **overrides: object) -> Account:
        suffix = uuid.uuid4().hex[:8]
        kwargs: dict[str, object] = {
            "source": Source.X,
            "platform_account_id": f"acct-{suffix}",
            "handle": "asha_example",
            "display_name": "Asha Example",
            "bio": "hello",
            "created_at_platform": NOW - timedelta(days=10),
            "followers": 10,
            "following": 500,
            "verified": False,
            "self_labels": [],
            "discovered_via": DiscoveredVia.AUTHORED_ITEM,
            "profile_hash": f"hash-{suffix}",
            "avatar_url": "https://cdn.example.invalid/avatar.png",
        }
        kwargs.update(overrides)
        account = Account(**kwargs)  # type: ignore[arg-type]
        self.session.add(account)
        self.session.flush()
        self.account_ids.append(account.id)
        return account

    def score_row(self, account_id: uuid.UUID, vip_id: uuid.UUID) -> AccountVipScore:
        row = self.session.get(AccountVipScore, (account_id, vip_id))
        assert row is not None
        return row

    def cleanup(self) -> None:
        self.session.rollback()
        if self.account_ids:
            self.session.execute(delete(AccountVipScore).where(AccountVipScore.account_id.in_(self.account_ids)))
            self.session.execute(delete(Account).where(Account.id.in_(self.account_ids)))
        if self.vip_ids:
            self.session.execute(delete(VIP).where(VIP.id.in_(self.vip_ids)))
        self.session.commit()


def _committed_cache_setup(pg_engine, *, with_embeddings: bool, matching: bool) -> tuple[uuid.UUID, uuid.UUID, str]:
    suffix = uuid.uuid4().hex[:8]
    with Session(pg_engine) as session:
        vip = VIP(name="Asha Example")
        session.add(vip)
        session.flush()
        vip_id = vip.id
        session.add(VipAlias(vip_id=vip.id, alias="Asha Example", kind=AliasKind.NAME))
        session.add(
            OfficialAccount(
                vip_id=vip.id,
                source=Source.X,
                platform_account_id=f"official-{suffix}",
                handle="asha_example",
                display_name="Asha Example",
                bio_embedding=[1.0] + [0.0] * 383,
                avatar_embedding=[1.0] + [0.0] * 511,
                verified_at=NOW,
            )
        )
        account = Account(
            source=Source.X,
            platform_account_id=f"acct-{suffix}",
            handle="asha_example" if matching else "zzzzqqqq",
            display_name="Asha Example" if matching else "Zzz Qqq",
            bio="hello",
            avatar_url="https://cdn.example.invalid/avatar.png",
            avatar_phash="f" * 16 if with_embeddings else None,
            avatar_embedding=([1.0] + [0.0] * 511) if with_embeddings else None,
            bio_embedding=([1.0] + [0.0] * 383) if with_embeddings else None,
            created_at_platform=NOW - timedelta(days=10),
            followers=10,
            following=500,
            verified=False,
            self_labels=[],
            discovered_via=DiscoveredVia.AUTHORED_ITEM,
            profile_hash=f"hash-{suffix}",
        )
        session.add(account)
        session.commit()
        return account.id, vip_id, account.profile_hash


def _committed_cleanup(pg_engine, account_id: uuid.UUID | None, vip_id: uuid.UUID | None) -> None:
    with Session(pg_engine) as session:
        session.rollback()
        if account_id is not None:
            session.execute(delete(AccountVipScore).where(AccountVipScore.account_id == account_id))
            session.execute(delete(Account).where(Account.id == account_id))
        if vip_id is not None:
            session.execute(delete(VIP).where(VIP.id == vip_id))
        session.commit()


@DB_REQUIRED
def test_cache_updated_after_refresh_recompute_to_scored(pg_engine) -> None:
    from aegis.detectors.impersonation.prescreen import (
        _screen_cache_lookup,
        clear_prescreen_cache,
        note_profile_job_published,
        store_prescreen_cache_entries,
    )
    from aegis.pipeline.impersonation import batch_recompute_vip, refresh_vip_components

    clear_prescreen_cache()
    account_id, vip_id, profile_hash = _committed_cache_setup(pg_engine, with_embeddings=True, matching=True)
    try:
        with Session(pg_engine) as session:
            account = session.get(Account, account_id)
            assert account is not None
            outcome = run_prescreen(session, account, [vip_id])
            session.commit()
            store_prescreen_cache_entries(outcome.cache_entries)
            assert len(outcome.jobs) == 1
        with Session(pg_engine) as session:
            note_profile_job_published(session, account_id)
            session.commit()
        hit, pending, _enqueued = _screen_cache_lookup(account_id, vip_id, profile_hash, 1)
        assert hit is True
        assert pending is True

        with Session(pg_engine) as session:
            jobs = refresh_vip_components(session, vip_id)
            session.commit()
            assert jobs == []
            stored = session.get(AccountVipScore, (account_id, vip_id))
            assert stored is not None
            assert stored.state is ScoreState.SCORED
        hit, pending, _enqueued = _screen_cache_lookup(account_id, vip_id, profile_hash, 1)
        assert hit is True
        assert pending is False

        with Session(pg_engine) as session:
            account = session.get(Account, account_id)
            assert account is not None
            assert run_prescreen(session, account, [vip_id]).jobs == []

        with Session(pg_engine) as session:
            vip = session.get(VIP, vip_id)
            assert vip is not None
            vip.config_version = 2
            session.commit()
        with Session(pg_engine) as session:
            batch_recompute_vip(session, vip_id)
        hit, pending, _enqueued = _screen_cache_lookup(account_id, vip_id, profile_hash, 1)
        assert hit is True
        assert pending is False
    finally:
        clear_prescreen_cache()
        _committed_cleanup(pg_engine, account_id, vip_id)


@DB_REQUIRED
def test_cache_updated_after_refresh_recompute_to_pending(pg_engine) -> None:
    from aegis.detectors.impersonation.prescreen import (
        _screen_cache_lookup,
        clear_prescreen_cache,
        store_prescreen_cache_entries,
    )
    from aegis.pipeline.impersonation import refresh_vip_components

    clear_prescreen_cache()
    account_id, vip_id, profile_hash = _committed_cache_setup(pg_engine, with_embeddings=False, matching=False)
    try:
        with Session(pg_engine) as session:
            account = session.get(Account, account_id)
            assert account is not None
            outcome = run_prescreen(session, account, [vip_id])
            session.commit()
            store_prescreen_cache_entries(outcome.cache_entries)
            assert outcome.jobs == []
            stored = session.get(AccountVipScore, (account_id, vip_id))
            assert stored is not None
            assert stored.state is ScoreState.SCREENED_OUT
        hit, pending, _enqueued = _screen_cache_lookup(account_id, vip_id, profile_hash, 1)
        assert hit is True
        assert pending is False

        with Session(pg_engine) as session:
            jobs = refresh_vip_components(session, vip_id)
            session.commit()
            assert len(jobs) == 1
            stored = session.get(AccountVipScore, (account_id, vip_id))
            assert stored is not None
            assert stored.state is ScoreState.PENDING_EMBEDDINGS
        hit, pending, _enqueued = _screen_cache_lookup(account_id, vip_id, profile_hash, 1)
        assert hit is True
        assert pending is True

        with Session(pg_engine) as session:
            account = session.get(Account, account_id)
            assert account is not None
            assert len(run_prescreen(session, account, [vip_id]).jobs) == 1
    finally:
        clear_prescreen_cache()
        _committed_cleanup(pg_engine, account_id, vip_id)


@DB_REQUIRED
def test_cache_enqueued_at_syncs_from_db_marker(pg_engine) -> None:
    from aegis.detectors.impersonation.prescreen import (
        PROFILE_JOB_ENQUEUED_MARKER,
        _screen_cache_lookup,
        clear_prescreen_cache,
        marker_epoch,
        note_profile_job_published,
        note_screen_recomputed,
        store_prescreen_cache_entries,
    )

    clear_prescreen_cache()
    account_id, vip_id, profile_hash = _committed_cache_setup(pg_engine, with_embeddings=True, matching=True)
    try:
        with Session(pg_engine) as session:
            account = session.get(Account, account_id)
            assert account is not None
            outcome = run_prescreen(session, account, [vip_id])
            session.commit()
            store_prescreen_cache_entries(outcome.cache_entries)
            assert len(outcome.jobs) == 1
        old_marker_at = datetime.now(UTC) - timedelta(hours=1)
        with Session(pg_engine) as session:
            note_profile_job_published(session, account_id, now=old_marker_at)
            session.commit()
        _hit, pending, enqueued_at = _screen_cache_lookup(account_id, vip_id, profile_hash, 1)
        assert pending is True
        assert enqueued_at is not None
        assert enqueued_at < datetime.now(UTC).timestamp() - 60

        fresh_marker = datetime.now(UTC).isoformat()
        with Session(pg_engine) as session:
            row = session.get(AccountVipScore, (account_id, vip_id))
            assert row is not None
            row.components = {**row.components, PROFILE_JOB_ENQUEUED_MARKER: fresh_marker}
            session.commit()
        fresh_epoch = marker_epoch(fresh_marker)
        assert fresh_epoch is not None
        note_screen_recomputed(account_id, vip_id, pending=True, enqueued_at=fresh_epoch)
        _hit, _pending, synced = _screen_cache_lookup(account_id, vip_id, profile_hash, 1)
        assert synced == fresh_epoch

        note_screen_recomputed(account_id, vip_id, pending=True, enqueued_at=old_marker_at.timestamp())
        _hit, _pending, still = _screen_cache_lookup(account_id, vip_id, profile_hash, 1)
        assert still == fresh_epoch

        with Session(pg_engine) as session:
            account = session.get(Account, account_id)
            assert account is not None
            assert run_prescreen(session, account, [vip_id]).jobs == []
    finally:
        clear_prescreen_cache()
        _committed_cleanup(pg_engine, account_id, vip_id)


@DB_REQUIRED
def test_official_account_is_excluded(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        vip = db.vip()
        db.alias(vip)
        official = db.official(vip, platform_id="official-1")
        account = db.account(platform_account_id=official.platform_account_id)
        db_session.flush()
        jobs = run_prescreen(db_session, account, [vip.id], now=NOW).jobs
        row = db.score_row(account.id, vip.id)
        assert jobs == []
        assert row.state is ScoreState.SCREENED_OUT
        assert row.components == {"official_exclusion": True}
    finally:
        db.cleanup()


@DB_REQUIRED
def test_unverified_official_does_not_suppress_prescreen(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        vip = db.vip()
        db.alias(vip)
        official = db.official(vip, platform_id="unverified-1", verified=False)
        account = db.account(platform_account_id=official.platform_account_id)
        db_session.flush()
        jobs = run_prescreen(db_session, account, [vip.id], now=NOW).jobs
        row = db.score_row(account.id, vip.id)
        assert row.components != {"official_exclusion": True}
        assert row.prescreen_score is not None
        assert row.state is ScoreState.PENDING_EMBEDDINGS
        assert len(jobs) == 1
    finally:
        db.cleanup()


@DB_REQUIRED
def test_unverified_official_handle_excluded_from_reference_set(db_session: Session) -> None:
    from aegis.detectors.impersonation.prescreen import load_vip_context

    db = _Db(db_session)
    try:
        vip = db.vip()
        db.alias(vip)
        db.official(vip, handle="asha_example", verified=True)
        db.official(vip, handle="unverified_only_handle", verified=False)
        db_session.flush()
        context = load_vip_context(db_session, vip)
        assert context.official_handles == ("asha_example",)
        result = _components(context, handle="unverified_only_handle", display_name="Unrelated Person")
        assert result.handle_similarity < 1.0
    finally:
        db.cleanup()


@DB_REQUIRED
def test_prescreen_db_hit_pending_reenqueues_job(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        vip = db.vip()
        db.alias(vip)
        db.official(vip)
        account = db.account()
        db_session.flush()
        first_jobs = run_prescreen(db_session, account, [vip.id], now=NOW).jobs
        assert len(first_jobs) == 1
        second_jobs = run_prescreen(db_session, account, [vip.id], now=NOW).jobs
        assert len(second_jobs) == 1
        assert second_jobs[0].account_id == account.id
        rows = list(
            db_session.execute(select(AccountVipScore).where(AccountVipScore.account_id == account.id)).scalars()
        )
        assert len(rows) == 1
        assert rows[0].state is ScoreState.PENDING_EMBEDDINGS
    finally:
        db.cleanup()


@DB_REQUIRED
def test_prescreen_db_hit_marker_gates_reenqueue(db_session: Session) -> None:
    from aegis.detectors.impersonation.prescreen import (
        PROFILE_JOB_ENQUEUED_MARKER,
        note_profile_job_published,
    )

    db = _Db(db_session)
    try:
        vip = db.vip()
        db.alias(vip)
        db.official(vip)
        account = db.account()
        db_session.flush()
        assert len(run_prescreen(db_session, account, [vip.id], now=NOW).jobs) == 1
        row = db.score_row(account.id, vip.id)
        assert PROFILE_JOB_ENQUEUED_MARKER not in row.components

        note_profile_job_published(db_session, account.id, now=NOW)
        db_session.flush()
        assert PROFILE_JOB_ENQUEUED_MARKER in db.score_row(account.id, vip.id).components
        assert run_prescreen(db_session, account, [vip.id], now=NOW).jobs == []

        stale = db.score_row(account.id, vip.id)
        stale.components = {
            **stale.components,
            PROFILE_JOB_ENQUEUED_MARKER: (NOW - timedelta(seconds=120)).isoformat(),
        }
        db_session.flush()
        assert len(run_prescreen(db_session, account, [vip.id], now=NOW).jobs) == 1
    finally:
        db.cleanup()


@DB_REQUIRED
def test_alias_token_bypasses_low_score(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        vip = db.vip()
        db.alias(vip)
        db.official(vip)
        account = db.account(
            handle="xxashaexamplexx",
            display_name="Totally Unrelated",
            created_at_platform=NOW - timedelta(days=400),
            followers=5000,
            following=10,
            verified=True,
        )
        db_session.flush()
        jobs = run_prescreen(db_session, account, [vip.id], now=NOW).jobs
        row = db.score_row(account.id, vip.id)
        assert row.state is ScoreState.PENDING_EMBEDDINGS
        assert row.components["alias_token"] is True
        assert row.pending_since == NOW
        assert len(jobs) == 1
        assert jobs[0].account_id == account.id
        assert jobs[0].url == "https://cdn.example.invalid/avatar.png"
        assert jobs[0].official_account_id is None
    finally:
        db.cleanup()


@DB_REQUIRED
def test_threshold_edge_is_inclusive(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        vip = db.vip()
        db.alias(vip)
        db.official(vip)
        account = db.account(
            handle="zzzzqqqq",
            display_name="Zzz Qqq",
            created_at_platform=NOW - timedelta(days=400),
            followers=5000,
            following=10,
            verified=True,
        )
        db_session.flush()
        context = _context(vip.id)
        exact = _components(
            context,
            handle=account.handle,
            display_name=account.display_name,
            created_at_platform=account.created_at_platform,
            followers=account.followers,
            following=account.following,
            verified=account.verified,
            source=account.source,
        )
        jobs = run_prescreen(db_session, account, [vip.id], now=NOW, threshold=exact.prescreen_score).jobs
        if exact.prescreen_score > 0:
            assert db.score_row(account.id, vip.id).state is ScoreState.PENDING_EMBEDDINGS
            assert len(jobs) == 1
        else:
            jobs = run_prescreen(db_session, account, [vip.id], now=NOW, threshold=0.0).jobs
            assert db.score_row(account.id, vip.id).state is ScoreState.PENDING_EMBEDDINGS
            assert len(jobs) == 1
    finally:
        db.cleanup()


@DB_REQUIRED
def test_screened_out_below_threshold(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        vip = db.vip()
        db.alias(vip)
        db.official(vip)
        account = db.account(
            handle="zzzzqqqq",
            display_name="Zzz Qqq",
            created_at_platform=NOW - timedelta(days=400),
            followers=5000,
            following=10,
            verified=True,
        )
        db_session.flush()
        jobs = run_prescreen(db_session, account, [vip.id], now=NOW).jobs
        row = db.score_row(account.id, vip.id)
        assert jobs == []
        assert row.state is ScoreState.SCREENED_OUT
        assert row.prescreen_score is not None
        assert row.prescreen_score < 0.35
        assert row.pending_since is None
    finally:
        db.cleanup()


@DB_REQUIRED
def test_short_circuit_and_hash_change_represcreen(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        vip = db.vip()
        db.alias(vip)
        db.official(vip)
        account = db.account()
        db_session.flush()
        first_jobs = run_prescreen(db_session, account, [vip.id], now=NOW).jobs
        assert len(first_jobs) == 1
        first_components = dict(db.score_row(account.id, vip.id).components)

        account.handle = "zzzzqqqq"
        db_session.flush()
        second_jobs = run_prescreen(db_session, account, [vip.id], now=NOW).jobs
        assert len(second_jobs) == 1
        assert db.score_row(account.id, vip.id).components == first_components

        account.profile_hash = "hash-changed"
        account.display_name = "Zzz Qqq"
        account.verified = True
        account.created_at_platform = NOW - timedelta(days=400)
        account.following = 10
        db_session.flush()
        third_jobs = run_prescreen(db_session, account, [vip.id], now=NOW).jobs
        row = db.score_row(account.id, vip.id)
        assert third_jobs == []
        assert row.profile_hash == "hash-changed"
        assert row.components != first_components
        assert row.state is ScoreState.SCREENED_OUT
    finally:
        db.cleanup()


@DB_REQUIRED
def test_multi_vip_rows_and_inactive_vip_skipped(db_session: Session) -> None:
    db = _Db(db_session)
    try:
        vip_a = db.vip()
        db.alias(vip_a)
        db.official(vip_a)
        vip_b = VIP(name="Meera Solvane", monitoring_active=True)
        db_session.add(vip_b)
        db_session.flush()
        db.vip_ids.append(vip_b.id)
        db.alias(vip_b, "Meera Solvane")
        db.official(vip_b, platform_id="official-2", handle="zzzzqqqq")
        inactive = db.vip(monitoring=False)
        db.alias(inactive)
        db.official(inactive)
        account = db.account()
        db_session.flush()
        jobs = run_prescreen(db_session, account, [vip_a.id, vip_b.id, inactive.id], now=NOW).jobs
        rows = list(
            db_session.execute(select(AccountVipScore).where(AccountVipScore.account_id == account.id)).scalars()
        )
        assert {row.vip_id for row in rows} == {vip_a.id, vip_b.id}
        assert db.score_row(account.id, vip_a.id).state is ScoreState.PENDING_EMBEDDINGS
        assert db.score_row(account.id, vip_b.id).state is ScoreState.SCREENED_OUT
        assert len(jobs) == 1
    finally:
        db.cleanup()


@DB_REQUIRED
def test_pending_for_three_vips_publishes_one_job_and_finalizes_all(db_session: Session) -> None:
    from aegis.pipeline.impersonation import finalize_account

    db = _Db(db_session)
    try:
        vips = []
        for _index in range(3):
            vip = db.vip()
            db.alias(vip)
            db.official(vip)
            vips.append(vip)
        account = db.account()
        db_session.flush()
        jobs = run_prescreen(db_session, account, [vip.id for vip in vips], now=NOW).jobs
        assert len(jobs) == 1
        assert jobs[0].account_id == account.id
        finalize_account(db_session, account.id, avatar_ready=True, bio_ready=True)
        rows = list(
            db_session.execute(select(AccountVipScore).where(AccountVipScore.account_id == account.id)).scalars()
        )
        assert len(rows) == 3
        assert all(row.state is ScoreState.SCORED for row in rows)
    finally:
        db.cleanup()


@DB_REQUIRED
def test_normalizer_persists_avatar_url_and_hashes_it(db_session: Session) -> None:
    import json

    from aegis.collectors.synthetic import SyntheticConfig, generate
    from aegis.common.schemas import compute_dedup_key
    from aegis.pipeline.normalizer import Normalizer

    suffix = uuid.uuid4().hex[:8]
    account_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        template = generate(
            SyntheticConfig(seed=71, campaign_accounts=1, impersonators=0, leaks=0, hinglish_threats=0, criticism=0)
        )[0]
        payload = json.loads(template.model_dump_json())
        payload["platform_item_id"] = f"avatar-{suffix}-1"
        payload["dedup_key"] = compute_dedup_key(Source.REPLAY, payload["platform_item_id"])
        payload["author"]["avatar_url"] = "https://cdn.example.invalid/one.png"
        first = Normalizer().normalize(db_session, payload)
        account = db_session.get(Account, uuid.UUID(first.account_id))
        assert account is not None
        assert account.avatar_url == "https://cdn.example.invalid/one.png"
        first_hash = account.profile_hash
        account_ids.append(account.id)
        item_ids.append(uuid.UUID(first.item_id))

        payload["platform_item_id"] = f"avatar-{suffix}-2"
        payload["dedup_key"] = compute_dedup_key(Source.REPLAY, payload["platform_item_id"])
        payload["author"]["avatar_url"] = "https://cdn.example.invalid/two.png"
        second = Normalizer().normalize(db_session, payload)
        item_ids.append(uuid.UUID(second.item_id))
        db_session.refresh(account)
        assert account.avatar_url == "https://cdn.example.invalid/two.png"
        assert account.profile_hash != first_hash
    finally:
        db_session.rollback()
        if item_ids:
            db_session.execute(delete(Item).where(Item.id.in_(item_ids)))
        if account_ids:
            db_session.execute(delete(AccountVipScore).where(AccountVipScore.account_id.in_(account_ids)))
            db_session.execute(delete(Account).where(Account.id.in_(account_ids)))
        db_session.commit()


@DB_REQUIRED
def test_normalizer_hash_ignores_followers_and_avatar_query(db_session: Session) -> None:
    import copy
    import json

    from aegis.collectors.synthetic import SyntheticConfig, generate
    from aegis.common.schemas import compute_dedup_key
    from aegis.pipeline.normalizer import Normalizer

    suffix = uuid.uuid4().hex[:8]
    account_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        template = generate(
            SyntheticConfig(seed=71, campaign_accounts=1, impersonators=0, leaks=0, hinglish_threats=0, criticism=0)
        )[0]
        base_payload = json.loads(template.model_dump_json())

        def run(index: int, **author_overrides: object) -> str:
            payload = copy.deepcopy(base_payload)
            payload["platform_item_id"] = f"hashvol-{suffix}-{index}"
            payload["dedup_key"] = compute_dedup_key(Source.REPLAY, payload["platform_item_id"])
            payload["author"].update(author_overrides)
            normalized = Normalizer().normalize(db_session, payload)
            item_ids.append(uuid.UUID(normalized.item_id))
            account = db_session.get(Account, uuid.UUID(normalized.account_id))
            assert account is not None
            if account.id not in account_ids:
                account_ids.append(account.id)
            return normalized.account_id

        first_account = run(1, avatar_url="https://cdn.example.invalid/one.png?v=1", followers=10, following=5)
        account = db_session.get(Account, uuid.UUID(first_account))
        assert account is not None
        first_hash = account.profile_hash
        assert first_hash == compute_profile_hash(
            handle=account.handle,
            display_name=account.display_name,
            bio=account.bio,
            avatar_url="https://cdn.example.invalid/one.png?v=1",
            self_labels=list(account.self_labels or []),
        )

        run(2, avatar_url="https://cdn.example.invalid/one.png?v=2", followers=999, following=5)
        db_session.refresh(account)
        assert account.profile_hash == first_hash
        assert account.followers == 999

        run(3, avatar_url="https://cdn.example.invalid/two.png?v=1", followers=999, following=5)
        db_session.refresh(account)
        assert account.profile_hash != first_hash
    finally:
        db_session.rollback()
        if item_ids:
            db_session.execute(delete(Item).where(Item.id.in_(item_ids)))
        if account_ids:
            db_session.execute(delete(AccountVipScore).where(AccountVipScore.account_id.in_(account_ids)))
            db_session.execute(delete(Account).where(Account.id.in_(account_ids)))
        db_session.commit()


@DB_REQUIRED
def test_normalizer_same_hash_avatar_query_change_updates_stored_url(db_session: Session) -> None:
    import copy
    import json

    from aegis.collectors.synthetic import SyntheticConfig, generate
    from aegis.common.schemas import compute_dedup_key
    from aegis.pipeline.normalizer import Normalizer

    suffix = uuid.uuid4().hex[:8]
    account_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        template = generate(
            SyntheticConfig(seed=71, campaign_accounts=1, impersonators=0, leaks=0, hinglish_threats=0, criticism=0)
        )[0]
        base_payload = json.loads(template.model_dump_json())

        def run(index: int, **author_overrides: object) -> Account:
            payload = copy.deepcopy(base_payload)
            payload["platform_item_id"] = f"avatarq-{suffix}-{index}"
            payload["dedup_key"] = compute_dedup_key(Source.REPLAY, payload["platform_item_id"])
            payload["author"].update(author_overrides)
            normalized = Normalizer().normalize(db_session, payload)
            item_ids.append(uuid.UUID(normalized.item_id))
            account = db_session.get(Account, uuid.UUID(normalized.account_id))
            assert account is not None
            if account.id not in account_ids:
                account_ids.append(account.id)
            return account

        account = run(1, avatar_url="https://cdn.example.invalid/one.png?v=1")
        first_hash = account.profile_hash
        first_created = account.created_at_platform
        refreshed = run(
            2,
            avatar_url="https://cdn.example.invalid/one.png?v=2",
            created_at="2030-01-01T00:00:00Z",
        )
        assert refreshed.id == account.id
        db_session.refresh(refreshed)
        assert refreshed.avatar_url == "https://cdn.example.invalid/one.png?v=2"
        assert refreshed.profile_hash == first_hash
        if first_created is None:
            assert refreshed.created_at_platform is not None
            filled_created = refreshed.created_at_platform
            again = run(3, avatar_url="https://cdn.example.invalid/one.png?v=2", created_at="2031-01-01T00:00:00Z")
            db_session.refresh(again)
            assert again.created_at_platform == filled_created
            assert again.profile_hash == first_hash
        else:
            assert refreshed.created_at_platform == first_created
    finally:
        db_session.rollback()
        if item_ids:
            db_session.execute(delete(Item).where(Item.id.in_(item_ids)))
        if account_ids:
            db_session.execute(delete(AccountVipScore).where(AccountVipScore.account_id.in_(account_ids)))
            db_session.execute(delete(Account).where(Account.id.in_(account_ids)))
        db_session.commit()


@DB_REQUIRED
def test_manual_profile_runs_prescreen_and_publishes_job(pg_engine) -> None:
    import asyncio
    import json as json_module

    from sqlalchemy.orm import Session as PgSession

    from aegis.collectors.manual.service import ManualSubmissionService
    from aegis.common.models.enums import SubmissionKind, SubmissionStatus, UserRole
    from aegis.common.models.ops import User
    from aegis.common.models.submissions import Submission
    from aegis.common.topology import MEDIA_ANALYZE

    suffix = uuid.uuid4().hex[:8]
    user_id: uuid.UUID | None = None
    vip_id: uuid.UUID | None = None
    account_after: uuid.UUID | None = None
    with PgSession(pg_engine) as session:
        user = User(email=f"manual-{suffix}@example.test", password_hash="x", role=UserRole.ANALYST)
        session.add(user)
        session.flush()
        user_id = user.id
        vip = VIP(name="Asha Example")
        session.add(vip)
        session.flush()
        vip_id = vip.id
        session.add(VipAlias(vip_id=vip.id, alias="Asha Example", kind=AliasKind.NAME))
        session.add(
            OfficialAccount(
                vip_id=vip.id,
                source=Source.X,
                platform_account_id=f"official-{suffix}",
                handle="asha_example",
                verified_at=NOW,
            )
        )
        submission = Submission(
            url=f"https://x.com/xxashaexamplexx{suffix}",
            normalized_url=f"https://x.com/xxashaexamplexx{suffix}",
            kind=SubmissionKind.PROFILE,
            submitted_by=user.id,
            vip_id=vip.id,
            status=SubmissionStatus.QUEUED,
            analyst_text="profile bio text",
            item_dedup_key=f"manual-{suffix}",
        )
        session.add(submission)
        session.flush()
        submission_id = submission.id
        session.commit()

    published: list[tuple[str, bytes]] = []

    class FakeProducer:
        async def publish_raw(self, queue_name: str, body: bytes, **kwargs: object) -> None:
            published.append((queue_name, body))

    from aegis.common.db import session_scope

    service = ManualSubmissionService(session_scope_factory=session_scope, producer=FakeProducer())
    try:
        result = asyncio.run(service.process_submission(submission_id))
        assert result is SubmissionStatus.PUBLISHED
        media_publishes = [body for queue, body in published if queue == MEDIA_ANALYZE]
        assert len(media_publishes) == 1
        job_payload = json_module.loads(media_publishes[0].decode())
        assert job_payload["kind"] == "account_profile"
        account_after = uuid.UUID(job_payload["account_id"])
        with PgSession(pg_engine) as session:
            rows = list(
                session.execute(
                    select(AccountVipScore).where(
                        AccountVipScore.account_id == account_after, AccountVipScore.vip_id == vip_id
                    )
                ).scalars()
            )
            assert len(rows) == 1
            assert rows[0].state is ScoreState.PENDING_EMBEDDINGS
    finally:
        with PgSession(pg_engine) as session:
            if account_after is not None:
                session.execute(delete(AccountVipScore).where(AccountVipScore.account_id == account_after))
                session.execute(delete(Account).where(Account.id == account_after))
            session.execute(delete(Submission).where(Submission.id == submission_id))
            if vip_id is not None:
                session.execute(delete(VIP).where(VIP.id == vip_id))
            if user_id is not None:
                session.execute(delete(User).where(User.id == user_id))
            session.commit()


@DB_REQUIRED
def test_prepare_throughput_prescreen_within_ten_percent(
    db_session: Session, pg_engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aegis.common.models.collected import ItemVip
    from aegis.common.models.enums import ItemType, MatchSource
    from aegis.detectors.mentions import MentionResolver, load_vip_configs
    from aegis.pipeline import analysis as analysis_module
    from aegis.pipeline.analysis import prepare_analysis

    db = _Db(db_session)
    item_ids: list[uuid.UUID] = []
    try:
        vip = db.vip()
        db.alias(vip)
        db.official(vip)
        account = db.account()
        item = Item(
            source=Source.X,
            platform_item_id=f"timing-{uuid.uuid4().hex}",
            dedup_key=uuid.uuid4().hex,
            item_type=ItemType.POST,
            account_id=account.id,
            url="https://example.invalid/timing",
            text="Asha Example spoke today",
            collected_at=NOW,
            raw={},
        )
        db_session.add(item)
        db_session.flush()
        item_ids.append(item.id)
        db_session.add(ItemVip(item_id=item.id, vip_id=vip.id, match_confidence=1.0, match_source=MatchSource.ALIAS))
        db_session.commit()
        vip_id = vip.id
        item_id = item.id

        with Session(pg_engine) as session:
            resolver = MentionResolver(load_vip_configs(session))

        iterations = 200

        def timed() -> float:
            from aegis.detectors.impersonation.prescreen import store_prescreen_cache_entries

            start = time.perf_counter()
            for _ in range(iterations):
                with Session(pg_engine) as session:
                    context = prepare_analysis(session, {"item_id": str(item_id)}, resolver=resolver)
                    session.commit()
                    if context is not None:
                        store_prescreen_cache_entries(context.prescreen_cache_entries)
            return time.perf_counter() - start

        assert vip_id is not None
        warmup = timed()
        del warmup
        on_times: list[float] = []
        off_times: list[float] = []

        def prescreen_off(*a: object, **k: object) -> object:
            from aegis.detectors.impersonation.prescreen import PrescreenOutcome

            return PrescreenOutcome()

        for round_index in range(3):
            if round_index % 2 == 0:
                on_times.append(timed())
                monkeypatch.setattr(analysis_module, "run_prescreen", prescreen_off)
                off_times.append(timed())
                monkeypatch.undo()
            else:
                monkeypatch.setattr(analysis_module, "run_prescreen", prescreen_off)
                off_times.append(timed())
                monkeypatch.undo()
                on_times.append(timed())
        assert min(on_times) <= min(off_times) * 1.10 + 0.05, (
            f"prepare with prescreen {min(on_times):.3f}s vs without {min(off_times):.3f}s"
        )
    finally:
        db_session.rollback()
        if item_ids:
            db_session.execute(delete(Item).where(Item.id.in_(item_ids)))
            db_session.commit()
        db.cleanup()


def test_screen_cache_is_bounded_fifo() -> None:
    from aegis.detectors.impersonation.prescreen import (
        _SCREEN_CACHE,
        PrescreenCacheEntry,
        clear_prescreen_cache,
        store_prescreen_cache_entries,
    )

    clear_prescreen_cache()
    try:
        entries = [
            PrescreenCacheEntry(account_id=uuid.uuid4(), vip_id=uuid.uuid4(), profile_hash="hash", config_version=1)
            for _ in range(10002)
        ]
        store_prescreen_cache_entries(entries)
        assert len(_SCREEN_CACHE) == 10000
        assert (entries[0].account_id, entries[0].vip_id) not in _SCREEN_CACHE
        assert (entries[-1].account_id, entries[-1].vip_id) in _SCREEN_CACHE
    finally:
        clear_prescreen_cache()


@DB_REQUIRED
def test_prescreen_cache_not_populated_on_rollback(db_session: Session) -> None:
    from aegis.detectors.impersonation.prescreen import _screen_cache_hit, clear_prescreen_cache

    clear_prescreen_cache()
    db = _Db(db_session)
    try:
        vip = db.vip()
        db.alias(vip)
        db.official(vip)
        account = db.account()
        db_session.flush()
        outcome = run_prescreen(db_session, account, [vip.id], now=NOW)
        assert len(outcome.jobs) == 1
        assert _screen_cache_hit(account.id, vip.id, account.profile_hash, vip.config_version) is False
        db_session.rollback()

        vip2 = db.vip()
        db.alias(vip2)
        db.official(vip2)
        account2 = db.account()
        db_session.flush()
        outcome2 = run_prescreen(db_session, account2, [vip2.id], now=NOW)
        assert len(outcome2.jobs) == 1
        assert db.score_row(account2.id, vip2.id).state is ScoreState.PENDING_EMBEDDINGS
    finally:
        clear_prescreen_cache()
        db.cleanup()


@DB_REQUIRED
def test_cache_hit_prepare_issues_no_account_vip_scores_statements(pg_engine) -> None:
    from sqlalchemy import event

    from aegis.common.models.collected import ItemVip
    from aegis.common.models.enums import ItemType, MatchSource
    from aegis.detectors.impersonation.prescreen import clear_prescreen_cache
    from aegis.pipeline.analysis import AnalysisWorker, VipConfigCache

    clear_prescreen_cache()
    suffix = uuid.uuid4().hex[:8]
    vip_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    item_id: uuid.UUID | None = None
    try:
        with Session(pg_engine) as session:
            vip = VIP(name="Asha Example")
            session.add(vip)
            session.flush()
            vip_id = vip.id
            session.add(VipAlias(vip_id=vip.id, alias="Asha Example", kind=AliasKind.NAME))
            session.add(
                OfficialAccount(
                    vip_id=vip.id,
                    source=Source.X,
                    platform_account_id=f"official-{suffix}",
                    handle="asha_example",
                    verified_at=NOW,
                )
            )
            account = Account(
                source=Source.X,
                platform_account_id=f"acct-{suffix}",
                handle="asha_example",
                display_name="Asha Example",
                bio="hello",
                followers=10,
                following=500,
                verified=False,
                self_labels=[],
                discovered_via=DiscoveredVia.AUTHORED_ITEM,
                profile_hash=f"hash-{suffix}",
                avatar_url="https://cdn.example.invalid/avatar.png",
            )
            session.add(account)
            session.flush()
            account_id = account.id
            item = Item(
                source=Source.X,
                platform_item_id=f"cachehit-{suffix}",
                dedup_key=uuid.uuid4().hex,
                item_type=ItemType.POST,
                account_id=account.id,
                url="https://example.invalid/cachehit",
                text="Asha Example spoke today",
                collected_at=NOW,
                raw={},
            )
            session.add(item)
            session.flush()
            item_id = item.id
            session.add(ItemVip(item_id=item.id, vip_id=vip.id, match_confidence=1.0, match_source=MatchSource.ALIAS))
            session.commit()

        worker = AnalysisWorker(vip_config_cache=VipConfigCache(ttl_seconds=3600.0))
        first = worker._prepare({"item_id": str(item_id)})
        assert first is not None

        statements: list[str] = []

        def count_score_statements(conn, cursor, statement, parameters, context, executemany) -> None:
            if "account_vip_scores" in statement:
                statements.append(statement)

        event.listen(pg_engine, "before_cursor_execute", count_score_statements)
        try:
            second = worker._prepare({"item_id": str(item_id)})
        finally:
            event.remove(pg_engine, "before_cursor_execute", count_score_statements)
        assert second is not None
        assert statements == []
    finally:
        clear_prescreen_cache()
        with Session(pg_engine) as session:
            session.rollback()
            if item_id is not None:
                session.execute(delete(Item).where(Item.id == item_id))
            if account_id is not None:
                session.execute(delete(AccountVipScore).where(AccountVipScore.account_id == account_id))
                session.execute(delete(Account).where(Account.id == account_id))
            if vip_id is not None:
                session.execute(delete(VIP).where(VIP.id == vip_id))
            session.commit()


@DB_REQUIRED
def test_prepare_publish_failure_reenqueues_pending_job_on_retry(pg_engine) -> None:
    import asyncio

    from aegis.common.models.collected import ItemVip
    from aegis.common.models.enums import ItemType, MatchSource
    from aegis.detectors.impersonation.prescreen import clear_prescreen_cache
    from aegis.pipeline.analysis import AnalysisWorker, VipConfigCache

    clear_prescreen_cache()
    suffix = uuid.uuid4().hex[:8]
    vip_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    item_id: uuid.UUID | None = None
    calls = 0
    published: list = []

    async def flaky_publish(job) -> None:  # type: ignore[no-untyped-def]
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("broker down")
        published.append(job)

    try:
        with Session(pg_engine) as session:
            vip = VIP(name="Asha Example")
            session.add(vip)
            session.flush()
            vip_id = vip.id
            session.add(VipAlias(vip_id=vip.id, alias="Asha Example", kind=AliasKind.NAME))
            session.add(
                OfficialAccount(
                    vip_id=vip.id,
                    source=Source.X,
                    platform_account_id=f"official-{suffix}",
                    handle="asha_example",
                    verified_at=NOW,
                )
            )
            account = Account(
                source=Source.X,
                platform_account_id=f"acct-{suffix}",
                handle="asha_example",
                display_name="Asha Example",
                bio="hello",
                followers=10,
                following=500,
                verified=False,
                self_labels=[],
                discovered_via=DiscoveredVia.AUTHORED_ITEM,
                profile_hash=f"hash-{suffix}",
                avatar_url="https://cdn.example.invalid/avatar.png",
            )
            session.add(account)
            session.flush()
            account_id = account.id
            item = Item(
                source=Source.X,
                platform_item_id=f"retry-{suffix}",
                dedup_key=uuid.uuid4().hex,
                item_type=ItemType.POST,
                account_id=account.id,
                url="https://example.invalid/retry",
                text="Asha Example spoke today",
                collected_at=NOW,
                raw={},
            )
            session.add(item)
            session.flush()
            item_id = item.id
            session.add(ItemVip(item_id=item.id, vip_id=vip.id, match_confidence=1.0, match_source=MatchSource.ALIAS))
            session.commit()

        worker = AnalysisWorker(vip_config_cache=VipConfigCache(ttl_seconds=3600.0), publish_media_job=flaky_publish)
        first = worker._prepare({"item_id": str(item_id)})
        assert first is not None
        assert len(first.account_profile_jobs) == 1
        with pytest.raises(RuntimeError, match="broker down"):
            asyncio.run(worker._publish_account_profile_jobs(first.account_profile_jobs))

        second = worker._prepare({"item_id": str(item_id)})
        assert second is not None
        assert len(second.account_profile_jobs) == 1
        asyncio.run(worker._publish_account_profile_jobs(second.account_profile_jobs))
        assert calls == 2
        assert len(published) == 1
        assert published[0].account_id == account_id
        third = worker._prepare({"item_id": str(item_id)})
        assert third is not None
        assert third.account_profile_jobs == []
        assert calls == 2
        with Session(pg_engine) as session:
            rows = list(
                session.execute(
                    select(AccountVipScore).where(
                        AccountVipScore.account_id == account_id, AccountVipScore.vip_id == vip_id
                    )
                ).scalars()
            )
            assert len(rows) == 1
            assert rows[0].state is ScoreState.PENDING_EMBEDDINGS
    finally:
        clear_prescreen_cache()
        with Session(pg_engine) as session:
            session.rollback()
            if item_id is not None:
                session.execute(delete(Item).where(Item.id == item_id))
            if account_id is not None:
                session.execute(delete(AccountVipScore).where(AccountVipScore.account_id == account_id))
                session.execute(delete(Account).where(Account.id == account_id))
            if vip_id is not None:
                session.execute(delete(VIP).where(VIP.id == vip_id))
            session.commit()


@DB_REQUIRED
def test_cache_hit_after_finalize_does_not_reenqueue(pg_engine) -> None:
    import asyncio

    from aegis.common.models.collected import ItemVip
    from aegis.common.models.enums import ItemType, MatchSource
    from aegis.detectors.impersonation.prescreen import clear_prescreen_cache
    from aegis.pipeline.analysis import AnalysisWorker, VipConfigCache
    from aegis.pipeline.impersonation import finalize_account

    clear_prescreen_cache()
    suffix = uuid.uuid4().hex[:8]
    vip_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    item_id: uuid.UUID | None = None
    calls = 0

    async def publish(job) -> None:  # type: ignore[no-untyped-def]
        nonlocal calls
        calls += 1

    try:
        with Session(pg_engine) as session:
            vip = VIP(name="Asha Example")
            session.add(vip)
            session.flush()
            vip_id = vip.id
            session.add(VipAlias(vip_id=vip.id, alias="Asha Example", kind=AliasKind.NAME))
            session.add(
                OfficialAccount(
                    vip_id=vip.id,
                    source=Source.X,
                    platform_account_id=f"official-{suffix}",
                    handle="asha_example",
                    verified_at=NOW,
                )
            )
            account = Account(
                source=Source.X,
                platform_account_id=f"acct-{suffix}",
                handle="asha_example",
                display_name="Asha Example",
                bio="hello",
                followers=10,
                following=500,
                verified=False,
                self_labels=[],
                discovered_via=DiscoveredVia.AUTHORED_ITEM,
                profile_hash=f"hash-{suffix}",
                avatar_url="https://cdn.example.invalid/avatar.png",
            )
            session.add(account)
            session.flush()
            account_id = account.id
            item = Item(
                source=Source.X,
                platform_item_id=f"fin-{suffix}",
                dedup_key=uuid.uuid4().hex,
                item_type=ItemType.POST,
                account_id=account.id,
                url="https://example.invalid/fin",
                text="Asha Example spoke today",
                collected_at=NOW,
                raw={},
            )
            session.add(item)
            session.flush()
            item_id = item.id
            session.add(ItemVip(item_id=item.id, vip_id=vip.id, match_confidence=1.0, match_source=MatchSource.ALIAS))
            session.commit()

        worker = AnalysisWorker(vip_config_cache=VipConfigCache(ttl_seconds=3600.0), publish_media_job=publish)
        first = worker._prepare({"item_id": str(item_id)})
        assert first is not None
        assert len(first.account_profile_jobs) == 1
        asyncio.run(worker._publish_account_profile_jobs(first.account_profile_jobs))
        assert calls == 1

        with Session(pg_engine) as session:
            finalize_account(session, account_id, avatar_ready=True, bio_ready=True)
            session.commit()
            stored = session.get(AccountVipScore, (account_id, vip_id))
            assert stored is not None
            assert stored.state is ScoreState.SCORED

        second = worker._prepare({"item_id": str(item_id)})
        assert second is not None
        assert second.account_profile_jobs == []
        assert calls == 1
    finally:
        clear_prescreen_cache()
        with Session(pg_engine) as session:
            session.rollback()
            if item_id is not None:
                session.execute(delete(Item).where(Item.id == item_id))
            if account_id is not None:
                session.execute(delete(AccountVipScore).where(AccountVipScore.account_id == account_id))
                session.execute(delete(Account).where(Account.id == account_id))
            if vip_id is not None:
                session.execute(delete(VIP).where(VIP.id == vip_id))
            session.commit()


@DB_REQUIRED
def test_manual_profile_prescreens_only_submitted_vip(pg_engine) -> None:
    import asyncio
    import json as json_module

    from sqlalchemy.orm import Session as PgSession

    from aegis.collectors.manual.service import ManualSubmissionService
    from aegis.common.db import session_scope
    from aegis.common.models.enums import SubmissionKind, SubmissionStatus, UserRole
    from aegis.common.models.ops import User
    from aegis.common.models.submissions import Submission
    from aegis.common.topology import MEDIA_ANALYZE

    suffix = uuid.uuid4().hex[:8]
    user_id: uuid.UUID | None = None
    vip_a_id: uuid.UUID | None = None
    vip_b_id: uuid.UUID | None = None
    account_after: uuid.UUID | None = None
    with PgSession(pg_engine) as session:
        user = User(email=f"manual-{suffix}@example.test", password_hash="x", role=UserRole.ANALYST)
        session.add(user)
        session.flush()
        user_id = user.id
        vip_a = VIP(name="Asha Example")
        session.add(vip_a)
        session.flush()
        vip_a_id = vip_a.id
        session.add(VipAlias(vip_id=vip_a.id, alias="Asha Example", kind=AliasKind.NAME))
        session.add(
            OfficialAccount(
                vip_id=vip_a.id,
                source=Source.X,
                platform_account_id=f"official-a-{suffix}",
                handle="asha_example",
                verified_at=NOW,
            )
        )
        vip_b = VIP(name="Meera Solvane")
        session.add(vip_b)
        session.flush()
        vip_b_id = vip_b.id
        session.add(VipAlias(vip_id=vip_b.id, alias="Meera Solvane", kind=AliasKind.NAME))
        session.add(
            OfficialAccount(
                vip_id=vip_b.id,
                source=Source.X,
                platform_account_id=f"official-b-{suffix}",
                handle="meera_example",
                verified_at=NOW,
            )
        )
        submission = Submission(
            url=f"https://x.com/xxashaexamplexx{suffix}",
            normalized_url=f"https://x.com/xxashaexamplexx{suffix}",
            kind=SubmissionKind.PROFILE,
            submitted_by=user.id,
            vip_id=vip_a.id,
            status=SubmissionStatus.QUEUED,
            analyst_text="profile bio text",
            item_dedup_key=f"manual-{suffix}",
        )
        session.add(submission)
        session.flush()
        submission_id = submission.id
        session.commit()

    published: list[tuple[str, bytes]] = []

    class FakeProducer:
        async def publish_raw(self, queue_name: str, body: bytes, **kwargs: object) -> None:
            published.append((queue_name, body))

    service = ManualSubmissionService(session_scope_factory=session_scope, producer=FakeProducer())
    try:
        result = asyncio.run(service.process_submission(submission_id))
        assert result is SubmissionStatus.PUBLISHED
        media_publishes = [body for queue, body in published if queue == MEDIA_ANALYZE]
        assert len(media_publishes) == 1
        account_after = uuid.UUID(json_module.loads(media_publishes[0].decode())["account_id"])
        with PgSession(pg_engine) as session:
            rows_a = list(
                session.execute(
                    select(AccountVipScore).where(
                        AccountVipScore.account_id == account_after, AccountVipScore.vip_id == vip_a_id
                    )
                ).scalars()
            )
            rows_b = list(
                session.execute(
                    select(AccountVipScore).where(
                        AccountVipScore.account_id == account_after, AccountVipScore.vip_id == vip_b_id
                    )
                ).scalars()
            )
            assert len(rows_a) == 1
            assert rows_a[0].state is ScoreState.PENDING_EMBEDDINGS
            assert rows_b == []
    finally:
        with PgSession(pg_engine) as session:
            if account_after is not None:
                session.execute(delete(AccountVipScore).where(AccountVipScore.account_id == account_after))
                session.execute(delete(Account).where(Account.id == account_after))
            session.execute(delete(Submission).where(Submission.id == submission_id))
            if vip_a_id is not None:
                session.execute(delete(VIP).where(VIP.id == vip_a_id))
            if vip_b_id is not None:
                session.execute(delete(VIP).where(VIP.id == vip_b_id))
            if user_id is not None:
                session.execute(delete(User).where(User.id == user_id))
            session.commit()


@DB_REQUIRED
def test_manual_profile_without_vip_id_prescreens_alias_token_match(pg_engine) -> None:
    import asyncio
    import json as json_module

    from sqlalchemy.orm import Session as PgSession

    from aegis.collectors.manual.service import ManualSubmissionService
    from aegis.common.db import session_scope
    from aegis.common.models.enums import SubmissionKind, SubmissionStatus, UserRole
    from aegis.common.models.ops import User
    from aegis.common.models.submissions import Submission
    from aegis.common.topology import MEDIA_ANALYZE

    suffix = uuid.uuid4().hex[:8]
    user_id: uuid.UUID | None = None
    vip_a_id: uuid.UUID | None = None
    vip_b_id: uuid.UUID | None = None
    account_after: uuid.UUID | None = None
    with PgSession(pg_engine) as session:
        user = User(email=f"manual-{suffix}@example.test", password_hash="x", role=UserRole.ANALYST)
        session.add(user)
        session.flush()
        user_id = user.id
        vip_a = VIP(name="Asha Example")
        session.add(vip_a)
        session.flush()
        vip_a_id = vip_a.id
        session.add(VipAlias(vip_id=vip_a.id, alias="Asha Example", kind=AliasKind.NAME))
        session.add(
            OfficialAccount(
                vip_id=vip_a.id,
                source=Source.X,
                platform_account_id=f"official-a-{suffix}",
                handle="asha_example",
                verified_at=NOW,
            )
        )
        vip_b = VIP(name="Meera Solvane")
        session.add(vip_b)
        session.flush()
        vip_b_id = vip_b.id
        session.add(VipAlias(vip_id=vip_b.id, alias="Meera Solvane", kind=AliasKind.NAME))
        session.add(
            OfficialAccount(
                vip_id=vip_b.id,
                source=Source.X,
                platform_account_id=f"official-b-{suffix}",
                handle="meera_example",
                verified_at=NOW,
            )
        )
        submission = Submission(
            url=f"https://x.com/xxashaexamplexx{suffix}",
            normalized_url=f"https://x.com/xxashaexamplexx{suffix}",
            kind=SubmissionKind.PROFILE,
            submitted_by=user.id,
            vip_id=None,
            status=SubmissionStatus.QUEUED,
            analyst_text="profile bio text",
            item_dedup_key=f"manual-{suffix}",
        )
        session.add(submission)
        session.flush()
        submission_id = submission.id
        session.commit()

    published: list[tuple[str, bytes]] = []

    class FakeProducer:
        async def publish_raw(self, queue_name: str, body: bytes, **kwargs: object) -> None:
            published.append((queue_name, body))

    service = ManualSubmissionService(session_scope_factory=session_scope, producer=FakeProducer())
    try:
        result = asyncio.run(service.process_submission(submission_id))
        assert result is SubmissionStatus.PUBLISHED
        media_publishes = [body for queue, body in published if queue == MEDIA_ANALYZE]
        assert len(media_publishes) == 1
        account_after = uuid.UUID(json_module.loads(media_publishes[0].decode())["account_id"])
        with PgSession(pg_engine) as session:
            rows_a = list(
                session.execute(
                    select(AccountVipScore).where(
                        AccountVipScore.account_id == account_after, AccountVipScore.vip_id == vip_a_id
                    )
                ).scalars()
            )
            rows_b = list(
                session.execute(
                    select(AccountVipScore).where(
                        AccountVipScore.account_id == account_after, AccountVipScore.vip_id == vip_b_id
                    )
                ).scalars()
            )
            assert len(rows_a) == 1
            assert rows_a[0].state is ScoreState.PENDING_EMBEDDINGS
            assert rows_b == []
    finally:
        with PgSession(pg_engine) as session:
            if account_after is not None:
                session.execute(delete(AccountVipScore).where(AccountVipScore.account_id == account_after))
                session.execute(delete(Account).where(Account.id == account_after))
            session.execute(delete(Submission).where(Submission.id == submission_id))
            if vip_a_id is not None:
                session.execute(delete(VIP).where(VIP.id == vip_a_id))
            if vip_b_id is not None:
                session.execute(delete(VIP).where(VIP.id == vip_b_id))
            if user_id is not None:
                session.execute(delete(User).where(User.id == user_id))
            session.commit()


@DB_REQUIRED
def test_manual_profile_without_vip_id_or_token_creates_no_rows(pg_engine) -> None:
    import asyncio

    from sqlalchemy.orm import Session as PgSession

    from aegis.collectors.manual.service import ManualSubmissionService
    from aegis.common.db import session_scope
    from aegis.common.models.enums import SubmissionKind, SubmissionStatus, UserRole
    from aegis.common.models.ops import User
    from aegis.common.models.submissions import Submission
    from aegis.common.topology import MEDIA_ANALYZE

    suffix = uuid.uuid4().hex[:8]
    user_id: uuid.UUID | None = None
    vip_id: uuid.UUID | None = None
    account_after: uuid.UUID | None = None
    with PgSession(pg_engine) as session:
        user = User(email=f"manual-{suffix}@example.test", password_hash="x", role=UserRole.ANALYST)
        session.add(user)
        session.flush()
        user_id = user.id
        vip = VIP(name="Asha Example")
        session.add(vip)
        session.flush()
        vip_id = vip.id
        session.add(VipAlias(vip_id=vip.id, alias="Asha Example", kind=AliasKind.NAME))
        session.add(
            OfficialAccount(
                vip_id=vip.id,
                source=Source.X,
                platform_account_id=f"official-{suffix}",
                handle="asha_example",
                verified_at=NOW,
            )
        )
        submission = Submission(
            url=f"https://x.com/plainprofile{suffix}",
            normalized_url=f"https://x.com/plainprofile{suffix}",
            kind=SubmissionKind.PROFILE,
            submitted_by=user.id,
            vip_id=None,
            status=SubmissionStatus.QUEUED,
            analyst_text="profile bio text",
            item_dedup_key=f"manual-{suffix}",
        )
        session.add(submission)
        session.flush()
        submission_id = submission.id
        session.commit()

    published: list[tuple[str, bytes]] = []

    class FakeProducer:
        async def publish_raw(self, queue_name: str, body: bytes, **kwargs: object) -> None:
            published.append((queue_name, body))

    service = ManualSubmissionService(session_scope_factory=session_scope, producer=FakeProducer())
    try:
        result = asyncio.run(service.process_submission(submission_id))
        assert result is SubmissionStatus.PUBLISHED
        assert [body for queue, body in published if queue == MEDIA_ANALYZE] == []
        with PgSession(pg_engine) as session:
            stored_submission = session.get(Submission, submission_id)
            assert stored_submission is not None
            account_after = stored_submission.account_id
            assert account_after is not None
            assert session.get(Account, account_after) is not None
            rows = list(
                session.execute(select(AccountVipScore).where(AccountVipScore.account_id == account_after)).scalars()
            )
            assert rows == []
    finally:
        with PgSession(pg_engine) as session:
            if account_after is not None:
                session.execute(delete(AccountVipScore).where(AccountVipScore.account_id == account_after))
                session.execute(delete(Account).where(Account.id == account_after))
            session.execute(delete(Submission).where(Submission.id == submission_id))
            if vip_id is not None:
                session.execute(delete(VIP).where(VIP.id == vip_id))
            if user_id is not None:
                session.execute(delete(User).where(User.id == user_id))
            session.commit()
