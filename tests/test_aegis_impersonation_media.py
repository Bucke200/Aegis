"""Tests for the media worker's account_profile handling (WP-25 phase 25b)."""

from __future__ import annotations

import os
import sys
import types
import uuid
from io import BytesIO
from pathlib import Path
from typing import Any

import httpx
import pytest
from PIL import Image
from sqlalchemy import delete
from sqlalchemy.orm import Session

from aegis.common.config import Settings
from aegis.common.events import AccountEmbeddedEvent
from aegis.common.models.collected import Account
from aegis.common.models.enums import DiscoveredVia, Source
from aegis.common.models.reference import VIP, OfficialAccount
from aegis.common.safe_fetch import FetchError, FetchResult
from aegis.common.storage import MissingObjectError
from aegis.pipeline.media import MediaService

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

BROKER_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_RABBITMQ_URL") or not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_RABBITMQ_URL and AEGIS_TEST_DATABASE_URL are not set",
)


def _png() -> bytes:
    image = Image.new("RGB", (64, 64), color=(200, 30, 30))
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def _fetch_result(body: bytes, url: str) -> FetchResult:
    return FetchResult(
        final_url=url,
        status=200,
        headers=httpx.Headers({"content-type": "image/png"}),
        body=body,
        content_type="image/png",
        redirects=0,
        peer_ip="203.0.113.10",
    )


class FakeFetcher:
    def __init__(self, result: FetchResult | None = None, error: Exception | None = None) -> None:
        self.result = result
        self.error = error
        self.calls: list[tuple[str, int | None]] = []

    async def fetch(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        accept: str | None = None,
        method: str = "GET",
        proxy: str | None = None,
    ) -> FetchResult:
        self.calls.append((url, max_bytes))
        if self.error is not None:
            raise self.error
        assert self.result is not None
        return self.result


class FakeStorage:
    def __init__(self, objects: dict[tuple[str, str], bytes] | None = None) -> None:
        self.media_bucket = "aegis-media"
        self.objects = objects or {}

    def get_bytes(self, bucket: str, object_key: str) -> bytes:
        stored = self.objects.get((bucket, object_key))
        if stored is None:
            raise MissingObjectError(f"object not found: {bucket}/{object_key}")
        return stored


class FakeEmbedder:
    def __init__(self) -> None:
        self.calls: list[bytes] = []

    def embed(self, data: bytes) -> list[float]:
        self.calls.append(data)
        return [1.0] + [0.0] * 511


class FakeSentenceEmbedder:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def embed(self, text: str) -> list[float]:
        self.calls.append(text)
        return [0.5, 0.5] + [0.0] * 382


class ExplodingScanner:
    async def scan(self, data: bytes) -> Any:
        raise AssertionError("scanner must not run for account_profile jobs")


def _service(pg_engine, fetcher, storage, published, sentence_embedder=None) -> MediaService:
    async def publish(event: AccountEmbeddedEvent) -> None:
        published.append(event)

    return MediaService(
        fetcher=fetcher,
        storage=storage,  # type: ignore[arg-type]
        scanner=ExplodingScanner(),  # type: ignore[arg-type]
        settings=Settings(),
        session_factory=lambda: Session(pg_engine),
        embedder=FakeEmbedder(),
        sentence_embedder=sentence_embedder or FakeSentenceEmbedder(),
        publish_account_embedded=publish,
    )


def _cleanup(session: Session, account_ids: list[uuid.UUID], vip_ids: list[uuid.UUID]) -> None:
    session.rollback()
    if account_ids:
        session.execute(delete(Account).where(Account.id.in_(account_ids)))
    if vip_ids:
        session.execute(delete(VIP).where(VIP.id.in_(vip_ids)))
    session.commit()


@DB_REQUIRED
async def test_suspect_avatar_and_bio_embed_and_publish(pg_engine) -> None:
    account_ids: list[uuid.UUID] = []
    with Session(pg_engine) as session:
        account = Account(
            source=Source.X,
            platform_account_id=f"media-{uuid.uuid4().hex[:8]}",
            handle="suspect",
            bio="official fan page",
            avatar_url="https://cdn.example.invalid/avatar.png",
            discovered_via=DiscoveredVia.AUTHORED_ITEM,
        )
        session.add(account)
        session.commit()
        account_ids.append(account.id)
        account_id = account.id
    published: list[AccountEmbeddedEvent] = []
    fetcher = FakeFetcher(result=_fetch_result(_png(), "https://cdn.example.invalid/avatar.png"))
    service = _service(pg_engine, fetcher, FakeStorage(), published)
    try:
        await service.handle(
            {
                "schema": 1,
                "kind": "account_profile",
                "account_id": str(account_id),
                "url": "https://cdn.example.invalid/avatar.png",
                "media_type": "image",
            }
        )
        assert fetcher.calls == [("https://cdn.example.invalid/avatar.png", Settings().media_max_image_bytes)]
        with Session(pg_engine) as session:
            row = session.get(Account, account_id)
            assert row is not None
            assert row.avatar_phash is not None
            assert row.avatar_embedding is not None
            assert len(row.avatar_embedding) == 512
            assert row.bio_embedding is not None
            assert len(row.bio_embedding) == 384
        assert len(published) == 1
        assert published[0].account_id == account_id
        assert published[0].official_account_id is None
        assert published[0].avatar_ready is True
        assert published[0].bio_ready is True
    finally:
        with Session(pg_engine) as session:
            _cleanup(session, account_ids, [])


@DB_REQUIRED
async def test_bio_only_when_avatar_fetch_fails(pg_engine) -> None:
    account_ids: list[uuid.UUID] = []
    with Session(pg_engine) as session:
        account = Account(
            source=Source.X,
            platform_account_id=f"media-{uuid.uuid4().hex[:8]}",
            handle="suspect2",
            bio="some bio",
            avatar_url="https://cdn.example.invalid/missing.png",
            discovered_via=DiscoveredVia.AUTHORED_ITEM,
        )
        session.add(account)
        session.commit()
        account_ids.append(account.id)
        account_id = account.id
    published: list[AccountEmbeddedEvent] = []
    fetcher = FakeFetcher(error=FetchError("connection reset"))
    service = _service(pg_engine, fetcher, FakeStorage(), published)
    try:
        await service.handle(
            {"schema": 1, "kind": "account_profile", "account_id": str(account_id), "url": "", "media_type": "image"}
        )
        with Session(pg_engine) as session:
            row = session.get(Account, account_id)
            assert row is not None
            assert row.avatar_phash is None
            assert row.bio_embedding is not None
        assert len(published) == 1
        assert published[0].avatar_ready is False
        assert published[0].bio_ready is True
    finally:
        with Session(pg_engine) as session:
            _cleanup(session, account_ids, [])


@DB_REQUIRED
async def test_official_avatar_from_object_key(pg_engine) -> None:
    vip_ids: list[uuid.UUID] = []
    with Session(pg_engine) as session:
        vip = VIP(name="Official VIP")
        session.add(vip)
        session.flush()
        vip_ids.append(vip.id)
        official = OfficialAccount(
            vip_id=vip.id,
            source=Source.X,
            platform_account_id=f"off-{uuid.uuid4().hex[:8]}",
            handle="official_vip",
            bio="the official bio",
            avatar_object_key="reference/avatar.png",
        )
        session.add(official)
        session.commit()
        official_id = official.id
    published: list[AccountEmbeddedEvent] = []
    storage = FakeStorage({("aegis-media", "reference/avatar.png"): _png()})
    service = _service(pg_engine, FakeFetcher(), storage, published)
    try:
        await service.handle(
            {
                "schema": 1,
                "kind": "account_profile",
                "official_account_id": str(official_id),
                "url": "",
                "media_type": "image",
            }
        )
        with Session(pg_engine) as session:
            row = session.get(OfficialAccount, official_id)
            assert row is not None
            assert row.avatar_phash is not None
            assert row.avatar_embedding is not None
            assert row.bio_embedding is not None
            assert row.profile_refreshed_at is not None
        assert len(published) == 1
        assert published[0].official_account_id == official_id
        assert published[0].account_id is None
        assert published[0].avatar_ready is True
        assert published[0].bio_ready is True
    finally:
        with Session(pg_engine) as session:
            _cleanup(session, [], vip_ids)


@DB_REQUIRED
async def test_official_failed_bio_does_not_stamp_refreshed_at(pg_engine) -> None:
    from datetime import UTC, datetime

    prior = datetime(2026, 1, 1, tzinfo=UTC)
    vip_ids: list[uuid.UUID] = []
    with Session(pg_engine) as session:
        vip = VIP(name="Official VIP")
        session.add(vip)
        session.flush()
        vip_ids.append(vip.id)
        official = OfficialAccount(
            vip_id=vip.id,
            source=Source.X,
            platform_account_id=f"off-{uuid.uuid4().hex[:8]}",
            handle="official_vip",
            bio="the official bio",
            avatar_object_key="reference/avatar.png",
            profile_refreshed_at=prior,
        )
        session.add(official)
        session.commit()
        official_id = official.id
    published: list[AccountEmbeddedEvent] = []
    storage = FakeStorage({("aegis-media", "reference/avatar.png"): _png()})

    class ExplodingSentenceEmbedder:
        def embed(self, text: str) -> list[float]:
            raise RuntimeError("bio embedder down")

    service = _service(pg_engine, FakeFetcher(), storage, published, sentence_embedder=ExplodingSentenceEmbedder())  # type: ignore[arg-type]
    try:
        await service.handle(
            {
                "schema": 1,
                "kind": "account_profile",
                "official_account_id": str(official_id),
                "url": "",
                "media_type": "image",
            }
        )
        with Session(pg_engine) as session:
            row = session.get(OfficialAccount, official_id)
            assert row is not None
            assert row.avatar_embedding is not None
            assert row.bio_embedding is None
            assert row.profile_refreshed_at == prior
            assert row.embedding_failures == 1
            assert row.embedding_last_attempt_at is not None
        assert len(published) == 1
        assert published[0].avatar_ready is True
        assert published[0].bio_ready is False

        recovered: list[AccountEmbeddedEvent] = []
        recovery_service = _service(pg_engine, FakeFetcher(), storage, recovered)
        await recovery_service.handle(
            {
                "schema": 1,
                "kind": "account_profile",
                "official_account_id": str(official_id),
                "url": "",
                "media_type": "image",
            }
        )
        with Session(pg_engine) as session:
            row = session.get(OfficialAccount, official_id)
            assert row is not None
            assert row.bio_embedding is not None
            assert row.embedding_failures == 0
            assert row.profile_refreshed_at is not None
            assert row.profile_refreshed_at > prior
    finally:
        with Session(pg_engine) as session:
            _cleanup(session, [], vip_ids)


@DB_REQUIRED
async def test_official_failure_recorded_only_after_successful_publish(pg_engine) -> None:
    vip_ids: list[uuid.UUID] = []
    with Session(pg_engine) as session:
        vip = VIP(name="Official VIP")
        session.add(vip)
        session.flush()
        vip_ids.append(vip.id)
        official = OfficialAccount(
            vip_id=vip.id,
            source=Source.X,
            platform_account_id=f"off-{uuid.uuid4().hex[:8]}",
            handle="official_vip",
            bio="the official bio",
            avatar_object_key="reference/avatar.png",
        )
        session.add(official)
        session.commit()
        official_id = official.id

    class ExplodingSentenceEmbedder:
        def embed(self, text: str) -> list[float]:
            raise RuntimeError("bio embedder down")

    storage = FakeStorage({("aegis-media", "reference/avatar.png"): _png()})
    payload = {
        "schema": 1,
        "kind": "account_profile",
        "official_account_id": str(official_id),
        "url": "",
        "media_type": "image",
    }
    flaky_events: list[AccountEmbeddedEvent] = []

    async def flaky_publish(event: AccountEmbeddedEvent) -> None:
        raise RuntimeError("broker down")

    service = _service(pg_engine, FakeFetcher(), storage, flaky_events, sentence_embedder=ExplodingSentenceEmbedder())  # type: ignore[arg-type]
    service._publish_account_embedded = flaky_publish
    try:
        with pytest.raises(RuntimeError, match="broker down"):
            await service.handle(payload)
        assert flaky_events == []
        with Session(pg_engine) as session:
            row = session.get(OfficialAccount, official_id)
            assert row is not None
            assert row.embedding_failures == 0
            assert row.embedding_last_attempt_at is None
            assert row.profile_refreshed_at is None

        published: list[AccountEmbeddedEvent] = []
        retry_service = _service(
            pg_engine,
            FakeFetcher(),
            storage,
            published,
            sentence_embedder=ExplodingSentenceEmbedder(),  # type: ignore[arg-type]
        )
        await retry_service.handle(payload)
        assert len(published) == 1
        assert published[0].bio_ready is False
        with Session(pg_engine) as session:
            row = session.get(OfficialAccount, official_id)
            assert row is not None
            assert row.embedding_failures == 1
            assert row.embedding_last_attempt_at is not None
            assert row.profile_refreshed_at is None
    finally:
        with Session(pg_engine) as session:
            _cleanup(session, [], vip_ids)


@DB_REQUIRED
def test_official_embedding_failure_cap_stops_sweep_enqueues(pg_engine) -> None:
    import asyncio
    from datetime import UTC, datetime

    from aegis.common.models.collected import AccountVipScore
    from aegis.common.models.enums import ScoreState
    from aegis.pipeline.impersonation_jobs import _lagging_vip_ids, sweep_lagging_vips

    account_ids: list[uuid.UUID] = []
    vip_ids: list[uuid.UUID] = []
    with Session(pg_engine) as session:
        vip = VIP(name="Asha Example")
        session.add(vip)
        session.flush()
        vip_ids.append(vip.id)
        official = OfficialAccount(
            vip_id=vip.id,
            source=Source.X,
            platform_account_id=f"official-{uuid.uuid4().hex[:8]}",
            handle="asha_example",
            bio=None,
            avatar_object_key="reference/missing.png",
        )
        session.add(official)
        account = Account(
            source=Source.X,
            platform_account_id=f"suspect-{uuid.uuid4().hex[:8]}",
            handle="asha_example",
            display_name="Asha Example",
            bio="official bio",
            avatar_url="https://cdn.example.invalid/a.png",
            avatar_embedding=[1.0] + [0.0] * 511,
            bio_embedding=[1.0] + [0.0] * 383,
            discovered_via=DiscoveredVia.AUTHORED_ITEM,
            profile_hash="hash-cap",
        )
        session.add(account)
        session.flush()
        account_ids.append(account.id)
        session.add(
            AccountVipScore(
                account_id=account.id,
                vip_id=vip.id,
                state=ScoreState.SCORED,
                prescreen_score=0.65,
                score=0.65,
                components={"handle": 1.0, "display_name": 1.0, "metadata": 1.0, "avatar": 0.0, "bio": 0.0},
                profile_hash="hash-cap",
                vip_config_version=vip.config_version,
                scored_at=datetime(2026, 1, 1, tzinfo=UTC),
            )
        )
        session.commit()
        official_id = official.id
        account_id = account.id
        vip_id = vip.id
    published_jobs: list = []
    published_events: list[AccountEmbeddedEvent] = []

    async def publish(job) -> None:
        published_jobs.append(job)

    service = _service(pg_engine, FakeFetcher(), FakeStorage(), published_events)
    try:
        for attempt in (1, 2, 3):
            before = len(published_jobs)
            assert asyncio.run(sweep_lagging_vips(publish_job=publish)) >= 1
            assert len(published_jobs) == before + 1
            job = published_jobs[-1]
            assert job.official_account_id == official_id
            asyncio.run(service.handle(job.model_dump(mode="json", by_alias=True)))
            with Session(pg_engine) as session:
                row = session.get(OfficialAccount, official_id)
                assert row is not None
                assert row.embedding_failures == attempt
                assert row.embedding_last_attempt_at is not None
                assert row.profile_refreshed_at is None
        with Session(pg_engine) as session:
            scored_before = session.get(AccountVipScore, (account_id, vip_id))
            assert scored_before is not None
            scored_at_before = scored_before.scored_at
            assert scored_at_before is not None
        before = len(published_jobs)
        asyncio.run(sweep_lagging_vips(publish_job=publish))
        assert len(published_jobs) == before
        with Session(pg_engine) as session:
            row = session.get(OfficialAccount, official_id)
            assert row is not None
            assert row.embedding_failures == 3
            assert row.profile_refreshed_at is None
            scored = session.get(AccountVipScore, (account_id, row.vip_id))
            assert scored is not None
            assert scored.state is ScoreState.SCORED
            assert scored.scored_at == scored_at_before
            assert vip_id not in _lagging_vip_ids(session)
    finally:
        with Session(pg_engine) as session:
            session.execute(delete(AccountVipScore).where(AccountVipScore.account_id == account_id))
            _cleanup(session, account_ids, vip_ids)


@DB_REQUIRED
@BROKER_REQUIRED
async def test_broker_account_embedded_publishes_on_events_accounts(pg_engine) -> None:
    import asyncio
    import json

    from aegis.common.messaging import Producer, broker_channel
    from aegis.common.topology import ACCOUNT_EMBEDDED, ACCOUNT_EMBEDDED_ROUTING_KEY, declare_topology

    account_ids: list[uuid.UUID] = []
    with Session(pg_engine) as session:
        account = Account(
            source=Source.X,
            platform_account_id=f"media-{uuid.uuid4().hex[:8]}",
            handle="broker_suspect",
            bio="broker bio",
            discovered_via=DiscoveredVia.AUTHORED_ITEM,
        )
        session.add(account)
        session.commit()
        account_ids.append(account.id)
        account_id = account.id
    try:
        async with broker_channel() as channel:
            topology = await declare_topology(channel)
            producer = Producer(channel)

            async def publish(event: AccountEmbeddedEvent) -> None:
                await producer.publish(
                    topology.accounts,
                    ACCOUNT_EMBEDDED_ROUTING_KEY,
                    event.model_dump(mode="json", by_alias=True),
                )

            service = MediaService(
                fetcher=FakeFetcher(),
                storage=FakeStorage(),
                scanner=ExplodingScanner(),  # type: ignore[arg-type]
                settings=Settings(),
                session_factory=lambda: Session(pg_engine),
                embedder=FakeEmbedder(),
                sentence_embedder=FakeSentenceEmbedder(),
                publish_account_embedded=publish,
            )
            await service.handle(
                {
                    "schema": 1,
                    "kind": "account_profile",
                    "account_id": str(account_id),
                    "url": "",
                    "media_type": "image",
                }
            )
            queue = await channel.declare_queue(ACCOUNT_EMBEDDED, passive=True)
            message = None
            for _ in range(50):
                message = await queue.get(fail=False, timeout=0.2)
                if message is not None:
                    break
                await asyncio.sleep(0.1)
            assert message is not None
            payload = json.loads(message.body.decode())
            assert payload["account_id"] == str(account_id)
            assert payload["bio_ready"] is True
            await message.ack()
    finally:
        with Session(pg_engine) as session:
            _cleanup(session, account_ids, [])


def test_sentence_embedder_lazy_loader_passes_cache_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from aegis.pipeline.embedding import SENTENCE_MODEL_NAME, MiniLmEmbedder

    recorded: dict[str, Any] = {}

    class _Vector:
        def tolist(self) -> list[float]:
            return [3.0, 4.0] + [0.0] * 382

    class FakeSentenceTransformer:
        def __init__(self, model: str, cache_folder: str | None = None, **kwargs: Any) -> None:
            if kwargs:
                raise TypeError(f"unexpected SentenceTransformer kwargs: {sorted(kwargs)}")
            recorded["model"] = model
            recorded["cache_folder"] = cache_folder
            recorded["kwargs"] = kwargs

        def encode(self, text: str, show_progress_bar: bool = False) -> _Vector:
            return _Vector()

    monkeypatch.setitem(
        sys.modules,
        "sentence_transformers",
        types.SimpleNamespace(SentenceTransformer=FakeSentenceTransformer),
    )

    embedder = MiniLmEmbedder(models_dir=tmp_path)
    vector = embedder.embed("a bio")

    assert recorded["model"] == SENTENCE_MODEL_NAME
    assert recorded["cache_folder"] == str(tmp_path / "sentence-embedding")
    assert recorded["kwargs"] == {}
    assert vector[:2] == pytest.approx([0.6, 0.8])


@DB_REQUIRED
async def test_profile_job_clears_stale_embeddings_when_both_removed(pg_engine) -> None:
    from datetime import UTC, datetime, timedelta

    from aegis.common.models.collected import AccountVipScore
    from aegis.common.models.enums import ScoreState
    from aegis.pipeline.impersonation import recompute_row

    now = datetime(2026, 12, 12, tzinfo=UTC)
    account_ids: list[uuid.UUID] = []
    vip_ids: list[uuid.UUID] = []
    avatar_embedding = [1.0] + [0.0] * 511
    bio_embedding = [0.5, 0.5] + [0.0] * 382
    with Session(pg_engine) as session:
        vip = VIP(name="Asha Example")
        session.add(vip)
        session.flush()
        vip_ids.append(vip.id)
        session.add(
            OfficialAccount(
                vip_id=vip.id,
                source=Source.X,
                platform_account_id=f"official-{uuid.uuid4().hex[:8]}",
                handle="asha_example",
                display_name="Asha Example",
                bio_embedding=bio_embedding,
                avatar_phash="f" * 16,
                avatar_embedding=avatar_embedding,
                verified_at=now,
            )
        )
        account = Account(
            source=Source.X,
            platform_account_id=f"stale-{uuid.uuid4().hex[:8]}",
            handle="asha_example",
            display_name="Asha Example",
            bio="official bio",
            avatar_url="https://cdn.example.invalid/avatar.png",
            created_at_platform=now - timedelta(days=10),
            followers=10,
            following=500,
            verified=False,
            discovered_via=DiscoveredVia.AUTHORED_ITEM,
        )
        session.add(account)
        session.flush()
        account_ids.append(account.id)
        account_id = account.id
        vip_id = vip.id
        session.add(
            AccountVipScore(
                account_id=account.id,
                vip_id=vip.id,
                state=ScoreState.SCORED,
                prescreen_score=0.65,
                score=0.65,
                components={
                    "handle": 1.0,
                    "display_name": 1.0,
                    "metadata": 1.0,
                    "avatar": 0.0,
                    "bio": 0.0,
                    "avatar_ready": True,
                    "bio_ready": True,
                },
                profile_hash="hash-stale",
                vip_config_version=vip.config_version,
                scored_at=now,
            )
        )
        session.commit()
    published: list[AccountEmbeddedEvent] = []
    fetcher = FakeFetcher(result=_fetch_result(_png(), "https://cdn.example.invalid/avatar.png"))
    service = _service(pg_engine, fetcher, FakeStorage(), published)
    payload = {
        "schema": 1,
        "kind": "account_profile",
        "account_id": str(account_id),
        "url": "https://cdn.example.invalid/avatar.png",
        "media_type": "image",
    }
    try:
        await service.handle(payload)
        with Session(pg_engine) as session:
            stored_account = session.get(Account, account_id)
            assert stored_account is not None
            assert stored_account.avatar_phash is not None
            assert stored_account.avatar_embedding is not None
            assert stored_account.bio_embedding is not None
            score_row = session.get(AccountVipScore, (account_id, vip_id))
            assert score_row is not None
            recompute_row(session, score_row, now=now)
            session.flush()
            assert score_row.state is ScoreState.SCORED
            assert score_row.score == pytest.approx(1.0)

        with Session(pg_engine) as session:
            stored_account = session.get(Account, account_id)
            assert stored_account is not None
            stored_account.avatar_url = None
            stored_account.bio = None
            session.commit()

        await service.handle(payload)
        with Session(pg_engine) as session:
            stored_account = session.get(Account, account_id)
            assert stored_account is not None
            assert stored_account.avatar_phash is None
            assert stored_account.avatar_embedding is None
            assert stored_account.bio_embedding is None
            score_row = session.get(AccountVipScore, (account_id, vip_id))
            assert score_row is not None
            recompute_row(session, score_row, now=now)
            session.flush()
            assert score_row.state is ScoreState.SCORED
            assert score_row.score == pytest.approx(0.65)
            assert score_row.components["avatar"] == 0.0
            assert score_row.components["bio"] == 0.0
        assert published[-1].avatar_ready is True
        assert published[-1].bio_ready is True
    finally:
        with Session(pg_engine) as session:
            session.execute(delete(AccountVipScore).where(AccountVipScore.account_id == account_id))
            _cleanup(session, account_ids, vip_ids)


@DB_REQUIRED
async def test_no_avatar_or_bio_is_legitimately_ready(pg_engine) -> None:
    account_ids: list[uuid.UUID] = []
    with Session(pg_engine) as session:
        account = Account(
            source=Source.X,
            platform_account_id=f"media-{uuid.uuid4().hex[:8]}",
            handle="bare_suspect",
            bio=None,
            avatar_url=None,
            discovered_via=DiscoveredVia.AUTHORED_ITEM,
        )
        session.add(account)
        session.commit()
        account_ids.append(account.id)
        account_id = account.id
    published: list[AccountEmbeddedEvent] = []
    service = _service(pg_engine, FakeFetcher(), FakeStorage(), published)
    try:
        await service.handle(
            {"schema": 1, "kind": "account_profile", "account_id": str(account_id), "url": "", "media_type": "image"}
        )
        assert len(published) == 1
        assert published[0].avatar_ready is True
        assert published[0].bio_ready is True
        with Session(pg_engine) as session:
            row = session.get(Account, account_id)
            assert row is not None
            assert row.avatar_embedding is None
            assert row.bio_embedding is None
    finally:
        with Session(pg_engine) as session:
            _cleanup(session, account_ids, [])
