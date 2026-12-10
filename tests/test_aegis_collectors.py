"""Tests for the collector framework, source health, and staleness job."""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import pybreaker
import pytest
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from aegis.api.admin import main as admin_main
from aegis.api.services.users import UserService
from aegis.collectors.base import (
    Collector,
    CollectorAuthError,
    CollectorContext,
    HealthReporter,
    TokenBucket,
    poll_interval_for,
    stale_after_for,
)
from aegis.collectors.runner import COLLECTORS, get_collector, register_collector, run_collector
from aegis.collectors.runner import main as runner_main
from aegis.collectors.staleness import mark_stale_sources
from aegis.common.config import Settings
from aegis.common.models.collected import (
    Account,
    CollectorTarget,
    ConnectorCursor,
    Item,
    SourceHealth,
)
from aegis.common.models.enums import ItemType, Source, SourceHealthStatus, UserRole
from aegis.common.models.ops import User
from aegis.common.schemas import Author, Collection, Content, ItemV1
from aegis.pipeline.normalizer import Normalizer

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)


def _key(value: Any) -> str:
    return str(getattr(value, "value", value))


class FakeSession:
    def __init__(self, store: dict[tuple[str, str], Any]) -> None:
        self.store = store

    def get(self, model: Any, pk: Any) -> Any:
        return self.store.get((model.__tablename__, _key(pk)))

    def add(self, obj: Any) -> None:
        self.store[(obj.__tablename__, _key(obj.source))] = obj

    def flush(self) -> None:
        pass

    def commit(self) -> None:
        pass

    def close(self) -> None:
        pass

    def expunge_all(self) -> None:
        pass

    def execute(self, statement: Any) -> Any:
        class Result:
            def scalars(self_inner) -> list[Any]:
                return []

        return Result()


def _fake_scope(store: dict[tuple[str, str], Any]) -> Any:
    @contextmanager
    def scope() -> Iterator[FakeSession]:
        yield FakeSession(store)

    return scope


def _context(
    store: dict[tuple[str, str], Any],
    source: Source = Source.TELEGRAM,
    *,
    producer: Any = None,
    threshold: int = 3,
    settings: Settings | None = None,
) -> CollectorContext:
    resolved = settings or Settings(collector_degraded_failure_threshold=threshold)
    return CollectorContext(
        source,
        producer=producer,
        session_scope_factory=_fake_scope(store),
        settings=resolved,
    )


def _item(platform_item_id: str | None = None, source: Source = Source.TELEGRAM) -> ItemV1:
    platform_item_id = platform_item_id or f"fake-{uuid.uuid4().hex[:12]}"
    return ItemV1(
        source=source,
        platform_item_id=platform_item_id,
        item_type=ItemType.MESSAGE,
        url=f"https://example.test/{source.value}/{platform_item_id}",
        collected_at=datetime(2026, 10, 1, 3, 4, 5, tzinfo=UTC),
        author=Author(platform_account_id="acct-fake", handle="@fake"),
        content=Content(text="sample collector content"),
        collection=Collection(connector="fake", connector_version="1"),
    )


class FakeProducer:
    def __init__(self, events: list[str] | None = None) -> None:
        self.messages: list[tuple[str, bytes, dict[str, Any]]] = []
        self.events = events if events is not None else []

    async def publish_raw(
        self,
        queue_name: str,
        body: bytes,
        *,
        headers: dict[str, Any] | None = None,
        priority: int | None = None,
        expiration_seconds: int | None = None,
    ) -> None:
        self.events.append("publish")
        self.messages.append((queue_name, body, dict(headers or {})))


def _pg_scope(pg_engine: Any) -> Any:
    @contextmanager
    def scope() -> Iterator[Session]:
        session = Session(pg_engine, expire_on_commit=False)
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    return scope


def _cleanup_sources(pg_engine: Any, sources: list[Source]) -> None:
    with Session(pg_engine) as session:
        session.execute(delete(ConnectorCursor).where(ConnectorCursor.source.in_(sources)))
        session.execute(delete(SourceHealth).where(SourceHealth.source.in_(sources)))
        session.commit()


def test_cursor_round_trip_per_target() -> None:
    store: dict[tuple[str, str], Any] = {}
    context = _context(store)
    assert context.load_cursor() == {}
    assert context.load_cursor("chan-a") == {}

    context.save_cursor({"last_id": 5}, target="chan-a")
    context.save_cursor({"last_id": 9}, target="chan-b")

    assert context.load_cursor("chan-a") == {"last_id": 5}
    assert context.load_cursor("chan-b") == {"last_id": 9}
    assert context.load_cursor() == {"chan-a": {"last_id": 5}, "chan-b": {"last_id": 9}}
    row = store[("connector_cursors", "telegram")]
    assert row.last_success_at is not None
    assert row.stale_after_seconds == 900


async def test_publish_confirms_before_cursor_commit() -> None:
    store: dict[tuple[str, str], Any] = {}
    events: list[str] = []
    producer = FakeProducer(events)
    context = _context(store, producer=producer)
    original_save = context.save_cursor

    def spy_save(state: dict[str, Any], *, target: str | None = None) -> None:
        events.append("save")
        original_save(state, target=target)

    context.save_cursor = spy_save  # type: ignore[method-assign]
    item = _item()
    await context.publish_and_save(item, {"last_id": 1}, target="chan-a")

    assert events == ["publish", "save"]
    queue_name, body, headers = producer.messages[0]
    assert queue_name == "items.raw"
    assert headers == {"source": "telegram"}
    assert json.loads(body)["platform_item_id"] == item.platform_item_id
    assert context.load_cursor("chan-a") == {"last_id": 1}
    assert context.last_item_at == item.collected_at


async def test_publish_rejects_wrong_source_before_publishing() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    context = _context(store, producer=producer)
    with pytest.raises(ValueError, match="cannot publish"):
        await context.publish_item(_item(source=Source.GITHUB))
    assert producer.messages == []


def test_health_transitions() -> None:
    store: dict[tuple[str, str], Any] = {}
    reporter = HealthReporter(
        Source.TELEGRAM,
        session_scope_factory=_fake_scope(store),
        degraded_failure_threshold=2,
    )
    item_at = datetime(2026, 10, 1, tzinfo=UTC)
    reporter.record_success(item_at=item_at)
    row = store[("source_health", "telegram")]
    assert row.status is SourceHealthStatus.HEALTHY
    assert row.last_item_at == item_at
    assert row.consecutive_failures == 0

    reporter.record_failure("boom")
    assert row.status is SourceHealthStatus.HEALTHY
    assert row.consecutive_failures == 1
    assert row.last_error == "boom"

    assert reporter.record_failure("boom again") is SourceHealthStatus.DEGRADED
    assert reporter.record_auth_failure("bad token") is SourceHealthStatus.AUTH_FAILED

    reporter.record_failure("still bad")
    assert row.status is SourceHealthStatus.AUTH_FAILED

    reporter.record_success()
    assert row.status is SourceHealthStatus.HEALTHY
    assert row.consecutive_failures == 0
    assert row.last_error is None
    assert row.last_item_at == item_at


async def test_token_bucket_waits_for_reset_header() -> None:
    now = [1000.0]
    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += seconds

    bucket = TokenBucket(1, 1.0, clock=lambda: now[0], sleep=fake_sleep)
    bucket.update_from_headers({"X-RateLimit-Reset": "1010"})
    await bucket.acquire()
    assert sleeps == [10.0]
    assert now[0] == 1010.0

    await bucket.acquire()
    assert sleeps == [10.0, 1.0]


async def test_token_bucket_waits_for_retry_after() -> None:
    now = [2000.0]
    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += seconds

    bucket = TokenBucket(5, 1.0, clock=lambda: now[0], sleep=fake_sleep)
    bucket.update_from_headers({"retry-after": "30"})
    await bucket.acquire()
    assert sleeps == [30.0]


async def test_breaker_opens_and_health_shows_degraded() -> None:
    store: dict[tuple[str, str], Any] = {}
    context = _context(store, threshold=2)
    calls = 0

    async def failing_dependency() -> None:
        nonlocal calls
        calls += 1
        raise RuntimeError("dependency down")

    class FailingCollector(Collector):
        source = Source.TELEGRAM

        async def poll(self, ctx: CollectorContext) -> int:
            await ctx.call_dependency("fake-dep", failing_dependency)
            return 0

    collector = FailingCollector()
    with pytest.raises(RuntimeError, match="dependency down"):
        await collector.run_once(context)
    with pytest.raises(pybreaker.CircuitBreakerError):
        await collector.run_once(context)
    row = store[("source_health", "telegram")]
    assert row.status is SourceHealthStatus.DEGRADED
    assert calls == 2

    with pytest.raises(pybreaker.CircuitBreakerError):
        await collector.run_once(context)
    assert calls == 2


async def test_run_once_success_and_auth_failure_health() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    context = _context(store, producer=producer)
    item = _item()

    class OkCollector(Collector):
        source = Source.TELEGRAM

        async def poll(self, ctx: CollectorContext) -> int:
            await ctx.publish_and_save(item, {"last_id": 3}, target="chan-a")
            return 1

    assert await OkCollector().run_once(context) == 1
    row = store[("source_health", "telegram")]
    assert row.status is SourceHealthStatus.HEALTHY
    assert row.last_item_at == item.collected_at
    assert store[("connector_cursors", "telegram")].last_success_at is not None

    class AuthCollector(Collector):
        source = Source.TELEGRAM

        async def poll(self, ctx: CollectorContext) -> int:
            raise CollectorAuthError("bad credentials")

    with pytest.raises(CollectorAuthError):
        await AuthCollector().run_once(context)
    assert row.status is SourceHealthStatus.AUTH_FAILED


def test_runner_registry_and_unregistered_source() -> None:
    with pytest.raises(LookupError, match="no collector registered"):
        get_collector("telegram")


def test_runner_main_unregistered_exits_with_clear_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert runner_main(["--source", "telegram"]) == 1
    assert "no collector registered for source 'telegram'" in capsys.readouterr().err


async def test_runner_auth_failure_stops_polling() -> None:
    store: dict[tuple[str, str], Any] = {}
    context = _context(store)
    polls = 0

    class AuthCollector(Collector):
        source = Source.TELEGRAM

        async def poll(self, ctx: CollectorContext) -> int:
            nonlocal polls
            polls += 1
            raise CollectorAuthError("bad credentials")

    assert await run_collector(AuthCollector(), context, interval_seconds=0) == 1
    assert polls == 1


def test_register_collector_hook() -> None:
    class FakeCollector(Collector):
        source = Source.X

        async def poll(self, ctx: CollectorContext) -> int:
            return 0

    try:
        register_collector("x")(FakeCollector)
        assert isinstance(get_collector("x"), FakeCollector)
    finally:
        COLLECTORS.pop("x", None)


def test_per_source_settings() -> None:
    settings = Settings()
    assert poll_interval_for(settings, Source.TELEGRAM) == settings.collector_poll_interval_seconds_telegram
    assert poll_interval_for(settings, Source.GITHUB) == settings.collector_poll_interval_seconds_github
    assert stale_after_for(settings, Source.TELEGRAM) == settings.collector_stale_after_seconds_telegram
    assert stale_after_for(settings, Source.GITHUB) == settings.collector_stale_after_seconds_github
    assert settings.collector_degraded_failure_threshold == 3


@DB_REQUIRED
def test_cursor_and_targets_round_trip_db(pg_engine) -> None:
    context = CollectorContext(
        Source.DISCORD,
        session_scope_factory=_pg_scope(pg_engine),
        settings=Settings(),
    )
    target_name = f"chan-{uuid.uuid4().hex[:8]}"
    try:
        context.save_cursor({"last_id": 7}, target=target_name)
        assert context.load_cursor(target_name) == {"last_id": 7}

        with Session(pg_engine) as session:
            session.add(CollectorTarget(source=Source.DISCORD, target=target_name, kind="channel", enabled=True))
            session.add(
                CollectorTarget(
                    source=Source.DISCORD,
                    target=f"{target_name}-off",
                    kind="channel",
                    enabled=False,
                )
            )
            session.commit()
        enabled = [target.target for target in context.enabled_targets()]
        assert target_name in enabled
        assert f"{target_name}-off" not in enabled
    finally:
        with Session(pg_engine) as session:
            session.execute(
                delete(CollectorTarget).where(CollectorTarget.target.in_([target_name, f"{target_name}-off"]))
            )
            session.commit()
        _cleanup_sources(pg_engine, [Source.DISCORD])


@DB_REQUIRED
def test_crash_between_publish_and_cursor_dedups_in_normalizer(pg_engine) -> None:
    platform_item_id = f"crash-{uuid.uuid4().hex}"
    account_id = f"acct-{platform_item_id}"
    item = ItemV1(
        source=Source.TELEGRAM,
        platform_item_id=platform_item_id,
        item_type=ItemType.MESSAGE,
        url=f"https://example.test/telegram/{platform_item_id}",
        collected_at=datetime(2026, 10, 1, tzinfo=UTC),
        author=Author(platform_account_id=account_id, handle="@fake"),
        content=Content(text="sample collector content"),
        collection=Collection(connector="fake", connector_version="1"),
    )
    producer = FakeProducer()
    context = CollectorContext(
        Source.TELEGRAM,
        producer=producer,  # type: ignore[arg-type]
        session_scope_factory=_pg_scope(pg_engine),
        settings=Settings(),
    )
    try:
        asyncio.run(context.publish_item(item))
        assert context.load_cursor("chan-crash") == {}

        asyncio.run(context.publish_and_save(item, {"last_id": 1}, target="chan-crash"))
        assert len(producer.messages) == 2

        normalizer = Normalizer()
        results = []
        for _queue, body, _headers in producer.messages:
            with Session(pg_engine) as session:
                result = normalizer.normalize(session, json.loads(body))
                session.commit()
                results.append(result)
        assert results[0].created is True
        assert results[1].created is False

        with Session(pg_engine) as session:
            count = session.execute(select(Item).where(Item.dedup_key == item.dedup_key)).scalars().all()
            assert len(count) == 1
    finally:
        with Session(pg_engine) as session:
            session.execute(delete(Item).where(Item.dedup_key == item.dedup_key))
            session.execute(delete(Account).where(Account.platform_account_id == account_id))
            session.commit()
        _cleanup_sources(pg_engine, [Source.TELEGRAM])


@DB_REQUIRED
def test_staleness_job_marks_aged_and_preserves_auth_failed(pg_engine) -> None:
    now = datetime.now(UTC)
    aged = now - timedelta(hours=2)
    try:
        with Session(pg_engine) as session:
            for source, status, last_success, window in (
                (Source.GITHUB, SourceHealthStatus.HEALTHY, aged, 60),
                (Source.DISCORD, SourceHealthStatus.AUTH_FAILED, aged, 60),
                (Source.X, SourceHealthStatus.HEALTHY, now - timedelta(seconds=10), 3600),
            ):
                existing_cursor = session.get(ConnectorCursor, source)
                if existing_cursor is None:
                    session.add(
                        ConnectorCursor(
                            source=source,
                            cursor={},
                            last_success_at=last_success,
                            stale_after_seconds=window,
                        )
                    )
                else:
                    existing_cursor.last_success_at = last_success
                    existing_cursor.stale_after_seconds = window
                existing_health = session.get(SourceHealth, source)
                if existing_health is None:
                    session.add(SourceHealth(source=source, status=status, consecutive_failures=0, checked_at=now))
                else:
                    existing_health.status = status
            session.commit()

        marked = mark_stale_sources(session_scope_factory=_pg_scope(pg_engine), settings=Settings(), now=now)
        assert marked >= 1

        with Session(pg_engine) as session:
            assert session.get(SourceHealth, Source.GITHUB).status is SourceHealthStatus.STALE  # type: ignore[union-attr]
            assert session.get(SourceHealth, Source.DISCORD).status is SourceHealthStatus.AUTH_FAILED  # type: ignore[union-attr]
            assert session.get(SourceHealth, Source.X).status is SourceHealthStatus.HEALTHY  # type: ignore[union-attr]
    finally:
        _cleanup_sources(pg_engine, [Source.GITHUB, Source.DISCORD, Source.X])


@DB_REQUIRED
def test_targets_cli_round_trip_db(pg_engine, capsys: pytest.CaptureFixture[str]) -> None:
    suffix = uuid.uuid4().hex[:8]
    email = f"targets-{suffix}@example.test"
    target_name = f"chan-{suffix}"
    user_id: uuid.UUID | None = None
    try:
        with Session(pg_engine) as session:
            user = UserService(session).create_user(
                email=email,
                password="targets-pass",
                role=UserRole.ADMIN,
            )
            session.commit()
            user_id = user.id

        assert (
            admin_main(
                [
                    "targets",
                    "add",
                    "--source",
                    "telegram",
                    "--target",
                    target_name,
                    "--kind",
                    "channel",
                    "--added-by",
                    email,
                ]
            )
            == 0
        )
        assert admin_main(["targets", "list", "--source", "telegram"]) == 0
        assert target_name in capsys.readouterr().out

        assert admin_main(["targets", "disable", "--source", "telegram", "--target", target_name]) == 0
        with Session(pg_engine) as session:
            row = session.execute(select(CollectorTarget).where(CollectorTarget.target == target_name)).scalar_one()
            assert row.enabled is False
            assert row.added_by == user_id
    finally:
        with Session(pg_engine) as session:
            session.execute(delete(CollectorTarget).where(CollectorTarget.target == target_name))
            if user_id is not None:
                session.execute(delete(User).where(User.email == email))
            session.commit()
