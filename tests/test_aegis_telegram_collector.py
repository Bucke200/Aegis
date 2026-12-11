"""Tests for the Telegram collector against a fake Telethon client."""

from __future__ import annotations

import asyncio
import base64
import binascii
import getpass
import json
import logging
import os
import socket
import struct
import sys
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pybreaker
import pytest
import structlog
from pydantic import SecretStr
from sqlalchemy import delete, select
from sqlalchemy.orm import Session
from telethon.errors import (
    ApiIdInvalidError,
    AuthKeyError,
    ChannelInvalidError,
    ChannelPrivateError,
    ChatIdInvalidError,
    FloodWaitError,
    InviteHashEmptyError,
    InviteHashExpiredError,
    InviteHashInvalidError,
    PeerIdInvalidError,
    SessionPasswordNeededError,
    UnauthorizedError,
    UsernameNotOccupiedError,
)
from telethon.tl.types import (
    MessageEntityHashtag,
    MessageEntityMention,
    MessageMediaEmpty,
    MessageMediaWebPage,
    WebPageEmpty,
)

from aegis.api.admin import main as admin_main
from aegis.collectors.base import CollectorAuthError, CollectorContext, CollectorRateLimitError
from aegis.collectors.runner import get_collector, run_collector
from aegis.collectors.runner import main as runner_main
from aegis.collectors.telegram import TelegramCollector, _default_client_factory
from aegis.common.config import Settings, get_settings
from aegis.common.models.collected import (
    Account,
    CollectorTarget,
    ConnectorCursor,
    Item,
    ItemVersion,
    SourceHealth,
)
from aegis.common.models.enums import ItemChangeType, Source, SourceHealthStatus
from aegis.common.schemas import load_item
from aegis.pipeline.normalizer import Normalizer

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

FIXED_NOW = datetime(2026, 10, 1, 3, 4, 5, tzinfo=UTC)
POSTED_AT = datetime(2026, 9, 30, 12, 0, 0, tzinfo=UTC)
TRUNCATED_SESSIONS = [
    "1",
    "1" + base64.urlsafe_b64encode(b"\x00" * 4).decode(),
    "1abc",
    "1A",
]
PRIVATE_INVITE_MESSAGE = (
    "Cannot get entity from a channel (or group) that you are not part of. Join the group and retry"
)


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex
    original_getaddrinfo = socket.getaddrinfo
    loopback_hosts = {"127.0.0.1", "::1", "localhost"}

    def is_loopback_address(address: Any) -> bool:
        return isinstance(address, tuple) and len(address) > 0 and address[0] in loopback_hosts

    def blocked_connect(self: Any, address: Any = None, *args: Any, **kwargs: Any) -> Any:
        if is_loopback_address(address):
            return original_connect(self, address)
        raise AssertionError("network connection attempted in Telegram collector tests")

    def blocked_connect_ex(self: Any, address: Any = None, *args: Any, **kwargs: Any) -> Any:
        if is_loopback_address(address):
            return original_connect_ex(self, address)
        raise AssertionError("network connection attempted in Telegram collector tests")

    def blocked_getaddrinfo(host: Any = None, *args: Any, **kwargs: Any) -> Any:
        if host in loopback_hosts:
            return original_getaddrinfo(host, *args, **kwargs)
        raise AssertionError("DNS lookup attempted in Telegram collector tests")

    monkeypatch.setattr(socket.socket, "connect", blocked_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", blocked_connect_ex)
    monkeypatch.setattr(socket, "getaddrinfo", blocked_getaddrinfo)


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


def _settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "telegram_api_id": 12345,
        "telegram_api_hash": SecretStr("test-hash"),
        "telegram_session": "test-session",
        "telegram_recheck_every": 5,
        "telegram_recheck_window": 50,
        "telegram_batch_limit": 50,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def _context(
    store: dict[tuple[str, str], Any],
    *,
    producer: Any = None,
    settings: Settings | None = None,
) -> CollectorContext:
    return CollectorContext(
        Source.TELEGRAM,
        producer=producer,
        session_scope_factory=_fake_scope(store),
        settings=settings if settings is not None else _settings(),
    )


def _target(name: str = "samplechan") -> CollectorTarget:
    return CollectorTarget(source=Source.TELEGRAM, target=name, kind="channel", enabled=True)


@dataclass
class FakeEntity:
    id: int
    username: str | None = None
    title: str | None = None


@dataclass
class FakeReplies:
    replies: int | None = None


@dataclass
class FakeMessage:
    id: int
    message: str | None = None
    date: datetime | None = POSTED_AT
    edit_date: datetime | None = None
    action: object = None
    post_author: str | None = None
    fwd_from: object = None
    views: int | None = None
    forwards: int | None = None
    replies: FakeReplies | None = None
    entities: list[Any] | None = None
    media: object = None
    reply_to_msg_id: int | None = None


class FakeProducer:
    def __init__(self, *, fail: bool = False) -> None:
        self.messages: list[tuple[str, bytes, dict[str, Any]]] = []
        self.fail = fail
        self.attempts = 0

    async def publish_raw(
        self,
        queue_name: str,
        body: bytes,
        *,
        headers: dict[str, Any] | None = None,
        priority: int | None = None,
        expiration_seconds: int | None = None,
    ) -> None:
        self.attempts += 1
        if self.fail:
            raise RuntimeError("broker down")
        self.messages.append((queue_name, body, dict(headers or {})))


class FakeSleep:
    def __init__(self) -> None:
        self.calls: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.calls.append(seconds)


class FakeClient:
    def __init__(
        self,
        entities: dict[str, Any],
        messages: dict[int, list[FakeMessage]] | None = None,
        *,
        connect_error: Exception | None = None,
        iter_error: Exception | None = None,
    ) -> None:
        self.entities = entities
        self.messages = messages or {}
        self.connect_error = connect_error
        self.iter_error = iter_error
        self.connect_calls = 0
        self.get_entity_calls: list[str] = []
        self.iter_calls: list[dict[str, Any]] = []

    async def connect(self) -> None:
        self.connect_calls += 1
        if self.connect_error is not None:
            raise self.connect_error

    async def disconnect(self) -> None:
        return None

    async def get_entity(self, entity: str) -> Any:
        self.get_entity_calls.append(entity)
        if entity not in self.entities:
            raise ValueError(f'No user has "{entity}" as username') from UsernameNotOccupiedError(request=None)
        resolved = self.entities[entity]
        if isinstance(resolved, Exception):
            raise resolved
        return resolved

    def iter_messages(
        self,
        entity: Any,
        *,
        min_id: int,
        reverse: bool,
        limit: int,
    ) -> AsyncIterator[FakeMessage]:
        self.iter_calls.append({"entity_id": entity.id, "min_id": min_id, "reverse": reverse, "limit": limit})
        return self._iter(entity.id, min_id=min_id, reverse=reverse, limit=limit)

    async def _iter(
        self,
        entity_id: int,
        *,
        min_id: int,
        reverse: bool,
        limit: int,
    ) -> AsyncIterator[FakeMessage]:
        if self.iter_error is not None:
            raise self.iter_error
        pool = sorted(self.messages.get(entity_id, []), key=lambda item: item.id, reverse=not reverse)
        selected = [message for message in pool if message.id > min_id][:limit]
        for message in selected:
            yield message


class CountingFactory:
    def __init__(self, client: FakeClient) -> None:
        self.client = client
        self.calls: list[Settings] = []

    def __call__(self, settings: Settings) -> FakeClient:
        self.calls.append(settings)
        return self.client


def _collector(client: FakeClient, *, sleeps: FakeSleep | None = None) -> TelegramCollector:
    return TelegramCollector(
        client_factory=lambda settings: client,
        sleep=sleeps if sleeps is not None else FakeSleep(),
        clock=lambda: FIXED_NOW,
    )


def _utf16_len(value: str) -> int:
    return len(value.encode("utf-16-le")) // 2


def _payloads(producer: FakeProducer) -> list[Any]:
    return [load_item(json.loads(body)) for _queue, body, _headers in producer.messages]


@pytest.fixture
def stdlib_structlog() -> Iterator[None]:
    previous = structlog.get_config()
    structlog.configure(
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.make_filtering_bound_logger(logging.DEBUG),
    )
    try:
        yield
    finally:
        structlog.configure(**previous)


async def test_mapping_validates_item_v1_and_aligns_with_fixture_shape() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    entity = FakeEntity(id=123456789, username="samplechan", title="Sample Channel")
    text = "hello @bob #sample"
    message = FakeMessage(
        id=42,
        message=text,
        post_author="Sample Author",
        fwd_from=SimpleNamespace(channel_post=7, post_author="Original Author"),
        views=100,
        forwards=2,
        replies=FakeReplies(replies=1),
        entities=[
            MessageEntityMention(offset=6, length=4),
            MessageEntityHashtag(offset=11, length=7),
        ],
        media=SimpleNamespace(photo=object()),
        reply_to_msg_id=41,
    )
    client = FakeClient({"samplechan": entity}, {entity.id: [message]})
    context = _context(store, producer=producer)
    context.targets = [_target()]
    assert await _collector(client).poll(context) == 1

    items = _payloads(producer)
    assert len(items) == 1
    item = items[0]
    fixture_path = Path(__file__).parent / "fixtures" / "items" / "valid_telegram.json"
    fixture_keys = set(json.loads(fixture_path.read_text(encoding="utf-8")))
    assert set(item.model_dump(mode="json")) == fixture_keys
    assert item.source is Source.TELEGRAM
    assert item.platform_item_id == "123456789:42"
    assert item.url == "https://t.me/samplechan/42"
    assert item.posted_at == POSTED_AT
    assert item.collected_at == FIXED_NOW
    assert item.author.platform_account_id == "123456789"
    assert item.author.handle == "@samplechan"
    assert item.author.display_name == "Sample Channel"
    assert item.content.text == text
    assert item.engagement.likes is None
    assert item.engagement.shares == 2
    assert item.engagement.replies == 1
    assert item.engagement.views == 100
    assert item.relations.reply_to == "123456789:41"
    assert item.relations.mentions == ["@bob"]
    assert item.relations.hashtags == ["#sample"]
    assert item.media[0].url == "https://t.me/samplechan/42"
    assert item.media[0].type.value == "image"
    assert item.media[0].platform_media_id == "123456789:42:0"
    assert item.raw["post_author"] == "Sample Author"
    assert item.raw["fwd_from"]["channel_post"] == 7
    assert item.raw["fwd_from"]["post_author"] == "Original Author"
    assert item.collection.query == "samplechan"
    assert context.load_cursor("samplechan")["min_id"] == 42
    assert context.load_cursor("samplechan")["entity_id"] == 123456789
    assert context.load_cursor("samplechan")["username"] == "samplechan"
    assert context.load_cursor("samplechan")["title"] == "Sample Channel"


async def test_private_url_fallback_media_only_and_skips() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    entity = FakeEntity(id=-100555, username=None, title="Private-ish Channel")
    document = SimpleNamespace(mime_type="video/mp4")
    messages = [
        FakeMessage(id=1, action=SimpleNamespace(kind="service")),
        FakeMessage(id=2, message=None, media=None),
        FakeMessage(id=3, message=None, media=SimpleNamespace(document=document, video=True)),
    ]
    client = FakeClient({"chan": entity}, {entity.id: messages})
    context = _context(store, producer=producer)
    context.targets = [_target("chan")]
    assert await _collector(client).poll(context) == 1

    item = _payloads(producer)[0]
    assert item.platform_item_id == "-100555:3"
    assert item.url == "https://t.me/c/555/3"
    assert item.content.text == ""
    assert item.media[0].type.value == "video"
    assert item.author.handle == "-100555"
    assert item.author.display_name == "Private-ish Channel"
    assert context.load_cursor("chan")["min_id"] == 3


async def test_cursor_advances_only_after_confirmed_publish() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer(fail=True)
    entity = FakeEntity(id=77, username="chan", title="Chan")
    messages = [FakeMessage(id=101, message="first"), FakeMessage(id=102, message="second")]
    client = FakeClient({"chan": entity}, {entity.id: messages})
    context = _context(store, producer=producer)
    context.targets = [_target("chan")]
    collector = _collector(client)

    with pytest.raises(RuntimeError, match="broker down"):
        await collector.poll(context)
    assert context.load_cursor("chan") == {}
    assert producer.messages == []

    producer.fail = False
    assert await collector.poll(context) == 2
    assert [item.platform_item_id for item in _payloads(producer)] == ["77:101", "77:102"]
    assert context.load_cursor("chan")["min_id"] == 102


async def test_flood_wait_during_resolve_degrades_without_opening_breaker() -> None:
    store: dict[tuple[str, str], Any] = {}
    entity_error = FloodWaitError(request=None, capture=7)
    client = FakeClient({"chan": entity_error})
    sleeps = FakeSleep()
    context = _context(store, producer=FakeProducer())
    context.targets = [_target("chan")]
    collector = _collector(client, sleeps=sleeps)

    for _ in range(3):
        with pytest.raises(CollectorRateLimitError) as excinfo:
            await collector.run_once(context)
        assert excinfo.value.retry_after == 0.0
    assert sleeps.calls == [8.0, 8.0, 8.0]
    assert store[("source_health", "telegram")].status is SourceHealthStatus.DEGRADED
    assert context.breaker("telegram").current_state == "closed"


async def test_flood_wait_during_iteration_is_translated() -> None:
    store: dict[tuple[str, str], Any] = {}
    entity = FakeEntity(id=88, username="chan", title="Chan")
    client = FakeClient(
        {"chan": entity},
        {entity.id: [FakeMessage(id=1, message="hi")]},
        iter_error=FloodWaitError(request=None, capture=3),
    )
    sleeps = FakeSleep()
    context = _context(store, producer=FakeProducer())
    context.targets = [_target("chan")]

    with pytest.raises(CollectorRateLimitError) as excinfo:
        await _collector(client, sleeps=sleeps).poll(context)
    assert excinfo.value.retry_after == 0.0
    assert sleeps.calls == [4.0]


async def test_flood_wait_reset_time_counts_the_elapsed_wait_once() -> None:
    store: dict[tuple[str, str], Any] = {}
    now = [FIXED_NOW]
    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += timedelta(seconds=seconds)

    client = FakeClient({"chan": FloodWaitError(request=None, capture=60)})
    context = CollectorContext(
        Source.TELEGRAM,
        producer=FakeProducer(),
        session_scope_factory=_fake_scope(store),
        settings=_settings(),
        clock=lambda: now[0],
    )
    context.targets = [_target("chan")]
    collector = TelegramCollector(
        client_factory=lambda settings: client,
        sleep=fake_sleep,
        clock=lambda: now[0],
    )

    with pytest.raises(CollectorRateLimitError) as excinfo:
        await collector.run_once(context)

    assert sleeps == [61.0]
    assert excinfo.value.retry_after == 0.0
    row = store[("source_health", "telegram")]
    assert row.status is SourceHealthStatus.DEGRADED
    expected_reset = (FIXED_NOW + timedelta(seconds=61)).isoformat()
    assert row.last_error is not None
    assert f"rate limited; reset at {expected_reset}" in row.last_error


@pytest.mark.parametrize(
    "make_error",
    [
        lambda: AuthKeyError(request=None, message="bad key"),
        lambda: UnauthorizedError(request=None, message="unauthorized"),
        lambda: SessionPasswordNeededError(request=None),
    ],
)
async def test_auth_errors_stop_runner_and_mark_auth_failed(make_error: Any) -> None:
    store: dict[tuple[str, str], Any] = {}
    client = FakeClient({"chan": make_error()})
    context = _context(store, producer=FakeProducer())
    target = _target("chan")
    context.enabled_targets = lambda: [target]  # type: ignore[method-assign]
    collector = _collector(client)

    assert await run_collector(collector, context, interval_seconds=0) == 1
    assert client.get_entity_calls == ["chan"]
    assert store[("source_health", "telegram")].status is SourceHealthStatus.AUTH_FAILED


async def test_missing_credentials_raise_auth_without_client_construction() -> None:
    store: dict[tuple[str, str], Any] = {}
    client = FakeClient({})
    factory = CountingFactory(client)
    collector = TelegramCollector(client_factory=factory, sleep=FakeSleep(), clock=lambda: FIXED_NOW)
    context = _context(store, producer=FakeProducer(), settings=Settings(_env_file=None))
    context.targets = [_target()]

    with pytest.raises(CollectorAuthError):
        await collector.poll(context)
    assert factory.calls == []
    assert client.connect_calls == 0


@pytest.mark.parametrize(
    "make_error",
    [
        lambda: ChannelPrivateError(request=None),
        lambda: UsernameNotOccupiedError(request=None),
        lambda: ChannelInvalidError(request=None),
        lambda: ChatIdInvalidError(request=None),
        lambda: PeerIdInvalidError(request=None),
        lambda: ValueError('Cannot find any entity corresponding to "gone"'),
        lambda: ValueError(PRIVATE_INVITE_MESSAGE),
    ],
)
async def test_private_channel_disabled_in_cursor_and_retried_after_restart(make_error: Any) -> None:
    store: dict[tuple[str, str], Any] = {}
    client = FakeClient({"gone": make_error()})
    factory = CountingFactory(client)
    context = _context(store, producer=FakeProducer())
    context.targets = [_target("gone")]
    collector = TelegramCollector(client_factory=factory, sleep=FakeSleep(), clock=lambda: FIXED_NOW)

    with pytest.raises(RuntimeError, match="all telegram targets disabled"):
        await collector.poll(context)
    state = context.load_cursor("gone")
    assert state["disabled"] is True
    assert state["disabled_at"] == FIXED_NOW.isoformat()
    assert state["disabled_reason"].startswith(
        (
            "ChannelPrivateError:",
            "UsernameNotOccupiedError:",
            "ChannelInvalidError:",
            "ChatIdInvalidError:",
            "PeerIdInvalidError:",
            "ValueError:",
        )
    )
    assert "http" not in state["disabled_reason"].casefold()
    assert store[("connector_cursors", "telegram")].last_success_at is None
    assert context.breaker("telegram").current_state == "closed"
    assert client.get_entity_calls == ["gone"]

    with pytest.raises(RuntimeError, match="all telegram targets disabled"):
        await collector.poll(context)
    assert client.get_entity_calls == ["gone"]

    new_collector = TelegramCollector(client_factory=factory, sleep=FakeSleep(), clock=lambda: FIXED_NOW)
    with pytest.raises(RuntimeError, match="all telegram targets disabled"):
        await new_collector.poll(context)
    assert client.get_entity_calls == ["gone", "gone"]


async def test_missing_username_wrapped_value_error_disabled_in_cursor() -> None:
    store: dict[tuple[str, str], Any] = {}
    client = FakeClient({})
    factory = CountingFactory(client)
    context = _context(store, producer=FakeProducer())
    context.targets = [_target("gone")]
    collector = TelegramCollector(client_factory=factory, sleep=FakeSleep(), clock=lambda: FIXED_NOW)

    with pytest.raises(RuntimeError, match="all telegram targets disabled"):
        await collector.poll(context)
    state = context.load_cursor("gone")
    assert state["disabled"] is True
    assert state["disabled_reason"].startswith("ValueError:")
    assert 'No user has "gone" as username' in state["disabled_reason"]
    assert context.breaker("telegram").current_state == "closed"
    assert client.get_entity_calls == ["gone"]

    with pytest.raises(RuntimeError, match="all telegram targets disabled"):
        await collector.poll(context)
    assert client.get_entity_calls == ["gone"]


async def test_private_invite_value_error_disabled_in_cursor() -> None:
    store: dict[tuple[str, str], Any] = {}
    client = FakeClient({"invitechan": ValueError(PRIVATE_INVITE_MESSAGE)})
    factory = CountingFactory(client)
    context = _context(store, producer=FakeProducer())
    context.targets = [_target("invitechan")]
    collector = TelegramCollector(client_factory=factory, sleep=FakeSleep(), clock=lambda: FIXED_NOW)

    with pytest.raises(RuntimeError, match="all telegram targets disabled"):
        await collector.poll(context)
    state = context.load_cursor("invitechan")
    assert state["disabled"] is True
    assert state["disabled_reason"].startswith("ValueError:")
    assert "Cannot get entity from a channel (or group) that you are not part of" in state["disabled_reason"]
    assert "http" not in state["disabled_reason"].casefold()
    assert client.get_entity_calls == ["invitechan"]

    with pytest.raises(RuntimeError, match="all telegram targets disabled"):
        await collector.poll(context)
    assert client.get_entity_calls == ["invitechan"]


@pytest.mark.parametrize(
    "make_error",
    [
        lambda: InviteHashEmptyError(request=None),
        lambda: InviteHashExpiredError(request=None),
        lambda: InviteHashInvalidError(request=None),
    ],
)
@pytest.mark.parametrize("target", ["+AbC123hash", "https://t.me/+AbC123hash"])
async def test_invite_hash_error_disabled_in_cursor(make_error: Any, target: str) -> None:
    store: dict[tuple[str, str], Any] = {}
    client = FakeClient({target: make_error()})
    factory = CountingFactory(client)
    context = _context(store, producer=FakeProducer())
    context.targets = [_target(target)]
    collector = TelegramCollector(client_factory=factory, sleep=FakeSleep(), clock=lambda: FIXED_NOW)

    with pytest.raises(RuntimeError, match="all telegram targets disabled"):
        await collector.poll(context)
    state = context.load_cursor(target)
    assert state["disabled"] is True
    assert state["disabled_at"] == FIXED_NOW.isoformat()
    assert state["disabled_reason"].startswith(
        ("InviteHashEmptyError:", "InviteHashExpiredError:", "InviteHashInvalidError:")
    )
    assert "http" not in state["disabled_reason"].casefold()
    assert store[("connector_cursors", "telegram")].last_success_at is None
    assert context.breaker("telegram").current_state == "closed"
    assert client.get_entity_calls == [target]

    with pytest.raises(RuntimeError, match="all telegram targets disabled"):
        await collector.poll(context)
    assert client.get_entity_calls == [target]


async def test_all_targets_disabled_degrades_health_without_touching_success(
    caplog: pytest.LogCaptureFixture,
    stdlib_structlog: None,
) -> None:
    past = datetime(2026, 9, 1, tzinfo=UTC)
    store: dict[tuple[str, str], Any] = {
        ("connector_cursors", "telegram"): ConnectorCursor(
            source=Source.TELEGRAM,
            cursor={},
            stale_after_seconds=900,
            last_success_at=past,
        )
    }
    client = FakeClient({})
    context = _context(store, producer=FakeProducer())
    context.targets = [_target("gone")]
    collector = _collector(client)

    for _ in range(3):
        with pytest.raises(RuntimeError, match="all telegram targets disabled"):
            await collector.run_once(context)

    health = store[("source_health", "telegram")]
    assert health.status is SourceHealthStatus.DEGRADED
    assert health.consecutive_failures == 3
    assert "all telegram targets disabled" in health.last_error
    assert "gone" in health.last_error
    assert 'No user has "gone" as username' in health.last_error
    row = store[("connector_cursors", "telegram")]
    assert row.last_success_at == past
    assert row.cursor["gone"]["disabled"] is True
    assert client.get_entity_calls == ["gone"]
    warnings = [record for record in caplog.records if "telegram_target_disabled" in record.getMessage()]
    assert len(warnings) == 1


async def test_all_disabled_counts_toward_breaker_and_freezes_resolve() -> None:
    store: dict[tuple[str, str], Any] = {}
    client = FakeClient({})
    factory = CountingFactory(client)
    context = _context(
        store,
        producer=FakeProducer(),
        settings=_settings(collector_degraded_failure_threshold=2),
    )
    context.targets = [_target("gone")]
    collector = TelegramCollector(client_factory=factory, sleep=FakeSleep(), clock=lambda: FIXED_NOW)

    with pytest.raises(RuntimeError, match="all telegram targets disabled"):
        await collector.run_once(context)
    assert client.get_entity_calls == ["gone"]
    first_health = store[("source_health", "telegram")]
    assert "all telegram targets disabled" in first_health.last_error
    assert "gone" in first_health.last_error
    assert 'No user has "gone" as username' in first_health.last_error

    with pytest.raises(RuntimeError, match="all telegram targets disabled"):
        await collector.run_once(context)
    assert client.get_entity_calls == ["gone"]
    assert context.breaker("telegram").current_state == "open"

    with pytest.raises(RuntimeError, match="all telegram targets disabled"):
        await collector.run_once(context)
    assert client.get_entity_calls == ["gone"]
    assert context.breaker("telegram").current_state == "open"
    health = store[("source_health", "telegram")]
    assert health.status is SourceHealthStatus.DEGRADED
    assert health.consecutive_failures == 3
    assert "all telegram targets disabled" in health.last_error
    assert "gone" in health.last_error
    assert 'No user has "gone" as username' in health.last_error


async def test_inprocess_second_collector_shares_open_breaker() -> None:
    store: dict[tuple[str, str], Any] = {}
    client = FakeClient({})
    factory = CountingFactory(client)
    context = _context(
        store,
        producer=FakeProducer(),
        settings=_settings(collector_degraded_failure_threshold=2),
    )
    context.targets = [_target("gone")]
    collector = TelegramCollector(client_factory=factory, sleep=FakeSleep(), clock=lambda: FIXED_NOW)

    for _ in range(2):
        with pytest.raises(RuntimeError, match="all telegram targets disabled"):
            await collector.run_once(context)
    assert context.breaker("telegram").current_state == "open"
    assert client.get_entity_calls == ["gone"]

    second_collector = TelegramCollector(client_factory=factory, sleep=FakeSleep(), clock=lambda: FIXED_NOW)
    with pytest.raises(pybreaker.CircuitBreakerError):
        await second_collector.run_once(context)
    assert client.get_entity_calls == ["gone"]
    health = store[("source_health", "telegram")]
    assert health.status is SourceHealthStatus.DEGRADED
    assert health.consecutive_failures == 3


async def test_fresh_context_restart_resolves_once_and_counts_toward_fresh_breaker() -> None:
    store: dict[tuple[str, str], Any] = {}
    client = FakeClient({})
    factory = CountingFactory(client)
    settings = _settings(collector_degraded_failure_threshold=2)
    first_context = _context(store, producer=FakeProducer(), settings=settings)
    first_context.targets = [_target("gone")]
    first_collector = TelegramCollector(client_factory=factory, sleep=FakeSleep(), clock=lambda: FIXED_NOW)

    with pytest.raises(RuntimeError, match="all telegram targets disabled"):
        await first_collector.run_once(first_context)
    assert client.get_entity_calls == ["gone"]
    assert first_context.breaker("telegram").current_state == "closed"
    assert first_context.load_cursor("gone")["disabled"] is True

    fresh_context = _context(store, producer=FakeProducer(), settings=settings)
    fresh_context.targets = [_target("gone")]
    assert fresh_context.breaker("telegram").current_state == "closed"
    fresh_collector = TelegramCollector(client_factory=factory, sleep=FakeSleep(), clock=lambda: FIXED_NOW)

    with pytest.raises(RuntimeError, match="all telegram targets disabled"):
        await fresh_collector.run_once(fresh_context)
    assert client.get_entity_calls == ["gone", "gone"]
    assert fresh_context.load_cursor("gone")["disabled"] is True
    assert fresh_context.breaker("telegram").current_state == "closed"

    with pytest.raises(RuntimeError, match="all telegram targets disabled"):
        await fresh_collector.run_once(fresh_context)
    assert client.get_entity_calls == ["gone", "gone"]
    assert fresh_context.breaker("telegram").current_state == "open"
    assert first_context.breaker("telegram").current_state == "closed"
    health = store[("source_health", "telegram")]
    assert health.status is SourceHealthStatus.DEGRADED
    assert health.consecutive_failures == 3
    assert "gone" in health.last_error
    assert 'No user has "gone" as username' in health.last_error


async def test_mixed_ok_and_missing_targets_stay_healthy() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    entity = FakeEntity(id=55, username="okchan", title="OK Chan")
    client = FakeClient({"okchan": entity}, {entity.id: [FakeMessage(id=1, message="hi")]})
    context = _context(store, producer=producer)
    context.targets = [_target("gone"), _target("okchan")]
    collector = _collector(client)

    assert await collector.run_once(context) == 1
    assert store[("source_health", "telegram")].status is SourceHealthStatus.HEALTHY
    assert context.load_cursor("gone")["disabled"] is True
    assert context.load_cursor("okchan")["min_id"] == 1
    assert store[("connector_cursors", "telegram")].last_success_at is not None
    assert client.get_entity_calls == ["gone", "okchan"]

    assert await collector.run_once(context) == 0
    assert store[("source_health", "telegram")].status is SourceHealthStatus.HEALTHY
    assert client.get_entity_calls == ["gone", "okchan", "okchan"]


async def test_unrelated_value_error_from_get_entity_propagates() -> None:
    store: dict[tuple[str, str], Any] = {}
    client = FakeClient({"chan": ValueError("some other failure")})
    context = _context(store, producer=FakeProducer())
    context.targets = [_target("chan")]
    collector = _collector(client)

    with pytest.raises(ValueError, match="some other failure"):
        await collector.poll(context)
    assert context.load_cursor("chan").get("disabled") is not True

    with pytest.raises(ValueError, match="some other failure"):
        await collector.poll(context)
    assert client.get_entity_calls == ["chan", "chan"]


@pytest.mark.parametrize("prefix", ["\U0001f600 hello ", "café ☕ hello "])
async def test_entity_relations_use_utf16_offsets(prefix: str) -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    entity = FakeEntity(id=123, username="chan", title="Chan")
    text = f"{prefix}@user and #tag"
    message = FakeMessage(
        id=1,
        message=text,
        entities=[
            MessageEntityMention(offset=_utf16_len(prefix), length=_utf16_len("@user")),
            MessageEntityHashtag(offset=_utf16_len(f"{prefix}@user and "), length=_utf16_len("#tag")),
        ],
    )
    client = FakeClient({"chan": entity}, {entity.id: [message]})
    context = _context(store, producer=producer)
    context.targets = [_target("chan")]

    assert await _collector(client).poll(context) == 1
    item = _payloads(producer)[0]
    assert item.content.text == text
    assert item.relations.mentions == ["@user"]
    assert item.relations.hashtags == ["#tag"]


async def test_webpage_and_empty_media_are_skipped() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    entity = FakeEntity(id=321, username="chan", title="Chan")
    messages = [
        FakeMessage(
            id=1,
            message="see @bob",
            entities=[MessageEntityMention(offset=4, length=4)],
            media=MessageMediaWebPage(webpage=WebPageEmpty(id=1)),
        ),
        FakeMessage(id=2, message="empty media text", media=MessageMediaEmpty()),
    ]
    client = FakeClient({"chan": entity}, {entity.id: messages})
    context = _context(store, producer=producer)
    context.targets = [_target("chan")]

    assert await _collector(client).poll(context) == 2
    items = _payloads(producer)
    assert [item.media for item in items] == [[], []]
    assert items[0].content.text == "see @bob"
    assert items[0].relations.mentions == ["@bob"]
    assert items[1].content.text == "empty media text"


@pytest.mark.parametrize(
    "make_error",
    [
        lambda: ValueError("Not a valid string"),
        lambda: binascii.Error("Incorrect padding"),
    ],
)
async def test_factory_value_error_is_auth_failure(make_error: Any) -> None:
    store: dict[tuple[str, str], Any] = {}
    calls: list[Settings] = []

    def factory(settings: Settings) -> FakeClient:
        calls.append(settings)
        raise make_error()

    collector = TelegramCollector(client_factory=factory, sleep=FakeSleep(), clock=lambda: FIXED_NOW)
    context = _context(store, producer=FakeProducer())
    context.targets = [_target()]

    with pytest.raises(CollectorAuthError):
        await collector.run_once(context)
    assert len(calls) == 1
    assert store[("source_health", "telegram")].status is SourceHealthStatus.AUTH_FAILED


async def test_custom_factory_struct_error_propagates_as_generic_failure() -> None:
    store: dict[tuple[str, str], Any] = {}
    calls: list[Settings] = []

    def factory(settings: Settings) -> FakeClient:
        calls.append(settings)
        raise struct.error("unpack requires a buffer of 275 bytes")

    collector = TelegramCollector(client_factory=factory, sleep=FakeSleep(), clock=lambda: FIXED_NOW)
    context = _context(store, producer=FakeProducer())
    context.targets = [_target()]

    with pytest.raises(struct.error, match="unpack requires a buffer of 275 bytes"):
        await collector.run_once(context)
    assert len(calls) == 1
    health = store[("source_health", "telegram")]
    assert health.status is not SourceHealthStatus.AUTH_FAILED
    assert "unpack requires a buffer of 275 bytes" in health.last_error


async def test_iter_struct_error_propagates_as_generic_failure() -> None:
    store: dict[tuple[str, str], Any] = {}
    entity = FakeEntity(id=88, username="chan", title="Chan")
    client = FakeClient(
        {"chan": entity},
        {entity.id: [FakeMessage(id=1, message="hi")]},
        iter_error=struct.error("unpack requires a buffer of 275 bytes"),
    )
    context = _context(store, producer=FakeProducer())
    context.targets = [_target("chan")]
    collector = _collector(client)

    with pytest.raises(struct.error, match="unpack requires a buffer of 275 bytes"):
        await collector.run_once(context)
    health = store[("source_health", "telegram")]
    assert health.status is not SourceHealthStatus.AUTH_FAILED
    assert "unpack requires a buffer of 275 bytes" in health.last_error


async def test_resolve_struct_error_is_breaker_counted_generic_failure() -> None:
    store: dict[tuple[str, str], Any] = {}
    client = FakeClient({"chan": struct.error("unpack requires a buffer of 275 bytes")})
    context = _context(
        store,
        producer=FakeProducer(),
        settings=_settings(collector_degraded_failure_threshold=2),
    )
    context.targets = [_target("chan")]
    collector = _collector(client)

    with pytest.raises(struct.error, match="unpack requires a buffer of 275 bytes"):
        await collector.run_once(context)
    assert context.breaker("telegram").current_state == "closed"

    with pytest.raises(pybreaker.CircuitBreakerError):
        await collector.run_once(context)
    assert context.breaker("telegram").current_state == "open"
    assert client.get_entity_calls == ["chan", "chan"]
    health = store[("source_health", "telegram")]
    assert health.status is not SourceHealthStatus.AUTH_FAILED


def test_default_client_factory_rejects_malformed_session() -> None:
    with pytest.raises(CollectorAuthError):
        _default_client_factory(_settings(telegram_session="bad!!not valid"))


def test_binascii_error_is_value_error_but_struct_error_is_not() -> None:
    assert issubclass(binascii.Error, ValueError)
    assert not issubclass(struct.error, ValueError)


@pytest.mark.parametrize("session", TRUNCATED_SESSIONS)
def test_default_client_factory_rejects_truncated_session(session: str) -> None:
    with pytest.raises(CollectorAuthError):
        _default_client_factory(_settings(telegram_session=session))


@pytest.mark.parametrize("session", TRUNCATED_SESSIONS)
async def test_truncated_session_poll_is_auth_failure(session: str) -> None:
    store: dict[tuple[str, str], Any] = {}
    calls: list[Settings] = []

    def factory(settings: Settings) -> Any:
        calls.append(settings)
        return _default_client_factory(settings)

    collector = TelegramCollector(client_factory=factory, sleep=FakeSleep(), clock=lambda: FIXED_NOW)  # type: ignore[arg-type]
    context = _context(store, producer=FakeProducer(), settings=_settings(telegram_session=session))
    context.targets = [_target()]

    with pytest.raises(CollectorAuthError):
        await collector.run_once(context)
    assert len(calls) == 1
    assert store[("source_health", "telegram")].status is SourceHealthStatus.AUTH_FAILED


@pytest.mark.parametrize(
    "make_client",
    [
        lambda: FakeClient({}, connect_error=ApiIdInvalidError(request=None)),
        lambda: FakeClient({"chan": ApiIdInvalidError(request=None)}),
    ],
)
async def test_api_id_invalid_is_auth_failure(make_client: Any) -> None:
    store: dict[tuple[str, str], Any] = {}
    client = make_client()
    context = _context(store, producer=FakeProducer())
    context.targets = [_target("chan")]
    collector = _collector(client)

    with pytest.raises(CollectorAuthError):
        await collector.run_once(context)
    assert store[("source_health", "telegram")].status is SourceHealthStatus.AUTH_FAILED
    assert context.breaker("telegram").current_state == "closed"


async def test_recheck_cadence_republishes_only_edited_messages() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    entity = FakeEntity(id=99, username="chan", title="Chan")
    edited = FakeMessage(id=1, message="edited text", edit_date=FIXED_NOW)
    unedited = FakeMessage(id=2, message="plain text")
    client = FakeClient({"chan": entity}, {entity.id: [edited, unedited]})
    context = _context(
        store,
        producer=producer,
        settings=_settings(telegram_recheck_every=2, telegram_recheck_window=50),
    )
    context.targets = [_target("chan")]
    context.save_cursor({"min_id": 2}, target="chan")
    collector = _collector(client)

    assert await collector.poll(context) == 0
    assert producer.messages == []
    assert await collector.poll(context) == 1
    items = _payloads(producer)
    assert [item.platform_item_id for item in items] == ["99:1"]
    assert items[0].content.text == "edited text"
    assert context.load_cursor("chan")["min_id"] == 2


def test_registry_and_requires_targets_skip() -> None:
    collector = get_collector("telegram")
    assert isinstance(collector, TelegramCollector)
    assert collector.source is Source.TELEGRAM
    assert collector.requires_targets is True


def test_runner_main_transport_failure_is_clean(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    async def failing_run(source_name: str, settings: Settings) -> int:
        raise ConnectionRefusedError("broker refused https://user:secret@example.test/")

    monkeypatch.setattr("aegis.collectors.runner._run", failing_run)
    assert runner_main(["--source", "telegram"]) == 1
    captured = capsys.readouterr()
    assert "ConnectionRefusedError" in captured.err
    assert "Traceback" not in captured.err
    assert "secret" not in captured.err


async def test_runner_skips_telegram_poll_without_targets() -> None:
    store: dict[tuple[str, str], Any] = {}
    client = FakeClient({})
    factory = CountingFactory(client)
    collector = TelegramCollector(client_factory=factory, sleep=FakeSleep(), clock=lambda: FIXED_NOW)
    context = _context(store, producer=FakeProducer())

    assert await run_collector(collector, context, interval_seconds=0, max_polls=2) == 0
    assert factory.calls == []
    assert client.get_entity_calls == []


async def test_runner_skips_registered_telegram_without_targets_or_credentials(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    stdlib_structlog: None,
) -> None:
    store: dict[tuple[str, str], Any] = {}
    for variable in ("AEGIS_TELEGRAM_API_ID", "AEGIS_TELEGRAM_API_HASH", "AEGIS_TELEGRAM_SESSION"):
        monkeypatch.delenv(variable, raising=False)
    factory_calls: list[Settings] = []

    def counting_factory(settings: Settings) -> FakeClient:
        factory_calls.append(settings)
        return FakeClient({})

    monkeypatch.setattr("aegis.collectors.telegram._default_client_factory", counting_factory)
    collector = get_collector("telegram")
    assert isinstance(collector, TelegramCollector)
    poll_calls = 0

    async def counting_poll(ctx: CollectorContext) -> int:
        nonlocal poll_calls
        poll_calls += 1
        return 0

    collector.poll = counting_poll  # type: ignore[method-assign]
    context = _context(store, producer=FakeProducer(), settings=Settings(_env_file=None))

    assert await run_collector(collector, context, interval_seconds=0, max_polls=2) == 0
    assert poll_calls == 0
    assert factory_calls == []
    assert ("source_health", "telegram") not in store
    assert store == {}
    warnings = [record for record in caplog.records if "collector_no_enabled_targets" in record.getMessage()]
    assert len(warnings) == 1


@dataclass
class FakeLoginSession:
    def save(self) -> str:
        return "FAKE-SESSION-STRING-FOR-TEST"


@dataclass
class FakeLoginClient:
    session: FakeLoginSession = field(default_factory=FakeLoginSession)
    seen: list[str] = field(default_factory=list)

    def start(self, *, phone: Any, password: Any, code_callback: Any) -> FakeLoginClient:
        self.seen.append(phone())
        self.seen.append(code_callback())
        self.seen.append(password())
        return self


class FakeLoginFactory:
    def __init__(self) -> None:
        self.client = FakeLoginClient()
        self.calls: list[Settings] = []

    def __call__(self, settings: Settings) -> FakeLoginClient:
        self.calls.append(settings)
        return self.client


def test_telegram_login_prints_session_to_stdout_only(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
    stdlib_structlog: None,
) -> None:
    monkeypatch.setenv("AEGIS_TELEGRAM_API_ID", "12345")
    monkeypatch.setenv("AEGIS_TELEGRAM_API_HASH", "test-hash")
    responses = iter(["+10000000000", "123456"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(responses))
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "test-2fa-password")
    factory = FakeLoginFactory()
    get_settings.cache_clear()
    try:
        assert admin_main(["telegram-login"], telegram_client_factory=factory) == 0
    finally:
        get_settings.cache_clear()
    captured = capsys.readouterr()
    assert "FAKE-SESSION-STRING-FOR-TEST" in captured.out
    assert "AEGIS_TELEGRAM_SESSION=FAKE-SESSION-STRING-FOR-TEST" in captured.out
    assert "FAKE-SESSION-STRING-FOR-TEST" not in caplog.text
    assert factory.client.seen == ["+10000000000", "123456", "test-2fa-password"]
    assert len(factory.calls) == 1


def test_telegram_login_missing_credentials_is_clean(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("AEGIS_TELEGRAM_API_ID", raising=False)
    monkeypatch.delenv("AEGIS_TELEGRAM_API_HASH", raising=False)
    factory = FakeLoginFactory()
    get_settings.cache_clear()
    try:
        assert admin_main(["telegram-login"], telegram_client_factory=factory) == 2
    finally:
        get_settings.cache_clear()
    captured = capsys.readouterr()
    assert "telegram_api_id and telegram_api_hash must be configured" in captured.err
    assert "Traceback" not in captured.err
    assert "FAKE-SESSION-STRING-FOR-TEST" not in captured.out
    assert factory.calls == []


def test_telegram_login_missing_telethon_is_clean(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("AEGIS_TELEGRAM_API_ID", "12345")
    monkeypatch.setenv("AEGIS_TELEGRAM_API_HASH", "test-hash")
    monkeypatch.setitem(sys.modules, "telethon", None)
    get_settings.cache_clear()
    try:
        assert admin_main(["telegram-login"]) == 2
    finally:
        get_settings.cache_clear()
    captured = capsys.readouterr()
    assert "telethon is not available in this image" in captured.err
    assert "Traceback" not in captured.err
    assert "AEGIS_TELEGRAM_SESSION=" not in captured.out


def _cleanup_sources(pg_engine: Any, sources: list[Source]) -> None:
    with Session(pg_engine) as session:
        session.execute(delete(ConnectorCursor).where(ConnectorCursor.source.in_(sources)))
        session.execute(delete(SourceHealth).where(SourceHealth.source.in_(sources)))
        session.commit()


@DB_REQUIRED
def test_edited_message_republish_versions_in_normalizer(pg_engine: Any) -> None:
    producer = FakeProducer()
    channel_id = 900_000_000_000 + int(uuid.uuid4().hex[:8], 16)
    entity = FakeEntity(id=channel_id, username="editedchan", title="Edited Channel")
    original = FakeMessage(id=101, message="original text")
    client = FakeClient({"editedchan": entity}, {entity.id: [original]})
    context = CollectorContext(
        Source.TELEGRAM,
        producer=producer,  # type: ignore[arg-type]
        session_scope_factory=_pg_scope(pg_engine),
        settings=_settings(telegram_recheck_every=1),
    )
    context.targets = [_target("editedchan")]
    collector = _collector(client)
    normalizer = Normalizer()

    def feed(count: int) -> list[Any]:
        results = []
        for _queue, body, _headers in producer.messages[count:]:
            with Session(pg_engine) as session:
                results.append(normalizer.normalize(session, json.loads(body)))
                session.commit()
        return results

    async def run_polls() -> tuple[list[Any], list[Any]]:
        await collector.run_once(context)
        first = feed(0)
        original.message = "edited text"
        original.edit_date = FIXED_NOW
        await collector.run_once(context)
        second = feed(1)
        return first, second

    try:
        first, second = asyncio.run(run_polls())
        assert first[0].created is True
        assert second[0].created is False
        assert second[0].edited is True
        with Session(pg_engine) as session:
            item = session.execute(select(Item).where(Item.platform_item_id == f"{channel_id}:101")).scalar_one()
            assert item.text == "edited text"
            versions = session.execute(select(ItemVersion).where(ItemVersion.item_id == item.id)).scalars().all()
            assert len(versions) == 1
            assert versions[0].change_type is ItemChangeType.EDIT
            assert versions[0].text == "original text"
    finally:
        with Session(pg_engine) as session:
            session.execute(delete(Item).where(Item.platform_item_id == f"{channel_id}:101"))
            session.execute(delete(Account).where(Account.platform_account_id == str(channel_id)))
            session.commit()
        _cleanup_sources(pg_engine, [Source.TELEGRAM])
