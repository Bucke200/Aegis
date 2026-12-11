"""Tests for the GitHub code search collector against respx-mocked HTTP."""

from __future__ import annotations

import asyncio
import base64
import json
import math
import os
import socket
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pybreaker
import pytest
import respx
from pydantic import SecretStr
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from aegis.collectors.base import (
    CollectorAuthError,
    CollectorContext,
    CollectorRateLimitError,
    TokenBucket,
)
from aegis.collectors.github import GithubCollector, VipAliasInput, VipQueryInput, build_queries
from aegis.collectors.runner import get_collector, run_collector
from aegis.common.config import DEFAULT_SECRET_VALUES, Settings
from aegis.common.models.collected import CollectorTarget, ConnectorCursor, SourceHealth
from aegis.common.models.enums import AliasKind, ItemType, Source, SourceHealthStatus
from aegis.common.models.reference import VIP, VipAlias, VipContextKeyword, VipDomain
from aegis.common.schemas import load_item

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

FIXED_NOW = datetime(2026, 10, 1, 3, 4, 5, tzinfo=UTC)
SEARCH_URL = "https://api.github.com/search/code"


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
        raise AssertionError("network connection attempted in GitHub collector tests")

    def blocked_connect_ex(self: Any, address: Any = None, *args: Any, **kwargs: Any) -> Any:
        if is_loopback_address(address):
            return original_connect_ex(self, address)
        raise AssertionError("network connection attempted in GitHub collector tests")

    def blocked_getaddrinfo(host: Any = None, *args: Any, **kwargs: Any) -> Any:
        if host in loopback_hosts:
            return original_getaddrinfo(host, *args, **kwargs)
        raise AssertionError("DNS lookup attempted in GitHub collector tests")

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
    values: dict[str, Any] = {"github_token": SecretStr("test-token")}
    values.update(overrides)
    return Settings(_env_file=None, **values)


class FakeClock:
    def __init__(self, now: datetime = FIXED_NOW) -> None:
        self.now = now
        self.sleeps: list[float] = []

    def __call__(self) -> datetime:
        return self.now

    def epoch(self) -> float:
        return self.now.timestamp()

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += timedelta(seconds=seconds)

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


def _collector(
    store: dict[tuple[str, str], Any],
    clock: FakeClock,
    *,
    client_factory: Any = None,
    bucket: TokenBucket | None = None,
    session_scope_factory: Any = None,
) -> GithubCollector:
    return GithubCollector(
        client_factory=client_factory,
        clock=clock,
        sleep=clock.sleep,
        bucket=bucket
        or TokenBucket(
            capacity=9,
            refill_rate_per_second=9 / 60,
            clock=clock.epoch,
            sleep=clock.sleep,
        ),
        session_scope_factory=session_scope_factory or _fake_scope(store),
    )


def _context(
    store: dict[tuple[str, str], Any],
    *,
    producer: Any = None,
    settings: Settings | None = None,
    clock: FakeClock | None = None,
    targets: list[CollectorTarget] | None = None,
) -> CollectorContext:
    context = CollectorContext(
        Source.GITHUB,
        producer=producer,
        session_scope_factory=_fake_scope(store),
        settings=settings if settings is not None else _settings(),
        clock=clock or (lambda: FIXED_NOW),
    )
    if targets is not None:
        context.targets = targets
    return context


def _target(
    name: str = "sample query",
    *,
    kind: str = "query",
    enabled: bool = True,
    source: Source = Source.GITHUB,
) -> CollectorTarget:
    return CollectorTarget(source=source, target=name, kind=kind, enabled=enabled)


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


def _payloads(producer: FakeProducer) -> list[Any]:
    return [load_item(json.loads(body)) for _queue, body, _headers in producer.messages]


def _hit(
    *,
    sha: str = "aaa111",
    path: str = "src/leak.txt",
    owner: str = "Sample-Owner",
    repo: str = "sample-repo",
    login: str = "SampleOwner",
) -> dict[str, Any]:
    return {
        "name": path.rsplit("/", 1)[-1],
        "path": path,
        "sha": sha,
        "url": f"https://api.github.com/repos/{owner}/{repo}/git/blobs/{sha}",
        "html_url": f"https://github.com/{owner}/{repo}/blob/main/{path}",
        "repository": {
            "full_name": f"{owner}/{repo}",
            "html_url": f"https://github.com/{owner}/{repo}",
            "owner": {"login": login, "avatar_url": "https://example.test/avatar.png"},
        },
        "text_matches": [{"object_url": "x", "fragment": "needle"}],
    }


def _blob_payload(raw: bytes, *, size: int | None = None, sha: str = "aaa111") -> dict[str, Any]:
    return {
        "sha": sha,
        "size": len(raw) if size is None else size,
        "encoding": "base64",
        "content": base64.b64encode(raw).decode(),
    }


def _search_route(router: Any, query: str, hits: list[dict[str, Any]], **kwargs: Any) -> Any:
    response = kwargs.pop(
        "response",
        httpx.Response(200, json={"total_count": len(hits), "incomplete_results": False, "items": hits}),
    )
    return router.get(
        SEARCH_URL,
        params={"q": query, "per_page": "100", "page": "1"},
    ).mock(side_effect=kwargs.pop("side_effect", None) or (lambda request: response))


def _blob_route(router: Any, hit: dict[str, Any], payload: dict[str, Any]) -> Any:
    owner = hit["repository"]["full_name"].split("/", 1)[0]
    repo = hit["repository"]["full_name"].split("/", 1)[1]
    return router.get(f"https://api.github.com/repos/{owner}/{repo}/git/blobs/{hit['sha']}").mock(
        return_value=httpx.Response(200, json=payload)
    )


def _blob_status_route(router: Any, hit: dict[str, Any], **kwargs: Any) -> Any:
    owner = hit["repository"]["full_name"].split("/", 1)[0]
    repo = hit["repository"]["full_name"].split("/", 1)[1]
    return router.get(f"https://api.github.com/repos/{owner}/{repo}/git/blobs/{hit['sha']}").mock(**kwargs)


class LogRecorder:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    def warning(self, event: str, **kwargs: Any) -> None:
        self.events.append((event, kwargs))

    def error(self, event: str, **kwargs: Any) -> None:
        self.events.append((event, kwargs))

    def info(self, event: str, **kwargs: Any) -> None:
        self.events.append((event, kwargs))


def test_github_settings_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for variable in (
        "AEGIS_GITHUB_TOKEN",
        "AEGIS_GITHUB_QUERY_INTERVAL_HOURS",
        "AEGIS_GITHUB_MAX_FILE_BYTES",
        "AEGIS_GITHUB_MAX_TEXT_CHARS",
    ):
        monkeypatch.delenv(variable, raising=False)
    settings = Settings(_env_file=None)
    assert settings.github_token is None
    assert settings.github_query_interval_hours == 6.0
    assert settings.github_max_file_bytes == 1_048_576
    assert settings.github_max_text_chars == 50_000
    assert "github_token" not in DEFAULT_SECRET_VALUES


def test_registry_resolves_github_without_targets() -> None:
    collector = get_collector("github")
    assert isinstance(collector, GithubCollector)
    assert collector.source is Source.GITHUB
    assert collector.requires_targets is False


def test_build_queries_matrix() -> None:
    active = VipQueryInput(
        vip_id=uuid.uuid4(),
        monitoring_active=True,
        aliases=(
            VipAliasInput(alias="Asha Example", kind=AliasKind.NAME, is_ambiguous=False),
            VipAliasInput(alias="asha_example", kind=AliasKind.HANDLE, is_ambiguous=False),
            VipAliasInput(alias="shared name", kind=AliasKind.NAME, is_ambiguous=True),
        ),
        context_keywords=("minister", "delhi"),
        domains=("official.example.test",),
    )
    paused = VipQueryInput(
        vip_id=uuid.uuid4(),
        monitoring_active=False,
        aliases=(VipAliasInput(alias="Paused Person", kind=AliasKind.NAME, is_ambiguous=False),),
        context_keywords=(),
        domains=("paused.example.test",),
    )
    ambiguous_without_keywords = VipQueryInput(
        vip_id=uuid.uuid4(),
        monitoring_active=True,
        aliases=(VipAliasInput(alias="lone ambiguous", kind=AliasKind.NICKNAME, is_ambiguous=True),),
        context_keywords=(),
        domains=(),
    )
    duplicate = VipQueryInput(
        vip_id=uuid.uuid4(),
        monitoring_active=True,
        aliases=(VipAliasInput(alias="Asha Example", kind=AliasKind.NAME, is_ambiguous=False),),
        context_keywords=(),
        domains=("official.example.test",),
    )
    targets = [
        _target("extra query"),
        _target("disabled query", enabled=False),
        _target("channel-ish", kind="channel"),
        _target("other source", source=Source.TELEGRAM),
        _target("extra query"),
    ]

    queries = build_queries([active, paused, ambiguous_without_keywords, duplicate], targets)

    assert queries == [
        "Asha Example",
        "asha_example",
        "shared name minister",
        "shared name delhi",
        "official.example.test",
        "extra query",
    ]
    assert "shared name" not in queries
    assert "lone ambiguous" not in queries
    assert "Paused Person" not in queries
    assert "disabled query" not in queries


async def test_happy_path_maps_search_hits_through_blob_fetch() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    hit_one = _hit(sha="aaa111", path="src/leak.txt")
    hit_two = _hit(sha="bbb222", path="docs/notes.md")
    context = _context(store, producer=producer, clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        search_route = _search_route(router, "sample query", [hit_one, hit_two])
        blob_one = _blob_route(router, hit_one, _blob_payload(b"first leaked line\n", sha="aaa111"))
        blob_two = _blob_route(router, hit_two, _blob_payload(b"second leaked line\n", sha="bbb222"))
        assert await collector.poll(context) == 2

    request = search_route.calls[0].request
    assert request.headers["authorization"] == "Bearer test-token"
    assert request.headers["accept"] == "application/vnd.github.text-match+json"
    assert request.headers["x-github-api-version"] == "2022-11-28"
    assert len(blob_one.calls) == 1
    assert len(blob_two.calls) == 1

    items = _payloads(producer)
    assert len(items) == 2
    first, second = items
    assert first.source is Source.GITHUB
    assert first.platform_item_id == "Sample-Owner/sample-repo:src/leak.txt@aaa111"
    assert first.item_type is ItemType.CODE_FILE
    assert first.url == "https://github.com/Sample-Owner/sample-repo/blob/main/src/leak.txt"
    assert first.posted_at is None
    assert first.collected_at == FIXED_NOW
    assert first.author.platform_account_id == "sampleowner"
    assert first.author.handle == "SampleOwner"
    assert first.content.text == "first leaked line\n"
    assert first.content.language is None
    assert first.content.script is None
    assert first.media == []
    assert first.collection.connector == "github"
    assert first.collection.connector_version == "1"
    assert first.collection.query == "sample query"
    assert first.raw == hit_one
    assert second.platform_item_id == "Sample-Owner/sample-repo:docs/notes.md@bbb222"
    assert second.content.text == "second leaked line\n"
    assert second.raw == hit_two

    state = context.load_cursor("sample query")
    assert state["recent_platform_ids"] == [
        "Sample-Owner/sample-repo:src/leak.txt@aaa111",
        "Sample-Owner/sample-repo:docs/notes.md@bbb222",
    ]
    assert state["last_run_at"] == FIXED_NOW.isoformat()


async def test_binary_oversize_and_bad_base64_blobs_are_skipped_and_poll_succeeds() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    good = _hit(sha="good01", path="ok.txt")
    binary = _hit(sha="bin001", path="blob.bin")
    oversize = _hit(sha="big001", path="big.txt")
    bad_b64 = _hit(sha="bad001", path="bad.txt")
    context = _context(
        store,
        producer=producer,
        settings=_settings(github_max_file_bytes=64),
        clock=clock,
        targets=[_target("sample query")],
    )
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [binary, oversize, bad_b64, good])
        _blob_route(router, binary, _blob_payload(b"\x00\x01binary", sha="bin001"))
        _blob_route(router, oversize, _blob_payload(b"short", size=1_000_000, sha="big001"))
        _blob_route(router, bad_b64, {"sha": "bad001", "size": 5, "encoding": "base64", "content": "!!!not-base64!!!"})
        _blob_route(router, good, _blob_payload(b"ok\n", sha="good01"))
        assert await collector.poll(context) == 1

    items = _payloads(producer)
    assert [item.platform_item_id for item in items] == ["Sample-Owner/sample-repo:ok.txt@good01"]
    assert context.load_cursor("sample query")["recent_platform_ids"] == [
        "Sample-Owner/sample-repo:blob.bin@bin001",
        "Sample-Owner/sample-repo:big.txt@big001",
        "Sample-Owner/sample-repo:bad.txt@bad001",
        "Sample-Owner/sample-repo:ok.txt@good01",
    ]
    assert context.load_cursor("sample query")["last_run_at"] == FIXED_NOW.isoformat()


async def test_blob_text_is_truncated_to_max_chars() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    hit = _hit(sha="long01", path="long.txt")
    context = _context(
        store,
        producer=producer,
        settings=_settings(github_max_text_chars=5),
        clock=clock,
        targets=[_target("sample query")],
    )
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [hit])
        _blob_route(router, hit, _blob_payload(b"1234567890", sha="long01"))
        assert await collector.poll(context) == 1

    assert _payloads(producer)[0].content.text == "12345"


async def test_cursor_advances_only_after_confirmed_publish() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer(fail=True)
    clock = FakeClock()
    hit = _hit(sha="aaa111")
    context = _context(store, producer=producer, clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [hit])
        _blob_route(router, hit, _blob_payload(b"leaked\n", sha="aaa111"))
        with pytest.raises(RuntimeError, match="broker down"):
            await collector.poll(context)
        assert context.load_cursor("sample query") == {}
        assert producer.messages == []

        producer.fail = False
        assert await collector.poll(context) == 1
    assert context.load_cursor("sample query")["recent_platform_ids"] == [
        "Sample-Owner/sample-repo:src/leak.txt@aaa111"
    ]


async def test_platform_id_dedup_second_poll_publishes_nothing_and_skips_blobs() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    hit_one = _hit(sha="aaa111", path="one.txt")
    hit_two = _hit(sha="bbb222", path="two.txt")
    context = _context(store, producer=producer, clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        search_route = _search_route(router, "sample query", [hit_one, hit_two])
        blob_one = _blob_route(router, hit_one, _blob_payload(b"one\n", sha="aaa111"))
        blob_two = _blob_route(router, hit_two, _blob_payload(b"two\n", sha="bbb222"))
        assert await collector.poll(context) == 2
        clock.advance(7 * 3600)
        assert await collector.poll(context) == 0

    assert len(producer.messages) == 2
    assert len(search_route.calls) == 2
    assert len(blob_one.calls) == 1
    assert len(blob_two.calls) == 1
    state = context.load_cursor("sample query")
    assert state["recent_platform_ids"] == [
        "Sample-Owner/sample-repo:one.txt@aaa111",
        "Sample-Owner/sample-repo:two.txt@bbb222",
    ]
    assert state["last_run_at"] == (FIXED_NOW + timedelta(hours=7)).isoformat()


async def test_interval_gating_makes_no_http_calls_when_not_due() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    context = _context(store, producer=producer, clock=clock, targets=[_target("sample query")])
    context.save_cursor(
        {"last_run_at": FIXED_NOW.isoformat(), "recent_platform_ids": ["Sample-Owner/sample-repo:old.txt@old001"]},
        target="sample query",
    )
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False):
        assert await collector.poll(context) == 0

    assert producer.messages == []
    state = context.load_cursor("sample query")
    assert state["recent_platform_ids"] == ["Sample-Owner/sample-repo:old.txt@old001"]
    assert state["last_run_at"] == FIXED_NOW.isoformat()


@pytest.mark.parametrize(
    ("status", "headers", "expected_retry_after"),
    [
        (403, {"retry-after": "90"}, 90.0),
        (429, {"retry-after": "30"}, 30.0),
        (403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(FIXED_NOW.timestamp()) + 300)}, 300.0),
        (403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "45"}, 45.0),
    ],
)
async def test_search_rate_limits_raise_with_reset_delta(
    status: int,
    headers: dict[str, str],
    expected_retry_after: float,
) -> None:
    store: dict[tuple[str, str], Any] = {}
    clock = FakeClock()
    context = _context(store, producer=FakeProducer(), clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(
            router, "sample query", [], response=httpx.Response(status, headers=headers, json={"message": "limited"})
        )
        with pytest.raises(CollectorRateLimitError) as excinfo:
            await collector.poll(context)

    assert excinfo.value.retry_after == expected_retry_after
    assert context.breaker("github").current_state == "closed"


async def test_rate_limit_response_feeds_bucket_and_next_poll_waits() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    hit = _hit(sha="aaa111")
    context = _context(store, producer=producer, clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(
            router,
            "sample query",
            [hit],
            side_effect=[
                httpx.Response(429, headers={"retry-after": "120"}, json={"message": "limited"}),
                httpx.Response(200, json={"total_count": 1, "items": [hit]}),
            ],
        )
        _blob_route(router, hit, _blob_payload(b"leaked\n", sha="aaa111"))
        with pytest.raises(CollectorRateLimitError) as excinfo:
            await collector.poll(context)
        assert excinfo.value.retry_after == 120.0
        assert clock.sleeps == []

        assert await collector.poll(context) == 1

    assert clock.sleeps == [120.0]
    assert len(_payloads(producer)) == 1
    assert context.breaker("github").current_state == "closed"


async def test_rate_limit_errors_degrade_health_without_opening_breaker() -> None:
    store: dict[tuple[str, str], Any] = {}
    clock = FakeClock()
    context = _context(store, producer=FakeProducer(), clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(
            router,
            "sample query",
            [],
            side_effect=[
                httpx.Response(403, headers={"retry-after": "60"}, json={"message": "limited"}),
                httpx.Response(403, headers={"retry-after": "60"}, json={"message": "limited"}),
                httpx.Response(403, headers={"retry-after": "60"}, json={"message": "limited"}),
            ],
        )
        for attempt in range(3):
            with pytest.raises(CollectorRateLimitError):
                await collector.run_once(context)
            if attempt == 0:
                row = store[("source_health", "github")]
                assert row.status is SourceHealthStatus.DEGRADED
                assert row.last_error is not None
                expected_reset = (FIXED_NOW + timedelta(seconds=60)).isoformat()
                assert f"rate limited; reset at {expected_reset}" in row.last_error

    assert store[("source_health", "github")].status is SourceHealthStatus.DEGRADED
    assert context.breaker("github").current_state == "closed"


async def test_401_search_response_is_auth_failure_and_not_breaker_counted() -> None:
    store: dict[tuple[str, str], Any] = {}
    clock = FakeClock()
    context = _context(store, producer=FakeProducer(), clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [], response=httpx.Response(401, json={"message": "bad credentials"}))
        with pytest.raises(CollectorAuthError):
            await collector.run_once(context)

    assert store[("source_health", "github")].status is SourceHealthStatus.AUTH_FAILED
    assert context.breaker("github").current_state == "closed"


async def test_generic_500_is_breaker_counted() -> None:
    store: dict[tuple[str, str], Any] = {}
    clock = FakeClock()
    context = _context(
        store,
        producer=FakeProducer(),
        settings=_settings(collector_degraded_failure_threshold=2),
        clock=clock,
        targets=[_target("sample query")],
    )
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [], response=httpx.Response(500, json={"message": "boom"}))
        with pytest.raises(RuntimeError, match="status 500"):
            await collector.run_once(context)
        assert context.breaker("github").current_state == "closed"
        clock.advance(7 * 3600)
        with pytest.raises(pybreaker.CircuitBreakerError):
            await collector.run_once(context)

    assert context.breaker("github").current_state == "open"
    assert store[("source_health", "github")].status is SourceHealthStatus.DEGRADED


async def test_200_search_with_rate_limit_headers_does_not_feed_bucket() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    hit_one = _hit(sha="aaa111", path="one.txt")
    hit_two = _hit(sha="bbb222", path="two.txt")
    headers = {
        "x-ratelimit-limit": "30",
        "x-ratelimit-remaining": "8",
        "x-ratelimit-reset": str(int(FIXED_NOW.timestamp()) + 3600),
    }
    context = _context(
        store,
        producer=producer,
        clock=clock,
        targets=[_target("first query"), _target("second query")],
    )
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(
            router,
            "first query",
            [hit_one],
            response=httpx.Response(
                200, headers=headers, json={"total_count": 1, "incomplete_results": False, "items": [hit_one]}
            ),
        )
        _search_route(
            router,
            "second query",
            [hit_two],
            response=httpx.Response(
                200, headers=headers, json={"total_count": 1, "incomplete_results": False, "items": [hit_two]}
            ),
        )
        _blob_route(router, hit_one, _blob_payload(b"one\n", sha="aaa111"))
        _blob_route(router, hit_two, _blob_payload(b"two\n", sha="bbb222"))
        assert await collector.poll(context) == 2

    assert clock.sleeps == []
    assert len(_payloads(producer)) == 2


async def test_same_sha_different_paths_both_publish() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    hit_one = _hit(sha="same001", path="one.txt", owner="Sample-Owner", repo="sample-repo")
    hit_two = _hit(sha="same001", path="two.txt", owner="Other-Owner", repo="other-repo", login="OtherOwner")
    context = _context(store, producer=producer, clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [hit_one, hit_two])
        _blob_route(router, hit_one, _blob_payload(b"same content\n", sha="same001"))
        _blob_route(router, hit_two, _blob_payload(b"same content\n", sha="same001"))
        assert await collector.poll(context) == 2

    assert [item.platform_item_id for item in _payloads(producer)] == [
        "Sample-Owner/sample-repo:one.txt@same001",
        "Other-Owner/other-repo:two.txt@same001",
    ]
    assert context.load_cursor("sample query")["recent_platform_ids"] == [
        "Sample-Owner/sample-repo:one.txt@same001",
        "Other-Owner/other-repo:two.txt@same001",
    ]


async def test_recent_platform_ids_cap_evicts_oldest() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    seeded = [f"Sample-Owner/sample-repo:file{index}.txt@sha{index}" for index in range(500)]
    hit = _hit(sha="new001", path="new.txt")
    context = _context(store, producer=producer, clock=clock, targets=[_target("sample query")])
    context.save_cursor({"recent_platform_ids": seeded}, target="sample query")
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [hit])
        _blob_route(router, hit, _blob_payload(b"new\n", sha="new001"))
        assert await collector.poll(context) == 1

    recent = context.load_cursor("sample query")["recent_platform_ids"]
    assert len(recent) == 500
    assert seeded[0] not in recent
    assert recent == [*seeded[1:], "Sample-Owner/sample-repo:new.txt@new001"]


@pytest.mark.parametrize("status", [404, 422])
async def test_blob_permanent_status_is_skipped_and_recorded(status: int) -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    gone = _hit(sha=f"gone{status}", path="gone.txt")
    good = _hit(sha="good01", path="ok.txt")
    context = _context(store, producer=producer, clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [gone, good])
        gone_route = _blob_status_route(router, gone, return_value=httpx.Response(status, json={"message": "nope"}))
        _blob_route(router, good, _blob_payload(b"ok\n", sha="good01"))
        assert await collector.poll(context) == 1
        clock.advance(7 * 3600)
        assert await collector.poll(context) == 0

    assert len(gone_route.calls) == 1
    assert [item.platform_item_id for item in _payloads(producer)] == ["Sample-Owner/sample-repo:ok.txt@good01"]
    assert context.load_cursor("sample query")["recent_platform_ids"] == [
        f"Sample-Owner/sample-repo:gone.txt@gone{status}",
        "Sample-Owner/sample-repo:ok.txt@good01",
    ]


async def test_blob_500_is_skipped_without_recording_and_refetched_at_next_due_poll() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    flaky = _hit(sha="flaky1", path="flaky.txt")
    good = _hit(sha="good01", path="ok.txt")
    context = _context(store, producer=producer, clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [flaky, good])
        flaky_route = _blob_status_route(
            router,
            flaky,
            side_effect=[
                httpx.Response(500, json={"message": "boom"}),
                httpx.Response(200, json=_blob_payload(b"recovered\n", sha="flaky1")),
            ],
        )
        good_route = _blob_route(router, good, _blob_payload(b"ok\n", sha="good01"))
        assert await collector.poll(context) == 1
        assert context.load_cursor("sample query")["recent_platform_ids"] == ["Sample-Owner/sample-repo:ok.txt@good01"]
        clock.advance(7 * 3600)
        assert await collector.poll(context) == 1

    assert len(flaky_route.calls) == 2
    assert len(good_route.calls) == 1
    assert [item.platform_item_id for item in _payloads(producer)] == [
        "Sample-Owner/sample-repo:ok.txt@good01",
        "Sample-Owner/sample-repo:flaky.txt@flaky1",
    ]
    assert context.load_cursor("sample query")["recent_platform_ids"] == [
        "Sample-Owner/sample-repo:ok.txt@good01",
        "Sample-Owner/sample-repo:flaky.txt@flaky1",
    ]


@pytest.mark.parametrize("first_blob_outcome", ["status500", "transport"])
async def test_blob_transient_only_retries_at_next_collector_poll(first_blob_outcome: str) -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    hit = _hit(sha="flaky1", path="flaky.txt")
    context = _context(store, producer=producer, clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)
    first_outcome: Any = (
        httpx.Response(500, json={"message": "boom"})
        if first_blob_outcome == "status500"
        else httpx.ConnectError("boom")
    )
    poll_interval = _settings().collector_poll_interval_seconds_github

    with respx.mock(assert_all_called=False) as router:
        search_route = _search_route(router, "sample query", [hit])
        blob_route = _blob_status_route(
            router,
            hit,
            side_effect=[first_outcome, httpx.Response(200, json=_blob_payload(b"recovered\n", sha="flaky1"))],
        )
        with pytest.raises(RuntimeError, match="all github queries failed"):
            await collector.poll(context)
        assert producer.messages == []
        state_after_transient = context.load_cursor("sample query")
        assert state_after_transient["recent_platform_ids"] == []
        assert "last_run_at" not in state_after_transient
        assert len(blob_route.calls) == 1

        clock.advance(poll_interval)
        assert await collector.poll(context) == 1

    assert len(search_route.calls) == 2
    assert len(blob_route.calls) == 2
    assert _payloads(producer)[0].content.text == "recovered\n"
    state = context.load_cursor("sample query")
    assert state["recent_platform_ids"] == ["Sample-Owner/sample-repo:flaky.txt@flaky1"]
    assert state["last_run_at"] == (FIXED_NOW + timedelta(seconds=poll_interval)).isoformat()


async def test_mixed_permanent_and_transient_skips_persist_only_permanent_id() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    permanent = _hit(sha="gone01", path="gone.txt")
    transient = _hit(sha="flaky1", path="flaky.txt")
    context = _context(store, producer=producer, clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)
    past_last_run = (FIXED_NOW - timedelta(hours=7)).isoformat()
    context.save_cursor({"last_run_at": past_last_run, "recent_platform_ids": []}, target="sample query")

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [permanent, transient])
        permanent_route = _blob_status_route(
            router, permanent, return_value=httpx.Response(404, json={"message": "not found"})
        )
        transient_route = _blob_status_route(
            router,
            transient,
            side_effect=[
                httpx.Response(500, json={"message": "boom"}),
                httpx.Response(200, json=_blob_payload(b"recovered\n", sha="flaky1")),
            ],
        )
        with pytest.raises(RuntimeError, match="all github queries failed"):
            await collector.poll(context)
        state = context.load_cursor("sample query")
        assert state["recent_platform_ids"] == ["Sample-Owner/sample-repo:gone.txt@gone01"]
        assert "Sample-Owner/sample-repo:flaky.txt@flaky1" not in state["recent_platform_ids"]
        assert state["last_run_at"] == past_last_run
        assert len(permanent_route.calls) == 1
        assert len(transient_route.calls) == 1

        assert await collector.poll(context) == 1

    assert len(permanent_route.calls) == 1
    assert len(transient_route.calls) == 2
    assert [item.platform_item_id for item in _payloads(producer)] == ["Sample-Owner/sample-repo:flaky.txt@flaky1"]


async def test_transient_only_run_once_increments_health_failures_without_last_run() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    hit = _hit(sha="flaky1", path="flaky.txt")
    context = _context(
        store,
        producer=producer,
        settings=_settings(collector_degraded_failure_threshold=2),
        clock=clock,
        targets=[_target("sample query")],
    )
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        search_route = _search_route(router, "sample query", [hit])
        blob_route = _blob_status_route(router, hit, return_value=httpx.Response(500, json={"message": "boom"}))
        with pytest.raises(RuntimeError, match="all github queries failed"):
            await collector.run_once(context)
        health = store[("source_health", "github")]
        assert health.consecutive_failures == 1
        assert health.status is SourceHealthStatus.HEALTHY
        assert "last_run_at" not in context.load_cursor("sample query")

        with pytest.raises(RuntimeError, match="all github queries failed"):
            await collector.run_once(context)

    assert len(search_route.calls) == 2
    assert len(blob_route.calls) == 2
    health = store[("source_health", "github")]
    assert health.consecutive_failures == 2
    assert health.status is SourceHealthStatus.DEGRADED
    assert "last_run_at" not in context.load_cursor("sample query")


async def test_blob_circuit_breaker_error_propagates_without_saving_last_run_at() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    first_hit = _hit(sha="aaa111", path="one.txt")
    second_hit = _hit(sha="bbb222", path="two.txt")
    context = _context(
        store,
        producer=producer,
        settings=_settings(collector_degraded_failure_threshold=1),
        clock=clock,
        targets=[_target("sample query")],
    )
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [first_hit, second_hit])
        first_route = _blob_status_route(router, first_hit, return_value=httpx.Response(500, json={"message": "boom"}))
        second_route = _blob_route(router, second_hit, _blob_payload(b"two\n", sha="bbb222"))
        with pytest.raises(pybreaker.CircuitBreakerError):
            await collector.run_once(context)

    assert producer.messages == []
    assert len(first_route.calls) == 1
    assert len(second_route.calls) == 0
    assert context.load_cursor("sample query") == {}
    assert context.breaker("github").current_state == "open"
    assert store[("source_health", "github")].status is SourceHealthStatus.DEGRADED


async def test_blob_403_without_rate_limit_headers_is_permanent_skip() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    hit = _hit(sha="forbid1", path="forbidden.txt")
    context = _context(store, producer=producer, clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [hit])
        blob_route = _blob_status_route(router, hit, return_value=httpx.Response(403, json={"message": "forbidden"}))
        assert await collector.poll(context) == 0
        clock.advance(7 * 3600)
        assert await collector.poll(context) == 0

    assert len(blob_route.calls) == 1
    assert producer.messages == []
    state = context.load_cursor("sample query")
    assert state["recent_platform_ids"] == ["Sample-Owner/sample-repo:forbidden.txt@forbid1"]
    assert state["last_run_at"] == (FIXED_NOW + timedelta(hours=7)).isoformat()


@pytest.mark.parametrize(
    ("status", "headers", "expected_retry_after"),
    [
        (403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(FIXED_NOW.timestamp()) + 300)}, 300.0),
        (403, {"retry-after": "45"}, 45.0),
        (429, {"retry-after": "30"}, 30.0),
    ],
)
async def test_blob_rate_limit_propagates_without_saving_last_run_at(
    status: int,
    headers: dict[str, str],
    expected_retry_after: float,
) -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    hit = _hit(sha="aaa111")
    context = _context(store, producer=producer, clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [hit])
        blob_route = _blob_status_route(
            router, hit, return_value=httpx.Response(status, headers=headers, json={"message": "limited"})
        )
        with pytest.raises(CollectorRateLimitError) as excinfo:
            await collector.poll(context)

    assert excinfo.value.retry_after == expected_retry_after
    assert len(blob_route.calls) == 1
    assert producer.messages == []
    assert context.load_cursor("sample query") == {}
    assert context.breaker("github").current_state == "closed"


async def test_blob_401_single_query_propagates_auth_without_saving_last_run_at() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    hit = _hit(sha="aaa111")
    context = _context(store, producer=producer, clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [hit])
        blob_route = _blob_status_route(
            router, hit, return_value=httpx.Response(401, json={"message": "bad credentials"})
        )
        with pytest.raises(CollectorAuthError):
            await collector.poll(context)

    assert len(blob_route.calls) == 1
    assert producer.messages == []
    assert context.load_cursor("sample query") == {}
    assert context.breaker("github").current_state == "closed"


async def test_empty_blob_is_skipped_and_recorded_without_refetch() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    hit = _hit(sha="empty1", path="empty.txt")
    context = _context(store, producer=producer, clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [hit])
        blob_route = _blob_route(router, hit, _blob_payload(b"", sha="empty1"))
        assert await collector.poll(context) == 0
        clock.advance(7 * 3600)
        assert await collector.poll(context) == 0

    assert len(blob_route.calls) == 1
    assert producer.messages == []
    assert context.load_cursor("sample query")["recent_platform_ids"] == ["Sample-Owner/sample-repo:empty.txt@empty1"]


async def test_invalid_utf8_blob_is_skipped_and_recorded_without_refetch() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    hit = _hit(sha="badutf", path="bad.txt")
    context = _context(store, producer=producer, clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [hit])
        blob_route = _blob_route(router, hit, _blob_payload(b"\xff\xfe invalid \x80", sha="badutf"))
        assert await collector.poll(context) == 0
        clock.advance(7 * 3600)
        assert await collector.poll(context) == 0

    assert len(blob_route.calls) == 1
    assert producer.messages == []
    assert context.load_cursor("sample query")["recent_platform_ids"] == ["Sample-Owner/sample-repo:bad.txt@badutf"]


async def test_query_422_is_isolated_and_other_query_publishes() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    good = _hit(sha="good01", path="ok.txt")
    context = _context(
        store,
        producer=producer,
        clock=clock,
        targets=[_target("bad query"), _target("good query")],
    )
    collector = _collector(store, clock)
    recorder = LogRecorder()
    collector.log = recorder  # type: ignore[assignment]

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "bad query", [], response=httpx.Response(422, json={"message": "validation failed"}))
        _search_route(router, "good query", [good])
        _blob_route(router, good, _blob_payload(b"ok\n", sha="good01"))
        assert await collector.poll(context) == 1

    assert [item.platform_item_id for item in _payloads(producer)] == ["Sample-Owner/sample-repo:ok.txt@good01"]
    assert any(
        event == "github_query_failed" and kwargs.get("query") == "bad query" for event, kwargs in recorder.events
    )
    bad_state = context.load_cursor("bad query")
    assert bad_state["last_run_at"] == FIXED_NOW.isoformat()
    assert bad_state["recent_platform_ids"] == []
    assert context.load_cursor("good query")["recent_platform_ids"] == ["Sample-Owner/sample-repo:ok.txt@good01"]
    assert context.breaker("github").current_state == "closed"


async def test_mixed_search_500_and_success_returns_and_logs_partial_failure() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    good = _hit(sha="good01", path="ok.txt")
    context = _context(
        store,
        producer=producer,
        clock=clock,
        targets=[_target("bad query"), _target("good query")],
    )
    collector = _collector(store, clock)
    recorder = LogRecorder()
    collector.log = recorder  # type: ignore[assignment]

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "bad query", [], response=httpx.Response(500, json={"message": "boom"}))
        _search_route(router, "good query", [good])
        _blob_route(router, good, _blob_payload(b"ok\n", sha="good01"))
        assert await collector.poll(context) == 1

    assert [item.platform_item_id for item in _payloads(producer)] == ["Sample-Owner/sample-repo:ok.txt@good01"]
    assert any(
        event == "github_query_failed" and kwargs.get("query") == "bad query" for event, kwargs in recorder.events
    )
    assert context.load_cursor("bad query")["last_run_at"] == FIXED_NOW.isoformat()
    assert context.breaker("github").current_state == "closed"


async def test_mixed_rate_limit_raises_after_earlier_success_and_stops_queries() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    good = _hit(sha="good01", path="ok.txt")
    context = _context(
        store,
        producer=producer,
        clock=clock,
        targets=[_target("first query"), _target("second query"), _target("third query")],
    )
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        first_route = _search_route(router, "first query", [good])
        second_route = _search_route(
            router,
            "second query",
            [],
            response=httpx.Response(403, headers={"retry-after": "60"}, json={"message": "limited"}),
        )
        third_route = _search_route(router, "third query", [good])
        _blob_route(router, good, _blob_payload(b"ok\n", sha="good01"))
        with pytest.raises(CollectorRateLimitError) as excinfo:
            await collector.run_once(context)

    assert excinfo.value.retry_after == 60.0
    assert [item.platform_item_id for item in _payloads(producer)] == ["Sample-Owner/sample-repo:ok.txt@good01"]
    assert len(first_route.calls) == 1
    assert len(second_route.calls) == 1
    assert len(third_route.calls) == 0
    assert context.load_cursor("first query")["last_run_at"] == FIXED_NOW.isoformat()
    assert context.load_cursor("second query") == {}
    row = store[("source_health", "github")]
    assert row.status is SourceHealthStatus.DEGRADED
    assert row.last_error is not None
    assert f"rate limited; reset at {(FIXED_NOW + timedelta(seconds=60)).isoformat()}" in row.last_error
    assert context.breaker("github").current_state == "closed"


async def test_blob_auth_error_aborts_poll_after_earlier_success() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    good = _hit(sha="good01", path="ok.txt")
    bad_auth_hit = _hit(sha="auth01", path="auth.txt")
    context = _context(
        store,
        producer=producer,
        clock=clock,
        targets=[_target("first query"), _target("second query"), _target("third query")],
    )
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        first_route = _search_route(router, "first query", [good])
        second_route = _search_route(router, "second query", [bad_auth_hit])
        third_route = _search_route(router, "third query", [good])
        _blob_route(router, good, _blob_payload(b"ok\n", sha="good01"))
        _blob_status_route(router, bad_auth_hit, return_value=httpx.Response(401, json={"message": "bad credentials"}))
        with pytest.raises(CollectorAuthError):
            await collector.run_once(context)

    assert [item.platform_item_id for item in _payloads(producer)] == ["Sample-Owner/sample-repo:ok.txt@good01"]
    assert len(first_route.calls) == 1
    assert len(second_route.calls) == 1
    assert len(third_route.calls) == 0
    assert context.load_cursor("first query")["last_run_at"] == FIXED_NOW.isoformat()
    assert context.load_cursor("second query") == {}
    assert store[("source_health", "github")].status is SourceHealthStatus.AUTH_FAILED
    assert context.breaker("github").current_state == "closed"


async def test_search_422_never_opens_breaker_and_good_query_publishes_each_poll() -> None:
    store: dict[tuple[str, str], Any] = {}
    producer = FakeProducer()
    clock = FakeClock()
    hits = [_hit(sha=f"good{i:02d}", path=f"good-{i}.txt") for i in range(3)]
    context = _context(
        store,
        producer=producer,
        settings=_settings(collector_degraded_failure_threshold=2),
        clock=clock,
        targets=[_target("bad query"), _target("good query")],
    )
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        bad_route = _search_route(
            router,
            "bad query",
            [],
            side_effect=[httpx.Response(422, json={"message": "validation failed"}) for _ in range(3)],
        )
        good_route = _search_route(
            router,
            "good query",
            [],
            side_effect=[
                httpx.Response(200, json={"total_count": 1, "incomplete_results": False, "items": [hit]})
                for hit in hits
            ],
        )
        for hit in hits:
            _blob_route(router, hit, _blob_payload(b"ok\n", sha=hit["sha"]))
        for poll_index in range(3):
            assert await collector.poll(context) == 1
            assert context.breaker("github").current_state == "closed"
            assert len(bad_route.calls) == poll_index + 1
            assert len(good_route.calls) == poll_index + 1
            assert len(producer.messages) == poll_index + 1
            if poll_index < 2:
                clock.advance(7 * 3600)

    assert [item.platform_item_id for item in _payloads(producer)] == [
        f"Sample-Owner/sample-repo:good-{index}.txt@good{index:02d}" for index in range(3)
    ]
    assert context.load_cursor("bad query")["last_run_at"] == (FIXED_NOW + timedelta(hours=14)).isoformat()


async def test_cursor_save_failure_does_not_mask_original_query_error() -> None:
    store: dict[tuple[str, str], Any] = {}
    clock = FakeClock()
    context = _context(store, producer=FakeProducer(), clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)
    recorder = LogRecorder()
    collector.log = recorder  # type: ignore[assignment]

    def failing_save(state: dict[str, Any], *, target: str | None = None, touch_success: bool = True) -> None:
        raise RuntimeError("cursor db down")

    context.save_cursor = failing_save  # type: ignore[method-assign]

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, "sample query", [], response=httpx.Response(500, json={"message": "boom"}))
        with pytest.raises(RuntimeError, match="status 500"):
            await collector.poll(context)

    assert any(event == "github_cursor_save_failed" for event, _kwargs in recorder.events)
    assert context.load_cursor("sample query") == {}


async def test_query_failure_log_truncates_query_to_200_chars() -> None:
    store: dict[tuple[str, str], Any] = {}
    clock = FakeClock()
    long_query = "q" * 500
    context = _context(store, producer=FakeProducer(), clock=clock, targets=[_target(long_query)])
    collector = _collector(store, clock)
    recorder = LogRecorder()
    collector.log = recorder  # type: ignore[assignment]

    with respx.mock(assert_all_called=False) as router:
        _search_route(router, long_query, [], response=httpx.Response(500, json={"message": "boom"}))
        with pytest.raises(RuntimeError, match="all github queries failed"):
            await collector.poll(context)

    failure_events = [kwargs for event, kwargs in recorder.events if event == "github_query_failed"]
    assert len(failure_events) == 1
    assert failure_events[0]["query"] == long_query[:200]
    assert len(failure_events[0]["query"]) <= 200


async def test_search_retry_after_inf_is_capped_and_health_records_bounded_reset() -> None:
    store: dict[tuple[str, str], Any] = {}
    clock = FakeClock()
    context = _context(store, producer=FakeProducer(), clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        _search_route(
            router,
            "sample query",
            [],
            response=httpx.Response(429, headers={"retry-after": "inf"}, json={"message": "limited"}),
        )
        with pytest.raises(CollectorRateLimitError) as excinfo:
            await collector.run_once(context)

    assert excinfo.value.retry_after == 86400.0
    assert excinfo.value.retry_after is not None
    assert math.isfinite(excinfo.value.retry_after)
    assert excinfo.value.retry_after <= 86400.0
    row = store[("source_health", "github")]
    assert row.status is SourceHealthStatus.DEGRADED
    assert row.last_error is not None
    assert f"rate limited; reset at {(FIXED_NOW + timedelta(seconds=86400)).isoformat()}" in row.last_error
    assert context.load_cursor("sample query") == {}
    assert context.breaker("github").current_state == "closed"


@pytest.mark.parametrize(
    ("status", "headers"),
    [
        (429, {"retry-after": "inf"}),
        (403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "inf"}),
        (403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1000000000000000000"}),
    ],
)
async def test_second_poll_after_nonfinite_reset_attempts_search_again(status: int, headers: dict[str, str]) -> None:
    store: dict[tuple[str, str], Any] = {}
    clock = FakeClock()
    context = _context(store, producer=FakeProducer(), clock=clock, targets=[_target("sample query")])
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        route = _search_route(
            router,
            "sample query",
            [],
            side_effect=[
                httpx.Response(status, headers=headers, json={"message": "limited"}),
                httpx.Response(200, json={"total_count": 0, "incomplete_results": False, "items": []}),
            ],
        )
        with pytest.raises(CollectorRateLimitError):
            await collector.poll(context)
        assert len(route.calls) == 1

        assert await collector.poll(context) == 0

    assert len(route.calls) == 2
    assert clock.sleeps == []


async def test_all_queries_500_raises_generic_and_records_health_failure() -> None:
    store: dict[tuple[str, str], Any] = {}
    clock = FakeClock()
    context = _context(
        store,
        producer=FakeProducer(),
        clock=clock,
        targets=[_target("first query"), _target("second query")],
    )
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False) as router:
        first_route = _search_route(router, "first query", [], response=httpx.Response(500, json={"message": "boom"}))
        second_route = _search_route(router, "second query", [], response=httpx.Response(500, json={"message": "boom"}))
        with pytest.raises(RuntimeError, match="status 500"):
            await collector.run_once(context)

    assert len(first_route.calls) == 1
    assert len(second_route.calls) == 1
    row = store[("source_health", "github")]
    assert row.consecutive_failures == 1
    assert row.last_error is not None
    assert "all github queries failed" in row.last_error
    assert "status 500" in row.last_error
    assert context.breaker("github").current_state == "closed"
    assert context.load_cursor("first query")["last_run_at"] == FIXED_NOW.isoformat()
    assert context.load_cursor("second query")["last_run_at"] == FIXED_NOW.isoformat()


async def test_zero_queries_is_healthy_idle_and_resets_failures() -> None:
    store: dict[tuple[str, str], Any] = {}
    clock = FakeClock()
    factory_calls: list[Settings] = []

    def factory(settings: Settings) -> httpx.AsyncClient:
        factory_calls.append(settings)
        return httpx.AsyncClient(base_url="https://api.github.com")

    collector = _collector(store, clock, client_factory=factory)
    context = _context(store, producer=FakeProducer(), clock=clock, targets=[])
    context.health.record_failure(RuntimeError("previous boom"))
    assert store[("source_health", "github")].consecutive_failures == 1

    with respx.mock(assert_all_called=False):
        assert await collector.run_once(context) == 0

    assert factory_calls == []
    row = store[("source_health", "github")]
    assert row.status is SourceHealthStatus.HEALTHY
    assert row.consecutive_failures == 0
    assert row.last_error is None
    assert context.breaker("github").current_state == "closed"


async def test_zero_queries_without_token_is_healthy_idle() -> None:
    store: dict[tuple[str, str], Any] = {}
    clock = FakeClock()
    factory_calls: list[Settings] = []

    def factory(settings: Settings) -> httpx.AsyncClient:
        factory_calls.append(settings)
        return httpx.AsyncClient(base_url="https://api.github.com")

    collector = _collector(store, clock, client_factory=factory)
    context = _context(
        store,
        producer=FakeProducer(),
        settings=_settings(github_token=None),
        clock=clock,
        targets=[],
    )

    with respx.mock(assert_all_called=False):
        assert await collector.run_once(context) == 0

    assert factory_calls == []
    row = store[("source_health", "github")]
    assert row.status is SourceHealthStatus.HEALTHY
    assert row.consecutive_failures == 0
    assert row.last_error is None
    assert context.breaker("github").current_state == "closed"


@pytest.mark.parametrize("token", [None, SecretStr(""), SecretStr("   ")])
async def test_missing_or_blank_token_raises_auth_before_client_construction(token: SecretStr | None) -> None:
    store: dict[tuple[str, str], Any] = {}
    clock = FakeClock()
    factory_calls: list[Settings] = []

    def factory(settings: Settings) -> httpx.AsyncClient:
        factory_calls.append(settings)
        return httpx.AsyncClient(base_url="https://api.github.com")

    collector = _collector(store, clock, client_factory=factory)
    context = _context(
        store,
        producer=FakeProducer(),
        settings=_settings(github_token=token),
        clock=clock,
        targets=[_target()],
    )

    with respx.mock(assert_all_called=False), pytest.raises(CollectorAuthError):
        await collector.poll(context)
    assert factory_calls == []
    assert ("source_health", "github") not in store


async def test_missing_token_run_collector_returns_1_and_marks_auth_failed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AEGIS_GITHUB_TOKEN", raising=False)
    store: dict[tuple[str, str], Any] = {}
    clock = FakeClock()
    context = _context(
        store,
        producer=FakeProducer(),
        settings=Settings(_env_file=None),
        clock=clock,
    )
    context.enabled_targets = lambda: [_target()]  # type: ignore[method-assign]
    collector = _collector(store, clock)

    with respx.mock(assert_all_called=False):
        assert await run_collector(collector, context, interval_seconds=0) == 1

    assert store[("source_health", "github")].status is SourceHealthStatus.AUTH_FAILED


def _cleanup_sources(pg_engine: Any, sources: list[Source]) -> None:
    with Session(pg_engine) as session:
        session.execute(delete(ConnectorCursor).where(ConnectorCursor.source.in_(sources)))
        session.execute(delete(SourceHealth).where(SourceHealth.source.in_(sources)))
        session.commit()


@DB_REQUIRED
def test_vip_query_loading_excludes_paused_vips(pg_engine: Any) -> None:
    active_id = uuid.uuid4()
    paused_id = uuid.uuid4()
    try:
        with Session(pg_engine) as session:
            session.add_all(
                [
                    VIP(id=active_id, name="Active Vip", monitoring_active=True),
                    VIP(id=paused_id, name="Paused Vip", monitoring_active=False),
                    VipAlias(vip_id=active_id, alias="Active Alias", kind=AliasKind.NAME, is_ambiguous=False),
                    VipAlias(vip_id=active_id, alias="active_handle", kind=AliasKind.HANDLE, is_ambiguous=False),
                    VipAlias(vip_id=active_id, alias="Shared Name", kind=AliasKind.NAME, is_ambiguous=True),
                    VipAlias(vip_id=paused_id, alias="Paused Alias", kind=AliasKind.NAME, is_ambiguous=False),
                    VipContextKeyword(vip_id=active_id, keyword="minister"),
                    VipDomain(vip_id=active_id, domain="official.example.test"),
                    VipDomain(vip_id=paused_id, domain="paused.example.test"),
                ]
            )
            session.commit()

        collector = _collector({}, FakeClock(), session_scope_factory=_pg_scope(pg_engine))
        queries = build_queries(collector._load_vip_inputs(), [])
        assert "Active Alias" in queries
        assert "active_handle" in queries
        assert "Shared Name minister" in queries
        assert "Shared Name" not in queries
        assert "official.example.test" in queries
        assert "Paused Alias" not in queries
        assert "paused.example.test" not in queries

        with Session(pg_engine) as session:
            rows = session.execute(select(VipAlias).where(VipAlias.vip_id == active_id)).scalars().all()
            assert len(rows) == 3
    finally:
        with Session(pg_engine) as session:
            session.execute(delete(VIP).where(VIP.id.in_([active_id, paused_id])))
            session.commit()


@DB_REQUIRED
def test_cursor_json_round_trip_against_real_postgres(pg_engine: Any) -> None:
    store_scope = _pg_scope(pg_engine)
    clock = FakeClock()
    producer = FakeProducer()
    hit = _hit(sha="db0001", path="db.txt")
    context = CollectorContext(
        Source.GITHUB,
        producer=producer,  # type: ignore[arg-type]
        session_scope_factory=store_scope,
        settings=_settings(),
        clock=clock,
    )
    context.targets = [_target("cursor query")]
    collector = _collector({}, clock, session_scope_factory=store_scope)

    async def run_poll() -> int:
        with respx.mock(assert_all_called=False) as router:
            _search_route(router, "cursor query", [hit])
            _blob_route(router, hit, _blob_payload(b"db leaked\n", sha="db0001"))
            return await collector.run_once(context)

    try:
        assert asyncio.run(run_poll()) == 1
        with Session(pg_engine) as session:
            row = session.get(ConnectorCursor, Source.GITHUB)
            assert row is not None
            state = row.cursor["cursor query"]
            assert state["recent_platform_ids"] == ["Sample-Owner/sample-repo:db.txt@db0001"]
            assert state["last_run_at"] == FIXED_NOW.isoformat()
            health = session.get(SourceHealth, Source.GITHUB)
            assert health is not None
            assert health.status is SourceHealthStatus.HEALTHY
        assert _payloads(producer)[0].platform_item_id == "Sample-Owner/sample-repo:db.txt@db0001"
    finally:
        _cleanup_sources(pg_engine, [Source.GITHUB])
