"""Shared collector framework for later source collectors (WP-12/WP-13).

Collectors publish validated ``ItemV1`` payloads to ``items.raw`` with
publisher confirms, and only then commit their cursor, so a crash between
the two republishes on the next poll and the normalizer absorbs the repeat
by dedup key. Telethon and GitHub clients are not fetches of untrusted
URLs, so ``SafeFetcher`` does not apply here.
"""

from __future__ import annotations

import asyncio
import copy
import json
import time
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Mapping
from contextlib import AbstractContextManager, suppress
from datetime import UTC, datetime
from typing import Any, TypeVar

import pybreaker
from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.common.config import Settings, get_settings
from aegis.common.db import session_scope
from aegis.common.logging import get_logger
from aegis.common.messaging import Producer
from aegis.common.models.collected import CollectorTarget, ConnectorCursor, SourceHealth
from aegis.common.models.enums import Source, SourceHealthStatus
from aegis.common.schemas import ItemV1, load_item
from aegis.common.topology import ITEMS_RAW

SessionScopeFactory = Callable[[], AbstractContextManager[Session]]

T = TypeVar("T")


class CollectorAuthError(Exception):
    """An external dependency rejected the collector's credentials."""


def poll_interval_for(settings: Settings, source: Source) -> float:
    """Return the per-source poll interval in seconds."""

    if source is Source.TELEGRAM:
        return settings.collector_poll_interval_seconds_telegram
    if source is Source.GITHUB:
        return settings.collector_poll_interval_seconds_github
    return settings.collector_poll_interval_seconds


def stale_after_for(settings: Settings, source: Source) -> int:
    """Return the per-source staleness window in seconds."""

    if source is Source.TELEGRAM:
        return settings.collector_stale_after_seconds_telegram
    if source is Source.GITHUB:
        return settings.collector_stale_after_seconds_github
    return settings.collector_stale_after_seconds


class TokenBucket:
    """Token bucket honouring ``Retry-After`` and ``X-RateLimit-Reset``."""

    def __init__(
        self,
        capacity: int,
        refill_rate_per_second: float,
        *,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        if refill_rate_per_second <= 0:
            raise ValueError("refill_rate_per_second must be positive")
        self.capacity = capacity
        self.refill_rate_per_second = refill_rate_per_second
        self._clock = clock
        self._sleep = sleep
        self._tokens = float(capacity)
        self._updated_at = clock()
        self._reset_at: float | None = None

    def update_from_headers(self, headers: Mapping[str, str]) -> None:
        """Record any rate-limit reset carried by ``headers``."""

        lowered = {key.lower(): value for key, value in headers.items()}
        retry_after = lowered.get("retry-after")
        if retry_after is not None:
            try:
                seconds = float(retry_after)
            except ValueError:
                seconds = None
            if seconds is not None and seconds >= 0:
                self._reset_at = self._clock() + seconds
                return
        reset = lowered.get("x-ratelimit-reset")
        if reset is not None:
            with suppress(ValueError):
                self._reset_at = float(reset)

    async def acquire(self) -> None:
        """Wait until one token is available and consume it."""

        while True:
            now = self._clock()
            self._refill(now)
            if self._reset_at is not None and now < self._reset_at:
                await self._sleep(self._reset_at - now)
                continue
            self._reset_at = None
            if self._tokens >= 1:
                self._tokens -= 1
                return
            await self._sleep((1 - self._tokens) / self.refill_rate_per_second)

    def _refill(self, now: float) -> None:
        elapsed = max(now - self._updated_at, 0.0)
        self._tokens = min(float(self.capacity), self._tokens + elapsed * self.refill_rate_per_second)
        self._updated_at = now


class HealthReporter:
    """Write ``source_health`` transitions for one source."""

    def __init__(
        self,
        source: Source,
        *,
        session_scope_factory: SessionScopeFactory = session_scope,
        degraded_failure_threshold: int = 3,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        if degraded_failure_threshold <= 0:
            raise ValueError("degraded_failure_threshold must be positive")
        self.source = source
        self._session_scope_factory = session_scope_factory
        self.degraded_failure_threshold = degraded_failure_threshold
        self._clock = clock
        self.log = get_logger("collectors.health")

    def record_success(self, *, item_at: datetime | None = None) -> None:
        """Mark the source healthy, clearing failures and noting the item time."""

        now = self._clock()
        with self._session_scope_factory() as session:
            row = self._get_or_create(session, now)
            row.status = SourceHealthStatus.HEALTHY
            row.consecutive_failures = 0
            row.last_error = None
            row.checked_at = now
            if item_at is not None:
                row.last_item_at = item_at
            session.flush()

    def record_failure(self, error: Exception | str, *, auth: bool = False) -> SourceHealthStatus:
        """Record one failure, degrading after the configured threshold."""

        message = str(error)
        now = self._clock()
        with self._session_scope_factory() as session:
            row = self._get_or_create(session, now)
            row.consecutive_failures = (row.consecutive_failures or 0) + 1
            row.last_error = message
            row.checked_at = now
            if auth:
                row.status = SourceHealthStatus.AUTH_FAILED
            elif row.status is SourceHealthStatus.AUTH_FAILED:
                pass
            elif row.consecutive_failures >= self.degraded_failure_threshold:
                row.status = SourceHealthStatus.DEGRADED
            session.flush()
            self.log.warning(
                "collector_failure",
                source=self.source.value,
                status=row.status.value,
                consecutive_failures=row.consecutive_failures,
                error=message,
            )
            return row.status

    def record_auth_failure(self, error: Exception | str) -> SourceHealthStatus:
        """Mark the source ``auth_failed`` after a credentials error."""

        return self.record_failure(error, auth=True)

    def _get_or_create(self, session: Session, now: datetime) -> SourceHealth:
        row = session.get(SourceHealth, self.source)
        if row is None:
            row = SourceHealth(
                source=self.source,
                status=SourceHealthStatus.HEALTHY,
                consecutive_failures=0,
                checked_at=now,
            )
            session.add(row)
            session.flush()
        return row


class CollectorContext:
    """Per-source state shared by a collector poll."""

    def __init__(
        self,
        source: Source,
        *,
        producer: Producer | None = None,
        session_scope_factory: SessionScopeFactory = session_scope,
        settings: Settings | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        token_bucket: TokenBucket | None = None,
    ) -> None:
        self.source = source
        self.producer = producer
        self._session_scope_factory = session_scope_factory
        self.settings = settings if settings is not None else get_settings()
        self._clock = clock
        self.health = HealthReporter(
            source,
            session_scope_factory=session_scope_factory,
            degraded_failure_threshold=self.settings.collector_degraded_failure_threshold,
            clock=clock,
        )
        self.bucket = token_bucket if token_bucket is not None else TokenBucket(capacity=30, refill_rate_per_second=1.0)
        self._breakers: dict[str, pybreaker.CircuitBreaker] = {}
        self._last_item_at: datetime | None = None
        self.targets: list[CollectorTarget] = []
        self.log = get_logger("collectors")

    def reset_poll_state(self) -> None:
        """Clear per-poll tracking before the next poll."""

        self._last_item_at = None

    def enabled_targets(self) -> list[CollectorTarget]:
        """Return this source's enabled collector targets."""

        with self._session_scope_factory() as session:
            targets = list(
                session.execute(
                    select(CollectorTarget)
                    .where(CollectorTarget.source == self.source)
                    .where(CollectorTarget.enabled.is_(True))
                    .order_by(CollectorTarget.created_at)
                ).scalars()
            )
            session.expunge_all()
        return targets

    @property
    def last_item_at(self) -> datetime | None:
        """The newest item confirmed during this poll, if any."""

        return self._last_item_at

    def load_cursor(self, target: str | None = None) -> dict[str, Any]:
        """Return the cursor dict, or one target's state inside it."""

        with self._session_scope_factory() as session:
            row = session.get(ConnectorCursor, self.source)
            if row is None:
                return {}
            cursor = copy.deepcopy(dict(row.cursor or {}))
        if target is None:
            return cursor
        state = cursor.get(target)
        return copy.deepcopy(state) if isinstance(state, dict) else {}

    def save_cursor(self, state: dict[str, Any], *, target: str | None = None) -> None:
        """Commit cursor state after a confirmed publish; call only after it."""

        now = self._clock()
        with self._session_scope_factory() as session:
            row = session.get(ConnectorCursor, self.source)
            if row is None:
                row = ConnectorCursor(
                    source=self.source,
                    cursor={},
                    stale_after_seconds=stale_after_for(self.settings, self.source),
                )
                session.add(row)
                session.flush()
            cursor = copy.deepcopy(dict(row.cursor or {}))
            if target is None:
                cursor = copy.deepcopy(dict(state))
            else:
                cursor[target] = copy.deepcopy(dict(state))
            row.cursor = cursor
            row.last_success_at = now
            row.stale_after_seconds = stale_after_for(self.settings, self.source)
            session.flush()

    def touch_success(self) -> None:
        """Record a successful poll in ``connector_cursors.last_success_at``."""

        now = self._clock()
        with self._session_scope_factory() as session:
            row = session.get(ConnectorCursor, self.source)
            if row is None:
                row = ConnectorCursor(
                    source=self.source,
                    cursor={},
                    stale_after_seconds=stale_after_for(self.settings, self.source),
                )
                session.add(row)
                session.flush()
            row.last_success_at = now
            row.stale_after_seconds = stale_after_for(self.settings, self.source)
            session.flush()

    async def publish_item(self, item: ItemV1) -> None:
        """Validate and publish one item, waiting for the broker confirm."""

        validated = load_item(json.loads(item.model_dump_json()))
        if validated.source is not self.source:
            raise ValueError(f"collector for {self.source.value} cannot publish a {validated.source.value} item")
        if self.producer is None:
            raise RuntimeError("collector context has no producer")
        await self.producer.publish_raw(
            ITEMS_RAW,
            validated.model_dump_json().encode(),
            headers={"source": validated.source.value},
        )
        if self._last_item_at is None or validated.collected_at > self._last_item_at:
            self._last_item_at = validated.collected_at

    async def publish_and_save(
        self,
        item: ItemV1,
        state: dict[str, Any],
        *,
        target: str | None = None,
    ) -> None:
        """Publish with confirms first, then commit the cursor for it."""

        await self.publish_item(item)
        self.save_cursor(state, target=target)

    def breaker(self, name: str) -> pybreaker.CircuitBreaker:
        """Return the circuit breaker for one named external dependency."""

        existing = self._breakers.get(name)
        if existing is None:
            existing = pybreaker.CircuitBreaker(
                fail_max=self.settings.collector_degraded_failure_threshold,
                reset_timeout=60,
                name=name,
            )
            self._breakers[name] = existing
        return existing

    async def call_dependency(self, name: str, func: Callable[[], Awaitable[T]]) -> T:
        """Call one external dependency through its circuit breaker."""

        breaker = self.breaker(name)
        if breaker.current_state == "open":
            raise pybreaker.CircuitBreakerError("circuit breaker is open")
        try:
            result = await func()
        except CollectorAuthError:
            raise
        except Exception as error:
            failure = error

            def _raise() -> Any:
                raise failure

            try:
                breaker.call(_raise)
            except pybreaker.CircuitBreakerError:
                raise
            except Exception:
                pass
            raise
        else:
            breaker.call(lambda: None)
            return result

    def note_rate_limit_headers(self, headers: Mapping[str, str]) -> None:
        """Feed response rate-limit headers into the token bucket."""

        self.bucket.update_from_headers(headers)


class Collector(ABC):
    """Base class for source collectors; subclasses implement :meth:`poll`."""

    source: Source

    @abstractmethod
    async def poll(self, context: CollectorContext) -> int:
        """Poll every enabled target once, returning the items published."""

    async def run_once(self, context: CollectorContext) -> int:
        """Run one poll, reporting health and cursor success or failure."""

        context.reset_poll_state()
        try:
            published = await self.poll(context)
        except CollectorAuthError as error:
            context.health.record_auth_failure(error)
            raise
        except Exception as error:
            context.health.record_failure(error)
            raise
        else:
            context.health.record_success(item_at=context.last_item_at)
            context.touch_success()
            context.log.info(
                "collector_poll_succeeded",
                source=self.source.value,
                published=published,
            )
            return published
