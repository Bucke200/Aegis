"""Shared collector framework for later source collectors (WP-12/WP-13).

Collectors publish validated ``ItemV1`` payloads to ``items.raw`` with
publisher confirms, and only then commit their cursor, so a crash between
the two republishes on the next poll and the normalizer absorbs the repeat
by dedup key. Telethon and GitHub clients are not fetches of untrusted
URLs, so ``SafeFetcher`` does not apply here.

Circuit-breaker policy: the real awaited dependency call runs inside
pybreaker's async support (``call_async``), which is built on
``tornado.gen.coroutine`` — hence the deliberate ``tornado`` dependency in
the collectors (and dev, for tests) groups. Calls are serialised per
breaker with an ``asyncio.Lock`` because pybreaker's threading lock does
not exclude concurrent same-thread asyncio tasks; a queued call re-checks
the breaker state when it acquires the lock, so half-open admits a single
trial at a time. Auth, rate-limit, and permanent errors are excluded from breaker
failure counting and propagate unchanged. After a breaker's reset timeout
elapses the adapter transitions it to half-open itself: pybreaker 1.4.1's
open-state ``call_async`` would otherwise invoke the function
synchronously through ``before_call`` (leaking an un-awaited coroutine)
before awaiting a second invocation.
"""

from __future__ import annotations

import asyncio
import copy
import json
import math
import re
import time
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Mapping
from contextlib import AbstractContextManager, suppress
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any, TypeVar, cast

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

_URL_PATTERN = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://\S+")
_MAX_RETRY_AFTER_SECONDS = 86400.0


class CollectorAuthError(Exception):
    """An external dependency rejected the collector's credentials."""


class CollectorRateLimitError(Exception):
    """An external dependency throttled the collector (429/FloodWait)."""

    def __init__(self, message: str = "", *, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class CollectorPermanentError(Exception):
    """A deterministic failure that retrying the same request will not fix.

    Excluded from circuit-breaker counting alongside auth and rate-limit
    errors, so a permanently invalid request (for example a GitHub search
    query rejected with 422) cannot open a breaker shared with valid
    requests and starve them on half-open trials.
    """


def sanitize_health_error(error: Exception | str) -> str:
    """Return the only form of a failure that may be stored in ``source_health``.

    The stored text is ``"<ExceptionClass>: <message>"`` truncated to 200
    characters, with URLs replaced by ``<url>`` and newlines collapsed, so
    raw exception text (which can carry URLs and credentials) never reaches
    the ``/sources/health`` response.
    """

    message = _URL_PATTERN.sub("<url>", str(error))
    message = re.sub(r"[\r\n]+", " ", message).strip()
    return f"{type(error).__name__}: {message}"[:200]


def _breaker_opened_at(breaker: pybreaker.CircuitBreaker) -> datetime | None:
    storage: Any = getattr(breaker, "_state_storage", None)
    opened_at: Any = getattr(storage, "opened_at", None) if storage is not None else None
    if not isinstance(opened_at, datetime):
        return None
    if opened_at.tzinfo is None:
        return opened_at.replace(tzinfo=UTC)
    return opened_at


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
    """Token bucket honouring ``Retry-After`` and ``X-RateLimit-Reset``.

    ``Retry-After`` may be delay-seconds or an HTTP-date. ``X-RateLimit-Reset``
    values greater than 1e9 are epoch seconds; smaller values are relative
    seconds from now. Every individual sleep is capped at ``max_wait``
    seconds so a far-future reset cannot produce one unbounded sleep, and
    the waits of one ``acquire`` call are capped in total by
    ``total_max_wait_seconds`` so a far-future reset cannot keep a poll
    waiting forever: the call raises ``CollectorRateLimitError`` instead.
    Reset values whose computed wait is non-finite or longer than a day
    are ignored when fed, so a poisoned header cannot wedge the bucket;
    when an ``acquire`` exhausts its total wait budget anyway, the stored
    reset is cleared before raising so the next ``acquire`` starts clean.
    """

    def __init__(
        self,
        capacity: int,
        refill_rate_per_second: float,
        *,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        max_wait: float = 3600.0,
        total_max_wait_seconds: float = 3600.0,
    ) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        if refill_rate_per_second <= 0:
            raise ValueError("refill_rate_per_second must be positive")
        if max_wait <= 0:
            raise ValueError("max_wait must be positive")
        if total_max_wait_seconds <= 0:
            raise ValueError("total_max_wait_seconds must be positive")
        self.capacity = capacity
        self.refill_rate_per_second = refill_rate_per_second
        self.max_wait = max_wait
        self.total_max_wait_seconds = total_max_wait_seconds
        self._clock = clock
        self._sleep = sleep
        self._tokens = float(capacity)
        self._updated_at = clock()
        self._reset_at: float | None = None

    def update_from_headers(self, headers: Mapping[str, str]) -> None:
        """Record any rate-limit reset carried by ``headers``.

        Resets whose computed wait is non-finite or longer than a day are
        ignored (an unsafe ``Retry-After`` falls through to the reset
        header), so collectors may feed raw headers without wedging the
        bucket on ``inf`` or far-future values.
        """

        lowered = {key.lower(): value for key, value in headers.items()}
        retry_after = lowered.get("retry-after")
        if retry_after is not None:
            reset_at = self._retry_after_reset_at(retry_after.strip())
            if reset_at is not None and self._wait_is_acceptable(reset_at):
                self._reset_at = reset_at
                return
        reset = lowered.get("x-ratelimit-reset")
        if reset is not None:
            with suppress(ValueError):
                value = float(reset)
                now = self._clock()
                candidate = value if value > 1e9 else now + value
                if math.isfinite(candidate - now) and candidate - now <= _MAX_RETRY_AFTER_SECONDS:
                    self._reset_at = candidate

    def _wait_is_acceptable(self, reset_at: float) -> bool:
        wait = reset_at - self._clock()
        return math.isfinite(wait) and wait <= _MAX_RETRY_AFTER_SECONDS

    def _retry_after_reset_at(self, value: str) -> float | None:
        try:
            seconds = float(value)
        except ValueError:
            seconds = None
        if seconds is not None:
            return self._clock() + seconds if seconds >= 0 else None
        try:
            moment = parsedate_to_datetime(value)
        except (TypeError, ValueError, OverflowError):
            return None
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        try:
            return moment.timestamp()
        except (OverflowError, OSError):
            return None

    async def acquire(self) -> None:
        """Wait until one token is available and consume it.

        Raises ``CollectorRateLimitError`` when the next wait would push
        the total wait of this call past ``total_max_wait_seconds``.
        """

        started_at = self._clock()
        while True:
            now = self._clock()
            self._refill(now)
            if self._reset_at is not None and now < self._reset_at:
                await self._wait(min(self._reset_at - now, self.max_wait), started_at)
                continue
            self._reset_at = None
            if self._tokens >= 1:
                self._tokens -= 1
                return
            await self._wait(min((1 - self._tokens) / self.refill_rate_per_second, self.max_wait), started_at)

    async def _wait(self, wait: float, started_at: float) -> None:
        remaining = self.total_max_wait_seconds - (self._clock() - started_at)
        if wait > remaining:
            self._reset_at = None
            raise CollectorRateLimitError("rate limit wait budget exceeded", retry_after=wait)
        await self._sleep(wait)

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
            if item_at is not None and (row.last_item_at is None or item_at > row.last_item_at):
                row.last_item_at = item_at
            session.flush()

    def record_failure(self, error: Exception | str, *, auth: bool = False) -> SourceHealthStatus:
        """Record one failure, degrading after the configured threshold."""

        message = sanitize_health_error(error)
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

    def record_degraded(self, error: Exception | str) -> SourceHealthStatus:
        """Mark the source ``degraded`` for a rate limit, leaving failure counters untouched.

        ``consecutive_failures`` is deliberately neither reset nor incremented:
        a rate limit is an immediate degraded signal (with the reset time in
        ``last_error``), not a counted failure, so a later ``record_failure``
        keeps its threshold semantics from whatever count preceded it. An
        ``auth_failed`` status is preserved, mirroring ``record_failure``.
        """

        message = sanitize_health_error(error)
        now = self._clock()
        with self._session_scope_factory() as session:
            row = self._get_or_create(session, now)
            if row.status is not SourceHealthStatus.AUTH_FAILED:
                row.status = SourceHealthStatus.DEGRADED
            row.last_error = message
            row.checked_at = now
            session.flush()
            self.log.warning(
                "collector_rate_limited",
                source=self.source.value,
                status=row.status.value,
                consecutive_failures=row.consecutive_failures,
                error=message,
            )
            return row.status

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
        self._breaker_locks: dict[str, asyncio.Lock] = {}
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

    def save_cursor(
        self,
        state: dict[str, Any],
        *,
        target: str | None = None,
        touch_success: bool = True,
    ) -> None:
        """Commit cursor state after a confirmed publish; call only after it.

        ``touch_success=False`` persists state that is not a success (for
        example a disabled target) without advancing ``last_success_at``.
        """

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
            if touch_success:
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
                exclude=[CollectorAuthError, CollectorRateLimitError, CollectorPermanentError],
                name=name,
            )
            self._breakers[name] = existing
        return existing

    async def call_dependency(self, name: str, func: Callable[[], Awaitable[T]]) -> T:
        """Run the real awaited call inside its circuit breaker.

        Serialised per breaker (see the module docstring): while the
        breaker is open past its reset timeout this adapter performs the
        open-to-half-open transition, so exactly one trial call runs and a
        concurrent second call queues behind it instead of invoking the
        dependency. While open and within the timeout,
        ``CircuitBreakerError`` is raised without invoking ``func``.
        """

        lock = self._breaker_locks.setdefault(name, asyncio.Lock())
        async with lock:
            breaker = self.breaker(name)
            if breaker.current_state == "open":
                opened_at = _breaker_opened_at(breaker)
                if opened_at is not None and datetime.now(UTC) < opened_at + timedelta(seconds=breaker.reset_timeout):
                    raise pybreaker.CircuitBreakerError("circuit breaker is open")
                breaker.half_open()
            call_async: Any = breaker.call_async
            result: T = cast(T, await call_async(func))
            return result

    def note_rate_limit_headers(self, headers: Mapping[str, str]) -> None:
        """Feed response rate-limit headers into the token bucket."""

        self.bucket.update_from_headers(headers)


class Collector(ABC):
    """Base class for source collectors; subclasses implement :meth:`poll`.

    ``requires_targets`` is ``True`` for collectors whose work is
    target-driven: they poll each enabled ``collector_targets`` row and
    have nothing to do without one. Collectors whose work is global or
    derived from VIP aliases, handles, and domains rather than from
    targets — the GitHub collector of WP-13, for example — set it to
    ``False`` and run even when no target is enabled.
    """

    source: Source
    requires_targets: bool = True

    @abstractmethod
    async def poll(self, context: CollectorContext) -> int:
        """Poll every enabled target once, returning the items published."""

    async def run_once(self, context: CollectorContext) -> int:
        """Run one poll, reporting health and cursor success or failure.

        A rate-limit ``retry_after`` that is missing, negative, or
        non-finite records the reset time as now, and any finite value is
        capped, so the recorded reset can never overflow ``timedelta``.
        """

        context.reset_poll_state()
        try:
            published = await self.poll(context)
        except CollectorAuthError as error:
            context.health.record_auth_failure(error)
            raise
        except CollectorRateLimitError as error:
            clock_fn: Callable[[], datetime] | None = getattr(context, "_clock", None)
            now = clock_fn() if clock_fn is not None else datetime.now(UTC)
            if now.tzinfo is None:
                now = now.replace(tzinfo=UTC)
            retry_after = error.retry_after
            if retry_after is None or not math.isfinite(retry_after) or retry_after < 0:
                retry_after = 0.0
            reset_at = (now + timedelta(seconds=min(retry_after, _MAX_RETRY_AFTER_SECONDS))).isoformat()
            message = f"rate limited; reset at {reset_at}"
            context.health.record_degraded(message)
            raise
        except Exception as error:
            context.health.record_failure(error)
            raise
        else:
            context.touch_success()
            context.health.record_success(item_at=context.last_item_at)
            context.log.info(
                "collector_poll_succeeded",
                source=self.source.value,
                published=published,
            )
            return published
