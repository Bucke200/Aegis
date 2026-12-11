"""GitHub code search collector over the authenticated REST API.

Queries are derived per monitoring-active VIP: every non-ambiguous alias
(including handles) is a bare query, an ambiguous alias is never queried
bare but once per VIP context keyword as ``"<alias> <keyword>"`` (and not
at all when the VIP has no context keywords), and each ``vip_domains`` row
is a bare query. Enabled ``collector_targets`` rows of kind ``"query"``
(D-10 extra GitHub queries) are added verbatim. Duplicate queries collapse
to their first occurrence, and each query is a cursor key. Only the first
search page (100 results) is fetched per query run; the per-query interval
plus bounded recent-platform-id dedup is the freshness mechanism, so saturated
queries simply re-surface the same first page until the interval elapses.

Search requests run against a collector-owned token bucket sized to the
code-search budget (9/minute); blob fetches draw on the much larger core
budget and never acquire the search bucket, but their rate-limit responses
are still classified the same way. The bucket is fed only from 403/429
rate-limit responses: successful (2xx) responses also carry
``x-ratelimit-*`` headers, and feeding those would treat the reset time as
a hard cooldown despite tokens remaining. Items are published through
``CollectorContext.publish_and_save`` so a query's recorded platform ids
move only after the broker confirms each item. A failed query still saves
``last_run_at`` (interval gating is search-budget pacing, not success), so
it retries at the next interval instead of hot-looping; auth, rate-limit,
circuit-breaker, and publish failures skip that save so their existing
pacing (runner stop, bucket reset, breaker timeout, broker retry) is
unchanged. A search-side 422 is a deterministic permanent query failure:
it raises the breaker-excluded ``CollectorPermanentError`` inside the
dependency call, fails only that query (``last_run_at`` still saves), and
can never open the shared breaker against valid queries. Per hit, a blob
that is gone or unprocessable (404/410/422 or a non-rate-limit 403),
empty, oversize, non-base64, binary, or not UTF-8 is permanently skipped
and its platform id recorded, while a transient blob failure (5xx or
transport) is skipped without recording so the next poll refetches it;
other hits and queries still proceed. A query whose hits are only
transient skips (nothing published) does not save ``last_run_at`` and
counts as failed for the poll, so it retries at the next collector poll
rather than the next query interval, but permanent platform ids recorded
in that same query are still persisted (without touching source success)
so a later poll does not refetch them. An auth error from any query aborts
the poll immediately; a rate-limit error from any query stops launching
new queries and is raised once the loop ends, even if earlier queries
already published.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import math
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import quote

import httpx
import pybreaker
from sqlalchemy import select

from aegis.collectors.base import (
    Collector,
    CollectorAuthError,
    CollectorContext,
    CollectorPermanentError,
    CollectorRateLimitError,
    SessionScopeFactory,
    TokenBucket,
)
from aegis.collectors.runner import register_collector
from aegis.common.config import Settings
from aegis.common.db import session_scope
from aegis.common.logging import get_logger
from aegis.common.models.collected import CollectorTarget
from aegis.common.models.enums import AliasKind, ItemType, Source
from aegis.common.models.reference import VIP, VipAlias, VipContextKeyword, VipDomain
from aegis.common.schemas import Author, Collection, Content, ItemV1

CONNECTOR_NAME = "github"
CONNECTOR_VERSION = "1"
GITHUB_API_BASE_URL = "https://api.github.com"
_GITHUB_API_VERSION = "2022-11-28"
_SEARCH_ACCEPT = "application/vnd.github.text-match+json"
_PER_PAGE = 100
_MAX_RECENT_PLATFORM_IDS = 500
_SEARCH_BUCKET_CAPACITY = 9
_SEARCH_BUCKET_REFILL_PER_SECOND = 9 / 60
_MAX_RETRY_AFTER_SECONDS = 86400.0
_MAX_QUERY_LOG_CHARS = 200

ClientFactory = Callable[[Settings], httpx.AsyncClient]
Sleep = Callable[[float], Awaitable[None]]
Clock = Callable[[], datetime]


@dataclass(frozen=True)
class VipAliasInput:
    alias: str
    kind: AliasKind
    is_ambiguous: bool


@dataclass(frozen=True)
class VipQueryInput:
    vip_id: uuid.UUID
    monitoring_active: bool
    aliases: tuple[VipAliasInput, ...]
    context_keywords: tuple[str, ...]
    domains: tuple[str, ...]


@dataclass(frozen=True)
class _HitIdentity:
    owner: str
    repo: str
    path: str
    sha: str
    html_url: str
    login: str


@dataclass(frozen=True)
class _BlobOutcome:
    text: str | None
    record: bool


@dataclass(frozen=True)
class _BlobFetch:
    payload: Any
    permanent_status: int | None = None


def _text(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _as_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    return value if isinstance(value, int) else None


def _as_mapping(value: object) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return value
    return None


def build_queries(vips: Sequence[VipQueryInput], targets: Sequence[CollectorTarget]) -> list[str]:
    """Build the deduplicated GitHub search queries for one poll."""

    queries: list[str] = []
    seen: set[str] = set()

    def add(raw: str | None) -> None:
        if raw is None or raw in seen:
            return
        seen.add(raw)
        queries.append(raw)

    for vip in vips:
        if not vip.monitoring_active:
            continue
        keywords = [keyword for keyword in (_text(item) for item in vip.context_keywords) if keyword]
        for alias_row in vip.aliases:
            alias = _text(alias_row.alias)
            if alias is None:
                continue
            if alias_row.is_ambiguous:
                for keyword in keywords:
                    add(f"{alias} {keyword}")
            else:
                add(alias)
        for domain in vip.domains:
            add(_text(domain))
    for target in targets:
        if target.source != Source.GITHUB or not target.enabled or target.kind != "query":
            continue
        add(_text(target.target))
    return queries


def _state_platform_ids(state: dict[str, Any]) -> list[str]:
    raw = state.get("recent_platform_ids")
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, str) and item][-_MAX_RECENT_PLATFORM_IDS:]


def _append_platform_id(platform_ids: list[str], platform_id: str) -> list[str]:
    updated = [*platform_ids, platform_id]
    return updated[-_MAX_RECENT_PLATFORM_IDS:]


def _parse_last_run(value: object) -> datetime | None:
    text = _text(value)
    if text is None:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed


def _capped_retry_after(delta: float) -> float:
    if math.isnan(delta) or delta == math.inf:
        return _MAX_RETRY_AFTER_SECONDS
    return min(max(delta, 0.0), _MAX_RETRY_AFTER_SECONDS)


def _retry_after_delta(headers: Mapping[str, str], now_epoch: float) -> float | None:
    lowered = {key.lower(): value for key, value in headers.items()}
    retry_after = lowered.get("retry-after")
    if retry_after is not None:
        raw = retry_after.strip()
        try:
            seconds = float(raw)
        except ValueError:
            seconds = None
        if seconds is not None:
            if math.isnan(seconds) or seconds == math.inf:
                return _MAX_RETRY_AFTER_SECONDS
            return _capped_retry_after(seconds) if seconds >= 0 else None
        try:
            moment = parsedate_to_datetime(raw)
        except (TypeError, ValueError, OverflowError):
            moment = None
        if moment is not None:
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=UTC)
            try:
                delta = moment.timestamp() - now_epoch
            except (OverflowError, OSError):
                return _MAX_RETRY_AFTER_SECONDS
            return _capped_retry_after(delta)
    reset = lowered.get("x-ratelimit-reset")
    if reset is not None:
        try:
            value = float(reset)
        except ValueError:
            return None
        return _capped_retry_after(value - now_epoch if value > 1e9 else value)
    return None


def _delta_is_bucket_safe(delta: float) -> bool:
    return math.isfinite(delta) and 0.0 <= delta <= _MAX_RETRY_AFTER_SECONDS


def _retry_after_header_is_bucket_safe(raw: str, now_epoch: float) -> bool:
    try:
        seconds = float(raw.strip())
    except ValueError:
        try:
            moment = parsedate_to_datetime(raw.strip())
        except (TypeError, ValueError, OverflowError):
            return False
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        try:
            delta = moment.timestamp() - now_epoch
        except (OverflowError, OSError):
            return False
        return _delta_is_bucket_safe(delta)
    return _delta_is_bucket_safe(seconds)


def _reset_header_is_bucket_safe(raw: str, now_epoch: float) -> bool:
    try:
        value = float(raw)
    except ValueError:
        return False
    delta = value - now_epoch if value > 1e9 else value
    return _delta_is_bucket_safe(delta)


def _bucket_safe_headers(headers: Mapping[str, str], now_epoch: float) -> dict[str, str]:
    """Copy ``headers`` without unsafe rate-limit reset values.

    ``Retry-After`` and ``X-RateLimit-Reset`` entries that are non-finite,
    unparseable, or more than a day out are dropped so they are never fed
    to the bucket; finite in-range values are fed unchanged.
    """

    safe = dict(headers)
    keys = {key.lower(): key for key in headers}
    retry_key = keys.get("retry-after")
    if retry_key is not None and not _retry_after_header_is_bucket_safe(safe[retry_key], now_epoch):
        del safe[retry_key]
    reset_key = keys.get("x-ratelimit-reset")
    if reset_key is not None and not _reset_header_is_bucket_safe(safe[reset_key], now_epoch):
        del safe[reset_key]
    return safe


def _hit_identity(hit: dict[str, Any]) -> _HitIdentity | None:
    sha = _text(hit.get("sha"))
    path = _text(hit.get("path")) or _text(hit.get("name"))
    html_url = _text(hit.get("html_url"))
    repository = _as_mapping(hit.get("repository"))
    if sha is None or path is None or html_url is None or repository is None:
        return None
    full_name = _text(repository.get("full_name"))
    owner_object = _as_mapping(repository.get("owner"))
    login = _text(owner_object.get("login")) if owner_object is not None else None
    if full_name is None or login is None:
        return None
    parts = full_name.split("/", 1)
    if len(parts) != 2:
        return None
    owner = _text(parts[0])
    repo = _text(parts[1])
    if owner is None or repo is None:
        return None
    return _HitIdentity(owner=owner, repo=repo, path=path, sha=sha, html_url=html_url, login=login)


def _platform_item_id(identity: _HitIdentity) -> str:
    return f"{identity.owner}/{identity.repo}:{identity.path}@{identity.sha}"


def _default_client_factory(settings: Settings) -> httpx.AsyncClient:
    GithubCollector.require_configured(settings)
    token = settings.github_token.get_secret_value().strip() if settings.github_token is not None else ""
    return httpx.AsyncClient(
        base_url=GITHUB_API_BASE_URL,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": _SEARCH_ACCEPT,
            "X-GitHub-Api-Version": _GITHUB_API_VERSION,
        },
        timeout=httpx.Timeout(15.0),
    )


@register_collector("github")
class GithubCollector(Collector):
    """Collect code files matching VIP-derived GitHub code searches."""

    source = Source.GITHUB
    requires_targets = False

    def __init__(
        self,
        *,
        client_factory: ClientFactory | None = None,
        clock: Clock = lambda: datetime.now(UTC),
        sleep: Sleep = asyncio.sleep,
        bucket: TokenBucket | None = None,
        session_scope_factory: SessionScopeFactory = session_scope,
    ) -> None:
        self._client_factory: ClientFactory = client_factory if client_factory is not None else _default_client_factory
        self._clock = clock
        self._sleep = sleep
        self._session_scope_factory = session_scope_factory
        self._bucket: TokenBucket = (
            bucket
            if bucket is not None
            else TokenBucket(
                capacity=_SEARCH_BUCKET_CAPACITY,
                refill_rate_per_second=_SEARCH_BUCKET_REFILL_PER_SECOND,
                clock=lambda: self._clock().timestamp(),
                sleep=sleep,
            )
        )
        self.log = get_logger(__name__)

    @staticmethod
    def require_configured(settings: Settings) -> None:
        """Raise ``CollectorAuthError`` unless a usable GitHub token exists."""

        token = settings.github_token.get_secret_value() if settings.github_token is not None else ""
        if not token.strip():
            raise CollectorAuthError("github token is not configured (github_token)")

    async def poll(self, context: CollectorContext) -> int:
        """Poll every derived and extra query once, returning items published.

        Zero derived queries (no active VIPs, usable aliases, domains, or
        extra targets) is a healthy idle no-work poll (owner decision
        2026-12-11): it returns 0 without constructing a client or
        calling any dependency, so ``run_once`` records success. The
        zero-query return runs before the credential check, so an idle
        deployment needs no token; the token gate applies only when
        there is work to do. Per-query generic failures are logged
        (``github_query_failed``) and breaker-counted at the moment they
        fail; a single partial generic failure while other queries
        succeed still returns normally and stays healthy by design,
        while persistent consecutive generic failures (no intervening
        success to reset the breaker's failure count) open the shared
        breaker, after which dependency calls raise
        ``CircuitBreakerError`` and the poll surfaces as degraded.
        """

        queries = build_queries(self._load_vip_inputs(), context.targets)
        if not queries:
            self.log.info("github_no_queries")
            return 0
        self.require_configured(context.settings)
        published = 0
        attempted = 0
        succeeded = 0
        failures = 0
        last_error: Exception | None = None
        rate_limit_error: CollectorRateLimitError | None = None
        client = self._client_factory(context.settings)
        async with client:
            for query in queries:
                try:
                    query_published, query_attempted, transient_skips = await self._poll_query(client, context, query)
                except asyncio.CancelledError:
                    raise
                except CollectorAuthError as error:
                    self.log.error("github_query_failed", query=query[:_MAX_QUERY_LOG_CHARS], error=str(error))
                    raise
                except CollectorRateLimitError as error:
                    attempted += 1
                    failures += 1
                    last_error = error
                    if rate_limit_error is None:
                        rate_limit_error = error
                    self.log.error("github_query_failed", query=query[:_MAX_QUERY_LOG_CHARS], error=str(error))
                    break
                except Exception as error:
                    attempted += 1
                    failures += 1
                    last_error = error
                    self.log.error("github_query_failed", query=query[:_MAX_QUERY_LOG_CHARS], error=str(error))
                    continue
                published += query_published
                if query_attempted:
                    attempted += 1
                    if query_published == 0 and transient_skips > 0:
                        failures += 1
                        last_error = RuntimeError("github query had only transient blob failures")
                        self.log.error(
                            "github_query_failed",
                            query=query[:_MAX_QUERY_LOG_CHARS],
                            error=str(last_error),
                        )
                        continue
                    succeeded += 1
            if rate_limit_error is not None:
                raise rate_limit_error
        if attempted and not succeeded and last_error is not None:
            if isinstance(last_error, (CollectorAuthError, CollectorRateLimitError, pybreaker.CircuitBreakerError)):
                raise last_error
            raise RuntimeError(f"all github queries failed ({failures}/{attempted}): {last_error}") from last_error
        return published

    def _load_vip_inputs(self) -> list[VipQueryInput]:
        with self._session_scope_factory() as session:
            vip_rows = list(
                session.execute(select(VIP).where(VIP.monitoring_active.is_(True)).order_by(VIP.created_at)).scalars()
            )
            if not vip_rows:
                return []
            vip_ids = [row.id for row in vip_rows]
            aliases: dict[uuid.UUID, list[VipAliasInput]] = {vip_id: [] for vip_id in vip_ids}
            for alias_row in session.execute(
                select(VipAlias)
                .where(VipAlias.vip_id.in_(vip_ids))
                .order_by(VipAlias.vip_id, VipAlias.alias, VipAlias.kind)
            ).scalars():
                aliases[alias_row.vip_id].append(
                    VipAliasInput(alias=alias_row.alias, kind=alias_row.kind, is_ambiguous=bool(alias_row.is_ambiguous))
                )
            keywords: dict[uuid.UUID, list[str]] = {vip_id: [] for vip_id in vip_ids}
            for keyword_row in session.execute(
                select(VipContextKeyword)
                .where(VipContextKeyword.vip_id.in_(vip_ids))
                .order_by(VipContextKeyword.vip_id, VipContextKeyword.keyword)
            ).scalars():
                keywords[keyword_row.vip_id].append(keyword_row.keyword)
            domains: dict[uuid.UUID, list[str]] = {vip_id: [] for vip_id in vip_ids}
            for domain_row in session.execute(
                select(VipDomain).where(VipDomain.vip_id.in_(vip_ids)).order_by(VipDomain.vip_id, VipDomain.domain)
            ).scalars():
                domains[domain_row.vip_id].append(domain_row.domain)
            return [
                VipQueryInput(
                    vip_id=vip_row.id,
                    monitoring_active=bool(vip_row.monitoring_active),
                    aliases=tuple(aliases[vip_row.id]),
                    context_keywords=tuple(keywords[vip_row.id]),
                    domains=tuple(domains[vip_row.id]),
                )
                for vip_row in vip_rows
            ]

    async def _poll_query(
        self, client: httpx.AsyncClient, context: CollectorContext, query: str
    ) -> tuple[int, bool, int]:
        state = context.load_cursor(query)
        if not self._is_due(state, context.settings):
            return 0, False, 0
        recent = _state_platform_ids(state)
        seen = set(recent)
        previous_last_run_at = state.get("last_run_at")

        def record_platform_id(platform_id: str) -> None:
            nonlocal recent
            if platform_id not in seen:
                seen.add(platform_id)
                recent = _append_platform_id(recent, platform_id)
            state["recent_platform_ids"] = list(recent)

        published = 0
        transient_skips = 0
        save_at_end = True
        try:
            hits = await self._search(client, context, query)
            for hit in hits:
                identity = _hit_identity(hit)
                if identity is None:
                    self.log.warning(
                        "github_hit_skipped", query=query, sha=_text(hit.get("sha")), reason="malformed hit"
                    )
                    continue
                platform_id = _platform_item_id(identity)
                if platform_id in seen:
                    continue
                outcome = await self._fetch_blob_text(client, context, identity, query)
                if outcome.text is None:
                    if outcome.record:
                        record_platform_id(platform_id)
                    else:
                        transient_skips += 1
                    continue
                item = self._to_item(identity, hit=hit, text=outcome.text, query=query)
                record_platform_id(platform_id)
                try:
                    await context.publish_and_save(item, state, target=query)
                except Exception:
                    save_at_end = False
                    raise
                published += 1
        except asyncio.CancelledError:
            save_at_end = False
            raise
        except (CollectorAuthError, CollectorRateLimitError, pybreaker.CircuitBreakerError):
            save_at_end = False
            raise
        finally:
            if save_at_end:
                transient_only = published == 0 and transient_skips > 0
                state["recent_platform_ids"] = list(recent)
                if transient_only:
                    if previous_last_run_at is None:
                        state.pop("last_run_at", None)
                    else:
                        state["last_run_at"] = previous_last_run_at
                else:
                    state["last_run_at"] = self._clock().isoformat()
                try:
                    context.save_cursor(state, target=query, touch_success=not transient_only)
                except Exception as error:
                    self.log.warning(
                        "github_cursor_save_failed",
                        query=query[:_MAX_QUERY_LOG_CHARS],
                        error=str(error),
                    )
        return published, True, transient_skips

    def _is_due(self, state: dict[str, Any], settings: Settings) -> bool:
        last_run_at = _parse_last_run(state.get("last_run_at"))
        if last_run_at is None:
            return True
        now = self._clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=UTC)
        return now - last_run_at >= timedelta(hours=settings.github_query_interval_hours)

    async def _search(self, client: httpx.AsyncClient, context: CollectorContext, query: str) -> list[dict[str, Any]]:
        await self._bucket.acquire()

        async def call() -> list[dict[str, Any]]:
            response = await client.get("/search/code", params={"q": query, "per_page": _PER_PAGE, "page": 1})
            self._check_response(response, action="search", feed_bucket=True)
            payload = response.json()
            items = payload.get("items") if isinstance(payload, dict) else None
            if not isinstance(items, list):
                return []
            return [item for item in items if isinstance(item, dict)]

        return await context.call_dependency("github", call)

    async def _fetch_blob_text(
        self,
        client: httpx.AsyncClient,
        context: CollectorContext,
        identity: _HitIdentity,
        query: str,
    ) -> _BlobOutcome:
        path = (
            f"/repos/{quote(identity.owner, safe='')}/{quote(identity.repo, safe='')}"
            f"/git/blobs/{quote(identity.sha, safe='')}"
        )

        async def call() -> _BlobFetch:
            response = await client.get(path)
            if response.status_code in (404, 410, 422):
                return _BlobFetch(payload=None, permanent_status=response.status_code)
            if response.status_code == 403:
                remaining_zero = response.headers.get("x-ratelimit-remaining") == "0"
                has_retry_after = "retry-after" in response.headers
                if not remaining_zero and not has_retry_after:
                    return _BlobFetch(payload=None, permanent_status=403)
            self._check_response(response, action="blob fetch", feed_bucket=False)
            return _BlobFetch(payload=response.json())

        try:
            fetched = await context.call_dependency("github", call)
        except (
            CollectorAuthError,
            CollectorRateLimitError,
            pybreaker.CircuitBreakerError,
            asyncio.CancelledError,
        ):
            raise
        except Exception as error:
            self.log.warning(
                "github_blob_skipped",
                query=query,
                sha=identity.sha,
                reason="transient blob fetch failure",
                error=str(error),
            )
            return _BlobOutcome(text=None, record=False)
        if fetched.permanent_status is not None:
            self.log.warning(
                "github_blob_skipped",
                query=query,
                sha=identity.sha,
                reason=f"blob fetch failed with status {fetched.permanent_status}",
            )
            return _BlobOutcome(text=None, record=True)
        payload = fetched.payload
        settings = context.settings
        if not isinstance(payload, dict):
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="malformed blob payload")
            return _BlobOutcome(text=None, record=True)
        size = _as_int(payload.get("size"))
        if size is not None and size > settings.github_max_file_bytes:
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="blob too large")
            return _BlobOutcome(text=None, record=True)
        encoding = _text(payload.get("encoding"))
        if encoding != "base64":
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="blob encoding is not base64")
            return _BlobOutcome(text=None, record=True)
        content = payload.get("content")
        if not isinstance(content, str):
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="blob content missing")
            return _BlobOutcome(text=None, record=True)
        try:
            decoded = base64.b64decode("".join(content.split()), validate=True)
        except (binascii.Error, ValueError):
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="blob is not valid base64")
            return _BlobOutcome(text=None, record=True)
        if len(decoded) > settings.github_max_file_bytes:
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="blob too large")
            return _BlobOutcome(text=None, record=True)
        if b"\x00" in decoded:
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="blob is binary")
            return _BlobOutcome(text=None, record=True)
        try:
            text = decoded.decode("utf-8")
        except UnicodeDecodeError:
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="blob is not utf-8 text")
            return _BlobOutcome(text=None, record=True)
        if not text:
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="blob is empty")
            return _BlobOutcome(text=None, record=True)
        return _BlobOutcome(text=text[: settings.github_max_text_chars], record=True)

    def _check_response(self, response: httpx.Response, *, action: str, feed_bucket: bool) -> None:
        """Classify a response, feeding the search bucket only on rate limits.

        Successful responses are never fed to the bucket: they carry
        ``x-ratelimit-*`` headers whose reset time the bucket would treat as
        a hard cooldown even while tokens remain. Rate-limit responses feed
        only bucket-safe headers (see ``_bucket_safe_headers``); the
        ``retry_after`` reported on the raised error is still computed
        (capped) from the raw headers.
        """

        status = response.status_code
        if 200 <= status < 300:
            return
        if status == 401:
            raise CollectorAuthError("github authentication failed")
        if status == 422 and action == "search":
            raise CollectorPermanentError(f"github {action} failed with status 422")
        has_retry_after = "retry-after" in response.headers
        remaining_zero = response.headers.get("x-ratelimit-remaining") == "0"
        if status == 429 or has_retry_after or (status == 403 and remaining_zero):
            if feed_bucket:
                self._bucket.update_from_headers(_bucket_safe_headers(response.headers, self._clock().timestamp()))
            retry_after = _retry_after_delta(response.headers, self._clock().timestamp())
            suffix = f" (retry after {retry_after:g}s)" if retry_after is not None else ""
            raise CollectorRateLimitError(f"github {action} rate limited{suffix}", retry_after=retry_after)
        raise RuntimeError(f"github {action} failed with status {status}")

    def _to_item(self, identity: _HitIdentity, *, hit: dict[str, Any], text: str, query: str) -> ItemV1:
        return ItemV1(
            source=Source.GITHUB,
            platform_item_id=_platform_item_id(identity),
            item_type=ItemType.CODE_FILE,
            url=identity.html_url,
            posted_at=None,
            collected_at=self._clock(),
            author=Author(
                platform_account_id=identity.login.lower(),
                handle=identity.login,
            ),
            content=Content(text=text),
            collection=Collection(connector=CONNECTOR_NAME, connector_version=CONNECTOR_VERSION, query=query),
            raw=hit,
        )
