"""GitHub code search collector over the authenticated REST API.

Queries are derived per monitoring-active VIP: every non-ambiguous alias
(including handles) is a bare query, an ambiguous alias is never queried
bare but once per VIP context keyword as ``"<alias> <keyword>"`` (and not
at all when the VIP has no context keywords), and each ``vip_domains`` row
is a bare query. Enabled ``collector_targets`` rows of kind ``"query"``
(D-10 extra GitHub queries) are added verbatim. Duplicate queries collapse
to their first occurrence, and each query is a cursor key. Only the first
search page (100 results) is fetched per query run; the per-query interval
plus bounded recent-SHA dedup is the freshness mechanism, so saturated
queries simply re-surface the same first page until the interval elapses.

Search requests run against a collector-owned token bucket sized to the
code-search budget (9/minute); blob fetches draw on the much larger core
budget and never acquire the search bucket, but their rate-limit responses
are still classified the same way. Items are published through
``CollectorContext.publish_and_save`` so a query's cursor moves only after
the broker confirms each item, and ``last_run_at`` is set only after every
hit of the query has been handled. Blobs that exceed the size cap, are not
base64, fail to decode, or are binary are skipped (and their SHA recorded
as handled) without failing the poll.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy import select

from aegis.collectors.base import (
    Collector,
    CollectorAuthError,
    CollectorContext,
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
_MAX_RECENT_SHAS = 500
_SEARCH_BUCKET_CAPACITY = 9
_SEARCH_BUCKET_REFILL_PER_SECOND = 9 / 60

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


def _state_shas(state: dict[str, Any]) -> list[str]:
    raw = state.get("recent_shas")
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, str) and item][-_MAX_RECENT_SHAS:]


def _append_sha(shas: list[str], sha: str) -> list[str]:
    updated = [*shas, sha]
    return updated[-_MAX_RECENT_SHAS:]


def _parse_last_run(value: object) -> datetime | None:
    text = _text(value)
    if text is None:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed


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
            return max(seconds, 0.0) if seconds >= 0 else None
        try:
            moment = parsedate_to_datetime(raw)
        except (TypeError, ValueError, OverflowError):
            moment = None
        if moment is not None:
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=UTC)
            return max(moment.timestamp() - now_epoch, 0.0)
    reset = lowered.get("x-ratelimit-reset")
    if reset is not None:
        try:
            value = float(reset)
        except ValueError:
            return None
        return max(value - now_epoch, 0.0) if value > 1e9 else max(value, 0.0)
    return None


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
        """Poll every derived and extra query once, returning items published."""

        self.require_configured(context.settings)
        queries = build_queries(self._load_vip_inputs(), context.targets)
        if not queries:
            return 0
        published = 0
        client = self._client_factory(context.settings)
        async with client:
            for query in queries:
                published += await self._poll_query(client, context, query)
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

    async def _poll_query(self, client: httpx.AsyncClient, context: CollectorContext, query: str) -> int:
        state = context.load_cursor(query)
        if not self._is_due(state, context.settings):
            return 0
        hits = await self._search(client, context, query)
        recent = _state_shas(state)
        seen = set(recent)

        def record_sha(sha: str) -> None:
            nonlocal recent
            if sha not in seen:
                seen.add(sha)
                recent = _append_sha(recent, sha)
            state["recent_shas"] = list(recent)

        published = 0
        for hit in hits:
            sha = _text(hit.get("sha"))
            if sha is None:
                self.log.warning("github_hit_skipped", query=query, reason="missing sha")
                continue
            if sha in seen:
                continue
            identity = _hit_identity(hit)
            if identity is None:
                self.log.warning("github_hit_skipped", query=query, sha=sha, reason="malformed hit")
                record_sha(sha)
                continue
            text = await self._fetch_blob_text(client, context, identity, query)
            record_sha(sha)
            if text is None:
                continue
            item = self._to_item(identity, hit=hit, text=text, query=query)
            await context.publish_and_save(item, state, target=query)
            published += 1
        state["recent_shas"] = list(recent)
        state["last_run_at"] = self._clock().isoformat()
        context.save_cursor(state, target=query)
        return published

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
    ) -> str | None:
        path = (
            f"/repos/{quote(identity.owner, safe='')}/{quote(identity.repo, safe='')}"
            f"/git/blobs/{quote(identity.sha, safe='')}"
        )

        async def call() -> Any:
            response = await client.get(path)
            self._check_response(response, action="blob fetch", feed_bucket=False)
            return response.json()

        payload = await context.call_dependency("github", call)
        settings = context.settings
        if not isinstance(payload, dict):
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="malformed blob payload")
            return None
        size = _as_int(payload.get("size"))
        if size is not None and size > settings.github_max_file_bytes:
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="blob too large")
            return None
        encoding = _text(payload.get("encoding"))
        if encoding != "base64":
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="blob encoding is not base64")
            return None
        content = payload.get("content")
        if not isinstance(content, str):
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="blob content missing")
            return None
        try:
            decoded = base64.b64decode("".join(content.split()), validate=True)
        except (binascii.Error, ValueError):
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="blob is not valid base64")
            return None
        if len(decoded) > settings.github_max_file_bytes:
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="blob too large")
            return None
        if b"\x00" in decoded:
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="blob is binary")
            return None
        try:
            text = decoded.decode("utf-8")
        except UnicodeDecodeError:
            self.log.warning("github_blob_skipped", query=query, sha=identity.sha, reason="blob is not utf-8 text")
            return None
        return text[: settings.github_max_text_chars]

    def _check_response(self, response: httpx.Response, *, action: str, feed_bucket: bool) -> None:
        status = response.status_code
        if status == 200:
            if feed_bucket:
                self._bucket.update_from_headers(response.headers)
            return
        if status == 401:
            raise CollectorAuthError("github authentication failed")
        has_retry_after = "retry-after" in response.headers
        remaining_zero = response.headers.get("x-ratelimit-remaining") == "0"
        if status == 429 or has_retry_after or (status == 403 and remaining_zero):
            if feed_bucket:
                self._bucket.update_from_headers(response.headers)
            retry_after = _retry_after_delta(response.headers, self._clock().timestamp())
            suffix = f" (retry after {retry_after:g}s)" if retry_after is not None else ""
            raise CollectorRateLimitError(f"github {action} rate limited{suffix}", retry_after=retry_after)
        raise RuntimeError(f"github {action} failed with status {status}")

    def _to_item(self, identity: _HitIdentity, *, hit: dict[str, Any], text: str, query: str) -> ItemV1:
        return ItemV1(
            source=Source.GITHUB,
            platform_item_id=f"{identity.owner}/{identity.repo}:{identity.path}@{identity.sha}",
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
