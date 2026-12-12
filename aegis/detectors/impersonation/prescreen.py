"""Synchronous cheap pre-screen for impersonation scoring (phase one).

Handle, display-name, and metadata components carry at most 0.65 of the
total weight, so a pre-screen alone can never cross the default 0.70
threshold. Rows at or above the pre-screen threshold (or with an alias
token in the handle/display name) become ``pending_embeddings`` and the
caller publishes an ``account_profile`` media job after its transaction
commits; other rows are ``screened_out``. An existing row for the same
profile hash and VIP config version short-circuits with no work, which
keeps the analysis hot path to one indexed lookup per linked VIP.
Followers/following are excluded from ``profile_hash``, so the metadata
component refreshes only on re-prescreen (a profile identity change) —
accepted staleness.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from aegis.common.config import get_settings
from aegis.common.events import MediaJob, MediaJobKind
from aegis.common.models.collected import Account, AccountVipScore
from aegis.common.models.enums import MediaType, ScoreState, Source
from aegis.common.models.reference import VIP, OfficialAccount, VipAlias
from aegis.detectors.impersonation.normalize import normalize_display_name, normalize_handle
from aegis.detectors.impersonation.similarity import display_name_similarity, handle_similarity

HANDLE_WEIGHT = 0.30
DISPLAY_NAME_WEIGHT = 0.20
METADATA_WEIGHT = 0.15
AVATAR_WEIGHT = 0.25
BIO_WEIGHT = 0.10
PRESCREEN_CAP = HANDLE_WEIGHT + DISPLAY_NAME_WEIGHT + METADATA_WEIGHT

YOUNG_ACCOUNT_DAYS = 90
HIGH_FOLLOWING_MINIMUM = 50
HIGH_FOLLOWING_RATIO = 3


@dataclass(frozen=True)
class VipPrescreenContext:
    """The VIP reference data the pre-screen compares an account against."""

    vip_id: uuid.UUID
    vip_name: str
    aliases: tuple[str, ...]
    official_handles: tuple[str, ...]
    official_keys: frozenset[tuple[Source, str]]
    verified_official_sources: frozenset[Source]
    alias_tokens: tuple[str, ...] = ()


@dataclass(frozen=True)
class PrescreenResult:
    handle_similarity: float
    display_name_similarity: float
    metadata: float
    metadata_signals: dict[str, bool]
    alias_token: bool
    prescreen_score: float
    components: dict[str, object]


def load_vip_context(session: Session, vip: VIP) -> VipPrescreenContext:
    aliases = tuple(session.execute(select(VipAlias.alias).where(VipAlias.vip_id == vip.id)).scalars())
    officials = list(session.execute(select(OfficialAccount).where(OfficialAccount.vip_id == vip.id)).scalars())
    return VipPrescreenContext(
        vip_id=vip.id,
        vip_name=vip.name,
        aliases=aliases,
        official_handles=tuple(
            official.handle for official in officials if official.handle and official.verified_at is not None
        ),
        official_keys=frozenset(
            (official.source, official.platform_account_id)
            for official in officials
            if official.verified_at is not None
        ),
        verified_official_sources=frozenset(
            official.source for official in officials if official.verified_at is not None
        ),
        alias_tokens=tuple(normalize_handle(alias) for alias in aliases),
    )


def is_official_account(account: Account, context: VipPrescreenContext) -> bool:
    return (account.source, account.platform_account_id) in context.official_keys


def alias_token_match(handle: str | None, display_name: str | None, aliases: Iterable[str]) -> bool:
    normalized_handle = normalize_handle(handle or "")
    normalized_display = normalize_display_name(display_name or "")
    for alias in aliases:
        token = normalize_handle(alias)
        if token and (token in normalized_handle or token in normalized_display):
            return True
    return False


def alias_token_candidate_vip_ids(session: Session, *, handle: str | None, display_name: str | None) -> list[uuid.UUID]:
    """Active VIPs whose alias token matches a handle/display name.

    Shares the pre-screen token rule (``alias_token_match``) so manual
    profile submissions without a submitted VIP discover exactly the
    VIPs the discovered-account path would candidate.
    """

    rows = session.execute(
        select(VIP.id, VipAlias.alias)
        .join(VipAlias, VipAlias.vip_id == VIP.id)
        .where(VIP.monitoring_active.is_(True))
        .order_by(VIP.id, VipAlias.alias)
    ).all()
    aliases_by_vip: dict[uuid.UUID, list[str]] = {}
    for vip_id, alias in rows:
        aliases_by_vip.setdefault(vip_id, []).append(alias)
    return [vip_id for vip_id, aliases in aliases_by_vip.items() if alias_token_match(handle, display_name, aliases)]


def _as_utc(value: datetime | None) -> datetime | None:
    """Normalise a timestamp to aware UTC; naive collector timestamps are assumed UTC."""

    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def avatar_url_without_query(avatar_url: str | None) -> str | None:
    """Return the avatar URL reduced to scheme, host, and path (query and fragment dropped)."""

    if avatar_url is None:
        return None
    parts = urlsplit(avatar_url)
    if parts.netloc or parts.scheme:
        return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    return parts.path


def compute_profile_hash(
    *,
    handle: str | None,
    display_name: str | None,
    bio: str | None,
    avatar_url: str | None,
    self_labels: Iterable[str | object] | None,
) -> str:
    """Hash the profile fields that trigger an impersonation re-pre-screen.

    Composition is ``(handle, display_name, bio, self_labels,
    avatar_url_without_query)``. Followers, following, and verified are
    deliberately excluded: follower-only changes refresh the stored
    metadata at pre-screen time but do not re-pre-screen scored accounts,
    and avatar URLs that differ only by query string (signed CDN URLs)
    hash identically. This is the single hash source shared by the
    normalizer (authored items) and manual profile submissions.
    """

    material = json.dumps(
        {
            "handle": handle,
            "display_name": display_name,
            "bio": bio,
            "avatar_url": avatar_url_without_query(avatar_url),
            "self_labels": [str(getattr(label, "value", label)) for label in (self_labels or [])],
        },
        sort_keys=True,
    )
    return hashlib.sha256(material.encode()).hexdigest()


def metadata_signals(
    *,
    now: datetime,
    created_at_platform: datetime | None,
    followers: int | None,
    following: int | None,
    verified: bool | None,
    source: Source,
    verified_official_sources: frozenset[Source],
) -> dict[str, bool]:
    resolved_created = _as_utc(created_at_platform)
    resolved_now = _as_utc(now)
    age_days = (resolved_now - resolved_created).days if resolved_created is not None and resolved_now else None
    young = age_days is not None and 0 <= age_days < YOUNG_ACCOUNT_DAYS
    follow_ratio = (
        following is not None
        and followers is not None
        and following >= HIGH_FOLLOWING_MINIMUM
        and following >= HIGH_FOLLOWING_RATIO * max(followers, 0)
    )
    unverified = verified is False and source in verified_official_sources
    return {"young_account": bool(young), "follow_ratio": bool(follow_ratio), "unverified": bool(unverified)}


def prescreen_components(
    *,
    handle: str | None,
    display_name: str | None,
    created_at_platform: datetime | None,
    followers: int | None,
    following: int | None,
    verified: bool | None,
    source: Source,
    context: VipPrescreenContext,
    now: datetime | None = None,
) -> PrescreenResult:
    """Compute the cheap components for one account against one VIP."""

    resolved_now = now if now is not None else datetime.now(UTC)
    handle_score = handle_similarity(handle or "", context.official_handles)
    display_candidates = (context.vip_name, *context.aliases)
    display_score = display_name_similarity(display_name or "", display_candidates)
    signals = metadata_signals(
        now=resolved_now,
        created_at_platform=created_at_platform,
        followers=followers,
        following=following,
        verified=verified,
        source=source,
        verified_official_sources=context.verified_official_sources,
    )
    metadata = round(sum(1 for fired in signals.values() if fired) / 3, 4)
    if context.alias_tokens:
        normalized_handle = normalize_handle(handle or "")
        normalized_display = normalize_display_name(display_name or "")
        alias_token = any(
            token and (token in normalized_handle or token in normalized_display) for token in context.alias_tokens
        )
    else:
        alias_token = alias_token_match(handle, display_name, context.aliases)
    score = round(HANDLE_WEIGHT * handle_score + DISPLAY_NAME_WEIGHT * display_score + METADATA_WEIGHT * metadata, 4)
    components: dict[str, object] = {
        "handle": round(handle_score, 4),
        "display_name": round(display_score, 4),
        "metadata": metadata,
        "metadata_signals": signals,
        "alias_token": alias_token,
    }
    return PrescreenResult(
        handle_similarity=round(handle_score, 4),
        display_name_similarity=round(display_score, 4),
        metadata=metadata,
        metadata_signals=signals,
        alias_token=alias_token,
        prescreen_score=score,
        components=components,
    )


_SCREEN_CACHE_MAX_SIZE = 10000
_SCREEN_CACHE: OrderedDict[tuple[uuid.UUID, uuid.UUID], tuple[str | None, int, float, bool, float | None]] = (
    OrderedDict()
)
_SCREEN_CACHE_LOCK = threading.Lock()

PROFILE_JOB_ENQUEUED_MARKER = "profile_job_enqueued_at"
PROFILE_JOB_ENQUEUE_TTL_SECONDS = 60.0


@dataclass(frozen=True)
class PrescreenCacheEntry:
    """One committed pre-screen row the in-process cache may short-circuit.

    ``pending`` mirrors the row's ``pending_embeddings`` state at store
    time and ``enqueued_at`` carries the durable marker epoch (or None);
    both are updated in-process by ``note_screen_finalized`` and
    ``note_profile_job_published`` so a cache hit can gate re-enqueue
    without an ``account_vip_scores`` query.
    """

    account_id: uuid.UUID
    vip_id: uuid.UUID
    profile_hash: str | None
    config_version: int
    pending: bool = False
    enqueued_at: float | None = None


@dataclass(frozen=True)
class PrescreenOutcome:
    """Pre-screen result: jobs to publish and cache entries to store after commit."""

    jobs: list[MediaJob] = field(default_factory=list)
    cache_entries: tuple[PrescreenCacheEntry, ...] = ()


def clear_prescreen_cache() -> None:
    with _SCREEN_CACHE_LOCK:
        _SCREEN_CACHE.clear()


def store_prescreen_cache_entries(entries: Iterable[PrescreenCacheEntry]) -> None:
    """Populate the pre-screen cache from entries whose rows have committed.

    Commit-ordering invariant: callers store entries only after the
    surrounding transaction commits, so a cache hit guarantees the
    ``account_vip_scores`` row exists and the hot path can skip every
    ``account_vip_scores`` query for that (account, VIP). The cache is
    bounded FIFO at ``_SCREEN_CACHE_MAX_SIZE`` entries.
    """

    ttl = get_settings().vip_config_cache_ttl_seconds
    expires_at = time.monotonic() + ttl
    with _SCREEN_CACHE_LOCK:
        for entry in entries:
            _SCREEN_CACHE[(entry.account_id, entry.vip_id)] = (
                entry.profile_hash,
                entry.config_version,
                expires_at,
                entry.pending,
                entry.enqueued_at,
            )
            while len(_SCREEN_CACHE) > _SCREEN_CACHE_MAX_SIZE:
                _SCREEN_CACHE.popitem(last=False)


def _screen_cache_lookup(
    account_id: uuid.UUID, vip_id: uuid.UUID, profile_hash: str | None, config_version: int
) -> tuple[bool, bool, float | None]:
    """Return ``(hit, pending, enqueued_at)``; pending/enqueued are only meaningful on a hit."""

    with _SCREEN_CACHE_LOCK:
        entry = _SCREEN_CACHE.get((account_id, vip_id))
        if entry is None:
            return False, False, None
        cached_hash, cached_version, expires_at, cached_pending, cached_enqueued_at = entry
        hit = cached_hash == profile_hash and cached_version == config_version and time.monotonic() < expires_at
        return hit, cached_pending and hit, cached_enqueued_at if hit else None


def _screen_cache_hit(account_id: uuid.UUID, vip_id: uuid.UUID, profile_hash: str | None, config_version: int) -> bool:
    hit, _pending, _enqueued_at = _screen_cache_lookup(account_id, vip_id, profile_hash, config_version)
    return hit


def _marker_epoch(value: object) -> float | None:
    """Parse a durable ``profile_job_enqueued_at`` marker to an epoch, or None when absent/invalid."""

    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    resolved = _as_utc(parsed)
    return resolved.timestamp() if resolved is not None else None


def _enqueue_marker_fresh(enqueued_at: float | None, now: datetime) -> bool:
    """True when a publish marker is younger than the enqueue TTL relative to ``now``."""

    if enqueued_at is None:
        return False
    resolved_now = _as_utc(now)
    if resolved_now is None:
        return False
    return resolved_now.timestamp() - enqueued_at < PROFILE_JOB_ENQUEUE_TTL_SECONDS


def marker_epoch(value: object) -> float | None:
    """Public parse for a durable enqueue marker (shared by prescreen and recompute paths)."""

    return _marker_epoch(value)


def enqueue_marker_is_fresh(enqueued_at: float | None, now: datetime) -> bool:
    """Public freshness check sharing the one marker TTL with prescreen gating."""

    return _enqueue_marker_fresh(enqueued_at, now)


def as_utc(value: datetime | None) -> datetime | None:
    """Public naive-as-UTC normaliser shared with pipeline timestamp comparisons."""

    return _as_utc(value)


def note_screen_finalized(account_id: uuid.UUID, vip_id: uuid.UUID) -> None:
    """Clear the cached pending flag for a row finalize just claimed in this process.

    Without this, every later cache hit would keep re-enqueueing the
    account_profile job for an already-finalized row. Cross-process
    caches are bounded by the durable marker TTL instead.
    """

    with _SCREEN_CACHE_LOCK:
        entry = _SCREEN_CACHE.get((account_id, vip_id))
        if entry is None:
            return
        cached_hash, cached_version, expires_at, _pending, cached_enqueued_at = entry
        _SCREEN_CACHE[(account_id, vip_id)] = (
            cached_hash,
            cached_version,
            expires_at,
            False,
            cached_enqueued_at,
        )


def note_screen_recomputed(
    account_id: uuid.UUID, vip_id: uuid.UUID, *, pending: bool, enqueued_at: float | None = None
) -> None:
    """Update-if-present the cached pending flag after a recompute in this process.

    Batch/refresh recomputation runs in the analysis process and can
    move a row between pending and scored/partial; without this the
    prescreen cache would keep the stale flag in both directions
    (re-enqueueing scored rows, or missing enqueue for newly pending
    rows until expiry). Never creates an entry — the DB-hit path
    stays authoritative cross-process — and preserves the entry's
    hash, version, and expiry. When ``enqueued_at`` is provided (the
    row's durable marker parsed after recompute, possibly written by
    another process), the cached marker only ever moves forward to
    ``max(existing, provided)`` so a fresher DB marker also gates
    this process's cache hits.
    """

    with _SCREEN_CACHE_LOCK:
        entry = _SCREEN_CACHE.get((account_id, vip_id))
        if entry is None:
            return
        cached_hash, cached_version, expires_at, _pending, cached_enqueued_at = entry
        if enqueued_at is not None:
            cached_enqueued_at = enqueued_at if cached_enqueued_at is None else max(cached_enqueued_at, enqueued_at)
        _SCREEN_CACHE[(account_id, vip_id)] = (
            cached_hash,
            cached_version,
            expires_at,
            pending,
            cached_enqueued_at,
        )


def note_profile_job_published(session: Session, account_id: uuid.UUID, *, now: datetime | None = None) -> None:
    """Persist the enqueue marker for an account's pending rows after a publish succeeds.

    Callers invoke this only after the broker confirm returns, in its
    own tiny transaction (the caller commits); a failed publish writes
    no marker, so the next prescreen re-enqueues immediately. The
    marker stamps every pending row for the account (one job serves
    all of them) and refreshes the same-process cache ``enqueued_at``.
    """

    resolved_now = _as_utc(now) if now is not None else datetime.now(UTC)
    assert resolved_now is not None
    marker = resolved_now.isoformat()
    enqueued_at = resolved_now.timestamp()
    rows = session.execute(
        select(AccountVipScore).where(
            AccountVipScore.account_id == account_id,
            AccountVipScore.state == ScoreState.PENDING_EMBEDDINGS,
        )
    ).scalars()
    for row in rows:
        row.components = {**(row.components or {}), PROFILE_JOB_ENQUEUED_MARKER: marker}
    session.flush()
    with _SCREEN_CACHE_LOCK:
        for key, entry in list(_SCREEN_CACHE.items()):
            if key[0] != account_id:
                continue
            cached_hash, cached_version, expires_at, cached_pending, _enqueued_at = entry
            _SCREEN_CACHE[key] = (cached_hash, cached_version, expires_at, cached_pending, enqueued_at)


def account_profile_job(account: Account) -> MediaJob:
    return MediaJob(
        kind=MediaJobKind.ACCOUNT_PROFILE,
        account_id=account.id,
        url=account.avatar_url or "",
        media_type=MediaType.IMAGE,
    )


def run_prescreen(
    session: Session,
    account: Account,
    vip_ids: Iterable[uuid.UUID],
    *,
    now: datetime | None = None,
    threshold: float | None = None,
    vip_states: dict[uuid.UUID, tuple[int, bool]] | None = None,
) -> PrescreenOutcome:
    """Screen ``account`` against each VIP, upserting ``account_vip_scores``.

    Returns the deduplicated ``account_profile`` job (at most one per
    account, however many VIPs are pending) the caller must publish
    after the surrounding transaction commits, plus the cache entries
    the caller stores via ``store_prescreen_cache_entries`` only after
    that commit. VIPs with monitoring paused and rows already computed
    for the current profile hash and VIP config version are skipped
    with no work, except that a short-circuited row still
    ``pending_embeddings`` re-enqueues the account job when no fresh
    ``profile_job_enqueued_at`` marker exists (its earlier publish may
    have failed after commit; the worker re-embeds idempotently). The
    marker is written by ``note_profile_job_published`` only after a
    publish succeeds and gates re-enqueue for
    ``PROFILE_JOB_ENQUEUE_TTL_SECONDS`` on both the DB-hit path (read
    from the row's components) and the cache-hit path (carried on the
    cache entry). A cache hit is checked before any
    ``account_vip_scores`` query so it costs zero such statements.
    """

    resolved_threshold = get_settings().impersonation_prescreen_threshold if threshold is None else threshold
    resolved_now = now if now is not None else datetime.now(UTC)
    vip_id_list = list(vip_ids)
    jobs: list[MediaJob] = []
    cache_entries: list[PrescreenCacheEntry] = []
    if not vip_id_list:
        return PrescreenOutcome(jobs=jobs, cache_entries=())
    candidates: list[VIP] = []
    job_needed = False
    for vip_id in vip_id_list:
        if vip_states is not None and vip_id in vip_states:
            state_config_version, state_monitoring = vip_states[vip_id]
            if not state_monitoring:
                continue
            cache_hit, cache_pending, cache_enqueued_at = _screen_cache_lookup(
                account.id, vip_id, account.profile_hash, state_config_version
            )
            if cache_hit:
                job_needed = job_needed or (
                    cache_pending and not _enqueue_marker_fresh(cache_enqueued_at, resolved_now)
                )
                continue
            vip = session.get(VIP, vip_id)
            if vip is None:
                continue
            candidates.append(vip)
            continue
        vip = session.get(VIP, vip_id)
        if vip is None or not vip.monitoring_active:
            continue
        cache_hit, cache_pending, cache_enqueued_at = _screen_cache_lookup(
            account.id, vip.id, account.profile_hash, vip.config_version
        )
        if cache_hit:
            job_needed = job_needed or (cache_pending and not _enqueue_marker_fresh(cache_enqueued_at, resolved_now))
            continue
        candidates.append(vip)
    if not candidates:
        if job_needed:
            jobs.append(account_profile_job(account))
        return PrescreenOutcome(jobs=jobs, cache_entries=())
    existing_rows = session.execute(
        select(
            VIP.id,
            AccountVipScore.profile_hash,
            AccountVipScore.vip_config_version,
            AccountVipScore.state,
            AccountVipScore.components,
        )
        .select_from(VIP)
        .outerjoin(
            AccountVipScore,
            and_(AccountVipScore.account_id == account.id, AccountVipScore.vip_id == VIP.id),
        )
        .where(VIP.id.in_([vip.id for vip in candidates]))
    ).all()
    row_by_vip = {
        row_id: (row_hash, row_version, row_state, row_components)
        for row_id, row_hash, row_version, row_state, row_components in existing_rows
    }
    for vip in candidates:
        row_profile_hash, row_config_version, row_state, row_components = row_by_vip.get(
            vip.id, (None, None, None, None)
        )
        if (
            row_config_version is not None
            and row_profile_hash == account.profile_hash
            and row_config_version == vip.config_version
        ):
            pending_hit = row_state is ScoreState.PENDING_EMBEDDINGS
            marker_epoch = _marker_epoch((row_components or {}).get(PROFILE_JOB_ENQUEUED_MARKER))
            cache_entries.append(
                PrescreenCacheEntry(
                    account_id=account.id,
                    vip_id=vip.id,
                    profile_hash=account.profile_hash,
                    config_version=vip.config_version,
                    pending=pending_hit,
                    enqueued_at=marker_epoch,
                )
            )
            if pending_hit and not _enqueue_marker_fresh(marker_epoch, resolved_now):
                job_needed = True
            continue
        existing = session.get(AccountVipScore, (account.id, vip.id))
        context = load_vip_context(session, vip)
        if existing is None:
            existing = AccountVipScore(account_id=account.id, vip_id=vip.id, state=ScoreState.SCREENED_OUT)
            session.add(existing)
        if is_official_account(account, context):
            existing.state = ScoreState.SCREENED_OUT
            existing.prescreen_score = None
            existing.score = None
            existing.components = {"official_exclusion": True}
            existing.profile_hash = account.profile_hash
            existing.vip_config_version = vip.config_version
            existing.pending_since = None
            existing.scored_at = None
            cache_entries.append(
                PrescreenCacheEntry(
                    account_id=account.id,
                    vip_id=vip.id,
                    profile_hash=account.profile_hash,
                    config_version=vip.config_version,
                )
            )
            continue
        result = prescreen_components(
            handle=account.handle,
            display_name=account.display_name,
            created_at_platform=account.created_at_platform,
            followers=account.followers,
            following=account.following,
            verified=account.verified,
            source=account.source,
            context=context,
            now=resolved_now,
        )
        pending = result.prescreen_score >= resolved_threshold or result.alias_token
        existing.state = ScoreState.PENDING_EMBEDDINGS if pending else ScoreState.SCREENED_OUT
        existing.prescreen_score = result.prescreen_score
        existing.score = None
        existing.components = dict(result.components)
        existing.profile_hash = account.profile_hash
        existing.vip_config_version = vip.config_version
        existing.pending_since = resolved_now if pending else None
        existing.scored_at = None
        cache_entries.append(
            PrescreenCacheEntry(
                account_id=account.id,
                vip_id=vip.id,
                profile_hash=account.profile_hash,
                config_version=vip.config_version,
                pending=pending,
            )
        )
        if pending:
            job_needed = True
    if job_needed:
        jobs.append(account_profile_job(account))
    session.flush()
    return PrescreenOutcome(jobs=jobs, cache_entries=tuple(cache_entries))
