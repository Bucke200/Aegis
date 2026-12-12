"""Final impersonation scoring from stored embeddings (phase two).

Runs only in the analysis worker (on ``account.embedded``, in the config
recompute consumer, and in the sweepers): the avatar and bio components are
combined with the stored pre-screen components, the parody/fan discount
applies, and a score above the VIP's ``impersonation_threshold`` emits an
account-scoped ``impersonation`` detection, which builds or rescores the
account incident in the same transaction. The pending-to-final transition
is claimed with a conditional UPDATE so the embedded consumer and the
timeout sweeper can never both finalize a
row. Official accounts are excluded.
"""

from __future__ import annotations

import math
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy import Connection, Exists, and_, or_, select, text, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session

from aegis.common.db import get_engine
from aegis.common.events import MediaJob, MediaJobKind
from aegis.common.logging import get_logger
from aegis.common.models.collected import Account, AccountVipScore
from aegis.common.models.enums import DetectionScope, MediaType, ReferenceMediaKind, ScoreState
from aegis.common.models.incidents import Detection
from aegis.common.models.reference import VIP, OfficialAccount, ReferenceMedia
from aegis.detectors.impersonation.prescreen import (
    AVATAR_WEIGHT,
    BIO_WEIGHT,
    DISPLAY_NAME_WEIGHT,
    HANDLE_WEIGHT,
    METADATA_WEIGHT,
    PROFILE_JOB_ENQUEUED_MARKER,
    VipPrescreenContext,
    account_profile_job,
    as_utc,
    enqueue_marker_is_fresh,
    is_official_account,
    load_vip_context,
    marker_epoch,
    note_screen_finalized,
    note_screen_recomputed,
    prescreen_components,
)
from aegis.detectors.impersonation.similarity import display_name_similarity
from aegis.detectors.persistence import upsert_detection
from aegis.detectors.text import DetectionDraft
from aegis.pipeline.account_incidents import handle_below_threshold, upsert_account_incident

IMPERSONATION_DETECTOR = "impersonation"
IMPERSONATION_MODEL_VERSION = "impersonation-v1"

WEIGHTS: dict[str, float] = {
    "handle": HANDLE_WEIGHT,
    "display_name": DISPLAY_NAME_WEIGHT,
    "metadata": METADATA_WEIGHT,
    "avatar": AVATAR_WEIGHT,
    "bio": BIO_WEIGHT,
}

VIP_LOCK_TRY = text("SELECT pg_try_advisory_lock(hashtext('aegis:impersonation:' || :vip_id))")
VIP_LOCK_UNLOCK = text("SELECT pg_advisory_unlock(hashtext('aegis:impersonation:' || :vip_id))")

log = get_logger(__name__)


@contextmanager
def vip_advisory_lock(vip_id: uuid.UUID) -> Iterator[bool]:
    """Try the per-VIP impersonation lock on a dedicated connection.

    Yields True when acquired (and releases on exit), False when another
    holder has it. Never blocks.
    """

    connection: Connection = get_engine().connect()
    acquired = False
    try:
        acquired = bool(connection.execute(VIP_LOCK_TRY, {"vip_id": str(vip_id)}).scalar_one())
        if connection.in_transaction():
            connection.commit()
        yield acquired
    finally:
        if acquired:
            try:
                connection.execute(VIP_LOCK_UNLOCK, {"vip_id": str(vip_id)})
                if connection.in_transaction():
                    connection.commit()
            except Exception:
                connection.invalidate()
        connection.close()


def cosine(left: list[float] | None, right: list[float] | None) -> float:
    if not left or not right or len(left) != len(right):
        return 0.0
    dot = sum(a * b for a, b in zip(left, right, strict=True))
    norm_left = math.sqrt(sum(a * a for a in left))
    norm_right = math.sqrt(sum(b * b for b in right))
    if norm_left == 0.0 or norm_right == 0.0:
        return 0.0
    return max(0.0, min(1.0, dot / (norm_left * norm_right)))


def phash_similarity(left: str | None, right: str | None) -> float:
    if not left or not right:
        return 0.0
    try:
        distance = (int(left, 16) ^ int(right, 16)).bit_count()
    except ValueError:
        return 0.0
    return 1.0 - distance / 64.0


def _parody_discount(account: Account) -> float:
    labels = {str(label).lower() for label in (account.self_labels or [])}
    return 0.5 if labels & {"parody", "fan"} else 1.0


def avatar_component(session: Session, account: Account, vip_id: uuid.UUID) -> float:
    """Best avatar similarity over officials and reference portraits."""

    best = 0.0
    officials = session.execute(select(OfficialAccount).where(OfficialAccount.vip_id == vip_id)).scalars()
    for official in officials:
        best = max(best, phash_similarity(account.avatar_phash, official.avatar_phash))
        best = max(best, cosine(account.avatar_embedding, official.avatar_embedding))
    portraits = session.execute(
        select(ReferenceMedia).where(
            ReferenceMedia.vip_id == vip_id, ReferenceMedia.kind == ReferenceMediaKind.PORTRAIT
        )
    ).scalars()
    for portrait in portraits:
        best = max(best, phash_similarity(account.avatar_phash, portrait.phash))
        best = max(best, cosine(account.avatar_embedding, portrait.embedding))
    return round(best, 4)


def bio_component(session: Session, account: Account, vip_id: uuid.UUID) -> float:
    if not account.bio_embedding:
        return 0.0
    officials = session.execute(select(OfficialAccount.bio_embedding).where(OfficialAccount.vip_id == vip_id)).scalars()
    return round(max((cosine(account.bio_embedding, embedding) for embedding in officials), default=0.0), 4)


def _matched_spans(account: Account, vip: VIP, context: VipPrescreenContext) -> list[dict[str, object]]:
    spans: list[dict[str, object]] = []
    handle = account.handle or ""
    best_handle: str | None = None
    best_handle_score = 0.0
    for official_handle in context.official_handles:
        score = display_name_similarity(handle, [official_handle])
        if score > best_handle_score:
            best_handle_score = score
            best_handle = official_handle
    if best_handle:
        spans.append({"text": best_handle, "field": "handle"})
    display = account.display_name or ""
    best_display: str | None = None
    best_display_score = 0.0
    for candidate in (vip.name, *context.aliases):
        score = display_name_similarity(display, [candidate])
        if score > best_display_score:
            best_display_score = score
            best_display = candidate
    if best_display:
        spans.append({"text": best_display, "field": "display_name"})
    return spans


def _emit_detection(
    session: Session,
    account: Account,
    vip: VIP,
    row: AccountVipScore,
    *,
    score: float,
    components: dict[str, Any],
    discount: float,
    state: ScoreState,
) -> Detection | None:
    if score <= vip.impersonation_threshold:
        return None
    context = load_vip_context(session, vip)
    return upsert_detection(
        session,
        DetectionDraft(
            detector=IMPERSONATION_DETECTOR,
            model_version=IMPERSONATION_MODEL_VERSION,
            score=score,
            label=IMPERSONATION_DETECTOR,
            spans=_matched_spans(account, vip, context),
            details={
                "components": components,
                "weights": dict(WEIGHTS),
                "discount": discount,
                "threshold": vip.impersonation_threshold,
                "vip_config_version": vip.config_version,
                "prescreen_score": row.prescreen_score,
                "profile_hash": account.profile_hash,
                "state": state.value,
            },
        ),
        scope=DetectionScope.ACCOUNT,
        account_id=account.id,
        vip_id=vip.id,
    )


def _combined_score(components: dict[str, Any], discount: float) -> float:
    raw = sum(WEIGHTS[name] * float(components.get(name, 0.0) or 0.0) for name in WEIGHTS)
    return round(min(raw * discount, 1.0), 4)


def finalize_row(
    session: Session,
    row: AccountVipScore,
    *,
    partial: bool = False,
    avatar_ready: bool = True,
    bio_ready: bool = True,
    now: datetime | None = None,
) -> Detection | None:
    """Finalize one pending or partial row; the conditional UPDATE claims it exactly once.

    ``partial=True`` is the timeout path and zeroes both embedding
    components. The embedded-event path passes per-component readiness:
    any unreadiness (or the timeout path) zeroes BOTH embedding
    components, so a partial score is the pre-screen score alone, and
    flags the row ``partial`` so a later ready event upgrades it. The
    effective readiness bools are persisted in ``components`` for
    ``recompute_row``; legitimately absent components arrive ready and
    score normally through the computed zero components.
    """

    account = session.get(Account, row.account_id)
    vip = session.get(VIP, row.vip_id)
    if account is None or vip is None:
        return None
    context = load_vip_context(session, vip)
    if is_official_account(account, context):
        session.execute(
            update(AccountVipScore)
            .where(
                AccountVipScore.account_id == row.account_id,
                AccountVipScore.vip_id == row.vip_id,
                AccountVipScore.state.in_([ScoreState.PENDING_EMBEDDINGS, ScoreState.PARTIAL]),
            )
            .values(
                state=ScoreState.SCREENED_OUT,
                prescreen_score=None,
                score=None,
                components={"official_exclusion": True},
                pending_since=None,
            )
        )
        session.flush()
        return None
    stored = dict(row.components or {})
    is_partial = partial or not avatar_ready or not bio_ready
    effective_avatar_ready = avatar_ready and not partial
    effective_bio_ready = bio_ready and not partial
    avatar = 0.0 if is_partial else avatar_component(session, account, vip.id)
    bio = 0.0 if is_partial else bio_component(session, account, vip.id)
    components: dict[str, Any] = {
        "handle": float(stored.get("handle", 0.0) or 0.0),
        "display_name": float(stored.get("display_name", 0.0) or 0.0),
        "metadata": float(stored.get("metadata", 0.0) or 0.0),
        "avatar": avatar,
        "bio": bio,
        "alias_token": bool(stored.get("alias_token", False)),
        "metadata_signals": stored.get("metadata_signals", {}),
        "avatar_ready": effective_avatar_ready,
        "bio_ready": effective_bio_ready,
    }
    discount = _parody_discount(account)
    score = _combined_score(components, discount)
    new_state = ScoreState.PARTIAL if is_partial else ScoreState.SCORED
    claim = cast(
        CursorResult[Any],
        session.execute(
            update(AccountVipScore)
            .where(
                AccountVipScore.account_id == row.account_id,
                AccountVipScore.vip_id == row.vip_id,
                AccountVipScore.state.in_([ScoreState.PENDING_EMBEDDINGS, ScoreState.PARTIAL]),
            )
            .values(
                state=new_state,
                score=score,
                components=components,
                pending_since=None,
                scored_at=now if now is not None else datetime.now(UTC),
                vip_config_version=vip.config_version,
            )
        ),
    )
    if not claim.rowcount:
        session.flush()
        return None
    row.state = new_state
    row.score = score
    row.components = components
    detection = _emit_detection(
        session, account, vip, row, score=score, components=components, discount=discount, state=new_state
    )
    if detection is not None:
        upsert_account_incident(session, account, vip, row, detection=detection, trigger="impersonation_finalized")
    session.flush()
    return detection


def finalize_account(
    session: Session,
    account_id: uuid.UUID,
    *,
    avatar_ready: bool = True,
    bio_ready: bool = True,
) -> int:
    """Finalize every pending or partial row for an account; returns detections emitted.

    The embedded event's readiness flags drive partial state: any
    unreadiness leaves rows ``partial`` with BOTH embedding components
    at zero (the pre-screen score alone), and a later ready event
    claims the partial rows and upgrades them. Legitimately absent
    components arrive ready from the media worker, so they score
    normally rather than partial. Each finalized row also clears its
    same-process prescreen cache pending flag, so later cache hits do
    not re-enqueue embedding jobs for scored rows.
    """

    rows = list(
        session.execute(
            select(AccountVipScore).where(
                AccountVipScore.account_id == account_id,
                AccountVipScore.state.in_([ScoreState.PENDING_EMBEDDINGS, ScoreState.PARTIAL]),
            )
        ).scalars()
    )
    emitted = 0
    for row in rows:
        if finalize_row(session, row, avatar_ready=avatar_ready, bio_ready=bio_ready) is not None:
            emitted += 1
        note_screen_finalized(row.account_id, row.vip_id)
    session.flush()
    return emitted


def reevaluate_threshold(session: Session, row: AccountVipScore) -> Detection | None:
    """Re-check a scored/partial row against the VIP's current threshold.

    A verified official is screened out in place (score cleared,
    components replaced by the official-exclusion marker, config
    version bumped so the sweeper clears it) and never emits. This is
    the threshold-only path: a score back above the threshold builds or
    rescores the account incident, and a score at or below a raised
    threshold runs the below-threshold rule for any open incident.
    """

    account = session.get(Account, row.account_id)
    vip = session.get(VIP, row.vip_id)
    if account is None or vip is None:
        return None
    context = load_vip_context(session, vip)
    if is_official_account(account, context):
        row.state = ScoreState.SCREENED_OUT
        row.prescreen_score = None
        row.score = None
        row.components = {"official_exclusion": True}
        row.profile_hash = account.profile_hash
        row.vip_config_version = vip.config_version
        row.pending_since = None
        row.scored_at = None
        session.flush()
        return None
    if row.state not in (ScoreState.SCORED, ScoreState.PARTIAL) or row.score is None:
        return None
    components = dict(row.components or {})
    discount = _parody_discount(account)
    detection = _emit_detection(
        session, account, vip, row, score=row.score, components=components, discount=discount, state=row.state
    )
    if detection is not None:
        upsert_account_incident(session, account, vip, row, detection=detection, trigger="impersonation_threshold")
        return detection
    handle_below_threshold(session, account, vip, row)
    return None


def recompute_row(session: Session, row: AccountVipScore, *, now: datetime | None = None) -> MediaJob | None:
    """Recompute one row live from stored embeddings; enqueue when missing.

    Returns an ``account_profile`` job only for never-finalized rows
    (no readiness flags stored) that have no embeddings yet and have an
    avatar URL or bio to embed, and only when no fresh
    ``profile_job_enqueued_at`` marker exists (the same TTL prescreen
    uses; a fresh marker still sets the row pending but enqueues
    nothing). Readiness is per component: the
    ``avatar_ready``/``bio_ready`` bools stored by ``finalize_row``
    govern when present — even both False keeps the row ``partial``
    (never flipped back to pending); legacy rows without the flags
    fall back to stored embeddings (avatar ready when an embedding or
    pHash is present, bio ready when an embedding is present), so a
    legacy bio-only row and a legacy row with both embeddings absent
    are both ``partial`` (unknown readiness is safe). Any unreadiness
    zeroes BOTH embedding components and leaves the row ``partial``;
    stored ``ready=True`` for a legitimately absent component scores
    normally with a zero component.
    """

    account = session.get(Account, row.account_id)
    vip = session.get(VIP, row.vip_id)
    if account is None or vip is None:
        return None
    resolved_now = now if now is not None else datetime.now(UTC)
    context = load_vip_context(session, vip)
    if is_official_account(account, context):
        row.state = ScoreState.SCREENED_OUT
        row.prescreen_score = None
        row.score = None
        row.components = {"official_exclusion": True}
        row.profile_hash = account.profile_hash
        row.vip_config_version = vip.config_version
        row.pending_since = None
        row.scored_at = None
        session.flush()
        return None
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
    stored_components = dict(row.components or {})
    if "avatar_ready" in stored_components:
        avatar_ready = bool(stored_components["avatar_ready"])
    else:
        avatar_ready = account.avatar_embedding is not None or account.avatar_phash is not None
    if "bio_ready" in stored_components:
        bio_ready = bool(stored_components["bio_ready"])
    else:
        bio_ready = account.bio_embedding is not None
    both_embeddings_missing = account.avatar_embedding is None and account.bio_embedding is None
    flags_present = "avatar_ready" in stored_components or "bio_ready" in stored_components
    if both_embeddings_missing and (account.avatar_url or account.bio) and not flags_present:
        row.state = ScoreState.PENDING_EMBEDDINGS
        row.prescreen_score = result.prescreen_score
        row.score = None
        preserved_marker: dict[str, Any] = {}
        preserved_marker_epoch = marker_epoch(stored_components.get(PROFILE_JOB_ENQUEUED_MARKER))
        if PROFILE_JOB_ENQUEUED_MARKER in stored_components:
            preserved_marker[PROFILE_JOB_ENQUEUED_MARKER] = stored_components[PROFILE_JOB_ENQUEUED_MARKER]
        row.components = {**dict(result.components), **preserved_marker}
        row.profile_hash = account.profile_hash
        row.vip_config_version = vip.config_version
        if row.pending_since is None:
            row.pending_since = resolved_now
        row.scored_at = None
        session.flush()
        if enqueue_marker_is_fresh(preserved_marker_epoch, resolved_now):
            return None
        return account_profile_job(account)
    is_partial = not (avatar_ready and bio_ready)
    avatar = 0.0 if is_partial else avatar_component(session, account, vip.id)
    bio = 0.0 if is_partial else bio_component(session, account, vip.id)
    components: dict[str, Any] = {
        "handle": result.handle_similarity,
        "display_name": result.display_name_similarity,
        "metadata": result.metadata,
        "avatar": avatar,
        "bio": bio,
        "alias_token": result.alias_token,
        "metadata_signals": result.metadata_signals,
        "avatar_ready": avatar_ready,
        "bio_ready": bio_ready,
    }
    discount = _parody_discount(account)
    score = _combined_score(components, discount)
    new_state = ScoreState.PARTIAL if is_partial else ScoreState.SCORED
    row.state = new_state
    row.prescreen_score = result.prescreen_score
    row.score = score
    row.components = components
    row.profile_hash = account.profile_hash
    row.vip_config_version = vip.config_version
    row.pending_since = None
    row.scored_at = resolved_now
    detection = _emit_detection(
        session, account, vip, row, score=score, components=components, discount=discount, state=new_state
    )
    if detection is not None:
        upsert_account_incident(session, account, vip, row, detection=detection, trigger="impersonation_recompute")
    session.flush()
    return None


def official_profile_job(official: OfficialAccount) -> MediaJob:
    return MediaJob(
        kind=MediaJobKind.ACCOUNT_PROFILE,
        official_account_id=official.id,
        url="",
        media_type=MediaType.IMAGE,
    )


RECOMPUTE_CHUNK_SIZE = 100
OFFICIAL_EMBEDDING_FAILURE_CAP = 3
OFFICIAL_EMBEDDING_FAILURE_COOLDOWN_SECONDS = 86400


def _job_subject_key(job: MediaJob) -> tuple[uuid.UUID | None, uuid.UUID | None]:
    return (job.account_id, job.official_account_id)


def _official_cooldown_expired(official: OfficialAccount, now: datetime) -> bool:
    """True when a capped official's last failure is older than the retry cooldown.

    A missing ``embedding_last_attempt_at`` with a capped counter
    (only reachable by manual counter edits; the worker always sets
    both) counts as expired. Naive timestamps are assumed UTC.
    """

    last_attempt = as_utc(official.embedding_last_attempt_at)
    if last_attempt is None:
        return True
    resolved_now = as_utc(now)
    assert resolved_now is not None
    return (resolved_now - last_attempt).total_seconds() > OFFICIAL_EMBEDDING_FAILURE_COOLDOWN_SECONDS


def official_lagging_exists(now: datetime | None = None) -> Exists:
    """Correlated EXISTS: this score row lags its VIP's official accounts.

    True for scored/partial/stale rows whose official was refreshed
    after the row was scored, or while any official of the VIP has
    never been stamped (``profile_refreshed_at IS NULL``). Shared by
    the config sweeper's inclusion query and batch row selection so
    the two can never drift (a never-stamped VIP must both be swept
    and have its rows actually selected by the batch).

    An official at/over the failure cap counts only once its cooldown
    has expired (``embedding_last_attempt_at`` older than
    ``OFFICIAL_EMBEDDING_FAILURE_COOLDOWN_SECONDS``, or unset);
    capped-and-fresh officials make their VIPs non-lagging for row
    recompute until the cooldown elapses (automatic 24h retry; a
    manual counter reset retries immediately). Other lagging
    officials or version lag still select the VIP normally.
    """

    resolved_now = as_utc(now) if now is not None else datetime.now(UTC)
    assert resolved_now is not None
    cooldown_cutoff = resolved_now - timedelta(seconds=OFFICIAL_EMBEDDING_FAILURE_COOLDOWN_SECONDS)
    return (
        select(OfficialAccount.id)
        .where(
            OfficialAccount.vip_id == AccountVipScore.vip_id,
            AccountVipScore.state.in_([ScoreState.SCORED, ScoreState.PARTIAL, ScoreState.STALE]),
            or_(
                OfficialAccount.embedding_failures < OFFICIAL_EMBEDDING_FAILURE_CAP,
                OfficialAccount.embedding_last_attempt_at.is_(None),
                OfficialAccount.embedding_last_attempt_at < cooldown_cutoff,
            ),
            or_(
                OfficialAccount.profile_refreshed_at.is_(None),
                and_(
                    AccountVipScore.scored_at.is_not(None),
                    AccountVipScore.scored_at < OfficialAccount.profile_refreshed_at,
                ),
            ),
        )
        .exists()
    )


def _official_stampable(official: OfficialAccount) -> bool:
    """True when an official's worker-computed fields are in their terminal state.

    Avatar is terminal when embedded or legitimately absent (no
    ``avatar_object_key``); bio is terminal when embedded or
    legitimately absent (no bio text). Such officials need no media
    job — batch may stamp ``profile_refreshed_at`` directly to clear
    the never-stamped sweep lag. Officials with embeddable facts but
    missing embeddings are not stampable and keep their enqueue path.
    """

    avatar_terminal = official.avatar_embedding is not None or not official.avatar_object_key
    bio_terminal = official.bio_embedding is not None or not official.bio
    return avatar_terminal and bio_terminal


def batch_recompute_vip(session: Session, vip_id: uuid.UUID) -> list[MediaJob]:
    """Stale-and-batch recompute for one VIP; caller holds the advisory lock.

    Officials whose worker-computed fields are terminal are stamped
    in this transaction when never stamped (no media job needed);
    officials still missing embeddings get official jobs first, except
    capped officials inside their failure cooldown (skipped, and
    excluded from lagging selection entirely); a capped official
    whose cooldown has expired has its counter reset here and is
    enqueued again (automatic 24h retry; manual reset retries
    immediately). Every
    row behind the current config version, and every
    scored/partial/stale row lagging its officials (refreshed after
    the row was scored, never stamped, or left stale by a crashed
    batch — see ``official_lagging_exists``), is first
    bulk-marked ``stale`` and that mark commits, so a crash mid-batch
    leaves the unrecomputed rows visibly stale (still lagging, so the
    hourly sweeper resumes them). Rows are then
    recomputed from stored embeddings in chunks, committing every
    ``RECOMPUTE_CHUNK_SIZE`` rows; the per-VIP advisory lock is held on
    its own connection by the caller across all chunks. Account-profile
    jobs are deduplicated by account: one job embeds an account for all
    of its VIP rows.
    """

    vip = session.get(VIP, vip_id)
    if vip is None:
        return []
    jobs: list[MediaJob] = []
    seen_jobs: set[tuple[uuid.UUID | None, uuid.UUID | None]] = set()
    batch_now = datetime.now(UTC)
    officials = session.execute(select(OfficialAccount).where(OfficialAccount.vip_id == vip_id)).scalars()
    for official in officials:
        if _official_stampable(official):
            if official.profile_refreshed_at is None:
                official.profile_refreshed_at = batch_now
                official.embedding_failures = 0
            continue
        if official.avatar_embedding is None or official.bio_embedding is None:
            if official.embedding_failures >= OFFICIAL_EMBEDDING_FAILURE_CAP:
                if _official_cooldown_expired(official, batch_now):
                    official.embedding_failures = 0
                else:
                    log.warning(
                        "official_embedding_attempts_exhausted",
                        official_account_id=str(official.id),
                        vip_id=str(vip_id),
                        failures=official.embedding_failures,
                    )
                    continue
            official_job = official_profile_job(official)
            key = _job_subject_key(official_job)
            if key not in seen_jobs:
                seen_jobs.add(key)
                jobs.append(official_job)
    session.flush()
    version_lagging = (AccountVipScore.vip_config_version.is_(None)) | (
        AccountVipScore.vip_config_version < vip.config_version
    )
    lagging = or_(version_lagging, official_lagging_exists(batch_now))
    lagging_account_ids = list(
        session.execute(select(AccountVipScore.account_id).where(AccountVipScore.vip_id == vip_id, lagging)).scalars()
    )
    session.execute(
        update(AccountVipScore).where(AccountVipScore.vip_id == vip_id, lagging).values(state=ScoreState.STALE)
    )
    session.flush()
    session.commit()
    rows = list(
        session.execute(
            select(AccountVipScore)
            .where(AccountVipScore.vip_id == vip_id, AccountVipScore.account_id.in_(lagging_account_ids))
            .order_by(AccountVipScore.account_id)
        ).scalars()
    )
    seen_accounts: set[uuid.UUID] = set()
    processed = 0
    try:
        for row in rows:
            if row.account_id in seen_accounts:
                continue
            seen_accounts.add(row.account_id)
            suspect_job = recompute_row(session, row)
            note_screen_recomputed(
                row.account_id,
                row.vip_id,
                pending=row.state is ScoreState.PENDING_EMBEDDINGS,
                enqueued_at=marker_epoch((row.components or {}).get(PROFILE_JOB_ENQUEUED_MARKER)),
            )
            if suspect_job is not None:
                key = _job_subject_key(suspect_job)
                if key not in seen_jobs:
                    seen_jobs.add(key)
                    jobs.append(suspect_job)
            processed += 1
            if processed % RECOMPUTE_CHUNK_SIZE == 0:
                session.commit()
    except Exception:
        try:
            session.commit()
        except Exception:
            session.rollback()
        raise
    session.flush()
    session.commit()
    return jobs


def reevaluate_vip_threshold(session: Session, vip_id: uuid.UUID) -> int:
    """Threshold-only re-evaluation; caller holds the advisory lock."""

    vip = session.get(VIP, vip_id)
    if vip is None:
        return 0
    rows = list(
        session.execute(
            select(AccountVipScore).where(
                AccountVipScore.vip_id == vip_id,
                AccountVipScore.state.in_([ScoreState.SCORED, ScoreState.PARTIAL, ScoreState.SCREENED_OUT]),
                (AccountVipScore.vip_config_version.is_(None))
                | (AccountVipScore.vip_config_version < vip.config_version),
            )
        ).scalars()
    )
    for row in rows:
        reevaluate_threshold(session, row)
        row.vip_config_version = vip.config_version
    session.flush()
    return len(rows)


def refresh_vip_components(session: Session, vip_id: uuid.UUID) -> list[MediaJob]:
    """Recompute every score row for a VIP from stored embeddings.

    The caller holds the per-VIP advisory lock. Returns media jobs for
    suspects that still need embeddings. This path reads only the stored
    embedding columns (no downloads or storage reads repeat per row),
    and each account is recomputed and enqueued at most once per run.
    Recomputed rows get ``scored_at`` bumped to now by ``recompute_row``,
    which clears the official-fresher-than-rows sweep condition.
    """

    rows = list(session.execute(select(AccountVipScore).where(AccountVipScore.vip_id == vip_id)).scalars())
    jobs: list[MediaJob] = []
    seen_accounts: set[uuid.UUID] = set()
    seen_jobs: set[tuple[uuid.UUID | None, uuid.UUID | None]] = set()
    for row in rows:
        if row.account_id in seen_accounts:
            continue
        seen_accounts.add(row.account_id)
        if row.state is ScoreState.SCREENED_OUT and (row.components or {}).get("official_exclusion"):
            continue
        job = recompute_row(session, row)
        note_screen_recomputed(
            row.account_id,
            row.vip_id,
            pending=row.state is ScoreState.PENDING_EMBEDDINGS,
            enqueued_at=marker_epoch((row.components or {}).get(PROFILE_JOB_ENQUEUED_MARKER)),
        )
        if job is not None:
            key = _job_subject_key(job)
            if key not in seen_jobs:
                seen_jobs.add(key)
                jobs.append(job)
    session.flush()
    return jobs
