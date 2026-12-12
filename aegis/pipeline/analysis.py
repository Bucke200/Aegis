"""Analysis worker: consumes ``items.normalized`` and runs the detection cascade.

For every VIP-linked item the worker resolves mentions, runs Stage 1 detection,
optionally escalates to the Stage 2 LLM (within the shared daily token budget),
persists every detection, scores the item once per linked VIP, and creates or
updates its item incident — unless the item's author already has an open
account incident for a linked VIP, in which case the item attaches to that
account incident instead. Stage 1 detections are persisted even when Stage 2
degrades, so the scorer always has a signal to fall back to. Every newly
created item carrying media is forked to ``media.analyze`` (telegram
``t.me`` permalink media excepted) before the no-VIP-link skip, gated on
``created`` so engagement re-scores never re-fork;
the publisher confirms on the channel and ``media.analyze`` is a quorum queue,
so jobs carry no priority flag. ``media.analyzed`` completions are consumed by
rebuilding the scoring context from the database; handlers for that queue
are serialized per process so at most one holds the per-item OCR advisory
lock connection at a time (see ``AnalysisWorker.handle_media_analyzed``).
When ``items.ocr_text`` is non-empty they additionally run Stage 1/2 on the OCR aggregate with
``input_variant=ocr_text`` (Stage 2 behind an aggregate-sha guard so a
redelivered event never double-charges the shared budget), then finalize with
trigger ``media_analyzed`` and never re-fork.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urlparse

from aio_pika.abc import AbstractChannel, AbstractExchange, AbstractIncomingMessage, AbstractQueue
from pydantic import ValidationError
from sqlalchemy import Connection, select, text
from sqlalchemy.orm import Session

from aegis.common.config import get_settings
from aegis.common.db import get_engine, session_scope
from aegis.common.encryption import validate_encryption_startup
from aegis.common.events import (
    MediaJob,
    MediaJobKind,
    parse_account_embedded,
    parse_config_changed,
    parse_media_analyzed,
)
from aegis.common.llm_budget import BudgetExhaustedError, charge_tokens
from aegis.common.logging import configure_logging, get_logger
from aegis.common.messaging import PermanentMessageError, Producer, QueueConsumer, broker_channel, decode_message
from aegis.common.models.collected import Account, Item, ItemVip
from aegis.common.models.enums import DetectionScope, IncidentSubject, InputVariant, MediaType, Source
from aegis.common.models.incidents import Detection, Incident
from aegis.common.models.reference import VIP, OfficialAccount, VipDomain
from aegis.common.storage import sha256_hex
from aegis.common.topology import (
    ACCOUNT_EMBEDDED,
    CONFIG_RECOMPUTE,
    ITEMS_NORMALIZED,
    MEDIA_ANALYZE,
    MEDIA_ANALYZED,
    declare_topology,
)
from aegis.detectors.fingerprint_match import (
    LEAK_FINGERPRINT_DETECTOR,
    LEAK_FINGERPRINT_MODEL_VERSION,
    match_fingerprints,
)
from aegis.detectors.impersonation.prescreen import (
    PrescreenCacheEntry,
    clear_prescreen_cache,
    note_profile_job_published,
    run_prescreen,
    store_prescreen_cache_entries,
)
from aegis.detectors.intent import INTENT_DETECTOR, IntentClassifier, OpenAICompatibleClient, run_stage2
from aegis.detectors.leak import extract_leak_findings, leak_draft_from_findings
from aegis.detectors.mentions import MentionResolver, VipConfig, load_vip_configs, resolve_for_item
from aegis.detectors.persistence import upsert_detection
from aegis.detectors.solicitation import SOLICITATION_MODEL_VERSION, solicitation_draft
from aegis.detectors.text import DetectionDraft, run_stage1
from aegis.detectors.toxicity import ToxicityScorer, get_toxicity_scorer
from aegis.pipeline.account_incidents import attach_item, find_open_account_incident
from aegis.pipeline.impersonation import (
    batch_recompute_vip,
    finalize_account,
    reevaluate_vip_threshold,
    refresh_vip_components,
    vip_advisory_lock,
)
from aegis.pipeline.incidents import (
    IncidentBuild,
    detector_scores,
    load_scoring_config,
    upsert_item_incident,
)
from aegis.pipeline.scoring import (
    INCIDENT_THRESHOLD,
    DetectorScore,
    VipLink,
    score_item,
    severity_for,
    severity_rank,
)

_MEDIA_OCR_LOCK = text("SELECT pg_advisory_lock(hashtext(:lock_key))")
_MEDIA_OCR_UNLOCK = text("SELECT pg_advisory_unlock(hashtext(:lock_key))")


class VipConfigCache:
    """TTL cache of the mention resolver, invalidated by ``config.changed``."""

    def __init__(
        self,
        ttl_seconds: float | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.ttl_seconds = get_settings().vip_config_cache_ttl_seconds if ttl_seconds is None else ttl_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._resolver: MentionResolver | None = None
        self._configs: list[VipConfig] = []
        self._built_at: float | None = None
        self._invalidated = False

    @property
    def configs(self) -> list[VipConfig]:
        with self._lock:
            return list(self._configs)

    def get_resolver(self) -> MentionResolver:
        with self._lock:
            resolver = self._resolver
            if (
                resolver is None
                or self._invalidated
                or self._built_at is None
                or self._clock() - self._built_at >= self.ttl_seconds
            ):
                resolver = self._rebuild()
            return resolver

    def invalidate(self) -> None:
        with self._lock:
            self._invalidated = True

    def _rebuild(self) -> MentionResolver:
        with session_scope() as session:
            configs = load_vip_configs(session)
        resolver = MentionResolver(configs)
        self._configs = configs
        self._resolver = resolver
        self._built_at = self._clock()
        self._invalidated = False
        return resolver


@dataclass(frozen=True)
class AnalysisContext:
    """Everything Stage 2 and the finalizer need after Stage 1 has run."""

    item_id: uuid.UUID
    text: str
    vip_names: list[str]
    links: list[VipLink]
    followers: int
    engagement_total: int
    rescore: bool
    stage1_passes: bool
    account_profile_jobs: list[MediaJob] = field(default_factory=list)
    prescreen_cache_entries: tuple[PrescreenCacheEntry, ...] = ()


@dataclass(frozen=True)
class _MediaOcrSnapshot:
    """The OCR aggregate and Stage 1 result prepared for a media completion."""

    context: AnalysisContext
    ocr_text: str
    stage1_passes: bool
    aggregate_sha256: str | None
    stage2_already_run: bool


@dataclass(frozen=True)
class AnalysisOutcome:
    """The finalizer's result, for logging and tests."""

    item_id: uuid.UUID
    incident_id: uuid.UUID | None
    created: bool
    severity: str | None
    risk_score: float
    degraded: bool
    skipped: bool = False
    stage2: bool = False


def _engagement_total(engagement: dict[str, Any] | None) -> int:
    return sum(value for value in (engagement or {}).values() if isinstance(value, int))


def _load_item(session: Session, item_id: uuid.UUID) -> Item:
    item = session.get(Item, item_id)
    if item is None:
        raise PermanentMessageError(f"item {item_id} not found")
    return item


def _vip_links(session: Session, item_id: uuid.UUID) -> list[VipLink]:
    links: list[VipLink] = []
    rows = session.execute(select(ItemVip).where(ItemVip.item_id == item_id)).scalars()
    for row in rows:
        vip = session.get(VIP, row.vip_id)
        if vip is None:
            continue
        links.append(
            VipLink(
                vip_id=vip.id,
                sensitivity=vip.sensitivity.value,
                match_confidence=row.match_confidence,
                name=vip.name,
                config_version=vip.config_version,
                monitoring_active=vip.monitoring_active,
            )
        )
    return links


def _extended_links(
    session: Session,
    links: list[VipLink],
    scores: list[DetectorScore],
) -> list[VipLink]:
    existing = {link.vip_id for link in links}
    extended = list(links)
    fingerprint_vip_ids = sorted(
        {
            score.vip_id
            for score in scores
            if score.detector == LEAK_FINGERPRINT_DETECTOR and score.vip_id is not None and score.vip_id not in existing
        },
        key=str,
    )
    for vip_id in fingerprint_vip_ids:
        vip = session.get(VIP, vip_id)
        if vip is None:
            continue
        extended.append(
            VipLink(
                vip_id=vip.id,
                sensitivity=vip.sensitivity.value,
                match_confidence=1.0,
                name=vip.name,
                config_version=vip.config_version,
                monitoring_active=True,
            )
        )
    return extended


def _delete_stale_fingerprint_detection(
    session: Session,
    item_id: uuid.UUID,
    *,
    input_variant: InputVariant,
) -> None:
    row = session.execute(
        select(Detection).where(
            Detection.item_id == item_id,
            Detection.detector == LEAK_FINGERPRINT_DETECTOR,
            Detection.model_version == LEAK_FINGERPRINT_MODEL_VERSION,
            Detection.input_variant == input_variant,
        )
    ).scalar_one_or_none()
    if row is not None:
        session.delete(row)
        session.flush()


def prepare_analysis(
    session: Session,
    payload: dict[str, Any],
    *,
    toxicity_scorer: ToxicityScorer | None = None,
    resolver: MentionResolver | None = None,
) -> AnalysisContext | None:
    """Resolve mentions and persist Stage 1 detections, or return None to skip."""

    item_id_value = payload.get("item_id")
    if not item_id_value:
        raise PermanentMessageError("normalized payload is missing item_id")
    item = _load_item(session, uuid.UUID(str(item_id_value)))

    matches = resolve_for_item(session, item, resolver=resolver)
    links = _vip_links(session, item.id)
    if not links and not matches:
        return None

    stage1 = run_stage1(item.text or "", item.language, toxicity_scorer=toxicity_scorer)
    for draft in stage1.detections:
        upsert_detection(session, draft, scope=DetectionScope.ITEM, item_id=item.id)

    account = session.get(Account, item.account_id) if item.account_id else None
    account_profile_jobs: list[MediaJob] = []
    prescreen_cache_entries: tuple[PrescreenCacheEntry, ...] = ()
    if account is not None:
        vip_states = {
            link.vip_id: (link.config_version, link.monitoring_active)
            for link in links
            if link.config_version is not None
        }
        outcome = run_prescreen(session, account, [link.vip_id for link in links], vip_states=vip_states or None)
        account_profile_jobs = outcome.jobs
        prescreen_cache_entries = outcome.cache_entries
    vip_domains: dict[uuid.UUID, frozenset[str]] = {}
    if links:
        domain_rows = session.execute(
            select(VipDomain).where(VipDomain.vip_id.in_([link.vip_id for link in links]))
        ).scalars()
        grouped: dict[uuid.UUID, set[str]] = {link.vip_id: set() for link in links}
        for row in domain_rows:
            grouped.setdefault(row.vip_id, set()).add(row.domain)
        vip_domains = {vip_id: frozenset(domains) for vip_id, domains in grouped.items()}
    pattern_draft = solicitation_draft(item.text or "", vip_domains)
    if pattern_draft is not None:
        upsert_detection(session, pattern_draft, scope=DetectionScope.ITEM, item_id=item.id)
    leak_findings = extract_leak_findings(item.text or "")
    leak_pattern_draft = leak_draft_from_findings(leak_findings, item_id=item.id)
    if leak_pattern_draft is not None:
        upsert_detection(session, leak_pattern_draft, scope=DetectionScope.ITEM, item_id=item.id)
    fingerprint_match = match_fingerprints(
        session,
        leak_findings,
        input_variant=InputVariant.TEXT,
        linked_vip_ids=[link.vip_id for link in links],
        item_id=item.id,
    )
    if fingerprint_match is not None:
        upsert_detection(
            session,
            fingerprint_match.draft,
            scope=DetectionScope.ITEM,
            item_id=item.id,
            vip_id=fingerprint_match.vip_id,
        )
    else:
        _delete_stale_fingerprint_detection(session, item.id, input_variant=InputVariant.TEXT)
    return AnalysisContext(
        item_id=item.id,
        text=item.text or "",
        vip_names=[link.name or str(link.vip_id) for link in links],
        links=links,
        followers=account.followers if account and account.followers else 0,
        engagement_total=_engagement_total(item.engagement),
        rescore=bool(payload.get("rescore")),
        stage1_passes=stage1.passes,
        account_profile_jobs=account_profile_jobs,
        prescreen_cache_entries=prescreen_cache_entries,
    )


def _mark_degraded(session: Session, item_id: uuid.UUID, *, input_variant: InputVariant | None = None) -> None:
    statement = select(Detection).where(Detection.item_id == item_id)
    if input_variant is not None:
        statement = statement.where(Detection.input_variant == input_variant)
    rows = session.execute(statement).scalars()
    for row in rows:
        row.details = {**(row.details or {}), "degraded": True}
    session.flush()


def _merge_stage2_solicitation(session: Session, item_id: uuid.UUID, stage2_detection: DetectionDraft) -> None:
    solicitation = stage2_detection.details.get("solicitation")
    if solicitation in (None, "none"):
        return
    existing = session.execute(
        select(Detection).where(
            Detection.item_id == item_id,
            Detection.detector == "solicitation",
            Detection.model_version == SOLICITATION_MODEL_VERSION,
            Detection.input_variant == stage2_detection.input_variant,
        )
    ).scalar_one_or_none()
    spans: list[dict[str, object]] = []
    details: dict[str, object] = {}
    if existing is not None:
        spans.extend(existing.spans or [])
        details.update(existing.details or {})
    spans.extend(stage2_detection.spans or [])
    details["solicitation"] = solicitation
    details["source"] = "stage2"
    upsert_detection(
        session,
        DetectionDraft(
            detector="solicitation",
            model_version=SOLICITATION_MODEL_VERSION,
            score=1.0,
            label=str(solicitation),
            spans=spans,
            details=details,
            input_variant=stage2_detection.input_variant,
        ),
        scope=DetectionScope.ITEM,
        item_id=item_id,
    )


def finalize_analysis(
    session: Session,
    context: AnalysisContext,
    *,
    stage2_detection: DetectionDraft | None = None,
    degraded: bool = False,
    trigger: str | None = None,
    degraded_variant: InputVariant | None = None,
) -> AnalysisOutcome:
    """Persist Stage 2 (or its degraded marker), score, and upsert the incident."""

    item = _load_item(session, context.item_id)
    if stage2_detection is not None:
        upsert_detection(session, stage2_detection, scope=DetectionScope.ITEM, item_id=item.id)
        _merge_stage2_solicitation(session, item.id, stage2_detection)
    if degraded:
        _mark_degraded(session, item.id, input_variant=degraded_variant)

    scores = detector_scores(session, item.id)
    config = load_scoring_config(session)
    links = _extended_links(session, context.links, scores)
    result = score_item(
        config,
        scores,
        links,
        followers=context.followers,
        engagement_total=context.engagement_total,
    )
    if item.account_id is not None:
        covered: list[tuple[VipLink, Incident]] = []
        for link in links:
            account_incident = find_open_account_incident(session, item.account_id, link.vip_id)
            if account_incident is not None:
                covered.append((link, account_incident))
        if covered:
            for link, account_incident in covered:
                vip = session.get(VIP, link.vip_id)
                if vip is not None:
                    attach_item(
                        session,
                        account_incident,
                        item,
                        vip,
                        config=config,
                        trigger=trigger or "item_attached",
                    )
            covered_ids = {link.vip_id for link, _incident in covered}
            uncovered_ids = {link.vip_id for link in links if link.vip_id not in covered_ids}
            if uncovered_ids:
                item_incident = session.execute(
                    select(Incident).where(Incident.subject_type == IncidentSubject.ITEM, Incident.item_id == item.id)
                ).scalar_one_or_none()
                if item_incident is None or item_incident.merged_into_id is None:
                    uncovered_vips = [risk for risk in result.vips if risk.vip_id in uncovered_ids]
                    if any(risk.risk >= INCIDENT_THRESHOLD for risk in uncovered_vips):
                        filtered_risk = max(risk.risk for risk in uncovered_vips)
                        filtered_severity = severity_for(filtered_risk, config.bands)
                        upsert_item_incident(
                            session,
                            item,
                            replace(
                                result,
                                vips=uncovered_vips,
                                item_risk=filtered_risk,
                                severity=filtered_severity,
                                override=next((risk.override for risk in uncovered_vips if risk.override), None),
                                capture_required=severity_rank(filtered_severity)
                                >= severity_rank(config.capture_severity),
                            ),
                            config,
                            detections=scores,
                            trigger=trigger,
                        )
            first_account_incident = covered[0][1]
            return AnalysisOutcome(
                item_id=item.id,
                incident_id=first_account_incident.id,
                created=False,
                severity=first_account_incident.severity.value,
                risk_score=first_account_incident.risk_score,
                degraded=degraded,
                stage2=stage2_detection is not None,
            )
    build: IncidentBuild = upsert_item_incident(
        session,
        item,
        result,
        config,
        detections=scores,
        trigger=trigger,
    )
    return AnalysisOutcome(
        item_id=item.id,
        incident_id=build.incident.id if build.incident else None,
        created=build.created,
        severity=build.incident.severity.value if build.incident else None,
        risk_score=result.item_risk,
        degraded=degraded,
        stage2=stage2_detection is not None,
    )


def _is_telegram_tme_url(source_value: Any, url: str) -> bool:
    source_str = source_value.value if isinstance(source_value, Source) else str(source_value or "")
    if source_str.casefold() != Source.TELEGRAM.value:
        return False
    hostname = urlparse(url).hostname
    return hostname is not None and (hostname == "t.me" or hostname.endswith(".t.me"))


def media_jobs_from_payload(payload: dict[str, Any]) -> list[MediaJob]:
    """Build one media job per attachment, gated on a newly created item.

    Engagement re-scores (``created`` false/absent) and the ``media.analyzed``
    path fork nothing, so a rescore or a media completion can never re-fork.
    """

    if not payload.get("created"):
        return []
    item_id_value = payload.get("item_id")
    if not item_id_value:
        raise PermanentMessageError("normalized payload is missing item_id")
    try:
        item_id = uuid.UUID(str(item_id_value))
    except ValueError as error:
        raise PermanentMessageError(f"normalized payload has invalid item_id: {item_id_value!r}") from error
    attachments = payload.get("media") or []
    if not isinstance(attachments, list):
        raise PermanentMessageError("normalized payload media must be a list")
    jobs: list[MediaJob] = []
    for attachment in attachments:
        if not isinstance(attachment, dict):
            raise PermanentMessageError("normalized payload media entries must be objects")
        url = attachment.get("url")
        raw_type = attachment.get("type", attachment.get("media_type"))
        if not isinstance(url, str) or not url or raw_type is None:
            raise PermanentMessageError("normalized payload media entries require url and type")
        try:
            media_type = raw_type if isinstance(raw_type, MediaType) else MediaType(str(raw_type))
        except ValueError as error:
            raise PermanentMessageError(f"normalized payload media has invalid type: {raw_type!r}") from error
        platform_media_id = attachment.get("platform_media_id")
        if _is_telegram_tme_url(payload.get("source"), url):
            continue
        jobs.append(
            MediaJob(
                kind=MediaJobKind.ITEM_MEDIA,
                item_id=item_id,
                url=url,
                media_type=media_type,
                platform_media_id=str(platform_media_id) if platform_media_id is not None else None,
            )
        )
    return jobs


PublishMediaJob = Callable[[MediaJob], Awaitable[None]]


class AnalysisWorker:
    """Orchestrates prepare -> (Stage 2) -> finalize across short transactions."""

    def __init__(
        self,
        *,
        toxicity_scorer: ToxicityScorer | None = None,
        classifier: IntentClassifier | None = None,
        trigger: str = "engagement_reach",
        vip_config_cache: VipConfigCache | None = None,
        publish_media_job: PublishMediaJob | None = None,
    ) -> None:
        self.toxicity_scorer = toxicity_scorer
        self.classifier = classifier
        self.trigger = trigger
        self.vip_config_cache = vip_config_cache if vip_config_cache is not None else VipConfigCache()
        self.publish_media_job = publish_media_job
        self._media_analyzed_semaphore = asyncio.Semaphore(1)

    async def _fork_media(self, payload: dict[str, Any]) -> None:
        if self.publish_media_job is None:
            return
        jobs = media_jobs_from_payload(payload)
        for job in jobs:
            await self.publish_media_job(job)

    async def _publish_account_profile_jobs(self, jobs: list[MediaJob]) -> None:
        """Publish jobs, then durably mark each suspect enqueue so prescreen gates re-enqueue.

        The marker is written only after the publish confirm returns;
        a publish failure propagates with no marker, so the next
        prescreen re-enqueues immediately. Official jobs carry no
        account and write no marker.
        """

        if self.publish_media_job is None:
            return
        seen: set[tuple[uuid.UUID | None, uuid.UUID | None]] = set()
        for job in jobs:
            key = (job.account_id, job.official_account_id)
            if key in seen:
                continue
            seen.add(key)
            await self.publish_media_job(job)
            if job.account_id is not None:
                await asyncio.to_thread(self._note_profile_job_published_sync, job.account_id)

    @staticmethod
    def _note_profile_job_published_sync(account_id: uuid.UUID) -> None:
        with session_scope() as session:
            note_profile_job_published(session, account_id)

    async def handle(self, payload: dict[str, Any]) -> AnalysisOutcome:
        await self._fork_media(payload)
        context = await asyncio.to_thread(self._prepare, payload)
        if context is not None:
            await self._publish_account_profile_jobs(context.account_profile_jobs)
        if context is None:
            return AnalysisOutcome(
                item_id=uuid.UUID(str(payload["item_id"])),
                incident_id=None,
                created=False,
                severity=None,
                risk_score=0.0,
                degraded=False,
                skipped=True,
            )

        stage2_detection: DetectionDraft | None = None
        degraded = False
        if context.stage1_passes:
            if self.classifier is None:
                degraded = True
            else:
                outcome = await run_stage2(
                    self.classifier,
                    context.text,
                    context.vip_names,
                    charge_budget=self._charge_budget,
                )
                stage2_detection = outcome.detection
                degraded = outcome.degraded

        trigger = self.trigger if context.rescore else None
        return await asyncio.to_thread(
            self._finalize,
            context,
            stage2_detection,
            degraded,
            trigger,
            InputVariant.TEXT,
        )

    async def handle_media_analyzed(self, payload: dict[str, Any]) -> AnalysisOutcome:
        """Re-score from the database after media analysis; never re-forks.

        When the item carries a non-empty OCR aggregate, Stage 1/2 run on it
        with ``input_variant=ocr_text`` before the media-triggered finalize.
        Stage 2 is charged only when the aggregate changed: its sha is stored
        in the OCR Stage 2 detection details, and a redelivered event whose
        aggregate sha is already recorded neither re-charges nor re-calls.
        A per-item session advisory lock is held across prepare, Stage 2, and
        finalize so concurrent handlers for one item cannot both pass the sha
        guard and double-charge; different items hash to different locks.

        Lock and pool protocol: the advisory lock is taken on a dedicated
        pooled connection held for the whole handler, while the handler
        also opens sessions from the same pool, so unbounded per-delivery
        concurrency could exhaust the pool (each blocked handler holding
        one lock connection while waiting for a session connection).
        Handlers are therefore serialized per process by a semaphore
        acquired around the lock-acquire..release span: at most one
        handler per process holds a lock connection, and its session use
        is sequential (prepare, then charge, then finalize), so a process
        needs only a few pooled connections regardless of delivery
        concurrency. The advisory lock still serializes across processes.
        Media-analyzed handlers are therefore serialized per process
        (bounded by the lock-connection budget); the
        ``items.normalized`` handler is unaffected and stays concurrent.
        WP-55 load testing may revisit bounded concurrency greater than
        one with a per-handler pooled-connection budget.

        Cancellation: a thread blocked in ``pg_advisory_lock`` cannot be
        cancelled. If this handler is cancelled while acquiring, cleanup
        waits shielded for the acquire thread to finish, releases the
        connection it acquired (unlock, invalidate on failure, close),
        and re-raises; an acquire that itself failed has already
        invalidated and closed its connection. The shutdown delay this
        can cause is bounded by the lock holder's remaining handler
        duration in another process.
        """

        try:
            event = parse_media_analyzed(payload)
        except (ValidationError, ValueError) as error:
            raise PermanentMessageError(f"invalid media analyzed payload: {error}") from error
        async with self._media_analyzed_semaphore:
            acquire_task = asyncio.ensure_future(asyncio.to_thread(self._acquire_media_ocr_lock, event.item_id))
            try:
                connection = await asyncio.shield(acquire_task)
            except asyncio.CancelledError:
                await self._await_task_to_completion(acquire_task)
                if acquire_task.done() and not acquire_task.cancelled() and acquire_task.exception() is None:
                    acquired = acquire_task.result()
                    release_task = asyncio.ensure_future(
                        asyncio.to_thread(self._release_media_ocr_lock, acquired, event.item_id)
                    )
                    await self._await_task_to_completion(release_task)
                raise
            try:
                snapshot = await asyncio.to_thread(self._prepare_media_ocr, event.item_id)
                await self._publish_account_profile_jobs(snapshot.context.account_profile_jobs)
                stage2_detection: DetectionDraft | None = None
                degraded = False
                degraded_variant: InputVariant | None = None
                if snapshot.aggregate_sha256 is not None and snapshot.stage1_passes and not snapshot.stage2_already_run:
                    if self.classifier is None:
                        degraded = True
                        degraded_variant = InputVariant.OCR_TEXT
                    else:
                        outcome = await run_stage2(
                            self.classifier,
                            snapshot.ocr_text,
                            snapshot.context.vip_names,
                            charge_budget=self._charge_budget,
                            input_variant=InputVariant.OCR_TEXT,
                        )
                        if outcome.detection is not None:
                            stage2_detection = replace(
                                outcome.detection,
                                details={**outcome.detection.details, "ocr_sha256": snapshot.aggregate_sha256},
                            )
                        else:
                            degraded = True
                            degraded_variant = InputVariant.OCR_TEXT
                return await asyncio.to_thread(
                    self._finalize,
                    snapshot.context,
                    stage2_detection,
                    degraded,
                    "media_analyzed",
                    degraded_variant,
                )
            finally:
                release_task = asyncio.ensure_future(
                    asyncio.to_thread(self._release_media_ocr_lock, connection, event.item_id)
                )
                await self._await_task_to_completion(release_task)

    async def handle_account_embedded(self, payload: dict[str, Any]) -> None:
        """Finalize suspect rows, or refresh a VIP from an official embedding."""

        try:
            event = parse_account_embedded(payload)
        except (ValidationError, ValueError) as error:
            raise PermanentMessageError(f"invalid account embedded payload: {error}") from error
        if event.account_id is not None:
            await asyncio.to_thread(
                self._finalize_account_rows,
                event.account_id,
                avatar_ready=event.avatar_ready,
                bio_ready=event.bio_ready,
            )
            return
        assert event.official_account_id is not None
        jobs = await asyncio.to_thread(self._refresh_official_vip, event.official_account_id)
        await self._publish_account_profile_jobs(jobs)

    @staticmethod
    def _finalize_account_rows(account_id: uuid.UUID, *, avatar_ready: bool = True, bio_ready: bool = True) -> int:
        with session_scope() as session:
            return finalize_account(session, account_id, avatar_ready=avatar_ready, bio_ready=bio_ready)

    @staticmethod
    def _refresh_official_vip(official_account_id: uuid.UUID) -> list[MediaJob]:
        """Refresh one VIP after an official embedding lands.

        Raises ``RuntimeError`` when the per-VIP advisory lock is held so
        the queue consumer retries with backoff (a lock holder runs one
        batch, which the backoff outlasts) and the event lands in the DLQ
        visibly if retries exhaust, instead of being silently acked.
        """

        with session_scope() as session:
            official = session.get(OfficialAccount, official_account_id)
            if official is None:
                return []
            vip_id = official.vip_id
        with vip_advisory_lock(vip_id) as acquired:
            if not acquired:
                raise RuntimeError("vip lock held")
            with session_scope() as session:
                return refresh_vip_components(session, vip_id)

    async def handle_config_recompute(self, payload: dict[str, Any]) -> None:
        """Recompute impersonation scores for a VIP config change; never raises.

        The hourly sweeper recovers any event this handler skips or fails.
        """

        log = get_logger("analysis-worker")
        try:
            event = parse_config_changed(payload)
        except Exception as error:
            log.warning("config_recompute_ignored_unparsed", error=str(error))
            return
        strategy = recompute_strategy(event.change, event.changed_fields)
        if strategy == "none":
            log.info(
                "config_recompute_noop",
                vip_id=str(event.vip_id),
                config_version=event.config_version,
                change=event.change,
            )
            return
        try:
            if strategy == "batch":
                jobs = await asyncio.to_thread(self._batch_recompute_vip, event.vip_id)
                await self._publish_account_profile_jobs(jobs)
            else:
                await asyncio.to_thread(self._threshold_reevaluate_vip, event.vip_id)
        except Exception as error:
            log.warning(
                "config_recompute_failed",
                vip_id=str(event.vip_id),
                config_version=event.config_version,
                change=event.change,
                error_type=type(error).__name__,
            )

    @staticmethod
    def _batch_recompute_vip(vip_id: uuid.UUID) -> list[MediaJob]:
        with vip_advisory_lock(vip_id) as acquired:
            if not acquired:
                return []
            with session_scope() as session:
                return batch_recompute_vip(session, vip_id)

    @staticmethod
    def _threshold_reevaluate_vip(vip_id: uuid.UUID) -> int:
        with vip_advisory_lock(vip_id) as acquired:
            if not acquired:
                return 0
            with session_scope() as session:
                return reevaluate_vip_threshold(session, vip_id)

    @staticmethod
    async def _await_task_to_completion(task: asyncio.Task[Any]) -> None:
        """Await ``task`` shielded until it is done, absorbing caller cancellations.

        Used for lock acquire/release cleanup: the underlying thread
        cannot be cancelled, so a cancelled caller still waits for the
        thread to finish before the connection is returned to the pool.
        Task failures are left for the caller to inspect via the task.
        """

        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                continue
            except Exception:
                break

    @staticmethod
    def _acquire_media_ocr_lock(item_id: uuid.UUID) -> Connection:
        """Check out a pooled connection and take the per-item advisory lock on it.

        Runs in a thread and may block in ``pg_advisory_lock`` until the
        current holder releases; on any failure the connection is
        invalidated and closed before the error propagates.
        """

        connection = get_engine().connect()
        try:
            connection.execute(_MEDIA_OCR_LOCK, {"lock_key": f"media-ocr:{item_id}"})
            if connection.in_transaction():
                connection.commit()
        except Exception:
            try:
                connection.invalidate()
            finally:
                connection.close()
            raise
        return connection

    @staticmethod
    def _release_media_ocr_lock(connection: Connection, item_id: uuid.UUID) -> None:
        try:
            unlocked = bool(connection.execute(_MEDIA_OCR_UNLOCK, {"lock_key": f"media-ocr:{item_id}"}).scalar_one())
            if connection.in_transaction():
                connection.commit()
            if not unlocked:
                connection.invalidate()
        except Exception:
            connection.invalidate()
        finally:
            connection.close()

    def _prepare_media_ocr(self, item_id: uuid.UUID) -> _MediaOcrSnapshot:
        with session_scope() as session:
            snapshot = self._prepare_media_ocr_in(session, item_id)
        store_prescreen_cache_entries(snapshot.context.prescreen_cache_entries)
        return snapshot

    def _prepare_media_ocr_in(self, session: Session, item_id: uuid.UUID) -> _MediaOcrSnapshot:
        item = _load_item(session, item_id)
        links = _vip_links(session, item.id)
        account = session.get(Account, item.account_id) if item.account_id else None
        account_profile_jobs: list[MediaJob] = []
        prescreen_cache_entries: tuple[PrescreenCacheEntry, ...] = ()
        if account is not None and links:
            vip_states = {
                link.vip_id: (link.config_version, link.monitoring_active)
                for link in links
                if link.config_version is not None
            }
            outcome = run_prescreen(session, account, [link.vip_id for link in links], vip_states=vip_states or None)
            account_profile_jobs = outcome.jobs
            prescreen_cache_entries = outcome.cache_entries
        context = AnalysisContext(
            item_id=item.id,
            text=item.text or "",
            vip_names=[link.name or str(link.vip_id) for link in links],
            links=links,
            followers=account.followers if account and account.followers else 0,
            engagement_total=_engagement_total(item.engagement),
            rescore=True,
            stage1_passes=False,
            account_profile_jobs=account_profile_jobs,
            prescreen_cache_entries=prescreen_cache_entries,
        )
        ocr_text = item.ocr_text or ""
        if not ocr_text.strip() or not links:
            return _MediaOcrSnapshot(
                context=context,
                ocr_text=ocr_text,
                stage1_passes=False,
                aggregate_sha256=None,
                stage2_already_run=False,
            )
        result = run_stage1(
            ocr_text,
            None,
            toxicity_scorer=self.toxicity_scorer,
            input_variant=InputVariant.OCR_TEXT,
        )
        for draft in result.detections:
            upsert_detection(session, draft, scope=DetectionScope.ITEM, item_id=item.id)
        vip_domains: dict[uuid.UUID, frozenset[str]] = {}
        domain_rows = session.execute(
            select(VipDomain).where(VipDomain.vip_id.in_([link.vip_id for link in links]))
        ).scalars()
        grouped_domains: dict[uuid.UUID, set[str]] = {link.vip_id: set() for link in links}
        for row in domain_rows:
            grouped_domains.setdefault(row.vip_id, set()).add(row.domain)
        vip_domains = {vip_id: frozenset(domains) for vip_id, domains in grouped_domains.items()}
        pattern_draft = solicitation_draft(ocr_text, vip_domains, input_variant=InputVariant.OCR_TEXT)
        if pattern_draft is not None:
            upsert_detection(session, pattern_draft, scope=DetectionScope.ITEM, item_id=item.id)
        leak_findings = extract_leak_findings(ocr_text)
        leak_pattern_draft = leak_draft_from_findings(
            leak_findings, input_variant=InputVariant.OCR_TEXT, item_id=item.id
        )
        if leak_pattern_draft is not None:
            upsert_detection(session, leak_pattern_draft, scope=DetectionScope.ITEM, item_id=item.id)
        fingerprint_match = match_fingerprints(
            session,
            leak_findings,
            input_variant=InputVariant.OCR_TEXT,
            linked_vip_ids=[link.vip_id for link in links],
            item_id=item.id,
        )
        if fingerprint_match is not None:
            upsert_detection(
                session,
                fingerprint_match.draft,
                scope=DetectionScope.ITEM,
                item_id=item.id,
                vip_id=fingerprint_match.vip_id,
            )
        else:
            _delete_stale_fingerprint_detection(session, item.id, input_variant=InputVariant.OCR_TEXT)
        aggregate_sha256 = sha256_hex(ocr_text.encode("utf-8"))
        stage2_rows = session.execute(
            select(Detection).where(
                Detection.item_id == item.id,
                Detection.detector == INTENT_DETECTOR,
                Detection.input_variant == InputVariant.OCR_TEXT,
            )
        ).scalars()
        stage2_already_run = any((row.details or {}).get("ocr_sha256") == aggregate_sha256 for row in stage2_rows)
        return _MediaOcrSnapshot(
            context=context,
            ocr_text=ocr_text,
            stage1_passes=result.passes,
            aggregate_sha256=aggregate_sha256,
            stage2_already_run=stage2_already_run,
        )

    def _prepare(self, payload: dict[str, Any]) -> AnalysisContext | None:
        resolver = self.vip_config_cache.get_resolver()
        with session_scope() as session:
            context = prepare_analysis(session, payload, toxicity_scorer=self.toxicity_scorer, resolver=resolver)
        if context is not None:
            store_prescreen_cache_entries(context.prescreen_cache_entries)
        return context

    def _finalize(
        self,
        context: AnalysisContext,
        stage2_detection: DetectionDraft | None,
        degraded: bool,
        trigger: str | None,
        degraded_variant: InputVariant | None = None,
    ) -> AnalysisOutcome:
        with session_scope() as session:
            return finalize_analysis(
                session,
                context,
                stage2_detection=stage2_detection,
                degraded=degraded,
                trigger=trigger,
                degraded_variant=degraded_variant,
            )

    async def _charge_budget(self) -> bool:
        settings = get_settings()
        try:
            await asyncio.to_thread(self._charge_tokens, settings.llm_reserved_tokens_per_call)
        except BudgetExhaustedError:
            return False
        return True

    @staticmethod
    def _charge_tokens(tokens: int) -> None:
        settings = get_settings()
        with session_scope() as session:
            charge_tokens(session, tokens, budget=settings.llm_daily_token_budget)


def invalidate_cache_from_payload(cache: VipConfigCache, payload: dict[str, Any]) -> None:
    """Invalidate the cache from a ``config.changed`` payload, even if unparseable."""

    log = get_logger("analysis-worker")
    try:
        event = parse_config_changed(payload)
        log.info(
            "config_changed_received",
            vip_id=str(event.vip_id),
            config_version=event.config_version,
            change=event.change,
        )
    except Exception as error:
        log.warning("config_changed_unparsed", error=str(error))
    finally:
        cache.invalidate()
        clear_prescreen_cache()


STALE_BATCH_FIELDS = frozenset({"aliases", "official_accounts", "reference_media", "name"})
THRESHOLD_FIELDS = frozenset({"impersonation_threshold"})
_CHANGE_FIELD_BY_ACTION: dict[str, str] = {
    "vip.alias_added": "aliases",
    "vip.alias_removed": "aliases",
    "vip.official_account_added": "official_accounts",
    "vip.official_account_removed": "official_accounts",
    "vip.reference_media_added": "reference_media",
    "vip.reference_media_removed": "reference_media",
    "vip.domain_added": "domains",
    "vip.domain_removed": "domains",
    "vip.fingerprint_added": "fingerprints",
    "vip.fingerprint_removed": "fingerprints",
    "vip.context_keyword_added": "context_keywords",
    "vip.context_keyword_removed": "context_keywords",
}


def recompute_strategy(change: str, changed_fields: list[str] | None) -> str:
    """Map a config change to its impersonation recompute strategy from changed fields.

    Precedence is stale-batch over threshold over none. Fields that move
    pre-screen or final components (aliases, official accounts,
    reference media, and the VIP name used as a display-name
    candidate) take the stale batch path; a threshold change alone only
    re-evaluates stored scores; domains (solicitation applies domain
    changes at item time, they never move impersonation components),
    fingerprint, context-keyword, sensitivity, and monitoring changes do
    not affect impersonation scores. The action string is only a fallback for legacy events that
    carry no ``changed_fields`` (child-row actions map to their field),
    so a combined patch actioned ``vip.monitoring_paused`` with a
    threshold field still takes the threshold path. A bare
    ``vip.updated`` with no field list conservatively batches.
    """

    fields = set(changed_fields or [])
    mapped = _CHANGE_FIELD_BY_ACTION.get(change)
    if mapped is not None:
        fields.add(mapped)
    if fields & STALE_BATCH_FIELDS:
        return "batch"
    if fields & THRESHOLD_FIELDS:
        return "threshold"
    if changed_fields is None and change == "vip.updated":
        return "batch"
    return "none"


async def handle_config_recompute(payload: dict[str, Any]) -> None:
    """Module-level ``config.recompute`` handler without a media publisher."""

    await AnalysisWorker().handle_config_recompute(payload)


async def start_config_invalidation_consumer(
    channel: AbstractChannel,
    exchange: AbstractExchange,
    cache: VipConfigCache,
) -> AbstractQueue:
    """Declare this instance's exclusive auto-delete queue on ``events.config`` and consume it."""

    queue = await channel.declare_queue(
        f"events.config.{uuid.uuid4().hex}",
        durable=False,
        exclusive=True,
        auto_delete=True,
    )
    await queue.bind(exchange)

    async def on_message(message: AbstractIncomingMessage) -> None:
        try:
            payload = decode_message(message)
        except Exception as error:
            get_logger("analysis-worker").warning("config_changed_undecodable", error=str(error))
            payload = {}
        invalidate_cache_from_payload(cache, payload)
        await message.ack()

    await queue.consume(on_message)
    return queue


def build_classifier() -> IntentClassifier | None:
    """Build the Stage 2 classifier when an LLM is configured, else None."""

    settings = get_settings()
    if not settings.llm_model:
        return None
    provider = settings.llm_provider.strip().lower()
    if provider != "ollama" and not settings.llm_api_key.get_secret_value():
        return None
    return IntentClassifier(OpenAICompatibleClient())


async def run_worker() -> None:
    """Consume ``items.normalized`` and ``media.analyzed`` until stopped."""

    configure_logging()
    validate_encryption_startup()
    log = get_logger("analysis-worker")
    classifier = build_classifier()
    if classifier is None:
        log.warning("stage2_disabled", reason="no LLM model or API key configured")
    worker = AnalysisWorker(
        toxicity_scorer=get_toxicity_scorer(),
        classifier=classifier,
    )

    async def handle(payload: dict[str, Any]) -> None:
        outcome = await worker.handle(payload)
        if not outcome.skipped:
            log.info(
                "item_analyzed",
                item_id=str(outcome.item_id),
                incident_id=str(outcome.incident_id) if outcome.incident_id else None,
                severity=outcome.severity,
                degraded=outcome.degraded,
            )

    async def handle_media_analyzed(payload: dict[str, Any]) -> None:
        outcome = await worker.handle_media_analyzed(payload)
        log.info(
            "media_item_rescored",
            item_id=str(outcome.item_id),
            incident_id=str(outcome.incident_id) if outcome.incident_id else None,
            severity=outcome.severity,
            degraded=outcome.degraded,
        )

    async with broker_channel() as channel:
        topology = await declare_topology(channel)
        producer = Producer(channel)

        async def publish_media_job(job: MediaJob) -> None:
            await producer.publish_raw(
                MEDIA_ANALYZE,
                json.dumps(job.model_dump(mode="json", by_alias=True)).encode(),
            )

        worker.publish_media_job = publish_media_job
        await start_config_invalidation_consumer(channel, topology.config, worker.vip_config_cache)
        consumer = QueueConsumer(channel, ITEMS_NORMALIZED, handle)
        media_analyzed_consumer = QueueConsumer(channel, MEDIA_ANALYZED, handle_media_analyzed)
        recompute_consumer = QueueConsumer(channel, CONFIG_RECOMPUTE, worker.handle_config_recompute)
        embedded_consumer = QueueConsumer(channel, ACCOUNT_EMBEDDED, worker.handle_account_embedded)
        await consumer.start()
        await media_analyzed_consumer.start()
        await recompute_consumer.start()
        await embedded_consumer.start()
        log.info("analysis_worker_started")
        await asyncio.Event().wait()


def main() -> None:
    asyncio.run(run_worker())


if __name__ == "__main__":
    main()
