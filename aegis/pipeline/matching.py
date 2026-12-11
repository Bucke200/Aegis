"""Reference and prior-media matching for fingerprinted images.

Thresholds are design-fixed: pHash Hamming distance at most 8 (of 64 bits) or
CLIP cosine at least 0.92 (pgvector ``cosine_distance`` at most 0.08). Two
WP-21 deviations are flagged here. First, a pHash-only match gets match
confidence 0.6: the design's confidence table only covers the CLIP rescale
[0.92, 1] -> [0.6, 1] for ``match_source = media``, so the pHash floor is
invented. Second, the default repurposed-media gap of 72 hours
(``repurposed_min_gap_hours`` setting) is invented; the design only says the
gap is configurable.

Matching runs inside the caller's transaction. Reference matches insert
``item_vips`` rows only when absent, upgrade an existing media link's
confidence when a stronger match arrives, and never overwrite a text link.
Repurposed matches upsert one ``repurposed_media`` detection through the
usual unique key with ``input_variant = media``, so a redelivered job has the
same effect again rather than a second link or a second detection row.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import case, select
from sqlalchemy.orm import Session

from aegis.common.events import MediaAnalyzedEvent, MediaVipLink, RepurposedMediaRef
from aegis.common.models.collected import Item, ItemVip, Media
from aegis.common.models.enums import DetectionScope, InputVariant, MatchSource, Source
from aegis.common.models.incidents import Detection
from aegis.common.models.reference import ReferenceMedia
from aegis.detectors.persistence import upsert_detection
from aegis.detectors.text import DetectionDraft

REPURPOSED_DETECTOR = "repurposed_media"
REPURPOSED_MODEL_VERSION = "matching-v1"
PHASH_HAMMING_MAX = 8
CLIP_COSINE_MIN = 0.92
CLIP_COSINE_DISTANCE_MAX = 1.0 - CLIP_COSINE_MIN
PHASH_ONLY_CONFIDENCE = 0.6
_COSINE_EPSILON = 1e-9


def hamming_distance(left: str | None, right: str | None) -> int | None:
    """Hamming distance between two 64-bit hex hashes, or None when either is absent/invalid."""

    if not left or not right:
        return None
    try:
        left_value = int(left, 16)
        right_value = int(right, 16)
    except ValueError:
        return None
    return (left_value ^ right_value).bit_count()


def cosine_similarity(left: list[float] | None, right: list[float] | None) -> float | None:
    """Cosine similarity of two vectors, or None when either is absent/zero/mismatched."""

    if not left or not right or len(left) != len(right):
        return None
    dot = float(sum(a * b for a, b in zip(left, right, strict=True)))
    left_norm = float(sum(value * value for value in left) ** 0.5)
    right_norm = float(sum(value * value for value in right) ** 0.5)
    if left_norm == 0.0 or right_norm == 0.0:
        return None
    return float(max(-1.0, min(1.0, dot / (left_norm * right_norm))))


def clip_match_confidence(cosine: float) -> float:
    """Rescale a CLIP cosine from [0.92, 1] to match confidence [0.6, 1]."""

    clamped = max(CLIP_COSINE_MIN, min(1.0, cosine))
    rescaled = PHASH_ONLY_CONFIDENCE + (clamped - CLIP_COSINE_MIN) * (
        (1.0 - PHASH_ONLY_CONFIDENCE) / (1.0 - CLIP_COSINE_MIN)
    )
    return round(rescaled, 4)


def match_confidence(phash_distance: int | None, cosine: float | None) -> float | None:
    """Match confidence for one candidate, or None when neither threshold is met."""

    if cosine is not None and cosine >= CLIP_COSINE_MIN - _COSINE_EPSILON:
        return clip_match_confidence(cosine)
    if phash_distance is not None and phash_distance <= PHASH_HAMMING_MAX:
        return PHASH_ONLY_CONFIDENCE
    return None


def _source_value(source: Source | str | None) -> str | None:
    if source is None:
        return None
    return source.value if isinstance(source, Source) else str(source)


def is_repurposed(
    earlier_first_seen_at: datetime,
    current_collected_at: datetime,
    earlier_source: Source | str | None,
    current_source: Source | str | None,
    *,
    min_gap_hours: float,
) -> bool:
    """True when an earlier sighting qualifies as repurposing.

    The gap test is strict: an earlier sighting exactly ``min_gap_hours``
    before the current item does not qualify on time alone. A different
    earlier source qualifies regardless of the gap, provided the earlier
    sighting predates the current item.
    """

    if earlier_first_seen_at >= current_collected_at:
        return False
    if current_collected_at - earlier_first_seen_at > timedelta(hours=float(min_gap_hours)):
        return True
    earlier_value = _source_value(earlier_source)
    current_value = _source_value(current_source)
    return earlier_value is not None and current_value is not None and earlier_value != current_value


@dataclass(frozen=True)
class MediaMatchResult:
    vip_links: list[MediaVipLink]
    repurposed: list[RepurposedMediaRef]


@dataclass
class _Candidate:
    phash_distance: int | None = None
    cosine: float | None = None


def _ref_candidates(session: Session, media: Media) -> list[tuple[ReferenceMedia, _Candidate]]:
    candidates: dict[uuid.UUID, tuple[ReferenceMedia, _Candidate]] = {}
    phash_rows = session.execute(select(ReferenceMedia).where(ReferenceMedia.phash.is_not(None))).scalars()
    for ref in phash_rows:
        distance = hamming_distance(media.phash, ref.phash)
        if distance is not None and distance <= PHASH_HAMMING_MAX:
            candidates[ref.id] = (ref, _Candidate(phash_distance=distance))
    if media.embedding is not None:
        distance_column = ReferenceMedia.embedding.cosine_distance(list(media.embedding))
        rows = session.execute(
            select(ReferenceMedia, distance_column.label("cosine_distance"))
            .where(ReferenceMedia.embedding.is_not(None))
            .where(distance_column <= CLIP_COSINE_DISTANCE_MAX + _COSINE_EPSILON)
            .order_by(distance_column)
        ).all()
        for ref, db_distance in rows:
            cosine = cosine_similarity(list(media.embedding), list(ref.embedding) if ref.embedding else None)
            if cosine is None and db_distance is not None:
                cosine = 1.0 - float(db_distance)
            existing = candidates.get(ref.id)
            if existing is None:
                candidates[ref.id] = (
                    ref,
                    _Candidate(phash_distance=hamming_distance(media.phash, ref.phash), cosine=cosine),
                )
            else:
                existing[1].cosine = cosine
    for ref, candidate in candidates.values():
        if candidate.cosine is None and ref.embedding is not None and media.embedding is not None:
            candidate.cosine = cosine_similarity(list(media.embedding), list(ref.embedding))
    return sorted(candidates.values(), key=lambda pair: str(pair[0].id))


def _is_own_row_excluded(row: Media, media: Media, current_item_id: uuid.UUID) -> bool:
    return row.id == media.id and (row.first_seen_item_id or row.item_id) == current_item_id


def _prior_candidates(session: Session, media: Media, current_item_id: uuid.UUID) -> list[tuple[Media, _Candidate]]:
    candidates: dict[uuid.UUID, tuple[Media, _Candidate]] = {}
    phash_rows = session.execute(select(Media).where(Media.phash.is_not(None))).scalars()
    for row in phash_rows:
        if _is_own_row_excluded(row, media, current_item_id):
            continue
        distance = hamming_distance(media.phash, row.phash)
        if distance is not None and distance <= PHASH_HAMMING_MAX:
            candidates[row.id] = (row, _Candidate(phash_distance=distance))
    if media.embedding is not None:
        distance_column = Media.embedding.cosine_distance(list(media.embedding))
        rows = session.execute(
            select(Media, distance_column.label("cosine_distance"))
            .where(Media.embedding.is_not(None))
            .where(distance_column <= CLIP_COSINE_DISTANCE_MAX + _COSINE_EPSILON)
            .order_by(distance_column)
        ).all()
        for row, db_distance in rows:
            if _is_own_row_excluded(row, media, current_item_id):
                continue
            cosine = cosine_similarity(list(media.embedding), list(row.embedding) if row.embedding else None)
            if cosine is None and db_distance is not None:
                cosine = 1.0 - float(db_distance)
            existing = candidates.get(row.id)
            if existing is None:
                candidates[row.id] = (
                    row,
                    _Candidate(phash_distance=hamming_distance(media.phash, row.phash), cosine=cosine),
                )
            else:
                existing[1].cosine = cosine
    for row, candidate in candidates.values():
        if candidate.cosine is None and row.embedding is not None and media.embedding is not None:
            candidate.cosine = cosine_similarity(list(media.embedding), list(row.embedding))
    return sorted(candidates.values(), key=lambda pair: str(pair[0].id))


def _earlier_vip_id(session: Session, earlier_item: Item | None) -> uuid.UUID | None:
    if earlier_item is None:
        return None
    rows = session.execute(
        select(ItemVip.vip_id, ItemVip.match_confidence)
        .where(ItemVip.item_id == earlier_item.id)
        .order_by(
            case((ItemVip.match_source == MatchSource.MEDIA, 0), else_=1),
            ItemVip.match_confidence.desc(),
            ItemVip.vip_id,
        )
    ).all()
    if not rows:
        return None
    first_vip: uuid.UUID = rows[0][0]
    return first_vip


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _parse_earliest(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return _as_utc(value)
    if isinstance(value, str) and value:
        try:
            return _as_utc(datetime.fromisoformat(value))
        except ValueError:
            return None
    return None


def apply_media_matches(
    session: Session,
    *,
    media: Media,
    item: Item,
    min_gap_hours: float,
    detail_overrides: dict[str, Any] | None = None,
) -> MediaMatchResult:
    """Link reference VIPs and upsert a repurposed detection for one media row."""

    best_by_vip: dict[uuid.UUID, tuple[float, ReferenceMedia]] = {}
    for ref, candidate in _ref_candidates(session, media):
        confidence = match_confidence(candidate.phash_distance, candidate.cosine)
        if confidence is None:
            continue
        current = best_by_vip.get(ref.vip_id)
        if current is None or confidence > current[0]:
            best_by_vip[ref.vip_id] = (confidence, ref)

    vip_links: list[MediaVipLink] = []
    for vip_id in sorted(best_by_vip, key=str):
        confidence, ref = best_by_vip[vip_id]
        existing_link = session.get(ItemVip, (item.id, vip_id))
        if existing_link is not None:
            if existing_link.match_source == MatchSource.MEDIA and confidence > existing_link.match_confidence:
                existing_link.match_confidence = confidence
                existing_link.matched_value = ref.object_key
            continue
        session.add(
            ItemVip(
                item_id=item.id,
                vip_id=vip_id,
                match_confidence=confidence,
                match_source=MatchSource.MEDIA,
                matched_value=ref.object_key,
            )
        )
        vip_links.append(
            MediaVipLink(
                vip_id=vip_id,
                match_confidence=confidence,
                match_source=MatchSource.MEDIA,
                matched_value=ref.object_key,
            )
        )
    session.flush()

    qualifying: list[tuple[Media, _Candidate, float, Item | None]] = []
    for row, candidate in _prior_candidates(session, media, item.id):
        confidence = match_confidence(candidate.phash_distance, candidate.cosine)
        if confidence is None:
            continue
        earlier_item_id = row.first_seen_item_id or row.item_id
        earlier_item = session.get(Item, earlier_item_id) if earlier_item_id is not None else None
        earlier_source = earlier_item.source if earlier_item is not None else None
        if not is_repurposed(
            row.first_seen_at,
            item.collected_at,
            earlier_source,
            item.source,
            min_gap_hours=min_gap_hours,
        ):
            continue
        qualifying.append((row, candidate, confidence, earlier_item))

    repurposed: list[RepurposedMediaRef] = []
    if qualifying:
        qualifying.sort(key=lambda entry: (entry[0].first_seen_at, str(entry[0].id)))
        earliest_row, earliest_candidate, earliest_confidence, earliest_item = qualifying[0]
        repurposed_vip_id = _earlier_vip_id(session, earliest_item)
        details: dict[str, Any] = {
            "earliest_media_id": str(earliest_row.id),
            "earliest_item_id": str(earliest_item.id) if earliest_item is not None else None,
            "earliest_first_seen_at": earliest_row.first_seen_at.isoformat(),
            "earliest_source": _source_value(earliest_item.source if earliest_item is not None else None),
            "earliest_content_sha256": earliest_row.content_sha256,
            "media_id": str(media.id),
            "phash_distance": earliest_candidate.phash_distance,
            "cosine": round(earliest_candidate.cosine, 6) if earliest_candidate.cosine is not None else None,
        }
        if detail_overrides:
            details.update(detail_overrides)
        existing_detection = session.execute(
            select(Detection).where(
                Detection.item_id == item.id,
                Detection.detector == REPURPOSED_DETECTOR,
                Detection.model_version == REPURPOSED_MODEL_VERSION,
                Detection.input_variant == InputVariant.MEDIA,
            )
        ).scalar_one_or_none()
        existing_earliest = (
            _parse_earliest((existing_detection.details or {}).get("earliest_first_seen_at"))
            if existing_detection is not None
            else None
        )
        if existing_earliest is None or existing_earliest >= _as_utc(earliest_row.first_seen_at):
            upsert_detection(
                session,
                DetectionDraft(
                    detector=REPURPOSED_DETECTOR,
                    model_version=REPURPOSED_MODEL_VERSION,
                    score=earliest_confidence,
                    label=None,
                    spans=[],
                    details=details,
                    input_variant=InputVariant.MEDIA,
                ),
                scope=DetectionScope.ITEM,
                item_id=item.id,
                vip_id=repurposed_vip_id,
            )
        repurposed.append(
            RepurposedMediaRef(
                score=earliest_confidence,
                vip_id=repurposed_vip_id,
                earliest_media_id=earliest_row.id,
                earliest_item_id=earliest_item.id if earliest_item is not None else None,
                earliest_first_seen_at=earliest_row.first_seen_at,
                earliest_source=details["earliest_source"],
                phash_distance=earliest_candidate.phash_distance,
                cosine=earliest_candidate.cosine,
            )
        )

    return MediaMatchResult(vip_links=vip_links, repurposed=repurposed)


def apply_frame_media_matches(
    session: Session,
    *,
    media: Media,
    item: Item,
    min_gap_hours: float,
    source_media_id: uuid.UUID,
    frame_index: int,
) -> MediaMatchResult:
    """Match one ephemeral video frame carried by a detached, unsaved Media value.

    The frame is never persisted: its phash/dhash/embedding live only on the
    detached value for this call, while any links and the repurposed
    detection are written exactly as for an image, with the detection
    details annotated by ``source_media_id`` and ``frame_index``. The
    detached value's random id must not leak into the details either, so
    ``media_id`` is overridden to the real source row id.
    """

    return apply_media_matches(
        session,
        media=media,
        item=item,
        min_gap_hours=min_gap_hours,
        detail_overrides={
            "media_id": str(source_media_id),
            "source_media_id": str(source_media_id),
            "frame_index": frame_index,
        },
    )


__all__ = [
    "CLIP_COSINE_DISTANCE_MAX",
    "CLIP_COSINE_MIN",
    "PHASH_HAMMING_MAX",
    "PHASH_ONLY_CONFIDENCE",
    "REPURPOSED_DETECTOR",
    "REPURPOSED_MODEL_VERSION",
    "MediaMatchResult",
    "MediaAnalyzedEvent",
    "apply_frame_media_matches",
    "apply_media_matches",
    "clip_match_confidence",
    "cosine_similarity",
    "hamming_distance",
    "is_repurposed",
    "match_confidence",
]
