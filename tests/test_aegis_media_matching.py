"""Media matching tests: pure thresholds and Postgres/pgvector behaviour."""

from __future__ import annotations

import math
import os
import uuid
from datetime import UTC, datetime, timedelta
from io import BytesIO
from typing import Any

import pytest
from PIL import Image, ImageOps
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from aegis.common.images import hash_image
from aegis.common.models.collected import Account, Item, ItemVip, Media
from aegis.common.models.enums import (
    DiscoveredVia,
    InputVariant,
    ItemType,
    MatchSource,
    MediaType,
    ReferenceMediaKind,
    Source,
)
from aegis.common.models.incidents import Detection
from aegis.common.models.reference import VIP, ReferenceMedia
from aegis.common.storage import media_object_key, sha256_hex
from aegis.pipeline import media_backfill as media_backfill_module
from aegis.pipeline.matching import (
    apply_media_matches,
    clip_match_confidence,
    cosine_similarity,
    hamming_distance,
    is_repurposed,
    match_confidence,
)
from aegis.pipeline.media_backfill import BackfillResult, backfill_media_embeddings

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

NOW = datetime(2026, 1, 10, 12, 0, tzinfo=UTC)


def _vector(first: float, second: float = 0.0) -> list[float]:
    return [first, second] + [0.0] * 510


def _boundary_vector(cosine: float) -> list[float]:
    return _vector(cosine, math.sqrt(max(0.0, 1.0 - cosine * cosine)))


class FakeEmbedder:
    def __init__(self) -> None:
        self.by_sha: dict[str, list[float]] = {}
        self.default: list[float] = _vector(1.0)
        self.calls: list[bytes] = []

    def register(self, data: bytes, vector: list[float]) -> None:
        self.by_sha[sha256_hex(data)] = vector

    def embed(self, data: bytes) -> list[float]:
        self.calls.append(data)
        return list(self.by_sha.get(sha256_hex(data), self.default))


class FakeBackfillStorage:
    media_bucket = "aegis-media"

    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}

    def get_bytes(self, bucket: str, object_key: str) -> bytes:
        return self.objects[(bucket, object_key)]


def _gradient() -> Image.Image:
    image = Image.new("L", (64, 64))
    pixels = image.load()
    for x in range(64):
        for y in range(64):
            pixels[x, y] = (x * 4 + y * 2) % 256
    return image


def _encode(image: Image.Image) -> bytes:
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


@pytest.mark.parametrize(
    ("cosine", "expected"),
    [(0.92, 0.6), (0.96, 0.8), (1.0, 1.0)],
)
def test_clip_confidence_rescale_endpoints(cosine: float, expected: float) -> None:
    assert clip_match_confidence(cosine) == pytest.approx(expected)


def test_hamming_boundary_and_phash_only_floor() -> None:
    base = "0" * 16
    eight = "ff" + "0" * 14
    nine = "ff8" + "0" * 13
    assert hamming_distance(base, eight) == 8
    assert hamming_distance(base, nine) == 9
    assert match_confidence(8, None) == 0.6
    assert match_confidence(8, 0.0) == 0.6
    assert match_confidence(0, None) == 0.6
    assert match_confidence(9, None) is None
    assert match_confidence(9, 0.0) is None


def test_cosine_boundary_with_fake_vectors() -> None:
    e1 = _vector(1.0)
    at_boundary = _boundary_vector(0.92)
    below = _boundary_vector(0.9199)
    above = _boundary_vector(0.96)
    assert cosine_similarity(e1, at_boundary) == pytest.approx(0.92, abs=1e-9)
    assert match_confidence(None, cosine_similarity(e1, at_boundary)) == pytest.approx(0.6)
    assert match_confidence(None, cosine_similarity(e1, above)) == pytest.approx(0.8)
    assert match_confidence(None, cosine_similarity(e1, below)) is None


def test_synthetic_images_identical_cropped_and_distinct() -> None:
    base = _encode(_gradient())
    inverted = _encode(ImageOps.invert(_gradient()))
    cropped = _encode(_gradient().crop((8, 8, 56, 56)).resize((64, 64)))
    base_phash, _ = hash_image(base)
    inverted_phash, _ = hash_image(inverted)
    cropped_phash, _ = hash_image(cropped)

    assert hamming_distance(base_phash, base_phash) == 0
    assert (hamming_distance(base_phash, cropped_phash) or 0) > 8
    assert (hamming_distance(base_phash, inverted_phash) or 0) > 8

    embedder = FakeEmbedder()
    embedder.register(base, _vector(1.0))
    embedder.register(cropped, _boundary_vector(0.96))
    embedder.register(inverted, _vector(0.0, 1.0))

    assert cosine_similarity(embedder.embed(base), embedder.embed(base)) == pytest.approx(1.0)
    cropped_cosine = cosine_similarity(embedder.embed(base), embedder.embed(cropped))
    assert cropped_cosine == pytest.approx(0.96)
    assert match_confidence(hamming_distance(base_phash, cropped_phash), cropped_cosine) == pytest.approx(0.8)
    inverted_cosine = cosine_similarity(embedder.embed(base), embedder.embed(inverted))
    assert match_confidence(hamming_distance(base_phash, inverted_phash), inverted_cosine) is None


@pytest.mark.parametrize(
    ("earlier", "earlier_source", "current_source", "expected"),
    [
        (NOW - timedelta(hours=72), Source.REPLAY, Source.REPLAY, False),
        (NOW - timedelta(hours=72, seconds=1), Source.REPLAY, Source.REPLAY, True),
        (NOW - timedelta(hours=71), Source.REPLAY, Source.REPLAY, False),
        (NOW - timedelta(hours=1), Source.REPLAY, Source.REPLAY, False),
        (NOW - timedelta(hours=1), Source.REPLAY, Source.X, True),
        (NOW - timedelta(hours=72), Source.REPLAY, Source.X, True),
        (NOW + timedelta(hours=1), Source.REPLAY, Source.X, False),
        (NOW, Source.REPLAY, Source.X, False),
    ],
)
def test_repurposed_rule_table(
    earlier: datetime, earlier_source: Source, current_source: Source, expected: bool
) -> None:
    assert is_repurposed(earlier, NOW, earlier_source, current_source, min_gap_hours=72.0) is expected


def _cleanup(db_session: Session, *, vip_ids: list[uuid.UUID], item_ids: list[uuid.UUID]) -> None:
    db_session.rollback()
    if item_ids:
        db_session.execute(delete(Detection).where(Detection.item_id.in_(item_ids)))
        db_session.execute(delete(Media).where(Media.item_id.in_(item_ids)))
        db_session.execute(delete(Media).where(Media.first_seen_item_id.in_(item_ids)))
        db_session.execute(delete(ItemVip).where(ItemVip.item_id.in_(item_ids)))
        account_ids = list(
            db_session.execute(
                select(Item.account_id).where(Item.id.in_(item_ids)).where(Item.account_id.is_not(None))
            ).scalars()
        )
        db_session.execute(delete(Item).where(Item.id.in_(item_ids)))
        if account_ids:
            db_session.execute(delete(Account).where(Account.id.in_(account_ids)))
    if vip_ids:
        db_session.execute(delete(Detection).where(Detection.vip_id.in_(vip_ids)))
        db_session.execute(delete(ReferenceMedia).where(ReferenceMedia.vip_id.in_(vip_ids)))
        db_session.execute(delete(ItemVip).where(ItemVip.vip_id.in_(vip_ids)))
        db_session.execute(delete(VIP).where(VIP.id.in_(vip_ids)))
    db_session.commit()


def _add_vip(db_session: Session, vip_ids: list[uuid.UUID]) -> VIP:
    vip = VIP(name=f"Matching VIP {uuid.uuid4().hex[:8]}")
    db_session.add(vip)
    db_session.flush()
    vip_ids.append(vip.id)
    return vip


def _add_item(
    db_session: Session,
    item_ids: list[uuid.UUID],
    *,
    source: Source = Source.X,
    collected_at: datetime = NOW,
) -> Item:
    suffix = uuid.uuid4().hex[:12]
    account = Account(
        source=source,
        platform_account_id=f"matching-{suffix}",
        handle="matching_user",
        discovered_via=DiscoveredVia.AUTHORED_ITEM,
    )
    db_session.add(account)
    db_session.flush()
    item = Item(
        source=source,
        platform_item_id=f"matching-post-{suffix}",
        dedup_key=uuid.uuid4().hex,
        item_type=ItemType.POST,
        account_id=account.id,
        url="https://example.invalid/post/matching",
        collected_at=collected_at,
        raw={"text": "fixture"},
    )
    db_session.add(item)
    db_session.flush()
    item_ids.append(item.id)
    return item


def _add_media(
    db_session: Session,
    *,
    item: Item,
    label: str,
    phash: str,
    embedding: list[float],
    first_seen_at: datetime,
    first_seen_item: Item | None = None,
) -> Media:
    sha = sha256_hex(label.encode())
    row = Media(
        item_id=item.id,
        first_seen_item_id=(first_seen_item or item).id,
        content_sha256=sha,
        object_key=f"media/{sha}",
        type=MediaType.IMAGE,
        mime_type="image/png",
        size_bytes=128,
        phash=phash,
        dhash=phash,
        embedding=list(embedding),
        first_seen_at=first_seen_at,
    )
    db_session.add(row)
    db_session.flush()
    return row


def _add_reference(
    db_session: Session,
    *,
    vip: VIP,
    label: str,
    phash: str | None,
    embedding: list[float] | None,
) -> ReferenceMedia:
    sha = sha256_hex(label.encode())
    row = ReferenceMedia(
        vip_id=vip.id,
        object_key=f"reference/{vip.id}/{sha}",
        kind=ReferenceMediaKind.PORTRAIT,
        phash=phash,
        dhash=phash,
        embedding=list(embedding) if embedding is not None else None,
    )
    db_session.add(row)
    db_session.flush()
    return row


def _apply(db_session: Session, media_id: uuid.UUID, item_id: uuid.UUID) -> Any:
    media = db_session.get(Media, media_id)
    item = db_session.get(Item, item_id)
    assert media is not None
    assert item is not None
    result = apply_media_matches(db_session, media=media, item=item, min_gap_hours=72.0)
    db_session.commit()
    db_session.expire_all()
    return result


@DB_REQUIRED
def test_reference_phash_only_match_links_at_floor(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        vip = _add_vip(db_session, vip_ids)
        item = _add_item(db_session, item_ids)
        media = _add_media(
            db_session,
            item=item,
            label="current-phash-only",
            phash="0123456789abcdef",
            embedding=_vector(1.0),
            first_seen_at=NOW,
        )
        _add_reference(
            db_session, vip=vip, label="ref-phash-only", phash="0123456789abcdef", embedding=_vector(0.0, 1.0)
        )
        result = _apply(db_session, media.id, item.id)
        assert len(result.vip_links) == 1
        assert result.vip_links[0].vip_id == vip.id
        assert result.vip_links[0].match_confidence == pytest.approx(0.6)
        link = db_session.execute(select(ItemVip).where(ItemVip.item_id == item.id)).scalar_one()
        assert link.match_source is MatchSource.MEDIA
        assert link.match_confidence == pytest.approx(0.6)
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
def test_reference_hamming_boundary_in_db(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        vip_eight = _add_vip(db_session, vip_ids)
        vip_nine = _add_vip(db_session, vip_ids)
        item = _add_item(db_session, item_ids)
        media = _add_media(
            db_session, item=item, label="current-hamming", phash="0" * 16, embedding=_vector(1.0), first_seen_at=NOW
        )
        _add_reference(db_session, vip=vip_eight, label="ref-eight", phash="ff" + "0" * 14, embedding=_vector(0.0, 1.0))
        _add_reference(db_session, vip=vip_nine, label="ref-nine", phash="ff8" + "0" * 13, embedding=_vector(0.0, 1.0))
        result = _apply(db_session, media.id, item.id)
        assert [link.vip_id for link in result.vip_links] == [vip_eight.id]
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
def test_reference_cosine_boundary_in_db_via_pgvector(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        vip_at = _add_vip(db_session, vip_ids)
        vip_below = _add_vip(db_session, vip_ids)
        item = _add_item(db_session, item_ids)
        media = _add_media(
            db_session, item=item, label="current-cosine", phash="0" * 16, embedding=_vector(1.0), first_seen_at=NOW
        )
        _add_reference(db_session, vip=vip_at, label="ref-cosine-at", phash="f" * 16, embedding=_boundary_vector(0.92))
        _add_reference(
            db_session, vip=vip_below, label="ref-cosine-below", phash="f" * 16, embedding=_boundary_vector(0.9199)
        )
        result = _apply(db_session, media.id, item.id)
        assert [link.vip_id for link in result.vip_links] == [vip_at.id]
        assert result.vip_links[0].match_confidence == pytest.approx(0.6, abs=0.01)
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
def test_reference_match_never_overwrites_text_link(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        vip = _add_vip(db_session, vip_ids)
        item = _add_item(db_session, item_ids)
        db_session.add(
            ItemVip(
                item_id=item.id,
                vip_id=vip.id,
                match_confidence=1.0,
                match_source=MatchSource.ALIAS,
                matched_value="some alias",
            )
        )
        media = _add_media(
            db_session,
            item=item,
            label="current-no-overwrite",
            phash="a" * 16,
            embedding=_vector(1.0),
            first_seen_at=NOW,
        )
        _add_reference(db_session, vip=vip, label="ref-no-overwrite", phash="a" * 16, embedding=_vector(1.0))
        db_session.flush()
        result = _apply(db_session, media.id, item.id)
        assert result.vip_links == []
        link = db_session.get(ItemVip, (item.id, vip.id))
        assert link is not None
        assert link.match_source is MatchSource.ALIAS
        assert link.match_confidence == pytest.approx(1.0)
        assert link.matched_value == "some alias"
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
def test_media_link_confidence_upgrades_on_stronger_match(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        vip = _add_vip(db_session, vip_ids)
        item = _add_item(db_session, item_ids)
        reference = _add_reference(db_session, vip=vip, label="ref-upgrade", phash="a" * 16, embedding=_vector(1.0))
        first_media = _add_media(
            db_session,
            item=item,
            label="current-upgrade-phash-only",
            phash="a" * 16,
            embedding=_vector(0.0, 1.0),
            first_seen_at=NOW,
        )
        second_media = _add_media(
            db_session,
            item=item,
            label="current-upgrade-clip-exact",
            phash="f" * 16,
            embedding=_vector(1.0),
            first_seen_at=NOW,
        )
        db_session.flush()
        first = _apply(db_session, first_media.id, item.id)
        assert len(first.vip_links) == 1
        assert first.vip_links[0].match_confidence == pytest.approx(0.6)
        link = db_session.get(ItemVip, (item.id, vip.id))
        assert link is not None
        assert link.match_source is MatchSource.MEDIA
        assert link.match_confidence == pytest.approx(0.6)
        assert link.matched_value == reference.object_key

        _apply(db_session, second_media.id, item.id)
        db_session.expire_all()
        upgraded = db_session.get(ItemVip, (item.id, vip.id))
        assert upgraded is not None
        assert upgraded.match_source is MatchSource.MEDIA
        assert upgraded.match_confidence == pytest.approx(1.0)
        assert upgraded.matched_value == reference.object_key

        _apply(db_session, first_media.id, item.id)
        db_session.expire_all()
        unchanged = db_session.get(ItemVip, (item.id, vip.id))
        assert unchanged is not None
        assert unchanged.match_confidence == pytest.approx(1.0)
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
def test_repurposed_earliest_occurrence_wins_with_details(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        vip = _add_vip(db_session, vip_ids)
        earliest_item = _add_item(db_session, item_ids, source=Source.REPLAY, collected_at=NOW - timedelta(days=40))
        db_session.add(
            ItemVip(
                item_id=earliest_item.id,
                vip_id=vip.id,
                match_confidence=0.9,
                match_source=MatchSource.ALIAS,
                matched_value="earlier alias",
            )
        )
        later_item = _add_item(db_session, item_ids, source=Source.REPLAY, collected_at=NOW - timedelta(days=20))
        current_item = _add_item(db_session, item_ids, source=Source.X, collected_at=NOW)
        earliest_media = _add_media(
            db_session,
            item=earliest_item,
            label="earliest-prior",
            phash="b" * 16,
            embedding=_boundary_vector(0.92),
            first_seen_at=NOW - timedelta(days=30),
        )
        _add_media(
            db_session,
            item=later_item,
            label="later-prior",
            phash="b" * 16,
            embedding=_vector(1.0),
            first_seen_at=NOW - timedelta(days=10),
        )
        current_media = _add_media(
            db_session,
            item=current_item,
            label="current-repurposed",
            phash="b" * 16,
            embedding=_vector(1.0),
            first_seen_at=NOW,
        )
        db_session.flush()
        result = _apply(db_session, current_media.id, current_item.id)
        assert len(result.repurposed) == 1
        assert result.repurposed[0].earliest_media_id == earliest_media.id
        assert result.repurposed[0].vip_id == vip.id
        assert result.repurposed[0].score == pytest.approx(0.6, abs=0.01)
        detections = list(
            db_session.execute(
                select(Detection)
                .where(Detection.item_id == current_item.id)
                .where(Detection.detector == "repurposed_media")
            ).scalars()
        )
        assert len(detections) == 1
        detection = detections[0]
        assert detection.input_variant is InputVariant.MEDIA
        assert detection.vip_id == vip.id
        assert detection.score == pytest.approx(0.6, abs=0.01)
        assert detection.details["earliest_media_id"] == str(earliest_media.id)
        assert detection.details["earliest_item_id"] == str(earliest_item.id)
        assert detection.details["earliest_source"] == "replay"
        assert detection.details["earliest_first_seen_at"] == (NOW - timedelta(days=30)).isoformat()
        assert detection.details["phash_distance"] == 0
        assert detection.details["cosine"] == pytest.approx(0.92, abs=0.01)
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
def test_repurposed_no_fire_within_gap_same_source_or_at_exact_gap(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        for label, earlier_at in [
            ("within-gap", NOW - timedelta(hours=1)),
            ("exact-gap", NOW - timedelta(hours=72)),
        ]:
            earlier_item = _add_item(db_session, item_ids, source=Source.REPLAY, collected_at=earlier_at)
            current_item = _add_item(db_session, item_ids, source=Source.REPLAY, collected_at=NOW)
            _add_media(
                db_session,
                item=earlier_item,
                label=f"earlier-{label}",
                phash="c" * 16,
                embedding=_vector(1.0),
                first_seen_at=earlier_at,
            )
            current_media = _add_media(
                db_session,
                item=current_item,
                label=f"current-{label}",
                phash="c" * 16,
                embedding=_vector(1.0),
                first_seen_at=NOW,
            )
            result = _apply(db_session, current_media.id, current_item.id)
            assert result.repurposed == []
            count = db_session.execute(
                select(func.count()).select_from(Detection).where(Detection.item_id == current_item.id)
            ).scalar_one()
            assert count == 0
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
def test_repurposed_source_differs_within_gap_and_null_vip(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        earlier_item = _add_item(db_session, item_ids, source=Source.REPLAY, collected_at=NOW - timedelta(hours=2))
        current_item = _add_item(db_session, item_ids, source=Source.X, collected_at=NOW)
        _add_media(
            db_session,
            item=earlier_item,
            label="earlier-source-diff",
            phash="d" * 16,
            embedding=_vector(0.0, 1.0),
            first_seen_at=NOW - timedelta(hours=1),
        )
        current_media = _add_media(
            db_session,
            item=current_item,
            label="current-source-diff",
            phash="d" * 16,
            embedding=_vector(1.0),
            first_seen_at=NOW,
        )
        result = _apply(db_session, current_media.id, current_item.id)
        assert len(result.repurposed) == 1
        assert result.repurposed[0].vip_id is None
        assert result.repurposed[0].score == pytest.approx(0.6)
        detection = db_session.execute(
            select(Detection)
            .where(Detection.item_id == current_item.id)
            .where(Detection.detector == "repurposed_media")
        ).scalar_one()
        assert detection.vip_id is None
        assert detection.details["earliest_source"] == "replay"
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
def test_exact_byte_repost_different_source_fires_via_anchor_row(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        earlier_item = _add_item(db_session, item_ids, source=Source.REPLAY, collected_at=NOW - timedelta(days=1))
        current_item = _add_item(db_session, item_ids, source=Source.X, collected_at=NOW)
        anchor = _add_media(
            db_session,
            item=earlier_item,
            label="exact-repost-diff-source-anchor",
            phash="1" * 16,
            embedding=_vector(1.0),
            first_seen_at=NOW - timedelta(days=1),
        )
        db_session.flush()
        result = _apply(db_session, anchor.id, current_item.id)
        assert len(result.repurposed) == 1
        assert result.repurposed[0].earliest_media_id == anchor.id
        assert result.repurposed[0].earliest_item_id == earlier_item.id
        assert result.repurposed[0].earliest_first_seen_at == NOW - timedelta(days=1)
        detection = db_session.execute(
            select(Detection)
            .where(Detection.item_id == current_item.id)
            .where(Detection.detector == "repurposed_media")
        ).scalar_one()
        assert detection.details["earliest_media_id"] == str(anchor.id)
        assert detection.details["earliest_item_id"] == str(earlier_item.id)
        assert detection.details["media_id"] == str(anchor.id)
        assert detection.details["earliest_first_seen_at"] == (NOW - timedelta(days=1)).isoformat()
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
def test_exact_byte_repost_after_gap_same_source_fires_via_anchor_row(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        earlier_item = _add_item(db_session, item_ids, source=Source.REPLAY, collected_at=NOW - timedelta(days=10))
        current_item = _add_item(db_session, item_ids, source=Source.REPLAY, collected_at=NOW)
        anchor = _add_media(
            db_session,
            item=earlier_item,
            label="exact-repost-after-gap-anchor",
            phash="2" * 16,
            embedding=_vector(0.0, 1.0),
            first_seen_at=NOW - timedelta(days=10),
        )
        db_session.flush()
        result = _apply(db_session, anchor.id, current_item.id)
        assert len(result.repurposed) == 1
        assert result.repurposed[0].earliest_item_id == earlier_item.id
        detection = db_session.execute(
            select(Detection)
            .where(Detection.item_id == current_item.id)
            .where(Detection.detector == "repurposed_media")
        ).scalar_one()
        assert detection.details["earliest_source"] == "replay"
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
def test_exact_byte_repost_same_source_within_gap_no_fire_via_anchor_row(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        earlier_item = _add_item(db_session, item_ids, source=Source.REPLAY, collected_at=NOW - timedelta(hours=1))
        current_item = _add_item(db_session, item_ids, source=Source.REPLAY, collected_at=NOW)
        anchor = _add_media(
            db_session,
            item=earlier_item,
            label="exact-repost-within-gap-anchor",
            phash="3" * 16,
            embedding=_vector(1.0),
            first_seen_at=NOW - timedelta(hours=1),
        )
        db_session.flush()
        result = _apply(db_session, anchor.id, current_item.id)
        assert result.repurposed == []
        count = db_session.execute(
            select(func.count()).select_from(Detection).where(Detection.item_id == current_item.id)
        ).scalar_one()
        assert count == 0
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
def test_anchor_row_same_item_redelivery_no_self_fire(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        item = _add_item(db_session, item_ids, source=Source.X, collected_at=NOW)
        anchor = _add_media(
            db_session,
            item=item,
            label="exact-repost-same-item-anchor",
            phash="4" * 16,
            embedding=_vector(1.0),
            first_seen_at=NOW - timedelta(days=10),
        )
        db_session.flush()
        first = _apply(db_session, anchor.id, item.id)
        second = _apply(db_session, anchor.id, item.id)
        assert first.repurposed == []
        assert second.repurposed == []
        count = db_session.execute(
            select(func.count()).select_from(Detection).where(Detection.item_id == item.id)
        ).scalar_one()
        assert count == 0
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
def test_repurposed_vip_prefers_earlier_media_link(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        vip_media = _add_vip(db_session, vip_ids)
        vip_text = _add_vip(db_session, vip_ids)
        earlier_item = _add_item(db_session, item_ids, source=Source.REPLAY, collected_at=NOW - timedelta(days=10))
        db_session.add(
            ItemVip(
                item_id=earlier_item.id,
                vip_id=vip_media.id,
                match_confidence=0.8,
                match_source=MatchSource.MEDIA,
                matched_value="reference/object",
            )
        )
        db_session.add(
            ItemVip(
                item_id=earlier_item.id,
                vip_id=vip_text.id,
                match_confidence=1.0,
                match_source=MatchSource.ALIAS,
                matched_value="some alias",
            )
        )
        _add_media(
            db_session,
            item=earlier_item,
            label="vip-attribution-earlier",
            phash="5" * 16,
            embedding=_vector(0.0, 1.0),
            first_seen_at=NOW - timedelta(days=9),
        )
        current_item = _add_item(db_session, item_ids, source=Source.X, collected_at=NOW)
        current_media = _add_media(
            db_session,
            item=current_item,
            label="vip-attribution-current",
            phash="5" * 16,
            embedding=_vector(1.0),
            first_seen_at=NOW,
        )
        db_session.flush()
        result = _apply(db_session, current_media.id, current_item.id)
        assert len(result.repurposed) == 1
        assert result.repurposed[0].vip_id == vip_media.id
        detection = db_session.execute(
            select(Detection)
            .where(Detection.item_id == current_item.id)
            .where(Detection.detector == "repurposed_media")
        ).scalar_one()
        assert detection.vip_id == vip_media.id
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


def _oldest_wins_scenario(
    db_session: Session, *, vip_ids: list[uuid.UUID], item_ids: list[uuid.UUID], older_first: bool
) -> tuple[Item, Media, Media]:
    suffix = uuid.uuid4().hex[:8]
    earlier_newer = _add_item(db_session, item_ids, source=Source.REPLAY, collected_at=NOW - timedelta(days=10))
    earlier_older = _add_item(db_session, item_ids, source=Source.REPLAY, collected_at=NOW - timedelta(days=30))
    current_item = _add_item(db_session, item_ids, source=Source.X, collected_at=NOW)
    _add_media(
        db_session,
        item=earlier_newer,
        label=f"oldest-newer-prior-{suffix}",
        phash="6" * 16,
        embedding=_boundary_vector(0.92),
        first_seen_at=NOW - timedelta(days=10),
    )
    older_prior = _add_media(
        db_session,
        item=earlier_older,
        label=f"oldest-older-prior-{suffix}",
        phash="7" * 16,
        embedding=_vector(0.0, 1.0),
        first_seen_at=NOW - timedelta(days=30),
    )
    newer_attachment = _add_media(
        db_session,
        item=current_item,
        label=f"oldest-newer-attachment-{suffix}",
        phash="6" * 16,
        embedding=_vector(1.0),
        first_seen_at=NOW,
    )
    older_attachment = _add_media(
        db_session,
        item=current_item,
        label=f"oldest-older-attachment-{suffix}",
        phash="7" * 16,
        embedding=_vector(0.0, 1.0),
        first_seen_at=NOW,
    )
    db_session.flush()
    order = [older_attachment, newer_attachment] if older_first else [newer_attachment, older_attachment]
    for attachment in order:
        _apply(db_session, attachment.id, current_item.id)
    return current_item, older_prior, older_attachment


def _assert_oldest_wins_detection(
    db_session: Session, current_item: Item, older_prior: Media, older_attachment: Media
) -> None:
    detections = list(
        db_session.execute(
            select(Detection)
            .where(Detection.item_id == current_item.id)
            .where(Detection.detector == "repurposed_media")
        ).scalars()
    )
    assert len(detections) == 1
    detection = detections[0]
    assert detection.details["earliest_media_id"] == str(older_prior.id)
    assert detection.details["earliest_first_seen_at"] == (NOW - timedelta(days=30)).isoformat()
    assert detection.details["media_id"] == str(older_attachment.id)
    assert detection.score == pytest.approx(1.0)


@DB_REQUIRED
def test_repurposed_oldest_earliest_wins_newer_job_first(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        current_item, older_prior, older_attachment = _oldest_wins_scenario(
            db_session, vip_ids=vip_ids, item_ids=item_ids, older_first=False
        )
        _assert_oldest_wins_detection(db_session, current_item, older_prior, older_attachment)
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
def test_repurposed_oldest_earliest_wins_older_job_first(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        current_item, older_prior, older_attachment = _oldest_wins_scenario(
            db_session, vip_ids=vip_ids, item_ids=item_ids, older_first=True
        )
        _assert_oldest_wins_detection(db_session, current_item, older_prior, older_attachment)
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
def test_apply_twice_is_idempotent_one_link_one_detection(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        vip = _add_vip(db_session, vip_ids)
        earlier_item = _add_item(db_session, item_ids, source=Source.REPLAY, collected_at=NOW - timedelta(days=10))
        current_item = _add_item(db_session, item_ids, source=Source.X, collected_at=NOW)
        _add_media(
            db_session,
            item=earlier_item,
            label="idem-earlier",
            phash="e" * 16,
            embedding=_vector(1.0),
            first_seen_at=NOW - timedelta(days=9),
        )
        _add_reference(db_session, vip=vip, label="idem-ref", phash="e" * 16, embedding=_vector(0.0, 1.0))
        current_media = _add_media(
            db_session,
            item=current_item,
            label="idem-current",
            phash="e" * 16,
            embedding=_vector(1.0),
            first_seen_at=NOW,
        )
        db_session.flush()
        first = _apply(db_session, current_media.id, current_item.id)
        second = _apply(db_session, current_media.id, current_item.id)
        assert len(first.vip_links) == 1
        assert second.vip_links == []
        assert len(second.repurposed) == 1
        link_count = db_session.execute(
            select(func.count()).select_from(ItemVip).where(ItemVip.item_id == current_item.id)
        ).scalar_one()
        detection_count = db_session.execute(
            select(func.count())
            .select_from(Detection)
            .where(Detection.item_id == current_item.id)
            .where(Detection.detector == "repurposed_media")
        ).scalar_one()
        assert link_count == 1
        assert detection_count == 1
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
def test_distinct_media_matches_nothing_in_db(db_session: Session) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        vip = _add_vip(db_session, vip_ids)
        earlier_item = _add_item(db_session, item_ids, source=Source.REPLAY, collected_at=NOW - timedelta(days=10))
        current_item = _add_item(db_session, item_ids, source=Source.X, collected_at=NOW)
        _add_media(
            db_session,
            item=earlier_item,
            label="distinct-earlier",
            phash="f" * 16,
            embedding=_vector(0.0, 1.0),
            first_seen_at=NOW - timedelta(days=9),
        )
        _add_reference(db_session, vip=vip, label="distinct-ref", phash="f" * 16, embedding=_vector(0.0, 1.0))
        current_media = _add_media(
            db_session,
            item=current_item,
            label="distinct-current",
            phash="0" * 16,
            embedding=_vector(1.0),
            first_seen_at=NOW,
        )
        result = _apply(db_session, current_media.id, current_item.id)
        assert result.vip_links == []
        assert result.repurposed == []
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


@DB_REQUIRED
def test_backfill_fills_null_embeddings_and_second_run_noops(db_session: Session, pg_engine: Any) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        vip = _add_vip(db_session, vip_ids)
        item = _add_item(db_session, item_ids)
        image_bytes = _encode(_gradient())
        image_sha = sha256_hex(image_bytes)
        phash_value, dhash_value = hash_image(image_bytes)
        storage = FakeBackfillStorage()
        reference_key = f"reference/{vip.id}/{image_sha}"
        storage.objects[(storage.media_bucket, reference_key)] = image_bytes
        reference = ReferenceMedia(
            vip_id=vip.id,
            object_key=reference_key,
            kind=ReferenceMediaKind.PORTRAIT,
            phash=phash_value,
            dhash=dhash_value,
            embedding=None,
        )
        db_session.add(reference)
        already_key_sha = sha256_hex(b"already-embedded-reference")
        already = ReferenceMedia(
            vip_id=vip.id,
            object_key=f"reference/{vip.id}/{already_key_sha}",
            kind=ReferenceMediaKind.AVATAR,
            phash=phash_value,
            dhash=dhash_value,
            embedding=_boundary_vector(0.92),
        )
        db_session.add(already)
        media_key = media_object_key(image_sha)
        storage.objects[(storage.media_bucket, media_key)] = image_bytes
        media = Media(
            item_id=item.id,
            first_seen_item_id=item.id,
            content_sha256=image_sha,
            object_key=media_key,
            type=MediaType.IMAGE,
            mime_type="image/png",
            size_bytes=len(image_bytes),
            phash=None,
            dhash=None,
            embedding=None,
            first_seen_at=NOW,
        )
        db_session.add(media)
        video_sha = sha256_hex(b"backfill-video")
        video = Media(
            item_id=item.id,
            first_seen_item_id=item.id,
            content_sha256=video_sha,
            object_key=media_object_key(video_sha),
            type=MediaType.VIDEO,
            mime_type="video/mp4",
            size_bytes=10,
            phash=None,
            dhash=None,
            embedding=None,
            first_seen_at=NOW,
        )
        db_session.add(video)
        db_session.commit()
        reference_id, already_id, media_id, video_id = reference.id, already.id, media.id, video.id

        embedder = FakeEmbedder()
        factory = lambda: Session(pg_engine)  # noqa: E731
        first = backfill_media_embeddings(storage=storage, embedder=embedder, session_factory=factory)
        assert first.reference_updated == 1
        assert first.media_updated == 1
        assert first.failures == 0

        db_session.rollback()
        filled_reference = db_session.get(ReferenceMedia, reference_id)
        filled_media = db_session.get(Media, media_id)
        untouched_reference = db_session.get(ReferenceMedia, already_id)
        untouched_video = db_session.get(Media, video_id)
        assert filled_reference is not None
        assert filled_reference.embedding is not None
        assert list(filled_reference.embedding)[:1] == pytest.approx([1.0])
        assert filled_media is not None
        assert filled_media.embedding is not None
        assert filled_media.phash == phash_value
        assert filled_media.dhash == dhash_value
        assert untouched_reference is not None
        assert untouched_reference.embedding is not None
        assert list(untouched_reference.embedding)[:2] == pytest.approx([0.92, 0.391918358798576])
        assert untouched_video is not None
        assert untouched_video.embedding is None
        calls_after_first = len(embedder.calls)

        second = backfill_media_embeddings(storage=storage, embedder=embedder, session_factory=factory)
        assert second.reference_updated == 0
        assert second.media_updated == 0
        assert second.failures == 0
        assert len(embedder.calls) == calls_after_first
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


class _FlakyEmbedder:
    def __init__(self, fail_sha: str) -> None:
        self.fail_sha = fail_sha
        self.calls: list[bytes] = []

    def embed(self, data: bytes) -> list[float]:
        self.calls.append(data)
        if sha256_hex(data) == self.fail_sha:
            raise RuntimeError("embed boom")
        return _vector(1.0)


@DB_REQUIRED
def test_backfill_embedder_failure_isolated_per_row(db_session: Session, pg_engine: Any) -> None:
    vip_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    try:
        vip = _add_vip(db_session, vip_ids)
        db_session.commit()
        storage = FakeBackfillStorage()
        payloads = [b"backfill-flaky-row-1", b"backfill-flaky-row-2", b"backfill-flaky-row-3"]
        reference_ids: list[uuid.UUID] = []
        for payload in payloads:
            digest = sha256_hex(payload)
            key = f"reference/{vip.id}/{digest}"
            storage.objects[(storage.media_bucket, key)] = payload
            row = ReferenceMedia(
                vip_id=vip.id,
                object_key=key,
                kind=ReferenceMediaKind.PORTRAIT,
                phash="0" * 16,
                dhash="0" * 16,
                embedding=None,
            )
            db_session.add(row)
            db_session.commit()
            reference_ids.append(row.id)
        failed_id = reference_ids[1]
        embedder = _FlakyEmbedder(sha256_hex(payloads[1]))
        factory = lambda: Session(pg_engine)  # noqa: E731
        result = backfill_media_embeddings(storage=storage, embedder=embedder, session_factory=factory)
        assert result.reference_updated == 2
        assert result.media_updated == 0
        assert result.failures == 1

        db_session.rollback()
        db_session.expire_all()
        for reference_id in reference_ids:
            row = db_session.get(ReferenceMedia, reference_id)
            assert row is not None
            if reference_id == failed_id:
                assert row.embedding is None
            else:
                assert row.embedding is not None
    finally:
        _cleanup(db_session, vip_ids=vip_ids, item_ids=item_ids)


def test_backfill_main_exits_nonzero_on_failures(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class _FakeStorageFactory:
        @classmethod
        def from_settings(cls, settings: Any) -> Any:
            return object()

    monkeypatch.setattr(media_backfill_module, "configure_logging", lambda: None)
    monkeypatch.setattr(media_backfill_module, "get_settings", lambda: object())
    monkeypatch.setattr(media_backfill_module, "ObjectStorage", _FakeStorageFactory)
    monkeypatch.setattr(media_backfill_module, "get_media_embedder", lambda settings: object())
    monkeypatch.setattr(media_backfill_module, "get_session_factory", lambda: lambda: None)
    monkeypatch.setattr(
        media_backfill_module,
        "backfill_media_embeddings",
        lambda **kwargs: BackfillResult(reference_updated=2, media_updated=0, failures=1),
    )
    assert media_backfill_module.main() == 1
    assert "failures=1" in capsys.readouterr().out

    monkeypatch.setattr(
        media_backfill_module,
        "backfill_media_embeddings",
        lambda **kwargs: BackfillResult(reference_updated=2, media_updated=0, failures=0),
    )
    assert media_backfill_module.main() == 0
    assert "failures=0" in capsys.readouterr().out
