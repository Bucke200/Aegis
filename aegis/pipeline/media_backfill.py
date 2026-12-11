"""Backfill CLIP embeddings (and missing media hashes) for pre-WP-21 rows.

Run ``aegis-media-backfill`` in the media image/group, where OpenCLIP is
installed. The sweep covers ``reference_media`` rows with a NULL embedding
(task 5.2 rows stored only pHash/dHash) and ``media`` rows with a NULL
embedding or NULL pHash (non-image media rows are left alone). Bytes are read
from the media bucket at each row's stored ``object_key``
(``reference/{vip}/{sha}`` for references, ``media/{sha}`` for item media).
The sweep is idempotent: filled rows no longer match the selection, so a
second run updates nothing.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Protocol

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from aegis.common.config import get_settings
from aegis.common.db import get_session_factory
from aegis.common.images import InvalidImageError, hash_image
from aegis.common.logging import configure_logging, get_logger
from aegis.common.media_types import ALLOWED_IMAGE_CONTENT_TYPES
from aegis.common.models.collected import Media
from aegis.common.models.reference import ReferenceMedia
from aegis.common.storage import ObjectStorage
from aegis.pipeline.embedding import MediaEmbedder, get_media_embedder


class BackfillStorage(Protocol):
    """The storage surface the backfill depends on."""

    media_bucket: str

    def get_bytes(self, bucket: str, object_key: str) -> bytes: ...


@dataclass(frozen=True)
class BackfillResult:
    reference_updated: int
    media_updated: int
    failures: int = 0


@contextmanager
def _transaction(session_factory: Callable[[], Session]) -> Iterator[Session]:
    session = session_factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def _read_bytes(storage: BackfillStorage, object_key: str) -> bytes | None:
    try:
        return storage.get_bytes(storage.media_bucket, object_key)
    except Exception:
        get_logger(__name__).info("media_backfill_missing_object", object_key=object_key)
        return None


def _backfill_reference(
    storage: BackfillStorage,
    embedder: MediaEmbedder,
    session_factory: Callable[[], Session],
    reference_id: uuid.UUID,
) -> bool:
    with _transaction(session_factory) as session:
        row = session.get(ReferenceMedia, reference_id)
        if row is None or row.embedding is not None:
            return False
        data = _read_bytes(storage, row.object_key)
        if data is None:
            return False
        if row.phash is None:
            try:
                phash_value, dhash_value = hash_image(data)
            except InvalidImageError:
                get_logger(__name__).info("media_backfill_invalid_image", object_key=row.object_key)
                return False
            row.phash = phash_value
            row.dhash = dhash_value
        row.embedding = list(embedder.embed(data))
        session.flush()
        return True


def _backfill_media(
    storage: BackfillStorage,
    embedder: MediaEmbedder,
    session_factory: Callable[[], Session],
    media_id: uuid.UUID,
) -> bool:
    with _transaction(session_factory) as session:
        row = session.get(Media, media_id)
        if row is None:
            return False
        if row.mime_type is not None and row.mime_type not in ALLOWED_IMAGE_CONTENT_TYPES:
            return False
        if row.embedding is not None and row.phash is not None:
            return False
        data = _read_bytes(storage, row.object_key)
        if data is None:
            return False
        if row.phash is None:
            try:
                phash_value, dhash_value = hash_image(data)
            except InvalidImageError:
                get_logger(__name__).info("media_backfill_invalid_image", object_key=row.object_key)
                return False
            row.phash = phash_value
            row.dhash = dhash_value
        if row.embedding is None:
            row.embedding = list(embedder.embed(data))
        session.flush()
        return True


def backfill_media_embeddings(
    *,
    storage: BackfillStorage,
    embedder: MediaEmbedder,
    session_factory: Callable[[], Session],
) -> BackfillResult:
    """Embed every pre-WP-21 reference/media row that is still missing one."""

    with _transaction(session_factory) as session:
        reference_ids = list(
            session.execute(
                select(ReferenceMedia.id).where(ReferenceMedia.embedding.is_(None)).order_by(ReferenceMedia.created_at)
            ).scalars()
        )
        media_ids = list(
            session.execute(
                select(Media.id)
                .where(or_(Media.embedding.is_(None), Media.phash.is_(None)))
                .where(
                    or_(
                        Media.mime_type.in_(sorted(ALLOWED_IMAGE_CONTENT_TYPES)),
                        Media.mime_type.is_(None),
                    )
                )
                .order_by(Media.first_seen_at, Media.id)
            ).scalars()
        )

    reference_updated = 0
    media_updated = 0
    failures = 0
    for reference_id in reference_ids:
        try:
            if _backfill_reference(storage, embedder, session_factory, reference_id):
                reference_updated += 1
        except Exception as error:
            failures += 1
            get_logger(__name__).warning(
                "media_backfill_reference_failed", reference_id=str(reference_id), error=str(error)
            )
    for media_id in media_ids:
        try:
            if _backfill_media(storage, embedder, session_factory, media_id):
                media_updated += 1
        except Exception as error:
            failures += 1
            get_logger(__name__).warning("media_backfill_media_failed", media_id=str(media_id), error=str(error))
    return BackfillResult(reference_updated=reference_updated, media_updated=media_updated, failures=failures)


def main() -> int:
    """Backfill missing embeddings from the configured media bucket."""

    configure_logging()
    settings = get_settings()
    storage = ObjectStorage.from_settings(settings)
    result = backfill_media_embeddings(
        storage=storage,
        embedder=get_media_embedder(settings),
        session_factory=get_session_factory(),
    )
    print(
        f"backfilled reference_media={result.reference_updated} media={result.media_updated} failures={result.failures}"
    )
    return 1 if result.failures > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
