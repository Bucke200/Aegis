"""Media fork tests: normalizer payload and the analysis-worker fork matrix."""

from __future__ import annotations

import json
import os
import uuid
from typing import Any

import pytest
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from aegis.collectors.synthetic import SyntheticConfig, generate
from aegis.common.events import MediaJob, MediaJobKind
from aegis.common.models.collected import Account, Item
from aegis.common.models.enums import MediaType
from aegis.pipeline.analysis import AnalysisWorker, media_jobs_from_payload
from aegis.pipeline.normalizer import Normalizer

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)


def _media_payload(item_id: uuid.UUID, *, created: bool = True) -> dict[str, Any]:
    return {
        "item_id": str(item_id),
        "created": created,
        "rescore": False,
        "media": [
            {"url": "https://cdn.example.invalid/one.png", "type": "image", "platform_media_id": "m1"},
            {"url": "https://cdn.example.invalid/two.mp4", "type": "video", "platform_media_id": "m2"},
        ],
    }


def test_media_jobs_from_created_payload() -> None:
    item_id = uuid.uuid4()
    jobs = media_jobs_from_payload(_media_payload(item_id))
    assert [(job.kind, job.item_id, job.url, job.media_type, job.platform_media_id) for job in jobs] == [
        (MediaJobKind.ITEM_MEDIA, item_id, "https://cdn.example.invalid/one.png", MediaType.IMAGE, "m1"),
        (MediaJobKind.ITEM_MEDIA, item_id, "https://cdn.example.invalid/two.mp4", MediaType.VIDEO, "m2"),
    ]


def test_media_jobs_from_rescore_and_no_media_payloads() -> None:
    item_id = uuid.uuid4()
    assert media_jobs_from_payload(_media_payload(item_id, created=False)) == []
    rescore = _media_payload(item_id, created=False)
    rescore["rescore"] = True
    assert media_jobs_from_payload(rescore) == []
    no_media = _media_payload(item_id)
    no_media["media"] = []
    assert media_jobs_from_payload(no_media) == []
    legacy = _media_payload(item_id)
    del legacy["created"]
    assert media_jobs_from_payload(legacy) == []


async def test_media_only_item_forks_before_no_link_skip() -> None:
    published: list[MediaJob] = []

    async def publish(job: MediaJob) -> None:
        published.append(job)

    worker = AnalysisWorker(publish_media_job=publish)
    worker._prepare = lambda payload: None  # type: ignore[method-assign]
    outcome = await worker.handle(_media_payload(uuid.uuid4()))
    assert outcome.skipped is True
    assert [job.platform_media_id for job in published] == ["m1", "m2"]


async def test_rescore_payload_forks_nothing_through_handle() -> None:
    published: list[MediaJob] = []

    async def publish(job: MediaJob) -> None:
        published.append(job)

    worker = AnalysisWorker(publish_media_job=publish)
    worker._prepare = lambda payload: None  # type: ignore[method-assign]
    payload = _media_payload(uuid.uuid4(), created=False)
    payload["rescore"] = True
    outcome = await worker.handle(payload)
    assert outcome.skipped is True
    assert published == []


def _collector_payload(text: str, media: list[dict[str, Any]]) -> dict[str, Any]:
    item = generate(
        SyntheticConfig(
            seed=71,
            campaign_accounts=1,
            impersonators=0,
            leaks=0,
            hinglish_threats=0,
            criticism=0,
        )
    )[0]
    payload = json.loads(item.model_dump_json())
    suffix = uuid.uuid4().hex[:12]
    payload["platform_item_id"] = f"fork-{suffix}"
    payload["dedup_key"] = None
    del payload["dedup_key"]
    payload["content"]["text"] = text
    payload["media"] = media
    payload["author"]["platform_account_id"] = f"fork-acct-{suffix}"
    return payload


@DB_REQUIRED
def test_normalizer_payload_carries_media_only_on_created(db_session: Session) -> None:
    created_item_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    try:
        payload = _collector_payload(
            "photo with no words about anybody",
            [{"url": "https://cdn.example.invalid/one.png", "type": "image", "platform_media_id": "m1"}],
        )
        first = Normalizer().normalize(db_session, payload)
        created_item_id = uuid.UUID(first.item_id)
        account_id_uuid = db_session.execute(select(Item.account_id).where(Item.id == created_item_id)).scalar_one()
        account_id = account_id_uuid
        assert first.created is True
        assert first.to_payload()["media"] == [
            {"url": "https://cdn.example.invalid/one.png", "type": "image", "platform_media_id": "m1"}
        ]

        second = Normalizer().normalize(db_session, payload)
        assert second.created is False
        assert second.to_payload()["media"] == []
    finally:
        db_session.rollback()
        if created_item_id is not None:
            db_session.execute(delete(Item).where(Item.id == created_item_id))
        if account_id is not None:
            db_session.execute(delete(Account).where(Account.id == account_id))
        db_session.commit()
