"""[STACK] End-to-end impersonation flow with fakes (WP-25).

Synthetic replay (three homoglyph impersonators, index 0 parody) flows
through normalization, analysis pre-screen, fake media embedding,
``account.embedded`` handling, and final scoring: detections above 0.70
for the non-parody impersonators only, each building exactly one live
account incident that backfills its pre-flag items. A solicitation
pattern on one item is stored inert on the item incident path and makes
the account incident critical once attached; an item posted after the
flag attaches to the same account incident with no item incident (WP-26).
"""

from __future__ import annotations

import asyncio
import json
import os
import random
import uuid
from datetime import UTC, datetime, timedelta
from io import BytesIO
from typing import Any

import httpx
import pytest
from PIL import Image
from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from aegis.collectors.synthetic import SyntheticConfig, generate
from aegis.common.events import AccountEmbeddedEvent, MediaJob
from aegis.common.images import hash_image
from aegis.common.models.collected import Account, AccountVipScore, Item
from aegis.common.models.enums import AliasKind, IncidentStatus, IncidentSubject, ScoreState, Severity, Source
from aegis.common.models.incidents import Detection, Incident, IncidentItem
from aegis.common.models.reference import VIP, OfficialAccount, VipAlias
from aegis.common.safe_fetch import FetchResult
from aegis.common.storage import MissingObjectError
from aegis.pipeline.analysis import AnalysisWorker
from aegis.pipeline.media import MediaService
from aegis.pipeline.normalizer import Normalizer

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

AVATAR = [1.0] + [0.0] * 511
BIO = [1.0] + [0.0] * 383


def _png() -> bytes:
    image = Image.new("RGB", (64, 64), color=(10, 200, 30))
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


class FakeFetcher:
    async def fetch(self, url: str, **kwargs: Any) -> FetchResult:
        return FetchResult(
            final_url=url,
            status=200,
            headers=httpx.Headers({"content-type": "image/png"}),
            body=_png(),
            content_type="image/png",
            redirects=0,
            peer_ip="203.0.113.10",
        )


class FakeStorage:
    media_bucket = "aegis-media"

    def get_bytes(self, bucket: str, object_key: str) -> bytes:
        raise MissingObjectError("no stored objects in e2e fake")


class FakeEmbedder:
    def embed(self, data: bytes) -> list[float]:
        return list(AVATAR)


class FakeSentenceEmbedder:
    def embed(self, text: str) -> list[float]:
        return list(BIO)


class _UnusedScanner:
    async def scan(self, data: bytes) -> Any:
        raise AssertionError("scanner must not run for account_profile jobs")


@DB_REQUIRED
def test_impersonation_e2e_prescreen_embed_finalize(pg_engine) -> None:
    seed = random.randint(1000, 999_999)
    png = _png()
    avatar_phash, _dhash = hash_image(png)
    vip_id: uuid.UUID | None = None
    account_ids: list[uuid.UUID] = []
    item_ids: list[uuid.UUID] = []
    with Session(pg_engine) as session:
        vip = VIP(name="Asha Example", impersonation_threshold=0.70)
        session.add(vip)
        session.flush()
        vip_id = vip.id
        session.add(VipAlias(vip_id=vip.id, alias="Asha Example", kind=AliasKind.NAME))
        session.add(
            OfficialAccount(
                vip_id=vip.id,
                source=Source.MANUAL,
                platform_account_id="asha-official-main",
                handle="asha_example",
                display_name="Asha Example",
                bio="The official bio",
                bio_embedding=BIO,
                avatar_phash=avatar_phash,
                avatar_embedding=AVATAR,
                verified_at=datetime(2026, 12, 12, tzinfo=UTC),
            )
        )
        session.commit()

    config = SyntheticConfig(
        seed=seed,
        campaign_accounts=0,
        impersonators=3,
        leaks=0,
        hinglish_threats=0,
        criticism=0,
        base_time=datetime.now(UTC) - timedelta(days=1),
    )
    generated = [item for item in generate(config) if "impersonator" in item.platform_item_id]
    assert len(generated) == 3
    payloads: list[dict[str, Any]] = []
    parody_account_id: uuid.UUID | None = None
    try:
        with Session(pg_engine) as session:
            normalizer = Normalizer()
            for index, item in enumerate(generated):
                payload = json.loads(item.model_dump_json())
                if index == 1:
                    payload["content"]["text"] += " pay fake@okhdfcbank"
                normalized = normalizer.normalize(session, payload)
                row = session.get(Account, uuid.UUID(normalized.account_id))
                assert row is not None
                row.avatar_url = "https://cdn.example.invalid/avatar.png"
                account_ids.append(row.id)
                item_ids.append(uuid.UUID(normalized.item_id))
                if index == 0:
                    parody_account_id = row.id
                payloads.append({"item_id": normalized.item_id, "created": True, "media": []})
            session.commit()

        media_jobs: list[MediaJob] = []
        embedded_events: list[AccountEmbeddedEvent] = []

        async def publish_media_job(job: MediaJob) -> None:
            media_jobs.append(job)

        async def publish_embedded(event: AccountEmbeddedEvent) -> None:
            embedded_events.append(event)

        worker = AnalysisWorker(publish_media_job=publish_media_job)
        for payload in payloads:
            asyncio.run(worker.handle(payload))
        assert len(media_jobs) == 3
        assert all(job.kind.value == "account_profile" for job in media_jobs)

        with Session(pg_engine) as session:
            rows = list(session.execute(select(AccountVipScore)).scalars())
            ours = [row for row in rows if row.vip_id == vip_id and row.account_id in account_ids]
            assert len(ours) == 3
            assert all(row.state is ScoreState.PENDING_EMBEDDINGS for row in ours)

        media_service = MediaService(
            fetcher=FakeFetcher(),
            storage=FakeStorage(),  # type: ignore[arg-type]
            scanner=_UnusedScanner(),  # type: ignore[arg-type]
            session_factory=lambda: Session(pg_engine),
            embedder=FakeEmbedder(),
            sentence_embedder=FakeSentenceEmbedder(),
            publish_account_embedded=publish_embedded,
        )
        for job in media_jobs:
            asyncio.run(media_service.handle(job.model_dump(mode="json", by_alias=True)))
        assert len(embedded_events) == 3
        assert all(event.avatar_ready and event.bio_ready for event in embedded_events)

        for event in embedded_events:
            asyncio.run(worker.handle_account_embedded(event.model_dump(mode="json", by_alias=True)))

        with Session(pg_engine) as session:
            detections = list(
                session.execute(
                    select(Detection).where(
                        Detection.detector == "impersonation",
                        Detection.account_id.in_(account_ids),
                    )
                ).scalars()
            )
            detected_accounts = {detection.account_id for detection in detections}
            assert parody_account_id not in detected_accounts
            assert len(detected_accounts) == 2
            assert all(detection.score > 0.70 for detection in detections)
            assert all(detection.details["components"]["avatar"] == 1.0 for detection in detections)

            solicitation_rows = list(
                session.execute(select(Detection).where(Detection.detector == "solicitation")).scalars()
            )
            ours_solicitation = [row for row in solicitation_rows if row.item_id in item_ids]
            assert len(ours_solicitation) == 1
            incidents = list(session.execute(select(Incident).where(Incident.item_id.in_(item_ids))).scalars())
            assert incidents == []

            account_incidents = list(
                session.execute(
                    select(Incident).where(
                        Incident.subject_type == IncidentSubject.ACCOUNT,
                        Incident.account_id.in_(account_ids),
                    )
                ).scalars()
            )
            assert len(account_incidents) == 2
            live = [
                row
                for row in account_incidents
                if row.status not in (IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE)
            ]
            assert len(live) == 2
            assert {row.account_id for row in live} == detected_accounts
            solicitation_account_id = account_ids[1]
            solicitation_incident = next(row for row in live if row.account_id == solicitation_account_id)
            assert solicitation_incident.severity is Severity.CRITICAL
            assert solicitation_incident.risk_score == 1.0
            solicitation_attach = session.get(IncidentItem, (solicitation_incident.id, item_ids[1]))
            assert solicitation_attach is not None

        post_payload = json.loads(generated[2].model_dump_json())
        post_payload["platform_item_id"] = f"syn-impersonator-postflag-{seed}"
        post_payload["dedup_key"] = None
        post_payload["url"] = f"https://example.test/manual/{post_payload['platform_item_id']}"
        post_payload["content"]["text"] += " more updates"
        with Session(pg_engine) as session:
            normalized_post = Normalizer().normalize(session, post_payload)
            session.commit()
            post_item_id = uuid.UUID(normalized_post.item_id)
            item_ids.append(post_item_id)
        asyncio.run(worker.handle({"item_id": str(post_item_id), "created": True, "media": []}))

        with Session(pg_engine) as session:
            post_account_incidents = list(
                session.execute(
                    select(Incident).where(
                        Incident.subject_type == IncidentSubject.ACCOUNT,
                        Incident.account_id == account_ids[2],
                        Incident.status.not_in([IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE]),
                    )
                ).scalars()
            )
            assert len(post_account_incidents) == 1
            post_attach = session.get(IncidentItem, (post_account_incidents[0].id, post_item_id))
            assert post_attach is not None
            post_item_incidents = list(
                session.execute(select(Incident).where(Incident.item_id == post_item_id)).scalars()
            )
            assert post_item_incidents == []
    finally:
        with Session(pg_engine) as session:
            session.rollback()
            if item_ids:
                item_values = [str(item_id) for item_id in item_ids]
                session.execute(text("DELETE FROM outbox WHERE payload->>'item_id' = ANY(:ids)"), {"ids": item_values})
                session.execute(text("DELETE FROM incidents WHERE item_id::text = ANY(:ids)"), {"ids": item_values})
                session.execute(delete(Item).where(Item.id.in_(item_ids)))
            if account_ids:
                session.execute(
                    text("DELETE FROM outbox WHERE payload->>'account_id' = ANY(:ids)"),
                    {"ids": [str(account_id) for account_id in account_ids]},
                )
                session.execute(delete(AccountVipScore).where(AccountVipScore.account_id.in_(account_ids)))
                session.execute(delete(Detection).where(Detection.account_id.in_(account_ids)))
                session.execute(delete(Account).where(Account.id.in_(account_ids)))
            if vip_id is not None:
                session.execute(delete(VIP).where(VIP.id == vip_id))
            session.commit()
