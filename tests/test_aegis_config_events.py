"""Unit and integration tests for config.changed events and the config cache wiring."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
import uuid
from collections.abc import Callable
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest
from PIL import Image
from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session

from aegis.api import schemas
from aegis.api.services.fingerprints import FingerprintService
from aegis.api.services.vips import VipService
from aegis.collectors.synthetic import SyntheticConfig, generate
from aegis.common.config import Settings
from aegis.common.events import ConfigChangedEvent, parse_config_changed
from aegis.common.messaging import Producer, broker_channel
from aegis.common.models.collected import Item, ItemVip
from aegis.common.models.enums import AliasKind, FingerprintKind, ReferenceMediaKind, Sensitivity, Source
from aegis.common.models.ops import Outbox
from aegis.common.models.reference import VIP, VipAlias
from aegis.common.outbox import CONFIG_CHANGED
from aegis.common.schemas import compute_dedup_key
from aegis.common.storage import StoredObject, sha256_hex
from aegis.common.topology import CONFIG_RECOMPUTE, ITEMS_NORMALIZED, declare_topology
from aegis.pipeline.analysis import handle_config_recompute
from aegis.pipeline.normalizer import Normalizer

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

BROKER_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_RABBITMQ_URL") or not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_RABBITMQ_URL and AEGIS_TEST_DATABASE_URL are not set",
)


def _png() -> bytes:
    image = Image.new("L", (64, 64))
    pixels = image.load()
    for x in range(64):
        for y in range(64):
            pixels[x, y] = (x * 3 + y) % 256
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


class FakeStorage:
    def __init__(self) -> None:
        self.media_bucket = "aegis-media"
        self.uploads: list[dict[str, Any]] = []

    def put_bytes(
        self,
        bucket: str,
        object_key: str,
        data: bytes,
        *,
        content_type: str = "application/octet-stream",
        retention_days: int | None = None,
    ) -> StoredObject:
        self.uploads.append({"bucket": bucket, "object_key": object_key, "data": data, "content_type": content_type})
        return StoredObject(bucket=bucket, object_key=object_key, sha256=sha256_hex(data), size=len(data))


def test_config_changed_event_round_trips() -> None:
    event = ConfigChangedEvent(vip_id=uuid.uuid4(), config_version=7, change="vip.alias_added")

    payload = event.model_dump(mode="json", by_alias=True)

    assert payload["schema"] == 1
    assert "schema_version" not in payload
    assert set(payload) == {"schema", "vip_id", "config_version", "change", "changed_fields"}
    assert parse_config_changed(payload) == event


def test_config_changed_event_changed_fields_round_trip_and_legacy_payload() -> None:
    vip_id = uuid.uuid4()
    event = ConfigChangedEvent(
        vip_id=vip_id, config_version=4, change="vip.updated", changed_fields=["impersonation_threshold"]
    )
    payload = event.model_dump(mode="json", by_alias=True)
    assert payload["changed_fields"] == ["impersonation_threshold"]
    assert parse_config_changed(payload) == event

    legacy = parse_config_changed({"vip_id": str(vip_id), "config_version": 1, "change": "vip.alias_added"})
    assert legacy.changed_fields is None


def test_config_changed_defaults_missing_schema_to_1() -> None:
    vip_id = uuid.uuid4()

    event = parse_config_changed({"vip_id": str(vip_id), "config_version": 3, "change": "vip.updated"})

    assert event.schema_version == 1
    assert event.vip_id == vip_id
    assert event.config_version == 3


def test_vip_config_cache_ttl_defaults_to_60_seconds() -> None:
    assert Settings().vip_config_cache_ttl_seconds == 60


def test_handle_config_recompute_never_raises() -> None:
    async def run() -> None:
        await handle_config_recompute(
            {"schema": 1, "vip_id": str(uuid.uuid4()), "config_version": 2, "change": "vip.monitoring_paused"}
        )
        await handle_config_recompute({})
        await handle_config_recompute({"vip_id": "not-a-uuid", "config_version": "nope"})
        await handle_config_recompute({"unexpected": True})

    asyncio.run(run())


def _config_rows(session: Session, vip_id: uuid.UUID) -> list[Outbox]:
    rows = list(
        session.execute(
            select(Outbox)
            .where(Outbox.event_type == CONFIG_CHANGED)
            .where(Outbox.payload["vip_id"].astext == str(vip_id))
        ).scalars()
    )
    rows.sort(key=lambda row: row.payload["config_version"])
    return rows


def _cleanup_committed(session: Session, vip_ids: list[uuid.UUID], item_ids: list[uuid.UUID]) -> None:
    session.rollback()
    item_id_values = [str(item_id) for item_id in item_ids]
    vip_id_values = [str(vip_id) for vip_id in vip_ids]
    if item_id_values:
        session.execute(
            text("DELETE FROM outbox WHERE payload->>'item_id' = ANY(:item_ids)"),
            {"item_ids": item_id_values},
        )
        session.execute(text("DELETE FROM items WHERE id::text = ANY(:item_ids)"), {"item_ids": item_id_values})
    if vip_id_values:
        session.execute(
            text("DELETE FROM outbox WHERE payload->>'vip_id' = ANY(:vip_ids)"),
            {"vip_ids": vip_id_values},
        )
        session.execute(text("DELETE FROM audit_log WHERE target = ANY(:vip_ids)"), {"vip_ids": vip_id_values})
        session.execute(text("DELETE FROM vips WHERE id::text = ANY(:vip_ids)"), {"vip_ids": vip_id_values})
    session.commit()


@DB_REQUIRED
def test_each_vip_mutation_enqueues_exactly_one_config_changed(db_session: Session) -> None:
    service = VipService(db_session)
    fingerprints = FingerprintService(db_session)
    storage = FakeStorage()

    vip = service.create_vip(schemas.VipCreate(name="Config Events VIP"))
    vip_id = vip.id
    assert _config_rows(db_session, vip_id) == []

    service.update_vip(vip_id, schemas.VipUpdate(name="Config Events Renamed"))
    assert [row.payload["change"] for row in _config_rows(db_session, vip_id)] == ["vip.updated"]

    service.update_vip(vip_id, schemas.VipUpdate(name="Config Events Renamed"))
    assert len(_config_rows(db_session, vip_id)) == 1

    service.update_vip(vip_id, schemas.VipUpdate(sensitivity=Sensitivity.HIGH))
    service.update_vip(vip_id, schemas.VipUpdate(monitoring_active=False))
    service.update_vip(vip_id, schemas.VipUpdate(monitoring_active=True))

    service.add_alias(vip_id, schemas.AliasCreate(alias="cealias", kind=AliasKind.NAME))
    service.remove_alias(vip_id, "cealias", AliasKind.NAME)

    service.add_context_keyword(vip_id, schemas.ContextKeywordCreate(keyword="politics"))
    service.remove_context_keyword(vip_id, "politics")

    account = service.add_official_account(
        vip_id,
        schemas.OfficialAccountCreate(source=Source.TELEGRAM, platform_account_id="tg-ce", handle="@ce"),
    )
    service.remove_official_account(vip_id, account.id)

    media = service.add_reference_media(
        vip_id,
        data=_png(),
        kind=ReferenceMediaKind.PORTRAIT,
        content_type="image/png",
        storage=storage,
    )
    service.remove_reference_media(vip_id, media.id)

    fingerprint = fingerprints.register(
        vip_id, schemas.FingerprintCreate(kind=FingerprintKind.EMAIL, value="ce@example.test")
    )
    fingerprints.remove(vip_id, fingerprint.id)

    rows = _config_rows(db_session, vip_id)
    assert [row.payload["change"] for row in rows] == [
        "vip.updated",
        "vip.updated",
        "vip.monitoring_paused",
        "vip.monitoring_resumed",
        "vip.alias_added",
        "vip.alias_removed",
        "vip.context_keyword_added",
        "vip.context_keyword_removed",
        "vip.official_account_added",
        "vip.official_account_removed",
        "vip.reference_media_added",
        "vip.reference_media_removed",
        "vip.fingerprint_added",
        "vip.fingerprint_removed",
    ]
    assert [row.payload["config_version"] for row in rows] == list(range(2, 16))
    assert all(row.payload["schema"] == 1 for row in rows)
    assert all(row.payload["vip_id"] == str(vip_id) for row in rows)
    assert db_session.get(VIP, vip_id).config_version == 15


@DB_REQUIRED
def test_rolled_back_mutation_enqueues_no_config_changed(db_session: Session) -> None:
    vip_id: uuid.UUID | None = None
    try:
        service = VipService(db_session)
        vip = service.create_vip(schemas.VipCreate(name="Config Rollback VIP"))
        vip_id = vip.id
        db_session.commit()

        service.add_alias(vip_id, schemas.AliasCreate(alias="rollbackalias", kind=AliasKind.NAME))
        db_session.rollback()

        assert _config_rows(db_session, vip_id) == []
        aliases = db_session.execute(
            select(func.count()).select_from(VipAlias).where(VipAlias.vip_id == vip_id)
        ).scalar_one()
        assert aliases == 0
        assert db_session.get(VIP, vip_id).config_version == 1
    finally:
        _cleanup_committed(db_session, [vip_id] if vip_id is not None else [], [])


def _wait_for(predicate: Callable[[], bool], *, timeout: float = 60.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.5)
    return False


def _make_item(session: Session, text: str, run_id: str, index: int) -> Item:
    template = generate(
        SyntheticConfig(seed=71, campaign_accounts=1, impersonators=0, leaks=0, hinglish_threats=0, criticism=0)
    )[0]
    payload = json.loads(template.model_dump_json())
    platform_item_id = f"configcache-{run_id}-{index}"
    payload["platform_item_id"] = platform_item_id
    payload["dedup_key"] = compute_dedup_key(Source.REPLAY, platform_item_id)
    payload["content"]["text"] = text
    normalized = Normalizer().normalize(session, payload)
    item = session.get(Item, uuid.UUID(normalized.item_id))
    assert item is not None
    return item


def _link_count(engine: Engine, item_id: uuid.UUID) -> int:
    with Session(engine) as session:
        return int(
            session.execute(select(func.count()).select_from(ItemVip).where(ItemVip.item_id == item_id)).scalar_one()
        )


def _dump_log(path: Path) -> None:
    if path.exists():
        print(path.read_text(encoding="utf-8", errors="replace")[-4000:])


async def _publish_item(item_id: uuid.UUID) -> None:
    async with broker_channel() as channel:
        await declare_topology(channel)
        await Producer(channel).publish_raw(ITEMS_NORMALIZED, json.dumps({"item_id": str(item_id)}).encode())


async def _publish_config_changed(payload: dict[str, Any]) -> None:
    async with broker_channel() as channel:
        topology = await declare_topology(channel)
        await Producer(channel).publish(topology.config, "", payload)
    await asyncio.sleep(2.0)


async def _recompute_depth() -> int:
    async with broker_channel() as channel:
        queue = await channel.declare_queue(CONFIG_RECOMPUTE, passive=True)
        result = queue.declaration_result
        return int(result.message_count) if result is not None else 0


@BROKER_REQUIRED
@pytest.mark.timeout(240)
def test_published_config_changed_invalidates_live_worker_and_drains_recompute(
    pg_engine: Engine, tmp_path: Path
) -> None:
    run_id = uuid.uuid4().hex[:8]
    alias = f"cachevip{run_id}"
    control_alias = f"cachecontrol{run_id}"

    with Session(pg_engine) as session:
        vip = VIP(name=f"Cache Broker VIP {run_id}")
        session.add(vip)
        session.flush()
        session.add(VipAlias(vip_id=vip.id, alias=alias, kind=AliasKind.NAME))
        control = VIP(name=f"Cache Control VIP {run_id}")
        session.add(control)
        session.flush()
        session.add(VipAlias(vip_id=control.id, alias=control_alias, kind=AliasKind.NAME))
        session.flush()
        first = _make_item(session, f"a message mentioning {alias} today", run_id, 1)
        second = _make_item(session, f"another message mentioning {alias} today", run_id, 2)
        third = _make_item(session, f"a message mentioning {control_alias} today", run_id, 3)
        session.commit()
        vip_id, control_id = vip.id, control.id
        first_id, second_id, third_id = first.id, second.id, third.id

    log_path = tmp_path / "worker.log"
    log_file = log_path.open("wb")  # noqa: SIM115
    env = {
        **os.environ,
        "AEGIS_DATABASE_URL": os.environ["AEGIS_TEST_DATABASE_URL"],
        "AEGIS_RABBITMQ_URL": os.environ["AEGIS_TEST_RABBITMQ_URL"],
        "AEGIS_TOXICITY_ENABLED": "false",
    }
    worker = subprocess.Popen(
        [sys.executable, "-m", "aegis.pipeline.analysis"],
        cwd=str(Path(__file__).resolve().parents[1]),
        env=env,
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )
    try:
        started = _wait_for(
            lambda: (
                worker.poll() is not None or (log_path.exists() and b"analysis_worker_started" in log_path.read_bytes())
            ),
            timeout=90,
        )
        if not started or worker.poll() is not None:
            _dump_log(log_path)
            pytest.fail(f"analysis worker did not start (exit code {worker.poll()})")

        asyncio.run(_publish_item(first_id))
        assert _wait_for(lambda: _link_count(pg_engine, first_id) >= 1, timeout=90), "first item was not matched"

        with Session(pg_engine) as session:
            stored = session.get(VIP, vip_id)
            assert stored is not None
            stored.monitoring_active = False
            stored.config_version += 1
            session.commit()

        event = ConfigChangedEvent(vip_id=vip_id, config_version=2, change="vip.monitoring_paused")
        asyncio.run(_publish_config_changed(event.model_dump(mode="json", by_alias=True)))

        async def drained() -> bool:
            return await _recompute_depth() == 0

        assert _wait_for(lambda: asyncio.run(drained()), timeout=60), "config.recompute did not drain"

        asyncio.run(_publish_item(second_id))
        asyncio.run(_publish_item(third_id))
        assert _wait_for(lambda: _link_count(pg_engine, third_id) >= 1, timeout=90), "control item was not matched"

        time.sleep(3)
        assert _link_count(pg_engine, second_id) == 0
    finally:
        if worker.poll() is None:
            worker.kill()
            worker.wait(timeout=30)
        log_file.close()
        with Session(pg_engine) as session:
            _cleanup_committed(session, [vip_id, control_id], [first_id, second_id, third_id])
