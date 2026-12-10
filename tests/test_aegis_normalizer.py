"""Normalizer integration tests (Postgres)."""

from __future__ import annotations

import json
import os
import threading
from typing import Any

import pytest
from sqlalchemy import delete, event, func, select
from sqlalchemy.orm import Session

from aegis.collectors.synthetic import SyntheticConfig, generate
from aegis.common.messaging import PermanentMessageError
from aegis.common.models.collected import (
    Account,
    Item,
    ItemEngagementSnapshot,
    ItemVersion,
)
from aegis.common.models.enums import Source
from aegis.common.schemas import compute_dedup_key
from aegis.pipeline.normalizer import NormalizedItem, Normalizer

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)


def _payload(**overrides: Any) -> dict[str, Any]:
    item = generate(
        SyntheticConfig(
            seed=21,
            campaign_accounts=1,
            impersonators=0,
            leaks=0,
            hinglish_threats=0,
            criticism=0,
        )
    )[0]
    payload = json.loads(item.model_dump_json())
    payload.update(overrides)
    return payload


def _manual_payload(seed: int) -> dict[str, Any]:
    item = generate(
        SyntheticConfig(
            seed=seed,
            campaign_accounts=1,
            impersonators=0,
            leaks=0,
            hinglish_threats=0,
            criticism=0,
        )
    )[0]
    payload = json.loads(item.model_dump_json())
    payload["source"] = "manual"
    payload["dedup_key"] = compute_dedup_key(Source.MANUAL, payload["platform_item_id"])
    return payload


@DB_REQUIRED
def test_new_item_creates_account_and_item(db_session) -> None:
    payload = _payload()
    result = Normalizer().normalize(db_session, payload)

    assert result.created is True
    assert result.script == "Latin"
    item = db_session.execute(select(Item).where(Item.dedup_key == result.dedup_key)).scalar_one()
    account = db_session.execute(
        select(Account).where(Account.platform_account_id == payload["author"]["platform_account_id"])
    ).scalar_one()
    assert item.account_id == account.id
    assert result.language == "en"
    assert (
        db_session.execute(
            select(func.count()).select_from(ItemVersion).where(ItemVersion.item_id == item.id)
        ).scalar_one()
        == 0
    )


@DB_REQUIRED
def test_replaying_the_same_item_is_idempotent(db_session) -> None:
    normalizer = Normalizer()
    payload = _payload()
    first = normalizer.normalize(db_session, payload)
    second = normalizer.normalize(db_session, payload)

    assert second.created is False
    assert second.item_id == first.item_id
    assert (
        db_session.execute(select(func.count()).select_from(Item).where(Item.dedup_key == first.dedup_key)).scalar_one()
        == 1
    )
    assert (
        db_session.execute(
            select(func.count())
            .select_from(Account)
            .where(Account.platform_account_id == payload["author"]["platform_account_id"])
        ).scalar_one()
        == 1
    )


@DB_REQUIRED
def test_engagement_update_appends_snapshot_and_triggers_rescore(db_session) -> None:
    normalizer = Normalizer()
    normalizer.normalize(db_session, _payload())

    changed = _payload()
    changed["engagement"] = {"likes": 1000, "shares": 0, "replies": 0, "views": None}
    result = normalizer.normalize(db_session, changed)

    assert result.created is False
    assert result.rescore is True
    item = db_session.execute(select(Item).where(Item.dedup_key == result.dedup_key)).scalar_one()
    assert item.engagement["likes"] == 1000
    assert (
        db_session.execute(
            select(func.count()).select_from(ItemEngagementSnapshot).where(ItemEngagementSnapshot.item_id == item.id)
        ).scalar_one()
        == 1
    )


@DB_REQUIRED
def test_edit_creates_version_row(db_session) -> None:
    normalizer = Normalizer()
    payload = _payload()
    normalizer.normalize(db_session, payload)

    edited = _payload()
    edited["content"]["text"] = "edited text about the same item"
    result = normalizer.normalize(db_session, edited)

    assert result.edited is True
    item = db_session.execute(select(Item).where(Item.dedup_key == result.dedup_key)).scalar_one()
    version = db_session.execute(select(ItemVersion).where(ItemVersion.item_id == item.id)).scalar_one()
    assert version.change_type.value == "edit"
    assert version.text == payload["content"]["text"]
    assert item.text == "edited text about the same item"


@DB_REQUIRED
def test_manual_edit_collision_preserves_first_text_without_version(db_session) -> None:
    normalizer = Normalizer()
    payload = _payload()
    payload["source"] = "manual"
    payload["dedup_key"] = compute_dedup_key(Source.MANUAL, payload["platform_item_id"])
    normalizer.normalize(db_session, payload)

    edited = _payload()
    edited["source"] = "manual"
    edited["dedup_key"] = compute_dedup_key(Source.MANUAL, edited["platform_item_id"])
    edited["content"]["text"] = "second manual text must not overwrite the first"
    edited["engagement"] = {"likes": 1000, "shares": 0, "replies": 0, "views": None}
    result = normalizer.normalize(db_session, edited)

    assert result.edited is False
    item = db_session.execute(select(Item).where(Item.dedup_key == result.dedup_key)).scalar_one()
    assert item.text == payload["content"]["text"]
    assert item.engagement["likes"] == 1000
    assert (
        db_session.execute(
            select(func.count()).select_from(ItemVersion).where(ItemVersion.item_id == item.id)
        ).scalar_one()
        == 0
    )
    assert (
        db_session.execute(
            select(func.count()).select_from(ItemEngagementSnapshot).where(ItemEngagementSnapshot.item_id == item.id)
        ).scalar_one()
        == 1
    )


@DB_REQUIRED
def test_manual_cross_script_collision_keeps_language_and_script(db_session) -> None:
    normalizer = Normalizer()
    payload = _payload()
    payload["source"] = "manual"
    payload["dedup_key"] = compute_dedup_key(Source.MANUAL, payload["platform_item_id"])
    first = normalizer.normalize(db_session, payload)

    db_session.expire_all()
    item = db_session.execute(select(Item).where(Item.dedup_key == first.dedup_key)).scalar_one()
    assert item.language == "en"
    assert item.script == "Latin"
    first_text = item.text
    first_tsv = item.tsv

    duplicate = dict(payload)
    duplicate["content"] = {**payload["content"], "text": "नमस्ते दुनिया फ़िक्शनल पुस्तकालय"}
    duplicate["engagement"] = {"likes": 7, "shares": 0, "replies": 0, "views": None}
    result = normalizer.normalize(db_session, duplicate)

    assert result.created is False
    assert result.edited is False
    db_session.expire_all()
    item = db_session.execute(select(Item).where(Item.dedup_key == first.dedup_key)).scalar_one()
    assert item.text == first_text
    assert item.language == "en"
    assert item.script == "Latin"
    assert item.tsv == first_tsv
    assert (
        db_session.execute(
            select(func.count()).select_from(ItemVersion).where(ItemVersion.item_id == item.id)
        ).scalar_one()
        == 0
    )


def _run_concurrently(
    pg_engine: Any, payload: dict[str, Any], sync_table: str
) -> tuple[list[NormalizedItem], list[BaseException]]:
    barrier = threading.Barrier(2)
    results: list[NormalizedItem] = []
    errors: list[BaseException] = []

    def before_cursor_execute(conn, cursor, statement, parameters, context, executemany) -> None:
        if statement.strip().upper().startswith(f"INSERT INTO {sync_table.upper()}"):
            barrier.wait(timeout=30)

    def worker() -> None:
        session = Session(pg_engine)
        try:
            barrier.wait(timeout=30)
            result = Normalizer().normalize(session, payload)
            session.commit()
            results.append(result)
        except BaseException as error:  # noqa: BLE001
            session.rollback()
            errors.append(error)
        finally:
            session.close()

    event.listen(pg_engine, "before_cursor_execute", before_cursor_execute)
    try:
        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
    finally:
        event.remove(pg_engine, "before_cursor_execute", before_cursor_execute)
    return results, errors


@DB_REQUIRED
def test_concurrent_normalizer_upserts_keep_one_item(pg_engine) -> None:
    payload = _manual_payload(37)
    results, errors = _run_concurrently(pg_engine, payload, "accounts")

    assert errors == []
    assert len(results) == 2
    assert results[0].item_id == results[1].item_id
    assert sum(1 for result in results if result.created) == 1
    with Session(pg_engine) as session:
        item_count = session.execute(
            select(func.count()).select_from(Item).where(Item.dedup_key == payload["dedup_key"])
        ).scalar_one()
        account_count = session.execute(
            select(func.count())
            .select_from(Account)
            .where(Account.platform_account_id == payload["author"]["platform_account_id"])
        ).scalar_one()
    assert item_count == 1
    assert account_count == 1


@DB_REQUIRED
def test_concurrent_normalizer_upserts_race_on_the_item_insert(pg_engine) -> None:
    payload = _manual_payload(41)
    with Session(pg_engine) as session:
        Normalizer().normalize(session, payload)
        session.commit()
        session.execute(delete(Item).where(Item.dedup_key == payload["dedup_key"]))
        session.commit()

    results, errors = _run_concurrently(pg_engine, payload, "items")

    assert errors == []
    assert len(results) == 2
    assert results[0].item_id == results[1].item_id
    assert sum(1 for result in results if result.created) == 1
    with Session(pg_engine) as session:
        item_count = session.execute(
            select(func.count()).select_from(Item).where(Item.dedup_key == payload["dedup_key"])
        ).scalar_one()
    assert item_count == 1


@DB_REQUIRED
def test_invalid_payload_is_permanent(db_session) -> None:
    with pytest.raises(PermanentMessageError, match="schema validation failed"):
        Normalizer().normalize(db_session, {"schema_version": "1.0"})


@DB_REQUIRED
def test_manual_items_get_high_priority(db_session) -> None:
    payload = _payload()
    payload["source"] = "manual"
    payload["dedup_key"] = compute_dedup_key(Source.MANUAL, payload["platform_item_id"])
    result = Normalizer().normalize(db_session, payload)
    assert result.priority == 2
