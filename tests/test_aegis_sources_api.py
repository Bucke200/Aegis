"""Tests for ``/sources/health`` and VIP domain endpoints."""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from aegis.api.main import app
from aegis.api.security import create_access_token
from aegis.api.services.users import UserService
from aegis.common.db import get_session
from aegis.common.models.collected import SourceHealth
from aegis.common.models.enums import Source, SourceHealthStatus, UserRole
from aegis.common.models.ops import AuditLog, Outbox, User
from aegis.common.models.reference import VIP, VipDomain
from aegis.common.outbox import CONFIG_CHANGED

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)


@pytest.fixture
def api(pg_engine) -> Iterator[dict[str, object]]:
    def override_session() -> Iterator[Session]:
        session = Session(bind=pg_engine, expire_on_commit=False)
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    app.dependency_overrides[get_session] = override_session
    suffix = uuid.uuid4().hex[:8]
    tokens: dict[str, str] = {}
    user_ids: list[uuid.UUID] = []
    vip_id: uuid.UUID | None = None
    try:
        with Session(pg_engine) as setup:
            service = UserService(setup)
            for role in (UserRole.ADMIN, UserRole.LEAD, UserRole.ANALYST, UserRole.VIEWER):
                user = service.create_user(
                    email=f"{role.value}-{suffix}@example.test",
                    password="sources-pass",
                    role=role,
                )
                user_ids.append(user.id)
                tokens[role.value] = create_access_token(user.id, role.value)
            vip = VIP(name=f"Vip Sources {suffix}")
            setup.add(vip)
            setup.flush()
            vip_id = vip.id
            setup.commit()

        with TestClient(app) as client:
            yield {"client": client, "tokens": tokens, "vip_id": vip_id, "user_ids": user_ids, "engine": pg_engine}
    finally:
        app.dependency_overrides.clear()
        with Session(pg_engine) as session:
            session.execute(delete(SourceHealth).where(SourceHealth.source.in_([Source.TELEGRAM, Source.GITHUB])))
            if vip_id is not None:
                session.execute(delete(AuditLog).where(AuditLog.target == str(vip_id)))
                session.execute(
                    delete(Outbox).where(
                        Outbox.event_type == CONFIG_CHANGED,
                        Outbox.payload["vip_id"].astext == str(vip_id),
                    )
                )
                vip_row = session.get(VIP, vip_id)
                if vip_row is not None:
                    session.delete(vip_row)
            for user_id in user_ids:
                user_row = session.get(User, user_id)
                if user_row is not None:
                    session.delete(user_row)
            session.commit()


def _headers(api: dict[str, object], role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {api['tokens'][role]}"}  # type: ignore[index]


@DB_REQUIRED
def test_source_health_visible_to_any_authenticated_user(api: dict[str, object]) -> None:
    client: TestClient = api["client"]  # type: ignore[assignment]
    pg_engine = api["engine"]
    try:
        with Session(pg_engine) as session:
            for source, status in (
                (Source.TELEGRAM, SourceHealthStatus.HEALTHY),
                (Source.GITHUB, SourceHealthStatus.DEGRADED),
            ):
                row = session.get(SourceHealth, source)
                if row is None:
                    session.add(SourceHealth(source=source, status=status, consecutive_failures=1))
                else:
                    row.status = status
            session.commit()

        assert client.get("/sources/health").status_code == 401
        for role in ("admin", "lead", "analyst", "viewer"):
            response = client.get("/sources/health", headers=_headers(api, role))
            assert response.status_code == 200
            by_source = {row["source"]: row for row in response.json()}
            assert by_source["telegram"]["status"] == "healthy"
            assert by_source["github"]["status"] == "degraded"
    finally:
        with Session(pg_engine) as session:
            session.execute(delete(SourceHealth).where(SourceHealth.source.in_([Source.TELEGRAM, Source.GITHUB])))
            session.commit()


@DB_REQUIRED
def test_vip_domains_admin_lead_only_audited_and_bumping_config(api: dict[str, object]) -> None:
    client: TestClient = api["client"]  # type: ignore[assignment]
    pg_engine = api["engine"]
    vip_id = api["vip_id"]

    analyst_denied = client.post(
        f"/vips/{vip_id}/domains",
        json={"domain": "official.example.test"},
        headers=_headers(api, "analyst"),
    )
    assert analyst_denied.status_code == 403

    created = client.post(
        f"/vips/{vip_id}/domains",
        json={"domain": "Official.Example.Test"},
        headers=_headers(api, "lead"),
    )
    assert created.status_code == 201
    assert created.json() == {"vip_id": str(vip_id), "domain": "official.example.test"}

    duplicate = client.post(
        f"/vips/{vip_id}/domains",
        json={"domain": "official.example.test"},
        headers=_headers(api, "lead"),
    )
    assert duplicate.status_code == 409

    listed = client.get(f"/vips/{vip_id}/domains", headers=_headers(api, "admin"))
    assert listed.status_code == 200
    assert [row["domain"] for row in listed.json()] == ["official.example.test"]

    assert client.get(f"/vips/{vip_id}/domains", headers=_headers(api, "analyst")).status_code == 403
    assert client.get(f"/vips/{vip_id}/domains", headers=_headers(api, "viewer")).status_code == 403

    with Session(pg_engine) as session:
        vip = session.get(VIP, vip_id)
        assert vip is not None
        assert vip.config_version == 2
        actions = [
            row[0]
            for row in session.execute(
                select(AuditLog.action).where(AuditLog.target == str(vip_id)).order_by(AuditLog.at)
            )
        ]
        assert actions == ["vip.domain_added"]
        outbox_rows = list(
            session.execute(
                select(Outbox).where(
                    Outbox.event_type == CONFIG_CHANGED,
                    Outbox.payload["vip_id"].astext == str(vip_id),
                )
            ).scalars()
        )
        assert len(outbox_rows) == 1
        assert outbox_rows[0].payload["change"] == "vip.domain_added"
        assert outbox_rows[0].payload["config_version"] == 2

    removed = client.delete(
        f"/vips/{vip_id}/domains/official.example.test",
        headers=_headers(api, "lead"),
    )
    assert removed.status_code == 204

    with Session(pg_engine) as session:
        vip = session.get(VIP, vip_id)
        assert vip is not None
        assert vip.config_version == 3
        actions = [
            row[0]
            for row in session.execute(
                select(AuditLog.action).where(AuditLog.target == str(vip_id)).order_by(AuditLog.at)
            )
        ]
        assert actions == ["vip.domain_added", "vip.domain_removed"]
        assert session.execute(select(VipDomain).where(VipDomain.vip_id == vip_id)).scalars().all() == []

    assert client.get(f"/vips/{vip_id}/domains", headers=_headers(api, "admin")).json() == []
    missing = client.delete(f"/vips/{vip_id}/domains/missing.example.test", headers=_headers(api, "admin"))
    assert missing.status_code == 404


@DB_REQUIRED
def test_vip_domain_delete_cascades_with_vip(api: dict[str, object]) -> None:
    client: TestClient = api["client"]  # type: ignore[assignment]
    pg_engine = api["engine"]
    vip_id = api["vip_id"]
    created = client.post(
        f"/vips/{vip_id}/domains",
        json={"domain": "cascade.example.test"},
        headers=_headers(api, "admin"),
    )
    assert created.status_code == 201
    with Session(pg_engine) as session:
        vip = session.get(VIP, vip_id)
        assert vip is not None
        session.delete(vip)
        session.commit()
        assert session.get(VipDomain, (vip_id, "cascade.example.test")) is None
        session.rollback()
