"""Evidence API scope, custody, and header tests (Postgres + fake storage).

Storage is the in-memory fake used by the WP-07 store tests, injected through
the ``get_object_storage`` dependency, so these run against Postgres without
MinIO. A MinIO-backed round trip is in ``test_aegis_evidence_minio`` style
coverage gated on ``AEGIS_TEST_MINIO_*`` in the export tests.
"""

from __future__ import annotations

import os
import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from aegis.api.main import app
from aegis.api.security import create_access_token
from aegis.api.services.users import UserService
from aegis.common.db import get_session
from aegis.common.models.collected import Item
from aegis.common.models.enums import (
    CaptureStatus,
    CaptureTrigger,
    CustodyAction,
    EvidenceKind,
    IncidentSubject,
    ItemType,
    Severity,
    Source,
    UserRole,
)
from aegis.common.models.incidents import Incident, IncidentVip
from aegis.common.models.ops import (
    AuditLog,
    CustodyLog,
    EvidenceArtifact,
    EvidenceCapture,
    User,
)
from aegis.common.models.reference import VIP
from aegis.common.storage import StoredObject, get_object_storage
from aegis.evidence.store import store_artifact, write_manifest_version

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)


class FakeStorage:
    def __init__(self) -> None:
        self.evidence_bucket = "aegis-evidence"
        self.media_bucket = "aegis-media"
        self.objects: dict[tuple[str, str], bytes] = {}
        self._lock = threading.Lock()
        self.stream_closed = False
        self.stream_close_count = 0

    def put_bytes(
        self,
        bucket: str,
        object_key: str,
        data: bytes,
        *,
        content_type: str = "application/octet-stream",
        retention_days: int | None = None,
    ) -> StoredObject:
        with self._lock:
            self.objects[(bucket, object_key)] = bytes(data)
        return StoredObject(bucket=bucket, object_key=object_key, sha256="", size=len(data))

    def get_bytes(self, bucket: str, object_key: str) -> bytes:
        return self.objects[(bucket, object_key)]

    def stream_bytes(self, bucket: str, object_key: str, chunk_size: int = 64 * 1024) -> Iterator[bytes]:
        data = self.objects[(bucket, object_key)]
        step = min(chunk_size, 4) if chunk_size > 0 else 4
        self.stream_closed = False
        try:
            for offset in range(0, len(data), step):
                yield data[offset : offset + step]
        finally:
            self.stream_closed = True
            self.stream_close_count += 1


@pytest.fixture
def storage() -> FakeStorage:
    return FakeStorage()


@pytest.fixture
def client(pg_engine, storage: FakeStorage) -> Iterator[TestClient]:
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
    app.dependency_overrides[get_object_storage] = lambda: storage
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()


class Seed:
    def __init__(self, pg_engine: Any, storage: FakeStorage) -> None:
        self.pg_engine = pg_engine
        self.storage = storage
        self.user_ids: list[uuid.UUID] = []
        self.vip_ids: list[uuid.UUID] = []
        self.item_ids: list[uuid.UUID] = []
        self.incident_ids: list[uuid.UUID] = []
        self.tokens: dict[str, str] = {}
        self.users: dict[str, User] = {}
        self.user_ids_by_role: dict[str, uuid.UUID] = {}
        self.vip_a: uuid.UUID
        self.vip_b: uuid.UUID
        self.suffix = uuid.uuid4().hex[:8]

    def __enter__(self) -> Seed:
        with Session(self.pg_engine) as session:
            users = UserService(session)
            for role in (UserRole.ADMIN, UserRole.LEAD, UserRole.ANALYST, UserRole.VIEWER):
                user = users.create_user(
                    email=f"{role.value}-ev-{self.suffix}@example.test",
                    password="password",
                    role=role,
                )
                self.users[role.value] = user
                self.user_ids_by_role[role.value] = user.id
                self.user_ids.append(user.id)
                self.tokens[role.value] = create_access_token(user.id, role.value)
            vip_a = VIP(name=f"Scope Vip {self.suffix}")
            vip_b = VIP(name=f"Other Vip {self.suffix}")
            session.add_all([vip_a, vip_b])
            session.flush()
            self.vip_a = vip_a.id
            self.vip_b = vip_b.id
            self.vip_ids.extend([vip_a.id, vip_b.id])
            users.set_scope(self.users["lead"].id, vip_a.id)
            users.set_scope(self.users["analyst"].id, vip_a.id)
            users.set_scope(self.users["viewer"].id, vip_a.id)
            session.commit()
        return self

    def __exit__(self, *exc: object) -> None:
        cleanup = {
            "user_ids": list(self.user_ids),
            "vip_ids": list(self.vip_ids),
            "item_ids": list(self.item_ids),
            "incident_ids": list(self.incident_ids),
        }
        with Session(self.pg_engine) as session:
            session.rollback()
            for user_id in cleanup["user_ids"]:
                session.execute(delete(AuditLog).where(AuditLog.actor_id == user_id))
                session.execute(delete(CustodyLog).where(CustodyLog.actor_id == user_id))
            for incident_id in cleanup["incident_ids"]:
                session.execute(delete(Incident).where(Incident.id == incident_id))
            for item_id in cleanup["item_ids"]:
                session.execute(delete(Item).where(Item.id == item_id))
            for vip_id in cleanup["vip_ids"]:
                session.execute(delete(VIP).where(VIP.id == vip_id))
            for user_id in cleanup["user_ids"]:
                session.execute(delete(User).where(User.id == user_id))
            session.commit()

    def auth(self, role: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.tokens[role]}"}

    def make_incident(self, *, vip_id: uuid.UUID, with_both_vips: bool = False) -> tuple[uuid.UUID, uuid.UUID]:
        with Session(self.pg_engine) as session:
            item = Item(
                source=Source.TELEGRAM,
                platform_item_id=f"ev-{uuid.uuid4().hex}",
                dedup_key=f"ev-{uuid.uuid4().hex}",
                item_type=ItemType.POST,
                url="https://example.invalid/post/1",
                text="threat text 9876543210",
            )
            session.add(item)
            session.flush()
            incident = Incident(
                subject_type=IncidentSubject.ITEM,
                item_id=item.id,
                source=Source.TELEGRAM,
                severity=Severity.HIGH,
                risk_score=0.8,
                threat_types=["violent_threat"],
                explanation="test incident",
            )
            session.add(incident)
            session.flush()
            session.add(IncidentVip(incident_id=incident.id, vip_id=vip_id))
            if with_both_vips:
                session.add(IncidentVip(incident_id=incident.id, vip_id=self.vip_b))
            session.commit()
            self.item_ids.append(item.id)
            self.incident_ids.append(incident.id)
            return incident.id, item.id

    def add_evidence(self, incident_id: uuid.UUID) -> tuple[EvidenceArtifact, EvidenceArtifact, int]:
        with Session(self.pg_engine) as session:
            shot = store_artifact(
                session, self.storage, incident_id, EvidenceKind.SCREENSHOT, b"png-bytes", "image/png"
            )
            session.commit()
            write_manifest_version(
                session,
                self.storage,
                incident_id,
                "https://example.invalid/post/1",
                captured_at=datetime(2026, 10, 13, 12, 0, 0, tzinfo=UTC),
            )
            session.commit()
            html = store_artifact(session, self.storage, incident_id, EvidenceKind.HTML, b"<html>x</html>", "text/html")
            session.commit()
            latest = write_manifest_version(
                session,
                self.storage,
                incident_id,
                "https://example.invalid/post/1",
                captured_at=datetime(2026, 10, 13, 12, 5, 0, tzinfo=UTC),
            )
            session.commit()
            session.add(
                EvidenceCapture(
                    incident_id=incident_id,
                    request_id=uuid.uuid4(),
                    trigger=CaptureTrigger.CREATED,
                    status=CaptureStatus.SUCCEEDED,
                    attempts=1,
                    manifest_version=latest.version,
                )
            )
            session.commit()
            session.refresh(shot)
            session.refresh(html)
            return shot, html, latest.version

    def custody(self, user_id: uuid.UUID) -> list[CustodyLog]:
        with Session(self.pg_engine) as session:
            session.expunge_all()
            return list(
                session.execute(
                    select(CustodyLog).where(CustodyLog.actor_id == user_id).order_by(CustodyLog.at, CustodyLog.id)
                )
                .scalars()
                .all()
            )


@DB_REQUIRED
def test_list_download_manifest_scope_and_custody(client: TestClient, pg_engine, storage: FakeStorage) -> None:
    with Seed(pg_engine, storage) as seed:
        incident_id, _ = seed.make_incident(vip_id=seed.vip_a)
        shot, html, latest_version = seed.add_evidence(incident_id)
        manifest_bytes = storage.objects[(storage.evidence_bucket, f"evidence/{incident_id}/manifest/v1.json")]

        assert client.get(f"/incidents/{incident_id}/evidence").status_code == 401
        assert client.get(f"/evidence/artifacts/{shot.id}").status_code == 401
        assert client.get(f"/evidence/manifests/{incident_id}/1").status_code == 401
        assert client.post(f"/incidents/{incident_id}/evidence/export").status_code == 401

        listing = client.get(f"/incidents/{incident_id}/evidence", headers=seed.auth("lead"))
        assert listing.status_code == 200, listing.text
        assert listing.headers["cache-control"] == "no-store"
        body = listing.json()
        assert body["incident_id"] == str(incident_id)
        assert {row["id"] for row in body["artifacts"]} == {str(shot.id), str(html.id)}
        assert [row["version"] for row in body["manifests"]] == [1, latest_version]
        assert len(body["captures"]) == 1
        assert body["captures"][0]["status"] == "succeeded"

        inline = client.get(
            f"/evidence/artifacts/{shot.id}", params={"disposition": "inline"}, headers=seed.auth("analyst")
        )
        assert inline.status_code == 200, inline.text
        assert inline.content == b"png-bytes"
        assert inline.headers["content-disposition"].startswith("attachment")
        assert inline.headers["x-content-type-options"] == "nosniff"
        assert inline.headers["cache-control"] == "no-store"
        assert inline.headers["content-length"] == str(len(b"png-bytes"))
        assert storage.stream_closed
        assert storage.stream_close_count >= 2

        download = client.get(
            f"/evidence/artifacts/{shot.id}", params={"disposition": "attachment"}, headers=seed.auth("viewer")
        )
        assert download.status_code == 200
        assert download.headers["content-disposition"].startswith("attachment")
        assert download.headers["x-content-type-options"] == "nosniff"

        manifest = client.get(f"/evidence/manifests/{incident_id}/1", headers=seed.auth("viewer"))
        assert manifest.status_code == 200
        assert manifest.content == manifest_bytes
        assert manifest.headers["x-content-type-options"] == "nosniff"
        assert manifest.headers["cache-control"] == "no-store"

        admin_view = client.get(f"/evidence/artifacts/{shot.id}", headers=seed.auth("admin"))
        assert admin_view.status_code == 200

        analyst_rows = seed.custody(seed.user_ids_by_role["analyst"])
        assert [(row.action, row.artifact_id) for row in analyst_rows] == [(CustodyAction.VIEW, shot.id)]
        viewer_rows = seed.custody(seed.user_ids_by_role["viewer"])
        assert [row.action for row in viewer_rows] == [CustodyAction.DOWNLOAD, CustodyAction.VIEW]
        assert viewer_rows[1].manifest_incident_id == incident_id
        assert viewer_rows[1].manifest_version == 1
        assert viewer_rows[1].artifact_id is None


@DB_REQUIRED
def test_tampered_stored_artifact_download_fails_integrity_without_custody(
    client: TestClient, pg_engine, storage: FakeStorage
) -> None:
    with Seed(pg_engine, storage) as seed:
        incident_id, _ = seed.make_incident(vip_id=seed.vip_a)
        shot, _, _ = seed.add_evidence(incident_id)
        storage.objects[(storage.evidence_bucket, shot.object_key)] = b"tampered-bytes"

        response = client.get(f"/evidence/artifacts/{shot.id}", headers=seed.auth("analyst"))
        assert response.status_code == 500, response.text
        assert seed.custody(seed.user_ids_by_role["analyst"]) == []


@DB_REQUIRED
def test_out_of_scope_and_missing_are_indistinguishable(client: TestClient, pg_engine, storage: FakeStorage) -> None:
    with Seed(pg_engine, storage) as seed:
        incident_id, _ = seed.make_incident(vip_id=seed.vip_a)
        shot, _, _ = seed.add_evidence(incident_id)
        other_incident, _ = seed.make_incident(vip_id=seed.vip_b)
        other_shot, _, _ = seed.add_evidence(other_incident)

        missing_incident = uuid.uuid4()
        for path in (
            f"/incidents/{missing_incident}/evidence",
            f"/incidents/{other_incident}/evidence",
        ):
            response = client.get(path, headers=seed.auth("lead"))
            assert response.status_code == 404

        missing_artifact = client.get(f"/evidence/artifacts/{uuid.uuid4()}", headers=seed.auth("lead"))
        scoped_out = client.get(f"/evidence/artifacts/{other_shot.id}", headers=seed.auth("lead"))
        assert missing_artifact.status_code == scoped_out.status_code == 404
        assert missing_artifact.json() == scoped_out.json() == {"detail": "evidence not found"}

        missing_manifest = client.get(f"/evidence/manifests/{incident_id}/99", headers=seed.auth("lead"))
        out_manifest = client.get(f"/evidence/manifests/{other_incident}/1", headers=seed.auth("lead"))
        assert missing_manifest.status_code == out_manifest.status_code == 404
        assert missing_manifest.json() == out_manifest.json()

        with Session(pg_engine) as session:
            unscoped = UserService(session).create_user(
                email=f"lead-unscoped-{seed.suffix}@example.test",
                password="password",
                role=UserRole.LEAD,
            )
            unscoped_id = unscoped.id
            session.commit()
        seed.user_ids.append(unscoped_id)
        token = create_access_token(unscoped_id, UserRole.LEAD.value)
        headers = {"Authorization": f"Bearer {token}"}
        assert client.get(f"/incidents/{incident_id}/evidence", headers=headers).status_code == 404
        assert client.get(f"/evidence/artifacts/{shot.id}", headers=headers).status_code == 404
        assert client.get(f"/evidence/manifests/{incident_id}/1", headers=headers).status_code == 404
        assert client.post(f"/incidents/{incident_id}/evidence/export", headers=headers).status_code == 404
        assert seed.custody(unscoped_id) == []

        viewer_export = client.post(f"/incidents/{incident_id}/evidence/export", headers=seed.auth("viewer"))
        assert viewer_export.status_code == 403

        with Session(pg_engine) as session:
            rows = list(
                session.execute(
                    select(CustodyLog).where(CustodyLog.actor_id == seed.user_ids_by_role["lead"])
                ).scalars()
            )
        assert rows == []


@DB_REQUIRED
def test_export_missing_and_out_of_scope_bodies_are_identical(
    client: TestClient, pg_engine, storage: FakeStorage
) -> None:
    with Seed(pg_engine, storage) as seed:
        other_incident, _ = seed.make_incident(vip_id=seed.vip_b)
        seed.add_evidence(other_incident)

        missing = client.post(f"/incidents/{uuid.uuid4()}/evidence/export", headers=seed.auth("analyst"))
        out_of_scope = client.post(f"/incidents/{other_incident}/evidence/export", headers=seed.auth("analyst"))
        assert missing.status_code == out_of_scope.status_code == 404
        assert missing.json() == out_of_scope.json() == {"detail": "evidence not found"}
        assert seed.custody(seed.user_ids_by_role["analyst"]) == []
