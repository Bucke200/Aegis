"""Impersonation report package PDF, gate, custody, and verification tests."""

from __future__ import annotations

import io
import os
import subprocess
import sys
import threading
import uuid
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from io import BytesIO
from typing import Any

import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import delete, select
from sqlalchemy.orm import Session
from test_aegis_evidence_api import DB_REQUIRED, FakeStorage, Seed
from test_aegis_evidence_export import _pdf_text

from aegis.api.main import app
from aegis.api.services.incidents import IncidentService
from aegis.common.config import Settings
from aegis.common.db import get_session
from aegis.common.events import IncidentChange, parse_incident_event
from aegis.common.models.collected import Account, Item
from aegis.common.models.enums import (
    CustodyAction,
    DetectionScope,
    DiscoveredVia,
    EvidenceKind,
    IncidentStatus,
    IncidentSubject,
    InputVariant,
    ItemType,
    Severity,
    Source,
    UserRole,
)
from aegis.common.models.incidents import Detection, Incident, IncidentItem, IncidentVip
from aegis.common.models.incidents import IncidentEvent as IncidentEventRow
from aegis.common.models.ops import AuditLog, Outbox, User
from aegis.common.models.ops import EvidenceArtifact as ArtifactRow
from aegis.common.models.ops import EvidenceManifest as ManifestRow
from aegis.common.models.reference import VIP, OfficialAccount
from aegis.common.storage import ObjectStorage, get_object_storage
from aegis.evidence.export import ArtifactExportEntry, ManifestExportEntry
from aegis.evidence.report import (
    AttachedItemReport,
    DetectionReport,
    ProfileReport,
    avatar_thumbnail,
    build_report_pdf,
)
from aegis.evidence.store import store_artifact, write_manifest_version
from aegis.evidence.verify import verify_export

CONFIRMED_AT = datetime(2026, 12, 1, 9, 30, 0, tzinfo=UTC)


def _png_bytes(width: int = 48, height: int = 48) -> bytes:
    buffer = BytesIO()
    Image.new("RGB", (width, height), (180, 40, 40)).save(buffer, format="PNG")
    return buffer.getvalue()


def _compact(text: str) -> str:
    return "".join(text.split())


def test_avatar_thumbnail_resizes_rejects_corrupt_oversized_and_non_image() -> None:
    thumb = avatar_thumbnail(_png_bytes(600, 300), max_bytes=25_000_000)
    assert thumb is not None
    with Image.open(BytesIO(thumb)) as image:
        assert image.format == "PNG"
        assert image.size[0] <= 256
        assert image.size[1] <= 256
    assert avatar_thumbnail(b"not an image", max_bytes=25_000_000) is None
    assert avatar_thumbnail(None, max_bytes=25_000_000) is None
    assert avatar_thumbnail(b"", max_bytes=25_000_000) is None
    assert avatar_thumbnail(_png_bytes(100, 100), max_bytes=25_000_000, max_pixels=1_000) is None
    assert avatar_thumbnail(_png_bytes(10, 10), max_bytes=10) is None


def test_build_report_pdf_sections_side_by_side_components_fallback_and_embed() -> None:
    official_thumb = avatar_thumbnail(_png_bytes(64, 64), max_bytes=25_000_000)
    assert official_thumb is not None
    pdf = build_report_pdf(
        incident_id="incident-123",
        subject_vip="Scope Vip",
        suspect_handle="@suspect_handle",
        severity="high",
        risk_score=0.91,
        status="under_review",
        created_at="2026-12-01T09:00:00+00:00",
        confirmed_by="analyst@example.test",
        confirmed_at="2026-12-01T09:30:00+00:00",
        generated_at="2026-12-01T10:00:00+00:00",
        suspect=ProfileReport(
            handle="suspect_handle",
            display_name="Suspect Display",
            bio="suspect <script>bio</script> & more",
            followers=123,
            following=45,
            verified=False,
            created_at="2026-11-02T00:00:00+00:00",
            self_labels=("parody",),
            profile_url="https://x.com/suspect_handle",
            avatar_thumbnail=None,
            avatar_fallback="SD",
        ),
        officials=(
            ProfileReport(
                handle="official_handle",
                display_name="Official Display",
                bio="official bio",
                followers=None,
                following=None,
                verified=True,
                created_at="2020-01-01T00:00:00+00:00",
                verified_at="2020-06-01T00:00:00+00:00",
                profile_url="https://x.com/official_handle",
                avatar_thumbnail=official_thumb,
                avatar_fallback="OD",
            ),
        ),
        detection=DetectionReport(
            detector="impersonation",
            model_version="impersonation-v1",
            score=0.91,
            label="impersonation",
            spans=({"text": "OfficialHandle", "field": "handle"},),
            details={
                "components": {"handle": 0.9, "display_name": 0.8, "avatar": 0.7, "bio": 0.6, "metadata": 0.5},
                "weights": {"handle": 0.3, "display_name": 0.2, "metadata": 0.15, "avatar": 0.25, "bio": 0.1},
                "discount": 0.5,
                "threshold": 0.7,
                "prescreen_score": 0.55,
                "state": "scored",
                "vip_config_version": 3,
            },
        ),
        attached_items=(
            AttachedItemReport(
                url="https://example.invalid/post/1",
                posted_at="2026-11-30T00:00:00+00:00",
                item_risk=0.66,
                snippet="attached snippet text",
            ),
        ),
        artifacts=(ArtifactExportEntry(kind="screenshot", sha256="a" * 64, size=10, captured_at="t", entry="e"),),
        manifests=(
            ManifestExportEntry(
                version=1, manifest_sha256="b" * 64, prev_manifest_sha256=None, created_at="t", entry="m"
            ),
        ),
    )
    text = _pdf_text(pdf)
    compact = _compact(text)
    for expected in (
        "Aegisimpersonationreport",
        "Incident",
        "incident-123",
        "ScopeVip",
        "suspect_handle",
        "high",
        "0.91",
        "under_review",
        "Confirmedby",
        "analyst@example.test",
        "Confirmedat",
        "2026-12-01T09:30:00+00:00",
        "2026-12-01T10:00:00+00:00",
        "Suspectandofficialprofiles",
        "Officialprofile:official_handle",
        "official_handle",
        "OfficialDisplay",
        "officialbio",
        "123",
        "Accountcreated",
        "Recordadded",
        "2020-01-01T00:00:00+00:00",
        "Verifiedat",
        "2020-06-01T00:00:00+00:00",
        "parody",
        "https://x.com/official_handle",
        "Avatarunavailable(SD)",
        "Componentscores",
        "handle",
        "display_name",
        "avatar",
        "bio",
        "metadata",
        "0.9",
        "prescreen_score",
        "0.55",
        "discount",
        "threshold",
        "weights",
        "handle=0.3",
        "state",
        "scored",
        "vip_config_version",
        "Detectionsummary",
        "impersonation-v1",
        '"OfficialHandle"',
        "Attacheditems",
        "https://example.invalid/post/1",
        "0.66",
        "attachedsnippettext",
        "Evidenceinventory",
        "screenshot",
        "b" * 64,
        "VERIFY.md",
    ):
        assert expected in compact, expected
    assert "<script>bio</script>" in text
    assert b"/Subtype /Image" in pdf


def test_build_report_pdf_omits_confirmed_by_when_unresolved_but_keeps_confirmed_at() -> None:
    pdf = build_report_pdf(
        incident_id="incident-123",
        subject_vip="Scope Vip",
        suspect_handle="@suspect_handle",
        severity="high",
        risk_score=0.91,
        status="under_review",
        created_at="2026-12-01T09:00:00+00:00",
        confirmed_by=None,
        confirmed_at="2026-12-01T09:30:00+00:00",
        generated_at="2026-12-01T10:00:00+00:00",
        suspect=ProfileReport(
            handle="suspect_handle",
            display_name=None,
            bio=None,
            followers=None,
            following=None,
            verified=None,
            created_at=None,
        ),
        officials=(),
        detection=None,
        attached_items=(),
        artifacts=(),
        manifests=(),
    )

    compact = _compact(_pdf_text(pdf))
    assert "Confirmedat" in compact
    assert "2026-12-01T09:30:00+00:00" in compact
    assert "Confirmedby" not in compact


@dataclass(frozen=True)
class _EvidenceSeed:
    screenshot_key: str
    screenshot_sha256: str
    artifact_count: int
    manifest_count: int


@dataclass(frozen=True)
class _ReportData:
    incident_id: uuid.UUID
    account_id: uuid.UUID
    evidence: _EvidenceSeed


@contextmanager
def _report_seed(pg_engine: Any, storage: Any) -> Iterator[tuple[Seed, list[uuid.UUID]]]:
    seed = Seed(pg_engine, storage)
    account_ids: list[uuid.UUID] = []
    try:
        with seed:
            yield seed, account_ids
    finally:
        with Session(pg_engine) as session:
            session.rollback()
            for account_id in account_ids:
                session.execute(delete(Account).where(Account.id == account_id))
            session.commit()


def _add_evidence(
    seed: Seed,
    pg_engine: Any,
    storage: Any,
    incident_id: uuid.UUID,
    *,
    avatar_bytes: bytes | None = None,
) -> _EvidenceSeed:
    with Session(pg_engine) as session:
        shot = store_artifact(session, storage, incident_id, EvidenceKind.SCREENSHOT, b"png-bytes", "image/png")
        screenshot_key = shot.object_key
        screenshot_sha256 = shot.sha256
        session.commit()
        write_manifest_version(
            session,
            storage,
            incident_id,
            "https://example.invalid/post/1",
            captured_at=datetime(2026, 10, 13, 12, 0, tzinfo=UTC),
        )
        session.commit()
        store_artifact(session, storage, incident_id, EvidenceKind.HTML, b"<html>x</html>", "text/html")
        session.commit()
        artifact_count = 2
        if avatar_bytes is not None:
            store_artifact(session, storage, incident_id, EvidenceKind.AVATAR, avatar_bytes, "image/png")
            session.commit()
            artifact_count = 3
        latest = write_manifest_version(
            session,
            storage,
            incident_id,
            "https://example.invalid/post/1",
            captured_at=datetime(2026, 10, 13, 12, 5, tzinfo=UTC),
        )
        session.commit()
        return _EvidenceSeed(
            screenshot_key=screenshot_key,
            screenshot_sha256=screenshot_sha256,
            artifact_count=artifact_count,
            manifest_count=latest.version,
        )


def _make_account_incident(
    seed: Seed,
    pg_engine: Any,
    storage: Any,
    account_ids: list[uuid.UUID],
    *,
    status: IncidentStatus = IncidentStatus.UNDER_REVIEW,
    confirmed: bool = True,
    threat_types: tuple[str, ...] = ("impersonation",),
    with_both_vips: bool = False,
    avatar_artifact_bytes: bytes | None = None,
    suspect_media_avatar: bool = False,
    official_media_avatar: bool = False,
    attached_text: str | None = None,
    add_evidence: bool = True,
    suspect_bio: str | None = None,
    official_bio: str | None = None,
) -> _ReportData:
    suffix = seed.suffix
    suspect_avatar_key: str | None = None
    if suspect_media_avatar:
        suspect_avatar_key = f"avatars/suspect-{uuid.uuid4().hex}.png"
        storage.put_bytes(storage.media_bucket, suspect_avatar_key, _png_bytes(64, 64))
    official_avatar_key: str | None = None
    if official_media_avatar:
        official_avatar_key = f"avatars/official-{uuid.uuid4().hex}.png"
        storage.put_bytes(storage.media_bucket, official_avatar_key, _png_bytes(64, 64))
    with Session(pg_engine) as session:
        other_name_row = session.get(VIP, seed.vip_b)
        assert other_name_row is not None
        other_name = other_name_row.name
        scope_name_row = session.get(VIP, seed.vip_a)
        assert scope_name_row is not None
        account = Account(
            source=Source.X,
            platform_account_id=f"suspect-{uuid.uuid4().hex}",
            handle=f"suspect{suffix}",
            display_name=f"Suspect Display {suffix}",
            bio=suspect_bio if suspect_bio is not None else f"suspect bio {suffix}; {other_name}",
            avatar_object_key=suspect_avatar_key,
            created_at_platform=datetime(2026, 11, 1, tzinfo=UTC),
            followers=1234,
            following=56,
            verified=False,
            self_labels=["parody"],
            discovered_via=DiscoveredVia.AUTHORED_ITEM,
            profile_hash=f"hash-{suffix}-{uuid.uuid4().hex[:6]}",
        )
        session.add(account)
        session.flush()
        account_id = account.id
        account_ids.append(account_id)
        official = OfficialAccount(
            vip_id=seed.vip_a,
            source=Source.X,
            platform_account_id=f"official-{uuid.uuid4().hex}",
            handle=f"official{suffix}",
            display_name=f"Official Display {suffix}",
            bio=official_bio if official_bio is not None else f"official bio {suffix}; {other_name}",
            avatar_object_key=official_avatar_key,
            verified_at=datetime(2020, 6, 1, tzinfo=UTC),
        )
        session.add(official)
        session.flush()
        incident = Incident(
            subject_type=IncidentSubject.ACCOUNT,
            account_id=account_id,
            subject_vip_id=seed.vip_a,
            source=Source.X,
            language=None,
            risk_score=0.91,
            severity=Severity.HIGH,
            threat_types=list(threat_types),
            explanation=f"account incident for {scope_name_row.name} and {other_name}",
            status=status,
            impersonation_confirmed_by=seed.user_ids_by_role["analyst"] if confirmed else None,
            impersonation_confirmed_at=CONFIRMED_AT if confirmed else None,
        )
        session.add(incident)
        session.flush()
        incident_id = incident.id
        seed.incident_ids.append(incident_id)
        session.add(IncidentVip(incident_id=incident_id, vip_id=seed.vip_a))
        if with_both_vips:
            session.add(IncidentVip(incident_id=incident_id, vip_id=seed.vip_b))
        session.add(
            Detection(
                scope=DetectionScope.ACCOUNT,
                account_id=account_id,
                vip_id=seed.vip_a,
                detector="impersonation",
                model_version="impersonation-v1",
                input_variant=InputVariant.TEXT,
                score=0.91,
                label="impersonation",
                spans=[
                    {"text": f"official{suffix}", "field": "handle"},
                    {"text": other_name, "field": "display_name"},
                ],
                details={
                    "components": {"handle": 0.9, "display_name": 0.8, "avatar": 0.7, "bio": 0.6, "metadata": 0.5},
                    "weights": {"handle": 0.3, "display_name": 0.2, "metadata": 0.15, "avatar": 0.25, "bio": 0.1},
                    "discount": 0.5,
                    "threshold": 0.7,
                    "vip_config_version": 3,
                    "prescreen_score": 0.55,
                    "state": "scored",
                    "profile_hash": "hash",
                },
            )
        )
        item_text = attached_text or f"attached snippet {suffix} call 9876543210 by {other_name}"
        item = Item(
            source=Source.X,
            platform_item_id=f"report-{uuid.uuid4().hex}",
            dedup_key=f"report-{uuid.uuid4().hex}",
            account_id=account_id,
            item_type=ItemType.POST,
            url=f"https://example.invalid/post/{suffix}",
            posted_at=datetime(2026, 11, 30, tzinfo=UTC),
            text=item_text,
        )
        session.add(item)
        session.flush()
        seed.item_ids.append(item.id)
        session.add(IncidentItem(incident_id=incident_id, item_id=item.id, item_risk=0.66))
        session.commit()
    evidence = _EvidenceSeed(screenshot_key="", screenshot_sha256="", artifact_count=0, manifest_count=0)
    if add_evidence:
        evidence = _add_evidence(seed, pg_engine, storage, incident_id, avatar_bytes=avatar_artifact_bytes)
    return _ReportData(incident_id=incident_id, account_id=account_id, evidence=evidence)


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


@DB_REQUIRED
def test_confirm_impersonation_account_only_scoped_noop_and_audited(
    client: TestClient, pg_engine, storage: FakeStorage
) -> None:
    with _report_seed(pg_engine, storage) as (seed, account_ids):
        data = _make_account_incident(seed, pg_engine, storage, account_ids, status=IncidentStatus.NEW, confirmed=False)
        incident_id = data.incident_id

        confirmed = client.post(f"/incidents/{incident_id}/confirm-impersonation", headers=seed.auth("analyst"))
        assert confirmed.status_code == 200, confirmed.text
        body = confirmed.json()
        assert body["impersonation_confirmed_by"] == str(seed.user_ids_by_role["analyst"])
        assert body["impersonation_confirmed_at"] is not None
        first_at = body["impersonation_confirmed_at"]

        again = client.post(f"/incidents/{incident_id}/confirm-impersonation", headers=seed.auth("lead"))
        assert again.status_code == 200, again.text
        assert again.json()["impersonation_confirmed_at"] == first_at
        assert again.json()["impersonation_confirmed_by"] == str(seed.user_ids_by_role["analyst"])

        with Session(pg_engine) as session:
            rows = list(
                session.execute(
                    select(AuditLog).where(
                        AuditLog.actor_id.in_([seed.user_ids_by_role["analyst"], seed.user_ids_by_role["lead"]]),
                        AuditLog.action == "incident.impersonation_confirmed",
                        AuditLog.target == str(incident_id),
                    )
                ).scalars()
            )
        assert len(rows) == 1
        assert rows[0].actor_id == seed.user_ids_by_role["analyst"]

        detail = client.get(f"/incidents/{incident_id}", headers=seed.auth("analyst"))
        assert detail.status_code == 200, detail.text
        assert detail.json()["incident"]["impersonation_confirmed_at"] == first_at

        viewer = client.post(f"/incidents/{incident_id}/confirm-impersonation", headers=seed.auth("viewer"))
        assert viewer.status_code == 403

        item_incident_id, _ = seed.make_incident(vip_id=seed.vip_a)
        item_confirm = client.post(f"/incidents/{item_incident_id}/confirm-impersonation", headers=seed.auth("analyst"))
        assert item_confirm.status_code == 409, item_confirm.text

        with Session(pg_engine) as session:
            session.execute(delete(IncidentVip).where(IncidentVip.incident_id == incident_id))
            session.add(IncidentVip(incident_id=incident_id, vip_id=seed.vip_b))
            session.commit()
        missing_id = uuid.uuid4()
        missing = client.post(f"/incidents/{missing_id}/confirm-impersonation", headers=seed.auth("lead"))
        out_of_scope = client.post(f"/incidents/{incident_id}/confirm-impersonation", headers=seed.auth("lead"))
        assert missing.status_code == out_of_scope.status_code == 404
        assert missing.json()["detail"].replace(str(missing_id), "") == out_of_scope.json()["detail"].replace(
            str(incident_id), ""
        )


@DB_REQUIRED
def test_concurrent_confirm_impersonation_writes_one_audit_and_confirmed_outbox(
    pg_engine, storage: FakeStorage
) -> None:
    with _report_seed(pg_engine, storage) as (seed, account_ids):
        data = _make_account_incident(
            seed, pg_engine, storage, account_ids, status=IncidentStatus.NEW, confirmed=False, add_evidence=False
        )
        incident_id = data.incident_id
        barrier = threading.Barrier(2)
        results: list[tuple[uuid.UUID | None, datetime | None]] = []
        errors: list[Exception] = []

        def confirm(role: str) -> None:
            session = Session(pg_engine, expire_on_commit=False)
            try:
                barrier.wait(timeout=30)
                user = session.get(User, seed.user_ids_by_role[role])
                assert user is not None
                view = IncidentService(session).confirm_impersonation(user, incident_id)
                results.append((view.impersonation_confirmed_by, view.impersonation_confirmed_at))
                session.commit()
            except Exception as exc:
                errors.append(exc)
                session.rollback()
            finally:
                session.close()

        threads = [threading.Thread(target=confirm, args=(role,)) for role in ("analyst", "lead")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
            assert not thread.is_alive()

        assert errors == []
        assert len(results) == 2
        assert results[0] == results[1]
        confirmer_id, confirmed_at = results[0]
        assert confirmer_id in (seed.user_ids_by_role["analyst"], seed.user_ids_by_role["lead"])
        assert confirmed_at is not None

        with Session(pg_engine) as session:
            audit_rows = list(
                session.execute(
                    select(AuditLog).where(
                        AuditLog.action == "incident.impersonation_confirmed",
                        AuditLog.target == str(incident_id),
                    )
                ).scalars()
            )
            payloads = list(
                session.execute(
                    select(Outbox.payload)
                    .where(Outbox.event_type == "incident.updated")
                    .where(Outbox.payload["incident_id"].astext == str(incident_id))
                ).scalars()
            )
            incident_events = list(
                session.execute(select(IncidentEventRow).where(IncidentEventRow.incident_id == incident_id)).scalars()
            )
            stored = session.get(Incident, incident_id)
            assert stored is not None
            stored_confirmed_at = stored.impersonation_confirmed_at
            stored_confirmed_by = stored.impersonation_confirmed_by
        assert len(audit_rows) == 1
        assert audit_rows[0].actor_id == confirmer_id == stored_confirmed_by
        assert [parse_incident_event(payload).change for payload in payloads] == [IncidentChange.CONFIRMED]
        assert incident_events == []
        assert stored_confirmed_at == confirmed_at


@DB_REQUIRED
def test_report_package_confirmer_email_bio_masking_and_record_added_label(
    client: TestClient, pg_engine, storage: FakeStorage
) -> None:
    with _report_seed(pg_engine, storage) as (seed, account_ids):
        data = _make_account_incident(
            seed,
            pg_engine,
            storage,
            account_ids,
            suspect_bio=f"suspect bio {seed.suffix} call 9123456780",
            official_bio=f"official bio {seed.suffix} call 9988776655",
        )
        analyst_id = seed.user_ids_by_role["analyst"]
        analyst_email = f"analyst-ev-{seed.suffix}@example.test"

        scoped = client.post(f"/incidents/{data.incident_id}/report-package", headers=seed.auth("analyst"))
        assert scoped.status_code == 200, scoped.text
        scoped_archive = zipfile.ZipFile(io.BytesIO(scoped.content))
        scoped_text = _pdf_text(scoped_archive.read("summary.pdf"))
        scoped_compact = _compact(scoped_text)
        assert analyst_email in scoped_compact
        assert str(analyst_id) not in scoped_text
        assert "Confirmedby" in scoped_compact
        assert "Confirmedat" in scoped_compact
        assert "2026-12-01T09:30:00Z" in scoped_compact
        assert "Recordadded" in scoped_compact
        assert "Accountcreated" in scoped_compact
        assert "9123456780" not in scoped_text
        assert "9988776655" not in scoped_text
        assert "[masked]" in scoped_compact

        admin = client.get(f"/incidents/{data.incident_id}/report-package", headers=seed.auth("admin"))
        assert admin.status_code == 200, admin.text
        admin_archive = zipfile.ZipFile(io.BytesIO(admin.content))
        admin_text = _pdf_text(admin_archive.read("summary.pdf"))
        assert "9123456780" in admin_text
        assert "9988776655" in admin_text
        assert analyst_email in _compact(admin_text)


@DB_REQUIRED
def test_report_package_deleted_confirmer_omits_by_keeps_at(
    client: TestClient, pg_engine, storage: FakeStorage
) -> None:
    with _report_seed(pg_engine, storage) as (seed, account_ids):
        data = _make_account_incident(seed, pg_engine, storage, account_ids)
        temp_email = f"deleted-confirmer-{uuid.uuid4().hex[:8]}@example.test"
        with Session(pg_engine) as session:
            temp_user = User(email=temp_email, password_hash="x", role=UserRole.ANALYST)
            session.add(temp_user)
            session.flush()
            temp_id = temp_user.id
            incident = session.get(Incident, data.incident_id)
            assert incident is not None
            incident.impersonation_confirmed_by = temp_id
            session.commit()
        with Session(pg_engine) as session:
            temp_user = session.get(User, temp_id)
            assert temp_user is not None
            session.delete(temp_user)
            session.commit()
            incident = session.get(Incident, data.incident_id)
            assert incident is not None
            assert incident.impersonation_confirmed_by is None
            assert incident.impersonation_confirmed_at == CONFIRMED_AT

        response = client.post(f"/incidents/{data.incident_id}/report-package", headers=seed.auth("analyst"))
        assert response.status_code == 200, response.text
        archive = zipfile.ZipFile(io.BytesIO(response.content))
        text = _pdf_text(archive.read("summary.pdf"))
        compact = _compact(text)
        assert "Confirmedat" in compact
        assert "2026-12-01T09:30:00Z" in compact
        assert "Confirmedby" not in compact
        assert temp_email not in compact
        assert str(temp_id) not in text


@DB_REQUIRED
def test_report_package_gate_matrix(client: TestClient, pg_engine, storage: FakeStorage, tmp_path) -> None:
    cases = [
        (IncidentStatus.NEW, True, 409),
        (IncidentStatus.UNDER_REVIEW, False, 409),
        (IncidentStatus.FALSE_POSITIVE, True, 409),
        (IncidentStatus.UNDER_REVIEW, True, 200),
        (IncidentStatus.ESCALATED, True, 200),
    ]
    with _report_seed(pg_engine, storage) as (seed, account_ids):
        for index, (status, confirmed, expected) in enumerate(cases):
            data = _make_account_incident(seed, pg_engine, storage, account_ids, status=status, confirmed=confirmed)
            method = client.get if index == len(cases) - 1 else client.post
            before = len(
                [row for row in seed.custody(seed.user_ids_by_role["analyst"]) if row.action is CustodyAction.EXPORT]
            )
            response = method(f"/incidents/{data.incident_id}/report-package", headers=seed.auth("analyst"))
            assert response.status_code == expected, (status, confirmed, response.text)
            custody = [
                row for row in seed.custody(seed.user_ids_by_role["analyst"]) if row.action is CustodyAction.EXPORT
            ]
            if expected == 409:
                assert response.json() == {"detail": "report package is not available"}
                assert len(custody) == before
            else:
                assert len(custody) - before == data.evidence.artifact_count + data.evidence.manifest_count
                archive = zipfile.ZipFile(io.BytesIO(response.content))
                names = set(archive.namelist())
                assert {
                    "summary.pdf",
                    "VERIFY.md",
                    "export.json",
                    "manifests/v1.json",
                    f"manifests/v{data.evidence.manifest_count}.json",
                    f"artifacts/screenshot/{data.evidence.screenshot_sha256}.png",
                } <= names
                zip_path = tmp_path / f"report-{index}.zip"
                zip_path.write_bytes(response.content)
                report = verify_export(zip_path)
                assert report.ok, report.render()
                zip_path.unlink(missing_ok=True)


@DB_REQUIRED
def test_report_package_full_flow_pdf_redaction_admin_and_leak(
    client: TestClient, pg_engine, storage: FakeStorage
) -> None:
    with _report_seed(pg_engine, storage) as (seed, account_ids):
        data = _make_account_incident(
            seed,
            pg_engine,
            storage,
            account_ids,
            status=IncidentStatus.NEW,
            confirmed=False,
            with_both_vips=True,
        )
        incident_id = data.incident_id
        assert client.post(f"/incidents/{incident_id}/report-package", headers=seed.auth("analyst")).status_code == 409
        assert (
            client.post(f"/incidents/{incident_id}/confirm-impersonation", headers=seed.auth("analyst")).status_code
            == 200
        )
        assert (
            client.post(
                f"/incidents/{incident_id}/status", json={"status": "under_review"}, headers=seed.auth("analyst")
            ).status_code
            == 200
        )

        scoped = client.post(f"/incidents/{incident_id}/report-package", headers=seed.auth("analyst"))
        assert scoped.status_code == 200, scoped.text
        assert scoped.headers["x-content-type-options"] == "nosniff"
        assert scoped.headers["cache-control"] == "no-store"
        scoped_archive = zipfile.ZipFile(io.BytesIO(scoped.content))
        scoped_text = _pdf_text(scoped_archive.read("summary.pdf"))
        scoped_compact = _compact(scoped_text)
        assert f"suspect{seed.suffix}" in scoped_compact
        assert f"official{seed.suffix}" in scoped_compact
        assert "Component scores" in scoped_text
        assert "0.55" in scoped_text
        assert "attachedsnippet" in scoped_compact
        assert "9876543210" not in scoped_text
        assert f"OtherVip{seed.suffix}" not in scoped_compact
        assert f"ScopeVip{seed.suffix}" in scoped_compact
        assert "[otherVIP]" in scoped_compact
        assert '"official' in scoped_text or f"official{seed.suffix}" in scoped_compact

        custody = [row for row in seed.custody(seed.user_ids_by_role["analyst"]) if row.action is CustodyAction.EXPORT]
        assert len(custody) == data.evidence.artifact_count + data.evidence.manifest_count

        admin = client.get(f"/incidents/{incident_id}/report-package", headers=seed.auth("admin"))
        assert admin.status_code == 200, admin.text
        admin_archive = zipfile.ZipFile(io.BytesIO(admin.content))
        admin_text = _pdf_text(admin_archive.read("summary.pdf"))
        admin_compact = _compact(admin_text)
        assert f"OtherVip{seed.suffix}" in admin_compact

        leak = _make_account_incident(
            seed,
            pg_engine,
            storage,
            account_ids,
            status=IncidentStatus.UNDER_REVIEW,
            confirmed=True,
            threat_types=("impersonation", "leak"),
            attached_text="leaksecretphrase should never appear in the report",
        )
        leak_response = client.post(f"/incidents/{leak.incident_id}/report-package", headers=seed.auth("admin"))
        assert leak_response.status_code == 200, leak_response.text
        leak_archive = zipfile.ZipFile(io.BytesIO(leak_response.content))
        leak_text = _pdf_text(leak_archive.read("summary.pdf"))
        assert "leaksecretphrase" not in _compact(leak_text)


@DB_REQUIRED
def test_report_package_viewer_item_and_scope_404(client: TestClient, pg_engine, storage: FakeStorage) -> None:
    with _report_seed(pg_engine, storage) as (seed, account_ids):
        data = _make_account_incident(seed, pg_engine, storage, account_ids)
        incident_id = data.incident_id
        assert client.post(f"/incidents/{incident_id}/report-package", headers=seed.auth("viewer")).status_code == 403
        assert client.get(f"/incidents/{incident_id}/report-package", headers=seed.auth("viewer")).status_code == 403

        other = _make_account_incident(seed, pg_engine, storage, account_ids)
        with Session(pg_engine) as session:
            session.execute(delete(IncidentVip).where(IncidentVip.incident_id == other.incident_id))
            session.add(IncidentVip(incident_id=other.incident_id, vip_id=seed.vip_b))
            session.commit()
        missing_id = uuid.uuid4()
        for method in (client.post, client.get):
            missing = method(f"/incidents/{missing_id}/report-package", headers=seed.auth("lead"))
            out_of_scope = method(f"/incidents/{other.incident_id}/report-package", headers=seed.auth("lead"))
            assert missing.status_code == out_of_scope.status_code == 404
            assert missing.json() == out_of_scope.json() == {"detail": "evidence not found"}
        assert seed.custody(seed.user_ids_by_role["lead"]) == []

        item_incident_id, _ = seed.make_incident(vip_id=seed.vip_a)
        seed.add_evidence(item_incident_id)
        with Session(pg_engine) as session:
            item_incident = session.get(Incident, item_incident_id)
            assert item_incident is not None
            item_incident.impersonation_confirmed_by = seed.user_ids_by_role["analyst"]
            item_incident.impersonation_confirmed_at = CONFIRMED_AT
            item_incident.status = IncidentStatus.UNDER_REVIEW
            session.commit()
        item_response = client.post(f"/incidents/{item_incident_id}/report-package", headers=seed.auth("analyst"))
        assert item_response.status_code == 409
        assert item_response.json() == {"detail": "report package is not available"}


@DB_REQUIRED
def test_report_package_tampered_artifact_and_manifest_409_without_custody(
    client: TestClient, pg_engine, storage: FakeStorage
) -> None:
    with _report_seed(pg_engine, storage) as (seed, account_ids):
        artifact_data = _make_account_incident(seed, pg_engine, storage, account_ids)
        storage.objects[(storage.evidence_bucket, artifact_data.evidence.screenshot_key)] = b"tampered-bytes"
        artifact_response = client.post(
            f"/incidents/{artifact_data.incident_id}/report-package", headers=seed.auth("analyst")
        )
        assert artifact_response.status_code == 409, artifact_response.text
        assert artifact_response.json() == {"detail": "stored evidence does not match its recorded SHA-256"}
        assert seed.custody(seed.user_ids_by_role["analyst"]) == []

        manifest_data = _make_account_incident(seed, pg_engine, storage, account_ids)
        manifest_key = f"evidence/{manifest_data.incident_id}/manifest/v{manifest_data.evidence.manifest_count}.json"
        storage.objects[(storage.evidence_bucket, manifest_key)] = b"{}"
        manifest_response = client.post(
            f"/incidents/{manifest_data.incident_id}/report-package", headers=seed.auth("analyst")
        )
        assert manifest_response.status_code == 409, manifest_response.text
        assert manifest_response.json() == {"detail": "stored evidence does not match its recorded SHA-256"}
        assert seed.custody(seed.user_ids_by_role["analyst"]) == []


@DB_REQUIRED
def test_report_package_verify_cli_ok_and_tamper_nonzero(
    client: TestClient, pg_engine, storage: FakeStorage, tmp_path
) -> None:
    from aegis.evidence.verify import main as verify_main

    with _report_seed(pg_engine, storage) as (seed, account_ids):
        data = _make_account_incident(seed, pg_engine, storage, account_ids)
        response = client.post(f"/incidents/{data.incident_id}/report-package", headers=seed.auth("analyst"))
        assert response.status_code == 200, response.text
        good_path = tmp_path / "report-good.zip"
        good_path.write_bytes(response.content)
        try:
            result = subprocess.run(
                [sys.executable, "-m", "aegis.evidence.verify", str(good_path)], capture_output=True, text=True
            )
            assert result.returncode == 0, result.stdout + result.stderr
            assert verify_main([str(good_path)]) == 0

            tampered_path = tmp_path / "report-tampered.zip"
            with zipfile.ZipFile(io.BytesIO(response.content)) as source, zipfile.ZipFile(tampered_path, "w") as dest:
                for info in source.infolist():
                    payload = source.read(info.filename)
                    if info.filename.startswith("artifacts/screenshot/"):
                        payload = b"tampered" + payload
                    dest.writestr(info.filename, payload)
            assert not verify_export(tampered_path).ok
            tampered_result = subprocess.run(
                [sys.executable, "-m", "aegis.evidence.verify", str(tampered_path)], capture_output=True, text=True
            )
            assert tampered_result.returncode != 0
        finally:
            good_path.unlink(missing_ok=True)
            (tmp_path / "report-tampered.zip").unlink(missing_ok=True)


@DB_REQUIRED
def test_report_package_avatars_embed_account_key_and_corrupt_artifact_fallback(
    client: TestClient, pg_engine, storage: FakeStorage
) -> None:
    with _report_seed(pg_engine, storage) as (seed, account_ids):
        embedded = _make_account_incident(
            seed,
            pg_engine,
            storage,
            account_ids,
            suspect_media_avatar=True,
            official_media_avatar=True,
        )
        embedded_response = client.post(
            f"/incidents/{embedded.incident_id}/report-package", headers=seed.auth("analyst")
        )
        assert embedded_response.status_code == 200, embedded_response.text
        embedded_archive = zipfile.ZipFile(io.BytesIO(embedded_response.content))
        embedded_pdf = embedded_archive.read("summary.pdf")
        assert b"/Subtype /Image" in embedded_pdf
        assert "Avatarunavailable" not in _compact(_pdf_text(embedded_pdf))

        corrupt = _make_account_incident(
            seed,
            pg_engine,
            storage,
            account_ids,
            avatar_artifact_bytes=b"not-an-image",
            suspect_media_avatar=True,
        )
        corrupt_response = client.post(f"/incidents/{corrupt.incident_id}/report-package", headers=seed.auth("analyst"))
        assert corrupt_response.status_code == 200, corrupt_response.text
        corrupt_archive = zipfile.ZipFile(io.BytesIO(corrupt_response.content))
        corrupt_text = _compact(_pdf_text(corrupt_archive.read("summary.pdf")))
        assert "Avatarunavailable(SD)" in corrupt_text


MINIO_REQUIRED = pytest.mark.skipif(
    not all(
        os.environ.get(name)
        for name in (
            "AEGIS_TEST_MINIO_ENDPOINT",
            "AEGIS_TEST_MINIO_ACCESS_KEY",
            "AEGIS_TEST_MINIO_SECRET_KEY",
            "AEGIS_TEST_MINIO_RETENTION_ACCESS_KEY",
            "AEGIS_TEST_MINIO_RETENTION_SECRET_KEY",
        )
    ),
    reason="AEGIS_TEST_MINIO_* is not set",
)


@DB_REQUIRED
@MINIO_REQUIRED
def test_report_package_from_minio_verifies(client: TestClient, pg_engine, tmp_path) -> None:
    settings = Settings(
        _env_file=None,
        minio_endpoint=os.environ["AEGIS_TEST_MINIO_ENDPOINT"],
        minio_access_key=os.environ["AEGIS_TEST_MINIO_ACCESS_KEY"],
        minio_secret_key=os.environ["AEGIS_TEST_MINIO_SECRET_KEY"],
        minio_evidence_bucket=os.environ.get("AEGIS_TEST_MINIO_EVIDENCE_BUCKET", "aegis-evidence"),
        minio_media_bucket=os.environ.get("AEGIS_TEST_MINIO_MEDIA_BUCKET", "aegis-media"),
        minio_retention_access_key=os.environ["AEGIS_TEST_MINIO_RETENTION_ACCESS_KEY"],
        minio_retention_secret_key=os.environ["AEGIS_TEST_MINIO_RETENTION_SECRET_KEY"],
        minio_secure=False,
    )
    real_storage = ObjectStorage.from_settings(settings)
    real_storage.ensure_buckets()
    app.dependency_overrides[get_object_storage] = lambda: real_storage
    seed = Seed(pg_engine, real_storage)
    account_ids: list[uuid.UUID] = []
    keys: list[tuple[str, str]] = []
    try:
        with seed:
            data = _make_account_incident(
                seed,
                pg_engine,
                real_storage,
                account_ids,
                suspect_media_avatar=True,
                official_media_avatar=True,
                avatar_artifact_bytes=_png_bytes(32, 32),
            )
            try:
                with Session(pg_engine) as session:
                    keys.extend(
                        (settings.minio_evidence_bucket, key)
                        for key in session.execute(
                            select(ArtifactRow.object_key).where(ArtifactRow.incident_id == data.incident_id)
                        ).scalars()
                    )
                    keys.extend(
                        (settings.minio_evidence_bucket, key)
                        for key in session.execute(
                            select(ManifestRow.manifest_object_key).where(ManifestRow.incident_id == data.incident_id)
                        ).scalars()
                    )
                    keys.extend(
                        (settings.minio_media_bucket, key)
                        for key in session.execute(
                            select(Account.avatar_object_key).where(Account.id == data.account_id)
                        ).scalars()
                        if key
                    )
                    subject_vip_id = session.execute(
                        select(Incident.subject_vip_id).where(Incident.id == data.incident_id)
                    ).scalar_one()
                    keys.extend(
                        (settings.minio_media_bucket, key)
                        for key in session.execute(
                            select(OfficialAccount.avatar_object_key).where(OfficialAccount.vip_id == subject_vip_id)
                        ).scalars()
                        if key
                    )
                response = client.post(f"/incidents/{data.incident_id}/report-package", headers=seed.auth("analyst"))
                assert response.status_code == 200, response.text
                archive = zipfile.ZipFile(io.BytesIO(response.content))
                assert "summary.pdf" in archive.namelist()
                zip_path = tmp_path / "report-minio.zip"
                zip_path.write_bytes(response.content)
                try:
                    report = verify_export(zip_path)
                    assert report.ok, report.render()
                finally:
                    zip_path.unlink(missing_ok=True)
            finally:
                retention_storage = real_storage.with_retention_credentials(settings)
                for bucket, key in keys:
                    try:
                        version_id = real_storage.client.stat_object(bucket, key).version_id
                        if bucket == settings.minio_evidence_bucket:
                            retention_storage.delete(bucket, key, version_id=version_id, bypass_governance=True)
                        else:
                            retention_storage.delete(bucket, key, version_id=version_id)
                    except Exception:
                        pass
    finally:
        with Session(pg_engine) as session:
            session.rollback()
            for account_id in account_ids:
                session.execute(delete(Account).where(Account.id == account_id))
            session.commit()
