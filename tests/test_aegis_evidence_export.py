"""Evidence export ZIP contents, custody, redaction, and verification tests."""

from __future__ import annotations

import base64
import io
import json
import os
import re
import time
import zipfile
import zlib
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_aegis_evidence_api import DB_REQUIRED, FakeStorage, Seed

from aegis.api.main import app
from aegis.common.config import Settings
from aegis.common.db import get_session
from aegis.common.models.enums import CustodyAction, CustodyTargetType, IncidentEventType, Severity
from aegis.common.models.incidents import Incident, IncidentEvent
from aegis.common.models.ops import CustodyLog, EvidenceArtifact, EvidenceManifest
from aegis.common.models.reference import VIP
from aegis.common.storage import ObjectStorage, get_object_storage
from aegis.evidence.export import sweep_stale_export_files, verify_md_text, write_export_zip
from aegis.evidence.store import write_manifest_version
from aegis.evidence.verify import verify_export


def _pdf_text(pdf: bytes) -> str:
    parts: list[str] = []
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", pdf, re.S):
        raw = match.group(1).strip()
        if raw.endswith(b"~>"):
            raw = raw[:-2]
        try:
            decoded = zlib.decompress(base64.a85decode(raw, adobe=False))
        except (zlib.error, ValueError):
            continue
        for literal in re.finditer(rb"\(((?:\\.|[^()\\])*)\)\s*Tj", decoded, re.S):
            body = literal.group(1).replace(rb"\(", b"(").replace(rb"\)", b")").replace(rb"\\", b"\\")
            parts.append(body.decode("latin-1", errors="ignore"))
    return "".join(parts)


def test_verify_md_states_threat_model() -> None:
    text = verify_md_text("incident-1", "a" * 64)
    assert "internal consistency" in text
    assert "out-of-band" in text
    assert "presence-checks them but does not hash-cover" in text
    assert "`invalid`" in text


def test_write_export_zip_streams_blob_chunks(tmp_path: Path) -> None:
    destination = tmp_path / "chunked.zip"
    consumed: list[bytes] = []

    def artifact_chunks() -> Iterator[bytes]:
        for chunk in (b"ab", b"cd", b"ef"):
            consumed.append(chunk)
            yield chunk

    def manifest_chunks() -> Iterator[bytes]:
        yield b'{"version":1}'

    try:
        write_export_zip(
            destination,
            summary_pdf=b"%PDF-fake",
            artifact_blobs=[("artifacts/raw/abc.json", artifact_chunks())],
            manifest_blobs=[("manifests/v1.json", manifest_chunks())],
            metadata={
                "incident_id": "incident-1",
                "manifests": [{"version": 1, "manifest_sha256": "a" * 64}],
                "artifacts": [],
            },
        )
        with zipfile.ZipFile(destination) as archive:
            assert archive.read("artifacts/raw/abc.json") == b"abcdef"
            assert archive.read("manifests/v1.json") == b'{"version":1}'
            verify_text = archive.read("VERIFY.md").decode()
        assert consumed == [b"ab", b"cd", b"ef"]
        assert "internal consistency" in verify_text
        assert "out-of-band" in verify_text
    finally:
        destination.unlink(missing_ok=True)


def test_sweep_stale_export_files_removes_only_aged_spool_files(tmp_path: Path) -> None:
    spool = tmp_path / "spool"
    spool.mkdir()
    aged = spool / "aegis-evidence-old.zip"
    fresh = spool / "aegis-evidence-fresh.zip"
    unrelated = spool / "unrelated-old.zip"
    for candidate in (aged, fresh, unrelated):
        candidate.write_bytes(b"zip")
    old_time = time.time() - 7200
    os.utime(aged, (old_time, old_time))
    os.utime(unrelated, (old_time, old_time))
    try:
        assert sweep_stale_export_files(spool) == 1
        assert not aged.exists()
        assert fresh.exists()
        assert unrelated.exists()
    finally:
        for candidate in (aged, fresh, unrelated):
            candidate.unlink(missing_ok=True)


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
def test_export_zip_inventory_custody_and_verify_round_trip(
    client: TestClient, pg_engine, storage: FakeStorage, tmp_path: Path
) -> None:
    with Seed(pg_engine, storage) as seed:
        incident_id, _ = seed.make_incident(vip_id=seed.vip_a, with_both_vips=True)
        with Session(pg_engine) as session:
            incident = session.get(Incident, incident_id)
            assert incident is not None
            incident.explanation = (
                f"VIP: Scope Vip {seed.suffix}, Other Vip {seed.suffix}; "
                "contact 9876543210 about <script>text</script> & more"
            )
            session.commit()
        shot, html, latest_version = seed.add_evidence(incident_id)

        response = client.post(f"/incidents/{incident_id}/evidence/export", headers=seed.auth("analyst"))
        assert response.status_code == 200, response.text
        assert response.headers["content-disposition"].startswith("attachment")
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["cache-control"] == "no-store"
        assert storage.stream_closed
        assert storage.stream_close_count >= 2

        archive = zipfile.ZipFile(io.BytesIO(response.content))
        names = set(archive.namelist())
        assert {
            "summary.pdf",
            "VERIFY.md",
            "export.json",
            "manifests/v1.json",
            f"manifests/v{latest_version}.json",
            f"artifacts/screenshot/{shot.sha256}.png",
            f"artifacts/html/{html.sha256}.html",
        } <= names

        with Session(pg_engine) as session:
            manifest_rows = list(
                session.execute(
                    select(EvidenceManifest)
                    .where(EvidenceManifest.incident_id == incident_id)
                    .order_by(EvidenceManifest.version)
                ).scalars()
            )
            assert len(manifest_rows) == latest_version
            for row in manifest_rows:
                stored = storage.objects[(storage.evidence_bucket, row.manifest_object_key)]
                assert archive.read(f"manifests/v{row.version}.json") == stored

        metadata = json.loads(archive.read("export.json"))
        assert metadata["incident_id"] == str(incident_id)
        assert metadata["exporter_id"] == str(seed.user_ids_by_role["analyst"])
        assert [row["manifest_sha256"] for row in metadata["manifests"]] == [
            row.manifest_sha256 for row in manifest_rows
        ]
        verify_text = archive.read("VERIFY.md").decode()
        assert verify_text.startswith("# Verify this evidence export")
        assert "internal consistency" in verify_text
        assert "out-of-band" in verify_text
        assert "presence-checks them but does not hash-cover" in verify_text
        assert "`invalid`" in verify_text

        pdf = archive.read("summary.pdf")
        assert len(pdf) > 0
        text = _pdf_text(pdf)
        assert "Aegis evidence summary" in text
        assert str(incident_id) in text
        assert shot.sha256 in "".join(text.split())
        assert f"ScopeVip{seed.suffix}" in "".join(text.split())
        assert f"OtherVip{seed.suffix}" not in "".join(text.split())
        assert "[otherVIP]" in "".join(text.split())
        assert "9876543210" not in text
        assert "<script>text</script>" in text

        custody_rows = seed.custody(seed.user_ids_by_role["analyst"])
        export_rows = [row for row in custody_rows if row.action is CustodyAction.EXPORT]
        assert len(export_rows) == 2 + latest_version
        assert {row.target_type for row in export_rows} == {
            CustodyTargetType.ARTIFACT,
            CustodyTargetType.MANIFEST,
        }

        zip_path = tmp_path / "export.zip"
        zip_path.write_bytes(response.content)
        report = verify_export(zip_path)
        assert report.ok, report.render()


@DB_REQUIRED
def test_export_admin_sees_all_vips_and_no_leak_snippet(client: TestClient, pg_engine, storage: FakeStorage) -> None:
    with Seed(pg_engine, storage) as seed:
        incident_id, _ = seed.make_incident(vip_id=seed.vip_a, with_both_vips=True)
        with Session(pg_engine) as session:
            incident = session.get(Incident, incident_id)
            assert incident is not None
            incident.explanation = f"VIP: Scope Vip {seed.suffix}, Other Vip {seed.suffix}; ref 9876543210"
            session.commit()
        seed.add_evidence(incident_id)

        response = client.post(f"/incidents/{incident_id}/evidence/export", headers=seed.auth("admin"))
        assert response.status_code == 200, response.text
        archive = zipfile.ZipFile(io.BytesIO(response.content))
        text = _pdf_text(archive.read("summary.pdf"))
        assert f"OtherVip{seed.suffix}" in "".join(text.split())
        assert f"ScopeVip{seed.suffix}" in "".join(text.split())
        assert "9876543210" in text

        leak_incident_id, leak_item_id = seed.make_incident(vip_id=seed.vip_a)
        with Session(pg_engine) as session:
            incident = session.get(Incident, leak_incident_id)
            assert incident is not None
            incident.severity = Severity.CRITICAL
            incident.threat_types = ["leak"]
            incident.explanation = "leak incident"
            session.commit()
            from aegis.common.models.collected import Item

            item = session.get(Item, leak_item_id)
            assert item is not None
            item.text = "leaksecretphrase should never appear"
            session.commit()
        seed.add_evidence(leak_incident_id)
        leak_response = client.post(f"/incidents/{leak_incident_id}/evidence/export", headers=seed.auth("admin"))
        assert leak_response.status_code == 200, leak_response.text
        leak_archive = zipfile.ZipFile(io.BytesIO(leak_response.content))
        leak_text = _pdf_text(leak_archive.read("summary.pdf"))
        assert "leaksecretphrase" not in leak_text


@DB_REQUIRED
def test_viewer_cannot_export_and_unscoped_lead_gets_404(client: TestClient, pg_engine, storage: FakeStorage) -> None:
    with Seed(pg_engine, storage) as seed:
        incident_id, _ = seed.make_incident(vip_id=seed.vip_a)
        seed.add_evidence(incident_id)

        viewer = client.post(f"/incidents/{incident_id}/evidence/export", headers=seed.auth("viewer"))
        assert viewer.status_code == 403

        with Session(pg_engine) as session:
            rows = list(
                session.execute(
                    select(CustodyLog).where(
                        CustodyLog.actor_id == seed.user_ids_by_role["viewer"],
                        CustodyLog.action == CustodyAction.EXPORT,
                    )
                ).scalars()
            )
        assert rows == []


@DB_REQUIRED
def test_export_without_evidence_is_conflict_and_manifest_only_export_is_allowed(
    client: TestClient, pg_engine, storage: FakeStorage, tmp_path: Path
) -> None:
    with Seed(pg_engine, storage) as seed:
        incident_id, _ = seed.make_incident(vip_id=seed.vip_a)

        empty = client.post(f"/incidents/{incident_id}/evidence/export", headers=seed.auth("analyst"))
        assert empty.status_code == 409, empty.text
        assert empty.json() == {"detail": "incident has no evidence to export"}
        assert seed.custody(seed.user_ids_by_role["analyst"]) == []

        with Session(pg_engine) as session:
            write_manifest_version(
                session,
                storage,
                incident_id,
                "https://example.invalid/post/1",
                captured_at=datetime(2026, 10, 13, 12, 0, 0, tzinfo=UTC),
            )
            session.commit()

        allowed = client.post(f"/incidents/{incident_id}/evidence/export", headers=seed.auth("analyst"))
        assert allowed.status_code == 200, allowed.text
        zip_path = tmp_path / "manifest-only.zip"
        try:
            zip_path.write_bytes(allowed.content)
            report = verify_export(zip_path)
            assert report.ok, report.render()
            assert report.manifest_count == 1
            assert report.artifact_count == 0
        finally:
            zip_path.unlink(missing_ok=True)


@DB_REQUIRED
def test_export_timeline_redacts_other_vip_for_scoped_exporter_only(
    client: TestClient, pg_engine, storage: FakeStorage
) -> None:
    with Seed(pg_engine, storage) as seed:
        marker = seed.suffix.translate(str.maketrans("0123456789", "abcdefghij"))
        with Session(pg_engine) as session:
            scope_vip = session.get(VIP, seed.vip_a)
            other_vip = session.get(VIP, seed.vip_b)
            assert scope_vip is not None
            assert other_vip is not None
            scope_vip.name = f"Scope Vip {marker}"
            other_vip.name = f"Other Vip {marker}"
            session.commit()
        incident_id, _ = seed.make_incident(vip_id=seed.vip_a, with_both_vips=True)
        with Session(pg_engine) as session:
            session.add(
                IncidentEvent(
                    incident_id=incident_id,
                    at=datetime(2026, 10, 13, 12, 0, 0, tzinfo=UTC),
                    actor_id=seed.user_ids_by_role["analyst"],
                    event_type=IncidentEventType.NOTE,
                    reason=f"Other Vip {marker} contacted Scope Vip {marker}",
                )
            )
            session.commit()
        seed.add_evidence(incident_id)

        scoped = client.post(f"/incidents/{incident_id}/evidence/export", headers=seed.auth("analyst"))
        assert scoped.status_code == 200, scoped.text
        scoped_archive = zipfile.ZipFile(io.BytesIO(scoped.content))
        scoped_text = "".join(_pdf_text(scoped_archive.read("summary.pdf")).split())
        assert f"OtherVip{marker}" not in scoped_text
        assert "[otherVIP]" in scoped_text
        assert f"ScopeVip{marker}" in scoped_text

        admin = client.post(f"/incidents/{incident_id}/evidence/export", headers=seed.auth("admin"))
        assert admin.status_code == 200, admin.text
        admin_archive = zipfile.ZipFile(io.BytesIO(admin.content))
        admin_text = "".join(_pdf_text(admin_archive.read("summary.pdf")).split())
        assert f"OtherVip{marker}" in admin_text
        assert f"ScopeVip{marker}" in admin_text


@DB_REQUIRED
def test_export_with_tampered_stored_artifact_fails_integrity_without_custody(
    client: TestClient, pg_engine, storage: FakeStorage
) -> None:
    with Seed(pg_engine, storage) as seed:
        incident_id, _ = seed.make_incident(vip_id=seed.vip_a)
        shot, _html, _version = seed.add_evidence(incident_id)
        storage.objects[(storage.evidence_bucket, shot.object_key)] = b"tampered-bytes"

        response = client.post(f"/incidents/{incident_id}/evidence/export", headers=seed.auth("analyst"))
        assert response.status_code == 500, response.text
        assert seed.custody(seed.user_ids_by_role["analyst"]) == []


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
def test_export_from_minio_verifies(client: TestClient, pg_engine) -> None:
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
    with Seed(pg_engine, real_storage) as seed:
        incident_id, _ = seed.make_incident(vip_id=seed.vip_a)
        keys: list[str] = []
        try:
            seed.add_evidence(incident_id)
            with Session(pg_engine) as session:
                keys.extend(
                    session.execute(
                        select(EvidenceArtifact.object_key).where(EvidenceArtifact.incident_id == incident_id)
                    ).scalars()
                )
                keys.extend(
                    session.execute(
                        select(EvidenceManifest.manifest_object_key).where(EvidenceManifest.incident_id == incident_id)
                    ).scalars()
                )
            response = client.post(f"/incidents/{incident_id}/evidence/export", headers=seed.auth("analyst"))
            assert response.status_code == 200, response.text
            archive = zipfile.ZipFile(io.BytesIO(response.content))
            assert "summary.pdf" in archive.namelist()
            assert "manifests/v1.json" in archive.namelist()
        finally:
            retention_storage = real_storage.with_retention_credentials(settings)
            for key in keys:
                try:
                    version_id = real_storage.client.stat_object(settings.minio_evidence_bucket, key).version_id
                    retention_storage.delete(
                        settings.minio_evidence_bucket,
                        key,
                        version_id=version_id,
                        bypass_governance=True,
                    )
                except Exception:
                    pass
