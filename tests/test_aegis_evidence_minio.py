"""MinIO governance-lock tests for stored evidence.

These run only when ``AEGIS_TEST_MINIO_ENDPOINT`` and the app/retention
credentials are set to a disposable MinIO instance (see
``tests/test_aegis_storage_minio.py``). Tests that also need Postgres skip
without ``AEGIS_TEST_DATABASE_URL`` through the shared fixtures.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime

import pytest
from minio.error import S3Error
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from aegis.common.config import Settings, get_settings
from aegis.common.models.collected import Item
from aegis.common.models.enums import EvidenceKind, IncidentSubject, ItemType, Source
from aegis.common.models.incidents import Incident
from aegis.common.models.ops import AuditLog
from aegis.common.storage import ObjectStorage, evidence_object_key, sha256_hex
from aegis.evidence.retention import RETENTION_BYPASS_ACTION, RetentionService
from aegis.evidence.store import store_artifact, write_manifest_version

pytestmark = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_MINIO_ENDPOINT"),
    reason="AEGIS_TEST_MINIO_ENDPOINT is not set",
)


def _settings() -> Settings:
    return Settings(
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


def _force_delete(storage: ObjectStorage, settings: Settings, key: str, version_id: str | None) -> None:
    try:
        retention_storage = storage.with_retention_credentials(settings)
        retention_storage.delete(
            settings.minio_evidence_bucket,
            key,
            version_id=version_id,
            bypass_governance=True,
        )
    except Exception:
        pass


def test_normal_credential_cannot_delete_locked_objects() -> None:
    settings = _settings()
    storage = ObjectStorage.from_settings(settings)
    storage.ensure_buckets()

    artifact_key = evidence_object_key(uuid.uuid4(), "screenshot", sha256_hex(b"evidence"))
    manifest_key = f"evidence/{uuid.uuid4()}/manifest/v1.json"
    cases = [(artifact_key, b"evidence"), (manifest_key, b"{}")]
    for key, payload in cases:
        version_id: str | None = None
        try:
            storage.put_bytes(settings.minio_evidence_bucket, key, payload, retention_days=1)
            version_id = storage.client.stat_object(settings.minio_evidence_bucket, key).version_id
            assert version_id

            with pytest.raises(S3Error):
                storage.delete(settings.minio_evidence_bucket, key, version_id=version_id)

            assert storage.object_exists(settings.minio_evidence_bucket, key) is True
            assert storage.get_bytes(settings.minio_evidence_bucket, key) == payload
        finally:
            _force_delete(storage, settings, key, version_id)


def test_reput_does_not_destroy_locked_original_version() -> None:
    settings = _settings()
    storage = ObjectStorage.from_settings(settings)
    storage.ensure_buckets()

    key = evidence_object_key(uuid.uuid4(), "screenshot", sha256_hex(b"original"))
    version_ids: list[str] = []
    try:
        storage.put_bytes(settings.minio_evidence_bucket, key, b"original", retention_days=1)
        original_version = storage.client.stat_object(settings.minio_evidence_bucket, key).version_id
        assert original_version
        version_ids.append(original_version)

        try:
            storage.put_bytes(settings.minio_evidence_bucket, key, b"replacement", retention_days=1)
        except S3Error:
            pass
        else:
            replacement_version = storage.client.stat_object(settings.minio_evidence_bucket, key).version_id
            if replacement_version and replacement_version not in version_ids:
                version_ids.append(replacement_version)

        response = storage.client.get_object(settings.minio_evidence_bucket, key, version_id=original_version)
        try:
            assert bytes(response.read()) == b"original"
        finally:
            response.close()
            response.release_conn()
    finally:
        for version_id in version_ids:
            _force_delete(storage, settings, key, version_id)


def test_stored_artifact_and_manifest_are_locked(db_session: Session) -> None:
    settings = _settings()
    storage = ObjectStorage.from_settings(settings)
    storage.ensure_buckets()

    item = Item(
        source=Source.TELEGRAM,
        platform_item_id=uuid.uuid4().hex,
        dedup_key=uuid.uuid4().hex,
        item_type=ItemType.POST,
    )
    db_session.add(item)
    db_session.flush()
    incident = Incident(subject_type=IncidentSubject.ITEM, item_id=item.id, source=Source.TELEGRAM)
    db_session.add(incident)
    db_session.commit()
    incident_id, item_id = incident.id, item.id

    locked_keys: list[tuple[str, str]] = []
    try:
        artifact = store_artifact(
            db_session, storage, incident_id, EvidenceKind.SCREENSHOT, b"locked-shot", "image/png"
        )
        db_session.commit()
        manifest_row = write_manifest_version(
            db_session,
            storage,
            incident_id,
            "https://example.invalid/post/1",
            captured_at=datetime(2026, 10, 13, 12, 0, 0, tzinfo=UTC),
        )
        db_session.commit()

        for key, payload in (
            (artifact.object_key, b"locked-shot"),
            (
                manifest_row.manifest_object_key,
                storage.get_bytes(settings.minio_evidence_bucket, manifest_row.manifest_object_key),
            ),
        ):
            version_id = storage.client.stat_object(settings.minio_evidence_bucket, key).version_id
            assert version_id
            locked_keys.append((key, version_id))
            with pytest.raises(S3Error):
                storage.delete(settings.minio_evidence_bucket, key, version_id=version_id)
            assert storage.get_bytes(settings.minio_evidence_bucket, key) == payload
    finally:
        for key, version_id in locked_keys:
            _force_delete(storage, settings, key, version_id)
        db_session.rollback()
        db_session.execute(delete(Incident).where(Incident.id == incident_id))
        db_session.execute(delete(Item).where(Item.id == item_id))
        db_session.commit()


def test_retention_bypass_delete_is_audited(db_session: Session) -> None:
    if not os.environ.get("AEGIS_TEST_DATABASE_URL"):
        pytest.skip("AEGIS_TEST_DATABASE_URL is not set")

    settings = _settings()
    storage = ObjectStorage.from_settings(settings)
    storage.ensure_buckets()

    key = evidence_object_key(uuid.uuid4(), "screenshot", sha256_hex(b"audited"))
    env_names = (
        "AEGIS_MINIO_ENDPOINT",
        "AEGIS_MINIO_ACCESS_KEY",
        "AEGIS_MINIO_SECRET_KEY",
        "AEGIS_MINIO_SECURE",
        "AEGIS_MINIO_EVIDENCE_BUCKET",
        "AEGIS_MINIO_MEDIA_BUCKET",
        "AEGIS_MINIO_RETENTION_ACCESS_KEY",
        "AEGIS_MINIO_RETENTION_SECRET_KEY",
    )
    saved = {name: os.environ.get(name) for name in env_names}
    os.environ.update(
        {
            "AEGIS_MINIO_ENDPOINT": settings.minio_endpoint,
            "AEGIS_MINIO_ACCESS_KEY": settings.minio_access_key,
            "AEGIS_MINIO_SECRET_KEY": settings.minio_secret_key.get_secret_value(),
            "AEGIS_MINIO_SECURE": "false",
            "AEGIS_MINIO_EVIDENCE_BUCKET": settings.minio_evidence_bucket,
            "AEGIS_MINIO_MEDIA_BUCKET": settings.minio_media_bucket,
            "AEGIS_MINIO_RETENTION_ACCESS_KEY": settings.minio_retention_access_key,
            "AEGIS_MINIO_RETENTION_SECRET_KEY": settings.minio_retention_secret_key.get_secret_value(),
        }
    )
    get_settings.cache_clear()
    try:
        storage.put_bytes(settings.minio_evidence_bucket, key, b"audited", retention_days=1)
        version_id = storage.client.stat_object(settings.minio_evidence_bucket, key).version_id
        assert version_id

        RetentionService(storage).delete_artifact(
            settings.minio_evidence_bucket,
            key,
            reason="governance test",
        )
        assert storage.object_exists(settings.minio_evidence_bucket, key) is False

        rows = list(db_session.execute(select(AuditLog).where(AuditLog.target == key)).scalars().all())
        assert len(rows) == 1
        assert rows[0].action == RETENTION_BYPASS_ACTION
        assert rows[0].details["reason"] == "governance test"
    finally:
        get_settings.cache_clear()
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        get_settings.cache_clear()
        if storage.object_exists(settings.minio_evidence_bucket, key):
            current_version = storage.client.stat_object(settings.minio_evidence_bucket, key).version_id
            _force_delete(storage, settings, key, current_version)
        db_session.rollback()
        db_session.execute(delete(AuditLog).where(AuditLog.target == key))
        db_session.commit()
