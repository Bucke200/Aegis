"""Postgres-backed evidence store, manifest chain, and custody tests.

These run only when ``AEGIS_TEST_DATABASE_URL`` is set (see conftest). Storage
is an in-memory fake implementing the ``ObjectStorage`` surface the store
uses, so the chain and locking behaviour are exercised against Postgres
without MinIO; MinIO governance locking is covered separately.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import Engine, delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegis.common.models.collected import Item
from aegis.common.models.enums import (
    CustodyAction,
    CustodyTargetType,
    EvidenceKind,
    IncidentSubject,
    ItemType,
    Source,
)
from aegis.common.models.incidents import Incident
from aegis.common.models.ops import AuditLog, CustodyLog, EvidenceArtifact, EvidenceManifest, User
from aegis.common.storage import StoredObject, sha256_hex
from aegis.evidence.custody import record_access
from aegis.evidence.manifest import canonical_manifest_bytes
from aegis.evidence.store import store_artifact, write_manifest_version

SOURCE_URL = "https://example.invalid/post/1"


class FakeStorage:
    """In-memory ObjectStorage stand-in recording every put."""

    def __init__(self) -> None:
        self.evidence_bucket = "aegis-evidence"
        self.media_bucket = "aegis-media"
        self.objects: dict[tuple[str, str], bytes] = {}
        self.puts: list[tuple[str, str]] = []
        self._lock = threading.Lock()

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
            self.puts.append((bucket, object_key))
        return StoredObject(bucket=bucket, object_key=object_key, sha256=sha256_hex(data), size=len(data))

    def get_bytes(self, bucket: str, object_key: str) -> bytes:
        return self.objects[(bucket, object_key)]


def _create_incident(session: Session) -> tuple[uuid.UUID, uuid.UUID]:
    item = Item(
        source=Source.TELEGRAM,
        platform_item_id=uuid.uuid4().hex,
        dedup_key=uuid.uuid4().hex,
        item_type=ItemType.POST,
    )
    session.add(item)
    session.flush()
    incident = Incident(
        subject_type=IncidentSubject.ITEM,
        item_id=item.id,
        source=Source.TELEGRAM,
    )
    session.add(incident)
    session.commit()
    return incident.id, item.id


def _create_user(session: Session) -> uuid.UUID:
    user = User(email=f"custody-{uuid.uuid4().hex[:12]}@example.invalid", password_hash="x")
    session.add(user)
    session.commit()
    return user.id


def _cleanup(
    session: Session,
    *,
    incident_id: uuid.UUID | None = None,
    item_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
) -> None:
    session.rollback()
    if user_id is not None:
        session.execute(delete(AuditLog).where(AuditLog.actor_id == user_id))
    if incident_id is not None:
        session.execute(delete(Incident).where(Incident.id == incident_id))
    if item_id is not None:
        session.execute(delete(Item).where(Item.id == item_id))
    if user_id is not None:
        session.execute(delete(User).where(User.id == user_id))
    session.commit()


def test_three_manifest_versions_chain(db_session: Session) -> None:
    storage = FakeStorage()
    incident_id, item_id = _create_incident(db_session)
    try:
        first = store_artifact(db_session, storage, incident_id, EvidenceKind.SCREENSHOT, b"shot-1", "image/png")
        db_session.commit()
        manifest_one = write_manifest_version(
            db_session,
            storage,
            incident_id,
            SOURCE_URL,
            captured_at=datetime(2026, 10, 13, 12, 0, 0, tzinfo=UTC),
        )
        db_session.commit()

        second = store_artifact(db_session, storage, incident_id, EvidenceKind.HTML, b"<html>two</html>", "text/html")
        db_session.commit()
        manifest_two = write_manifest_version(
            db_session,
            storage,
            incident_id,
            SOURCE_URL,
            captured_at=datetime(2026, 10, 13, 12, 5, 0, tzinfo=UTC),
        )
        db_session.commit()

        third = store_artifact(db_session, storage, incident_id, EvidenceKind.RAW, b'{"raw": true}', "application/json")
        db_session.commit()
        manifest_three = write_manifest_version(
            db_session,
            storage,
            incident_id,
            SOURCE_URL,
            captured_at=datetime(2026, 10, 13, 12, 10, 0, tzinfo=UTC),
        )
        db_session.commit()

        manifests = list(
            db_session.execute(
                select(EvidenceManifest)
                .where(EvidenceManifest.incident_id == incident_id)
                .order_by(EvidenceManifest.version)
            )
            .scalars()
            .all()
        )
        assert [m.version for m in manifests] == [1, 2, 3]
        assert manifests[0].prev_manifest_sha256 is None
        assert manifests[1].prev_manifest_sha256 == manifests[0].manifest_sha256
        assert manifests[2].prev_manifest_sha256 == manifests[1].manifest_sha256
        assert (manifest_one.version, manifest_two.version, manifest_three.version) == (1, 2, 3)
        assert manifests[0].manifest_object_key == f"evidence/{incident_id}/manifest/v1.json"

        artifact_shas = {first.sha256, second.sha256, third.sha256}
        expected_counts = [1, 2, 3]
        for manifest_row, expected_count in zip(manifests, expected_counts, strict=True):
            stored = storage.get_bytes(storage.evidence_bucket, manifest_row.manifest_object_key)
            assert sha256_hex(stored) == manifest_row.manifest_sha256
            parsed = json.loads(stored)
            assert canonical_manifest_bytes(parsed) == stored
            assert parsed["version"] == manifest_row.version
            assert len(parsed["artifacts"]) == expected_count
            assert {entry["sha256"] for entry in parsed["artifacts"]} <= artifact_shas

        by_version = {m.version: m for m in manifests}
        current: EvidenceManifest | None = manifests[-1]
        walked: list[int] = []
        while current is not None:
            walked.append(current.version)
            stored = storage.get_bytes(storage.evidence_bucket, current.manifest_object_key)
            assert sha256_hex(stored) == current.manifest_sha256
            if current.prev_manifest_sha256 is None:
                assert current.version == 1
                current = None
            else:
                previous = by_version[current.version - 1]
                assert current.prev_manifest_sha256 == previous.manifest_sha256
                current = previous
        assert walked == [3, 2, 1]
    finally:
        _cleanup(db_session, incident_id=incident_id, item_id=item_id)


def test_store_artifact_is_idempotent(db_session: Session) -> None:
    storage = FakeStorage()
    incident_id, item_id = _create_incident(db_session)
    try:
        first = store_artifact(db_session, storage, incident_id, EvidenceKind.SCREENSHOT, b"same-bytes", "image/png")
        db_session.commit()
        again = store_artifact(db_session, storage, incident_id, EvidenceKind.SCREENSHOT, b"same-bytes", "image/png")
        db_session.commit()

        assert again.id == first.id
        rows = list(
            db_session.execute(select(EvidenceArtifact).where(EvidenceArtifact.incident_id == incident_id))
            .scalars()
            .all()
        )
        assert len(rows) == 1
        assert storage.puts == [(storage.evidence_bucket, first.object_key)]

        other_kind = store_artifact(db_session, storage, incident_id, EvidenceKind.HTML, b"same-bytes", "text/html")
        db_session.commit()
        assert other_kind.id != first.id
        assert len(storage.puts) == 2
    finally:
        _cleanup(db_session, incident_id=incident_id, item_id=item_id)


def test_tamper_detection_at_store_level(db_session: Session) -> None:
    storage = FakeStorage()
    incident_id, item_id = _create_incident(db_session)
    try:
        artifact = store_artifact(
            db_session, storage, incident_id, EvidenceKind.SCREENSHOT, b"evidence-bytes", "image/png"
        )
        db_session.commit()
        manifest_row = write_manifest_version(
            db_session,
            storage,
            incident_id,
            SOURCE_URL,
            captured_at=datetime(2026, 10, 13, 12, 0, 0, tzinfo=UTC),
        )
        db_session.commit()

        artifact_bytes = storage.get_bytes(storage.evidence_bucket, artifact.object_key)
        assert sha256_hex(artifact_bytes) == artifact.sha256
        tampered_artifact = bytes([artifact_bytes[0] ^ 0x01]) + artifact_bytes[1:]
        assert sha256_hex(tampered_artifact) != artifact.sha256

        manifest_bytes = storage.get_bytes(storage.evidence_bucket, manifest_row.manifest_object_key)
        assert sha256_hex(manifest_bytes) == manifest_row.manifest_sha256
        tampered_manifest = manifest_bytes[:-2] + b"00"
        assert sha256_hex(tampered_manifest) != manifest_row.manifest_sha256

        parsed = json.loads(manifest_bytes)
        parsed["artifacts"][0]["sha256"] = "0" * 64
        assert sha256_hex(canonical_manifest_bytes(parsed)) != manifest_row.manifest_sha256
    finally:
        _cleanup(db_session, incident_id=incident_id, item_id=item_id)


def test_concurrent_manifest_versions_never_fork(db_session: Session, pg_engine: Engine) -> None:
    storage = FakeStorage()
    incident_id, item_id = _create_incident(db_session)
    first_written = threading.Event()
    release_first = threading.Event()
    results: dict[str, int] = {}
    errors: list[str] = []

    def write_first() -> None:
        session = Session(pg_engine)
        try:
            row = write_manifest_version(
                session,
                storage,
                incident_id,
                SOURCE_URL,
                captured_at=datetime(2026, 10, 13, 12, 0, 0, tzinfo=UTC),
            )
            results["first"] = row.version
            first_written.set()
            release_first.wait(timeout=30)
            session.commit()
        except Exception as exc:
            errors.append(f"first: {exc!r}")
            session.rollback()
            first_written.set()
        finally:
            session.close()

    def write_second() -> None:
        first_written.wait(timeout=30)
        session = Session(pg_engine)
        try:
            row = write_manifest_version(
                session,
                storage,
                incident_id,
                SOURCE_URL,
                captured_at=datetime(2026, 10, 13, 12, 1, 0, tzinfo=UTC),
            )
            results["second"] = row.version
            session.commit()
        except Exception as exc:
            errors.append(f"second: {exc!r}")
            session.rollback()
        finally:
            session.close()

    first_thread = threading.Thread(target=write_first, daemon=True)
    second_thread = threading.Thread(target=write_second, daemon=True)
    try:
        first_thread.start()
        second_thread.start()
        assert first_written.wait(timeout=30), f"first writer never reported: {errors}"
        time.sleep(0.5)
        release_first.set()
        first_thread.join(timeout=30)
        second_thread.join(timeout=30)
        assert not first_thread.is_alive()
        assert not second_thread.is_alive()
        assert errors == []
        assert sorted(results.values()) == [1, 2]

        manifests = list(
            db_session.execute(
                select(EvidenceManifest)
                .where(EvidenceManifest.incident_id == incident_id)
                .order_by(EvidenceManifest.version)
            )
            .scalars()
            .all()
        )
        assert [m.version for m in manifests] == [1, 2]
        assert manifests[0].prev_manifest_sha256 is None
        assert manifests[1].prev_manifest_sha256 == manifests[0].manifest_sha256
        for manifest_row in manifests:
            stored = storage.get_bytes(storage.evidence_bucket, manifest_row.manifest_object_key)
            assert sha256_hex(stored) == manifest_row.manifest_sha256
    finally:
        release_first.set()
        first_thread.join(timeout=30)
        second_thread.join(timeout=30)
        _cleanup(db_session, incident_id=incident_id, item_id=item_id)


def test_custody_records_artifact_and_manifest_access(db_session: Session) -> None:
    storage = FakeStorage()
    incident_id, item_id = _create_incident(db_session)
    user_id = _create_user(db_session)
    try:
        artifact = store_artifact(db_session, storage, incident_id, EvidenceKind.SCREENSHOT, b"shot", "image/png")
        db_session.commit()
        view = record_access(db_session, user_id, CustodyAction.VIEW, artifact_id=artifact.id)
        db_session.commit()

        manifest_row = write_manifest_version(
            db_session,
            storage,
            incident_id,
            SOURCE_URL,
            captured_at=datetime(2026, 10, 13, 12, 0, 0, tzinfo=UTC),
        )
        db_session.commit()
        export = record_access(db_session, user_id, CustodyAction.EXPORT, manifest=(incident_id, manifest_row.version))
        db_session.commit()

        assert view.target_type is CustodyTargetType.ARTIFACT
        assert view.artifact_id == artifact.id
        assert export.target_type is CustodyTargetType.MANIFEST
        assert export.manifest_incident_id == incident_id
        assert export.manifest_version == manifest_row.version

        custody_rows = list(db_session.execute(select(CustodyLog).order_by(CustodyLog.at)).scalars().all())
        matching = [row for row in custody_rows if row.actor_id == user_id]
        assert len(matching) == 2

        audit_rows = list(
            db_session.execute(select(AuditLog).where(AuditLog.actor_id == user_id).order_by(AuditLog.at))
            .scalars()
            .all()
        )
        assert [row.action for row in audit_rows] == ["evidence.view", "evidence.export"]
    finally:
        _cleanup(db_session, incident_id=incident_id, item_id=item_id, user_id=user_id)


def test_custody_requires_exactly_one_target(db_session: Session) -> None:
    storage = FakeStorage()
    incident_id, item_id = _create_incident(db_session)
    user_id = _create_user(db_session)
    try:
        artifact = store_artifact(db_session, storage, incident_id, EvidenceKind.SCREENSHOT, b"shot", "image/png")
        db_session.commit()

        with pytest.raises(IntegrityError):
            record_access(
                db_session,
                user_id,
                CustodyAction.VIEW,
                artifact_id=artifact.id,
                manifest=(incident_id, 1),
            )
        db_session.rollback()

        with pytest.raises(IntegrityError):
            record_access(db_session, user_id, CustodyAction.VIEW)
        db_session.rollback()

        db_session.add(
            CustodyLog(
                target_type=CustodyTargetType.ARTIFACT,
                actor_id=user_id,
                action=CustodyAction.VIEW,
            )
        )
        with pytest.raises(IntegrityError):
            db_session.commit()
        db_session.rollback()
    finally:
        _cleanup(db_session, incident_id=incident_id, item_id=item_id, user_id=user_id)
