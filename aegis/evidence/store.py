"""Evidence artifact and manifest storage.

Artifacts are stored idempotently on ``(incident_id, kind, sha256)`` under
governance retention. Manifest versions are allocated while holding the
incident row lock, so concurrent writers chain ``N`` then ``N+1`` and never
fork the chain; a failed commit after the upload can strand an orphan
manifest object under retention, which is preferable to a forked chain.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.common.config import get_settings
from aegis.common.models.enums import EvidenceKind
from aegis.common.models.incidents import Incident
from aegis.common.models.ops import EvidenceArtifact, EvidenceManifest
from aegis.common.storage import ObjectStorage, evidence_object_key, sha256_hex
from aegis.evidence.manifest import build_manifest, canonical_manifest_bytes


def _evidence_kind(kind: EvidenceKind | str) -> EvidenceKind:
    if isinstance(kind, EvidenceKind):
        return kind
    return EvidenceKind(kind)


def store_artifact(
    session: Session,
    storage: ObjectStorage,
    incident_id: uuid.UUID,
    kind: EvidenceKind | str,
    data: bytes,
    content_type: str = "application/octet-stream",
) -> EvidenceArtifact:
    """Store an artifact under governance retention, idempotently.

    Storing the same bytes again for the same incident and kind returns the
    existing row without re-uploading the object.
    """

    evidence_kind = _evidence_kind(kind)
    digest = sha256_hex(data)
    existing = session.execute(
        select(EvidenceArtifact).where(
            EvidenceArtifact.incident_id == incident_id,
            EvidenceArtifact.kind == evidence_kind,
            EvidenceArtifact.sha256 == digest,
        )
    ).scalar_one_or_none()
    if existing is not None:
        return existing

    object_key = evidence_object_key(incident_id, evidence_kind.value, digest)
    storage.put_bytes(
        storage.evidence_bucket,
        object_key,
        data,
        content_type=content_type,
        retention_days=get_settings().evidence_retention_days,
    )
    row = EvidenceArtifact(
        incident_id=incident_id,
        kind=evidence_kind,
        object_key=object_key,
        sha256=digest,
        size=len(data),
    )
    session.add(row)
    session.flush()
    return row


def write_manifest_version(
    session: Session,
    storage: ObjectStorage,
    incident_id: uuid.UUID,
    source_url: str | None,
    captured_at: datetime | None = None,
) -> EvidenceManifest:
    """Write the next manifest version for an incident, chaining the previous hash.

    The incident row is locked with ``SELECT ... FOR UPDATE`` for the whole
    allocation, upload, and insert, so two concurrent writers cannot both
    take the same version. The caller owns the transaction commit.
    ``captured_at`` is injected here at the store boundary when the caller
    does not supply it; the manifest builder itself never computes a time.
    """

    incident = session.execute(
        select(Incident).where(Incident.id == incident_id).with_for_update()
    ).scalar_one_or_none()
    if incident is None:
        raise ValueError(f"incident {incident_id} not found")

    latest = session.execute(
        select(EvidenceManifest)
        .where(EvidenceManifest.incident_id == incident_id)
        .order_by(EvidenceManifest.version.desc())
        .limit(1)
    ).scalar_one_or_none()
    version = latest.version + 1 if latest is not None else 1
    prev_manifest_sha256 = latest.manifest_sha256 if latest is not None else None

    artifacts = (
        session.execute(
            select(EvidenceArtifact)
            .where(EvidenceArtifact.incident_id == incident_id)
            .order_by(EvidenceArtifact.captured_at, EvidenceArtifact.kind, EvidenceArtifact.sha256)
        )
        .scalars()
        .all()
    )
    manifest = build_manifest(
        incident_id=incident_id,
        version=version,
        prev_manifest_sha256=prev_manifest_sha256,
        source_url=source_url,
        captured_at=captured_at if captured_at is not None else datetime.now(UTC),
        artifacts=[
            {
                "kind": artifact.kind,
                "object_key": artifact.object_key,
                "sha256": artifact.sha256,
                "size": artifact.size,
                "captured_at": artifact.captured_at,
            }
            for artifact in artifacts
        ],
    )
    canonical = canonical_manifest_bytes(manifest)
    digest = sha256_hex(canonical)
    object_key = f"evidence/{incident_id}/manifest/v{version}.json"
    storage.put_bytes(
        storage.evidence_bucket,
        object_key,
        canonical,
        content_type="application/json",
        retention_days=get_settings().evidence_retention_days,
    )
    row = EvidenceManifest(
        incident_id=incident_id,
        version=version,
        manifest_object_key=object_key,
        manifest_sha256=digest,
        prev_manifest_sha256=prev_manifest_sha256,
    )
    session.add(row)
    session.flush()
    return row
