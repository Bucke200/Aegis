"""Evidence listing, downloads, and export, scoped through the incident."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.api.dependencies import scoped_vip_ids
from aegis.api.services.incidents import IncidentNotFoundError, IncidentService
from aegis.common.logging import get_logger
from aegis.common.masking import mask_text, redact_vip_names, scoped_vip_names
from aegis.common.models.collected import Account, Item
from aegis.common.models.enums import CustodyAction
from aegis.common.models.incidents import Incident, IncidentEvent
from aegis.common.models.ops import EvidenceArtifact, EvidenceCapture, EvidenceManifest, User
from aegis.common.models.reference import VIP
from aegis.common.storage import ObjectStorage, sha256_hex
from aegis.evidence.capture import profile_url_for_source
from aegis.evidence.custody import record_access
from aegis.evidence.export import (
    EXPORT_TEMP_PREFIX,
    EXPORT_TEMP_SUFFIX,
    ArtifactExportEntry,
    ManifestExportEntry,
    artifact_entry_name,
    build_export_metadata,
    build_summary_pdf,
    content_type_for_kind,
    extension_for_kind,
    format_timestamp,
    manifest_entry_name,
    sweep_stale_export_files,
    write_export_zip,
)
from aegis.evidence.manifest import format_rfc3339

_log = get_logger("aegis.evidence")

SNIPPET_MAX_CHARS = 280


class EvidenceNotFoundError(LookupError):
    """Raised when evidence is missing or outside the caller's scope."""


class EvidenceIntegrityError(RuntimeError):
    """Raised when stored bytes do not match their recorded SHA-256."""


class EvidenceEmptyError(RuntimeError):
    """Raised when an incident has no artifacts or manifests to export."""


class _HashingStream:
    """Hash chunks as they are copied so streamed exports can verify stored bytes."""

    def __init__(self, chunks: Iterator[bytes]) -> None:
        self._chunks = chunks
        self._digest = hashlib.sha256()
        self.total = 0

    def __iter__(self) -> Iterator[bytes]:
        return self

    def __next__(self) -> bytes:
        chunk = next(self._chunks)
        self._digest.update(chunk)
        self.total += len(chunk)
        return chunk

    @property
    def hexdigest(self) -> str:
        return self._digest.hexdigest()


@dataclass(frozen=True, slots=True)
class ArtifactDownload:
    artifact: EvidenceArtifact
    stream: Iterator[bytes]
    size: int
    content_type: str
    filename: str
    action: CustodyAction


@dataclass(frozen=True, slots=True)
class ManifestDownload:
    manifest: EvidenceManifest
    data: bytes


@dataclass(frozen=True, slots=True)
class ExportResult:
    path: Path
    filename: str


class EvidenceService:
    """Evidence access operations; every path enforces incident VIP scope."""

    def __init__(self, session: Session, storage: ObjectStorage) -> None:
        self.session = session
        self.storage = storage

    def list_evidence(
        self, user: User, incident_id: uuid.UUID
    ) -> tuple[Incident, list[EvidenceArtifact], list[EvidenceManifest], list[EvidenceCapture]]:
        incident = IncidentService(self.session).get_incident(user, incident_id)
        artifacts = list(
            self.session.execute(
                select(EvidenceArtifact)
                .where(EvidenceArtifact.incident_id == incident_id)
                .order_by(EvidenceArtifact.captured_at, EvidenceArtifact.kind, EvidenceArtifact.sha256)
            )
            .scalars()
            .all()
        )
        manifests = list(
            self.session.execute(
                select(EvidenceManifest)
                .where(EvidenceManifest.incident_id == incident_id)
                .order_by(EvidenceManifest.version)
            )
            .scalars()
            .all()
        )
        captures = list(
            self.session.execute(
                select(EvidenceCapture)
                .where(EvidenceCapture.incident_id == incident_id)
                .order_by(EvidenceCapture.requested_at.desc())
            )
            .scalars()
            .all()
        )
        return incident, artifacts, manifests, captures

    def _scoped_incident_id(self, user: User, incident_id: uuid.UUID, *, kind: str, target: str) -> uuid.UUID:
        try:
            IncidentService(self.session).get_incident(user, incident_id)
        except IncidentNotFoundError:
            _log.warning("evidence_not_found", incident_id=str(incident_id), reason="out_of_scope", kind=kind)
            raise EvidenceNotFoundError("evidence not found") from None
        return incident_id

    def download_artifact(self, user: User, artifact_id: uuid.UUID, disposition: str) -> ArtifactDownload:
        artifact = self.session.get(EvidenceArtifact, artifact_id)
        if artifact is None:
            _log.warning("evidence_not_found", artifact_id=str(artifact_id), reason="missing")
            raise EvidenceNotFoundError("evidence not found")
        self._scoped_incident_id(user, artifact.incident_id, kind="artifact", target=str(artifact_id))
        action = CustodyAction.VIEW if disposition == "inline" else CustodyAction.DOWNLOAD
        record_access(self.session, user.id, action, artifact_id=artifact.id)
        digest = hashlib.sha256()
        total = 0
        for chunk in self.storage.stream_bytes(self.storage.evidence_bucket, artifact.object_key):
            digest.update(chunk)
            total += len(chunk)
        if digest.hexdigest() != artifact.sha256:
            raise EvidenceIntegrityError("artifact bytes do not match their recorded SHA-256")
        self.session.commit()
        filename = f"{artifact.kind.value}-{artifact.sha256}.{extension_for_kind(artifact.kind)}"
        return ArtifactDownload(
            artifact=artifact,
            stream=self.storage.stream_bytes(self.storage.evidence_bucket, artifact.object_key),
            size=total,
            content_type=content_type_for_kind(artifact.kind),
            filename=filename,
            action=action,
        )

    def download_manifest(self, user: User, incident_id: uuid.UUID, version: int) -> ManifestDownload:
        self._scoped_incident_id(user, incident_id, kind="manifest", target=f"{incident_id}:v{version}")
        manifest = self.session.get(EvidenceManifest, (incident_id, version))
        if manifest is None:
            _log.warning("evidence_not_found", incident_id=str(incident_id), version=version, reason="missing")
            raise EvidenceNotFoundError("evidence not found")
        record_access(self.session, user.id, CustodyAction.VIEW, manifest=(incident_id, version))
        data = self.storage.get_bytes(self.storage.evidence_bucket, manifest.manifest_object_key)
        if sha256_hex(data) != manifest.manifest_sha256:
            raise EvidenceIntegrityError("manifest bytes do not match their recorded SHA-256")
        self.session.commit()
        return ManifestDownload(manifest=manifest, data=data)

    def export_incident(self, user: User, incident_id: uuid.UUID) -> ExportResult:
        incidents = IncidentService(self.session)
        try:
            incident = incidents.get_incident(user, incident_id)
        except IncidentNotFoundError:
            _log.warning("evidence_not_found", incident_id=str(incident_id), reason="out_of_scope", kind="export")
            raise EvidenceNotFoundError("evidence not found") from None
        view = incidents.view_for(user, incident)
        scopes = scoped_vip_ids(self.session, user)
        sweep_stale_export_files()

        artifacts = list(
            self.session.execute(
                select(EvidenceArtifact)
                .where(EvidenceArtifact.incident_id == incident_id)
                .order_by(EvidenceArtifact.captured_at, EvidenceArtifact.kind, EvidenceArtifact.sha256)
            )
            .scalars()
            .all()
        )
        manifests = list(
            self.session.execute(
                select(EvidenceManifest)
                .where(EvidenceManifest.incident_id == incident_id)
                .order_by(EvidenceManifest.version)
            )
            .scalars()
            .all()
        )
        if not artifacts and not manifests:
            raise EvidenceEmptyError("incident has no evidence to export")
        events = list(
            self.session.execute(
                select(IncidentEvent).where(IncidentEvent.incident_id == incident_id).order_by(IncidentEvent.at)
            )
            .scalars()
            .all()
        )
        item = self.session.get(Item, incident.item_id) if incident.item_id is not None else None
        account_id = incident.account_id
        if account_id is None and item is not None:
            account_id = item.account_id
        account = self.session.get(Account, account_id) if account_id is not None else None

        artifact_entries: list[ArtifactExportEntry] = []
        artifact_streams: list[tuple[str, _HashingStream]] = []
        hash_checks: list[tuple[_HashingStream, str]] = []
        for artifact in artifacts:
            entry = artifact_entry_name(artifact.kind, artifact.sha256)
            artifact_entries.append(
                ArtifactExportEntry(
                    kind=artifact.kind.value,
                    sha256=artifact.sha256,
                    size=artifact.size,
                    captured_at=format_timestamp(artifact.captured_at),
                    entry=entry,
                )
            )
            stream = _HashingStream(self.storage.stream_bytes(self.storage.evidence_bucket, artifact.object_key))
            artifact_streams.append((entry, stream))
            hash_checks.append((stream, artifact.sha256))

        manifest_entries: list[ManifestExportEntry] = []
        manifest_streams: list[tuple[str, _HashingStream]] = []
        latest_source_url: str | None = None
        for manifest in manifests:
            entry = manifest_entry_name(manifest.version)
            manifest_entries.append(
                ManifestExportEntry(
                    version=manifest.version,
                    manifest_sha256=manifest.manifest_sha256,
                    prev_manifest_sha256=manifest.prev_manifest_sha256,
                    created_at=format_timestamp(manifest.created_at),
                    entry=entry,
                )
            )
            stream = _HashingStream(
                self.storage.stream_bytes(self.storage.evidence_bucket, manifest.manifest_object_key)
            )
            manifest_streams.append((entry, stream))
            hash_checks.append((stream, manifest.manifest_sha256))
        if manifests:
            latest = manifests[-1]
            data = self.storage.get_bytes(self.storage.evidence_bucket, latest.manifest_object_key)
            if sha256_hex(data) != latest.manifest_sha256:
                raise EvidenceIntegrityError("manifest bytes do not match their recorded SHA-256")
            try:
                parsed = json.loads(data)
            except (UnicodeDecodeError, ValueError):
                parsed = None
            if isinstance(parsed, dict):
                source_value = parsed.get("source_url")
                latest_source_url = source_value if isinstance(source_value, str) else None

        source_url = item.url if item is not None else None
        if source_url is None and account is not None:
            source_url = profile_url_for_source(account.source.value, account.handle)
        if source_url is None:
            source_url = latest_source_url

        explanation = view.explanation or ""
        if scopes is not None:
            explanation = mask_text(explanation)
        snippet: str | None = None
        if item is not None and item.text and "leak" not in (incident.threat_types or []):
            snippet = mask_text(item.text)[:SNIPPET_MAX_CHARS]

        vip_names: list[str] = []
        if view.vip_ids:
            name_by_id: dict[uuid.UUID, str] = {}
            for vip_id, name in self.session.execute(select(VIP.id, VIP.name).where(VIP.id.in_(view.vip_ids))).all():
                name_by_id[vip_id] = name
            vip_names = [name_by_id[vip_id] for vip_id in view.vip_ids if vip_id in name_by_id]

        hidden_names, visible_names = scoped_vip_names(self.session, scopes) if scopes is not None else ([], [])
        event_lines: list[str] = []
        for event in events:
            line = f"{format_rfc3339(event.at)} {event.event_type.value}"
            if event.reason:
                reason = mask_text(event.reason)
                if scopes is not None:
                    reason = redact_vip_names(reason, hidden_names, visible_names) or reason
                line = f"{line} {reason}"
            event_lines.append(line)

        summary_pdf = build_summary_pdf(
            incident_id=str(incident.id),
            status=incident.status.value,
            severity=incident.severity.value,
            created_at=format_rfc3339(incident.created_at),
            source_url=source_url,
            vip_names=vip_names,
            explanation=explanation,
            threat_types=list(incident.threat_types or []),
            risk_score=incident.risk_score,
            snippet=snippet,
            events=event_lines,
            artifacts=artifact_entries,
            manifests=manifest_entries,
        )

        for artifact in artifacts:
            record_access(self.session, user.id, CustodyAction.EXPORT, artifact_id=artifact.id)
        for manifest in manifests:
            record_access(
                self.session,
                user.id,
                CustodyAction.EXPORT,
                manifest=(incident_id, manifest.version),
            )

        metadata = build_export_metadata(
            incident_id=str(incident_id),
            exporter_id=str(user.id),
            exporter_email=user.email,
            exported_at=datetime.now(UTC),
            artifacts=artifact_entries,
            manifests=manifest_entries,
        )

        handle, raw_path = tempfile.mkstemp(prefix=EXPORT_TEMP_PREFIX, suffix=EXPORT_TEMP_SUFFIX)
        os.close(handle)
        path = Path(raw_path)
        try:
            write_export_zip(
                path,
                summary_pdf=summary_pdf,
                artifact_blobs=artifact_streams,
                manifest_blobs=manifest_streams,
                metadata=metadata,
            )
            for stream, expected_sha256 in hash_checks:
                if stream.hexdigest != expected_sha256:
                    raise EvidenceIntegrityError("stored bytes do not match their recorded SHA-256")
        except Exception:
            path.unlink(missing_ok=True)
            raise
        try:
            self.session.commit()
        except Exception:
            path.unlink(missing_ok=True)
            raise
        return ExportResult(path=path, filename=f"evidence-{incident_id}.zip")
