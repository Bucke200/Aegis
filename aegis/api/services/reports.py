"""Impersonation report package generation, reusing the WP-09 export ZIP."""

from __future__ import annotations

import os
import tempfile
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.api.dependencies import scoped_vip_ids
from aegis.api.services.evidence import (
    SNIPPET_MAX_CHARS,
    EvidenceNotFoundError,
    _HashingStream,
)
from aegis.api.services.incidents import IncidentNotFoundError, IncidentService
from aegis.common.config import Settings, get_settings
from aegis.common.logging import get_logger
from aegis.common.masking import mask_text, redact_vip_names, scoped_vip_names
from aegis.common.models.collected import Account, Item
from aegis.common.models.enums import CustodyAction, EvidenceKind, IncidentStatus, IncidentSubject
from aegis.common.models.incidents import Detection, IncidentItem
from aegis.common.models.ops import EvidenceArtifact, EvidenceManifest, User
from aegis.common.models.reference import VIP, OfficialAccount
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
    format_timestamp,
    manifest_entry_name,
    sweep_stale_export_files,
    write_export_zip,
)
from aegis.evidence.manifest import format_rfc3339
from aegis.evidence.report import (
    AttachedItemReport,
    DetectionReport,
    ProfileReport,
    avatar_fallback_label,
    avatar_thumbnail,
    build_report_pdf,
)

_log = get_logger("aegis.reports")

IMPERSONATION_DETECTOR = "impersonation"
REPORTABLE_STATUSES = frozenset({IncidentStatus.UNDER_REVIEW, IncidentStatus.ESCALATED})


class ReportNotReadyError(RuntimeError):
    """Raised when an incident is not an available confirmed account incident."""


class ReportIntegrityError(RuntimeError):
    """Raised when stored bytes do not match their recorded SHA-256."""


@dataclass(frozen=True, slots=True)
class ReportResult:
    path: Path
    filename: str


class ReportService:
    """Generate a report package ZIP for a confirmed account incident."""

    def __init__(self, session: Session, storage: ObjectStorage, settings: Settings | None = None) -> None:
        self.session = session
        self.storage = storage
        self.settings = settings if settings is not None else get_settings()

    def generate(self, user: User, incident_id: uuid.UUID) -> ReportResult:
        incidents = IncidentService(self.session)
        try:
            incident = incidents.get_incident(user, incident_id)
        except IncidentNotFoundError:
            _log.warning("report_not_found", incident_id=str(incident_id), reason="out_of_scope")
            raise EvidenceNotFoundError("evidence not found") from None
        if incident.subject_type is not IncidentSubject.ACCOUNT:
            raise ReportNotReadyError("report package requires an account incident")
        if incident.status not in REPORTABLE_STATUSES or incident.impersonation_confirmed_at is None:
            raise ReportNotReadyError("report package is not available")

        scopes = scoped_vip_ids(self.session, user)
        hidden_names, visible_names = scoped_vip_names(self.session, scopes) if scopes is not None else ([], [])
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
        if not manifests:
            raise ReportNotReadyError("report package is not available")

        latest = manifests[-1]
        latest_data = self.storage.get_bytes(self.storage.evidence_bucket, latest.manifest_object_key)
        if sha256_hex(latest_data) != latest.manifest_sha256:
            raise ReportIntegrityError("manifest bytes do not match their recorded SHA-256")

        account = self.session.get(Account, incident.account_id) if incident.account_id is not None else None
        subject_vip = self.session.get(VIP, incident.subject_vip_id) if incident.subject_vip_id is not None else None
        officials = list(
            self.session.execute(
                select(OfficialAccount)
                .where(OfficialAccount.vip_id == incident.subject_vip_id)
                .order_by(OfficialAccount.source, OfficialAccount.platform_account_id)
            )
            .scalars()
            .all()
        )
        detection_row = self.session.execute(
            select(Detection)
            .where(
                Detection.detector == IMPERSONATION_DETECTOR,
                Detection.account_id == incident.account_id,
                Detection.vip_id == incident.subject_vip_id,
            )
            .order_by(Detection.created_at.desc(), Detection.id.desc())
            .limit(1)
        ).scalar_one_or_none()

        attached_rows = list(
            self.session.execute(
                select(IncidentItem)
                .where(IncidentItem.incident_id == incident_id)
                .order_by(IncidentItem.attached_at, IncidentItem.item_id)
            )
            .scalars()
            .all()
        )
        attached_items_by_id: dict[uuid.UUID, Item] = {}
        if attached_rows:
            attached_ids = [row.item_id for row in attached_rows]
            attached_items_by_id = {
                row.id: row for row in self.session.execute(select(Item).where(Item.id.in_(attached_ids))).scalars()
            }

        suspect = self._suspect_profile(incident_id, account, scopes, hidden_names, visible_names)
        official_profiles = [
            self._official_profile(official, scopes, hidden_names, visible_names) for official in officials
        ]
        detection = self._detection_report(detection_row, scopes, hidden_names, visible_names)
        attached_reports = self._attached_reports(
            attached_rows, attached_items_by_id, incident.threat_types or [], scopes, hidden_names, visible_names
        )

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

        confirmer = (
            self.session.get(User, incident.impersonation_confirmed_by)
            if incident.impersonation_confirmed_by is not None
            else None
        )
        generated_at = datetime.now(UTC)
        report_pdf = build_report_pdf(
            incident_id=str(incident.id),
            subject_vip=self._scoped_text(
                subject_vip.name if subject_vip is not None else None, scopes, hidden_names, visible_names
            ),
            suspect_handle=suspect.handle,
            severity=incident.severity.value,
            risk_score=incident.risk_score,
            status=incident.status.value,
            created_at=format_rfc3339(incident.created_at),
            confirmed_by=confirmer.email if confirmer is not None else None,
            confirmed_at=format_rfc3339(incident.impersonation_confirmed_at),
            generated_at=format_rfc3339(generated_at),
            suspect=suspect,
            officials=official_profiles,
            detection=detection,
            attached_items=attached_reports,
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
            exported_at=generated_at,
            artifacts=artifact_entries,
            manifests=manifest_entries,
        )

        handle, raw_path = tempfile.mkstemp(prefix=EXPORT_TEMP_PREFIX, suffix=EXPORT_TEMP_SUFFIX)
        os.close(handle)
        path = Path(raw_path)
        try:
            write_export_zip(
                path,
                summary_pdf=report_pdf,
                artifact_blobs=artifact_streams,
                manifest_blobs=manifest_streams,
                metadata=metadata,
            )
            for stream, expected_sha256 in hash_checks:
                if stream.hexdigest != expected_sha256:
                    raise ReportIntegrityError("stored bytes do not match their recorded SHA-256")
        except Exception:
            path.unlink(missing_ok=True)
            self.session.rollback()
            raise
        try:
            self.session.commit()
        except Exception:
            path.unlink(missing_ok=True)
            raise
        return ReportResult(path=path, filename=f"report-package-{incident_id}.zip")

    def _scoped_text(
        self,
        value: str | None,
        scopes: set[uuid.UUID] | None,
        hidden_names: list[str],
        visible_names: list[str],
    ) -> str | None:
        if value is None:
            return None
        if scopes is None:
            return value
        return redact_vip_names(value, hidden_names, visible_names) or value

    def _bio_text(
        self,
        value: str | None,
        scopes: set[uuid.UUID] | None,
        hidden_names: list[str],
        visible_names: list[str],
    ) -> str | None:
        if value is None:
            return None
        if scopes is not None:
            value = mask_text(value)
        return self._scoped_text(value, scopes, hidden_names, visible_names)

    def _read_bounded(self, bucket: str, object_key: str) -> bytes | None:
        max_bytes = self.settings.media_max_image_bytes
        chunks: list[bytes] = []
        total = 0
        try:
            for chunk in self.storage.stream_bytes(bucket, object_key):
                total += len(chunk)
                if total > max_bytes:
                    return None
                chunks.append(chunk)
        except Exception:
            return None
        return b"".join(chunks)

    def _suspect_profile(
        self,
        incident_id: uuid.UUID,
        account: Account | None,
        scopes: set[uuid.UUID] | None,
        hidden_names: list[str],
        visible_names: list[str],
    ) -> ProfileReport:
        if account is None:
            return ProfileReport(
                handle=None,
                display_name=None,
                bio=None,
                followers=None,
                following=None,
                verified=None,
                created_at=None,
                avatar_fallback="?",
            )
        handle = self._scoped_text(account.handle, scopes, hidden_names, visible_names)
        display_name = self._scoped_text(account.display_name, scopes, hidden_names, visible_names)
        avatar_artifact = self.session.execute(
            select(EvidenceArtifact)
            .where(EvidenceArtifact.incident_id == incident_id, EvidenceArtifact.kind == EvidenceKind.AVATAR)
            .order_by(EvidenceArtifact.captured_at.desc(), EvidenceArtifact.sha256.desc())
            .limit(1)
        ).scalar_one_or_none()
        thumb: bytes | None = None
        if avatar_artifact is not None:
            if avatar_artifact.size <= self.settings.media_max_image_bytes:
                thumb = avatar_thumbnail(
                    self._read_bounded(self.storage.evidence_bucket, avatar_artifact.object_key),
                    max_bytes=self.settings.media_max_image_bytes,
                )
        elif account.avatar_object_key:
            thumb = avatar_thumbnail(
                self._read_bounded(self.storage.media_bucket, account.avatar_object_key),
                max_bytes=self.settings.media_max_image_bytes,
            )
        return ProfileReport(
            handle=handle,
            display_name=display_name,
            bio=self._bio_text(account.bio, scopes, hidden_names, visible_names),
            followers=account.followers,
            following=account.following,
            verified=account.verified,
            created_at=format_timestamp(account.created_at_platform) or None,
            self_labels=tuple(
                label
                for label in (
                    self._scoped_text(value, scopes, hidden_names, visible_names)
                    for value in (account.self_labels or [])
                )
                if label
            ),
            profile_url=profile_url_for_source(account.source.value, handle),
            avatar_thumbnail=thumb,
            avatar_fallback=avatar_fallback_label(display_name, handle),
        )

    def _official_profile(
        self,
        official: OfficialAccount,
        scopes: set[uuid.UUID] | None,
        hidden_names: list[str],
        visible_names: list[str],
    ) -> ProfileReport:
        handle = self._scoped_text(official.handle, scopes, hidden_names, visible_names)
        display_name = self._scoped_text(official.display_name, scopes, hidden_names, visible_names)
        thumb: bytes | None = None
        if official.avatar_object_key:
            thumb = avatar_thumbnail(
                self._read_bounded(self.storage.media_bucket, official.avatar_object_key),
                max_bytes=self.settings.media_max_image_bytes,
            )
        return ProfileReport(
            handle=handle,
            display_name=display_name,
            bio=self._bio_text(official.bio, scopes, hidden_names, visible_names),
            followers=None,
            following=None,
            verified=official.verified_at is not None,
            created_at=format_timestamp(official.created_at) or None,
            verified_at=format_timestamp(official.verified_at) or None,
            profile_url=profile_url_for_source(official.source.value, handle),
            avatar_thumbnail=thumb,
            avatar_fallback=avatar_fallback_label(display_name, handle),
        )

    def _detection_report(
        self,
        detection_row: Detection | None,
        scopes: set[uuid.UUID] | None,
        hidden_names: list[str],
        visible_names: list[str],
    ) -> DetectionReport | None:
        if detection_row is None:
            return None
        spans: list[Any] = []
        for span in detection_row.spans or []:
            if isinstance(span, dict):
                updated = dict(span)
                text_value = updated.get("text")
                if isinstance(text_value, str):
                    updated["text"] = self._scoped_text(text_value, scopes, hidden_names, visible_names)
                spans.append(updated)
            elif isinstance(span, str):
                spans.append(self._scoped_text(span, scopes, hidden_names, visible_names))
            else:
                spans.append(span)
        return DetectionReport(
            detector=detection_row.detector,
            model_version=detection_row.model_version,
            score=detection_row.score,
            label=detection_row.label,
            spans=tuple(spans),
            details=dict(detection_row.details or {}),
        )

    def _attached_reports(
        self,
        attached_rows: list[IncidentItem],
        items_by_id: dict[uuid.UUID, Item],
        threat_types: list[str],
        scopes: set[uuid.UUID] | None,
        hidden_names: list[str],
        visible_names: list[str],
    ) -> list[AttachedItemReport]:
        is_leak = "leak" in threat_types
        reports: list[AttachedItemReport] = []
        for row in attached_rows:
            item = items_by_id.get(row.item_id)
            snippet: str | None = None
            if item is not None and item.text and not is_leak:
                masked = mask_text(item.text)
                if scopes is not None:
                    masked = redact_vip_names(masked, hidden_names, visible_names) or masked
                snippet = masked[:SNIPPET_MAX_CHARS]
            reports.append(
                AttachedItemReport(
                    url=self._scoped_text(item.url, scopes, hidden_names, visible_names) if item is not None else None,
                    posted_at=format_timestamp(item.posted_at) if item is not None else None,
                    item_risk=row.item_risk,
                    snippet=snippet,
                )
            )
        return reports
