"""Evidence listing, downloads, manifest reads, and ZIP export."""

from __future__ import annotations

import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, Query, Response
from fastapi.responses import FileResponse, StreamingResponse
from sqlalchemy.orm import Session
from starlette.background import BackgroundTask

from aegis.api import schemas
from aegis.api.dependencies import get_current_user, require_role
from aegis.api.services.evidence import EvidenceService
from aegis.common.db import get_session
from aegis.common.models.enums import UserRole
from aegis.common.models.ops import User
from aegis.common.storage import ObjectStorage, get_object_storage


def _no_store_cache(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


router = APIRouter(tags=["evidence"], dependencies=[Depends(_no_store_cache)])

ExportRoles = Depends(require_role(UserRole.ANALYST, UserRole.LEAD, UserRole.ADMIN))


def get_evidence_service(
    session: Session = Depends(get_session),
    storage: ObjectStorage = Depends(get_object_storage),
) -> EvidenceService:
    return EvidenceService(session, storage)


def _remove_file(path: str) -> None:
    Path(path).unlink(missing_ok=True)


@router.get("/incidents/{incident_id}/evidence", response_model=schemas.EvidenceDetailResponse)
def list_evidence(
    incident_id: uuid.UUID,
    response: Response,
    user: User = Depends(get_current_user),
    service: EvidenceService = Depends(get_evidence_service),
) -> schemas.EvidenceDetailResponse:
    response.headers["Cache-Control"] = "no-store"
    incident, artifacts, manifests, captures = service.list_evidence(user, incident_id)
    return schemas.EvidenceDetailResponse(
        incident_id=incident.id,
        artifacts=[schemas.EvidenceArtifactRead.model_validate(row) for row in artifacts],
        manifests=[schemas.EvidenceManifestRead.model_validate(row) for row in manifests],
        captures=[schemas.EvidenceCaptureRead.model_validate(row) for row in captures],
    )


@router.get("/evidence/artifacts/{artifact_id}")
def download_artifact(
    artifact_id: uuid.UUID,
    disposition: str = Query(default="attachment", pattern="^(inline|attachment)$"),
    user: User = Depends(get_current_user),
    service: EvidenceService = Depends(get_evidence_service),
) -> Response:
    result = service.download_artifact(user, artifact_id, disposition)
    return StreamingResponse(
        result.stream,
        media_type=result.content_type,
        headers={
            "Content-Disposition": f'attachment; filename="{result.filename}"',
            "Content-Length": str(result.size),
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.get("/evidence/manifests/{incident_id}/{version}")
def download_manifest(
    incident_id: uuid.UUID,
    version: int,
    user: User = Depends(get_current_user),
    service: EvidenceService = Depends(get_evidence_service),
) -> Response:
    result = service.download_manifest(user, incident_id, version)
    manifest = result.manifest
    filename = f"manifest-v{version}-{manifest.manifest_sha256[:12]}.json"
    return Response(
        content=result.data,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.post("/incidents/{incident_id}/evidence/export")
def export_evidence(
    incident_id: uuid.UUID,
    user: User = ExportRoles,
    service: EvidenceService = Depends(get_evidence_service),
) -> FileResponse:
    result = service.export_incident(user, incident_id)
    return FileResponse(
        result.path,
        media_type="application/zip",
        filename=result.filename,
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
        background=BackgroundTask(_remove_file, str(result.path)),
    )
