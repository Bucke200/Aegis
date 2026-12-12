"""Incident list, detail, workflow, assignment, notes, and bulk actions."""

from __future__ import annotations

import uuid
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Depends, Query, Response, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from starlette.background import BackgroundTask

from aegis.api import schemas
from aegis.api.dependencies import get_current_user, require_role
from aegis.api.services.incidents import IncidentFilters, IncidentService
from aegis.api.services.reports import ReportService
from aegis.common.db import get_session
from aegis.common.models.enums import UserRole
from aegis.common.models.ops import User
from aegis.common.storage import ObjectStorage, get_object_storage

router = APIRouter(prefix="/incidents", tags=["incidents"])

AnalystOrAbove = Depends(require_role(UserRole.ANALYST, UserRole.LEAD, UserRole.ADMIN))


def get_incident_service(session: Session = Depends(get_session)) -> IncidentService:
    return IncidentService(session)


def get_report_service(
    session: Session = Depends(get_session),
    storage: ObjectStorage = Depends(get_object_storage),
) -> ReportService:
    return ReportService(session, storage)


def _remove_file(path: str) -> None:
    Path(path).unlink(missing_ok=True)


def _report_package_response(user: User, incident_id: uuid.UUID, service: ReportService) -> FileResponse:
    result = service.generate(user, incident_id)
    return FileResponse(
        result.path,
        media_type="application/zip",
        filename=result.filename,
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
        background=BackgroundTask(_remove_file, str(result.path)),
    )


@router.get("", response_model=schemas.IncidentListResponse)
def list_incidents(
    user: User = Depends(get_current_user),
    service: IncidentService = Depends(get_incident_service),
    severity: list[str] = Query(default=[]),
    incident_status: list[str] = Query(default=[], alias="status"),
    source: list[str] = Query(default=[]),
    language: list[str] = Query(default=[]),
    vip_id: list[uuid.UUID] = Query(default=[]),
    assignee_id: list[uuid.UUID] = Query(default=[]),
    campaign_id: uuid.UUID | None = None,
    threat_type: list[str] = Query(default=[]),
    created_from: datetime | None = None,
    created_to: datetime | None = None,
    include_merged: bool = False,
    sort: str = Query(default="time", pattern="^(time|severity)$"),
    cursor: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
) -> schemas.IncidentListResponse:
    filters = IncidentFilters(
        severity=severity,
        status=incident_status,
        source=source,
        language=language,
        vip_ids=vip_id,
        assignee_ids=assignee_id,
        campaign_id=campaign_id,
        threat_types=threat_type,
        created_from=created_from,
        created_to=created_to,
        include_merged=include_merged,
    )
    rows, next_cursor = service.list_incidents(user, filters, sort=sort, cursor=cursor, limit=limit)
    return schemas.IncidentListResponse(
        items=[schemas.IncidentRead.model_validate(row) for row in rows],
        next_cursor=next_cursor,
    )


@router.post("/bulk/status", response_model=schemas.BulkStatusResponse)
def bulk_status(
    payload: schemas.BulkStatusRequest,
    user: User = Depends(get_current_user),
    service: IncidentService = Depends(get_incident_service),
) -> schemas.BulkStatusResponse:
    applied, errors = service.bulk_transition(
        user,
        payload.incident_ids,
        payload.status,
        reason=payload.reason,
        outcome=payload.outcome,
    )
    return schemas.BulkStatusResponse(applied=applied, errors=errors)


@router.get("/{incident_id}", response_model=schemas.IncidentDetailResponse)
def get_incident(
    incident_id: uuid.UUID,
    user: User = Depends(get_current_user),
    service: IncidentService = Depends(get_incident_service),
) -> schemas.IncidentDetailResponse:
    detail = service.detail(user, incident_id)
    return schemas.IncidentDetailResponse(
        incident=schemas.IncidentRead.model_validate(detail["incident"]),
        detections=[schemas.DetectionRead.model_validate(row) for row in detail["detections"]],
        account=(schemas.AccountSummary.model_validate(detail["account"]) if detail["account"] else None),
        campaign=(schemas.CampaignSummary.model_validate(detail["campaign"]) if detail["campaign"] else None),
        history=[schemas.IncidentEventRead.model_validate(row) for row in detail["history"]],
        notes=[schemas.IncidentNoteRead.model_validate(row) for row in detail["notes"]],
        evidence=[schemas.EvidenceArtifactRead.model_validate(row) for row in detail["evidence"]],
        attached_items=[schemas.AttachedItemRead.model_validate(row) for row in detail["attached_items"]],
    )


@router.post("/{incident_id}/detections/{detection_id}/reveal", response_model=schemas.RevealResponse)
def reveal_detection(
    incident_id: uuid.UUID,
    detection_id: uuid.UUID,
    payload: schemas.RevealRequest,
    response: Response,
    user: User = Depends(get_current_user),
    service: IncidentService = Depends(get_incident_service),
) -> schemas.RevealResponse:
    result = service.reveal(user, incident_id, detection_id, payload.finding_index)
    response.headers["Cache-Control"] = "no-store"
    return schemas.RevealResponse(value=result.value, masked=result.masked, category=result.category)


@router.post("/{incident_id}/status", response_model=schemas.IncidentRead)
def change_status(
    incident_id: uuid.UUID,
    payload: schemas.StatusChangeRequest,
    user: User = AnalystOrAbove,
    service: IncidentService = Depends(get_incident_service),
) -> schemas.IncidentRead:
    view = service.transition_status(
        user,
        incident_id,
        payload.status,
        reason=payload.reason,
        outcome=payload.outcome,
    )
    return schemas.IncidentRead.model_validate(view)


@router.post("/{incident_id}/assign", response_model=schemas.IncidentRead)
def assign_incident(
    incident_id: uuid.UUID,
    payload: schemas.AssignRequest,
    user: User = AnalystOrAbove,
    service: IncidentService = Depends(get_incident_service),
) -> schemas.IncidentRead:
    view = service.assign(user, incident_id, payload.assignee_id)
    return schemas.IncidentRead.model_validate(view)


@router.post("/{incident_id}/confirm-impersonation", response_model=schemas.IncidentRead)
def confirm_impersonation(
    incident_id: uuid.UUID,
    user: User = AnalystOrAbove,
    service: IncidentService = Depends(get_incident_service),
) -> schemas.IncidentRead:
    view = service.confirm_impersonation(user, incident_id)
    return schemas.IncidentRead.model_validate(view)


@router.post("/{incident_id}/report-package")
def create_report_package(
    incident_id: uuid.UUID,
    user: User = AnalystOrAbove,
    service: ReportService = Depends(get_report_service),
) -> FileResponse:
    return _report_package_response(user, incident_id, service)


@router.get("/{incident_id}/report-package")
def download_report_package(
    incident_id: uuid.UUID,
    user: User = AnalystOrAbove,
    service: ReportService = Depends(get_report_service),
) -> FileResponse:
    return _report_package_response(user, incident_id, service)


@router.post(
    "/{incident_id}/notes",
    response_model=schemas.IncidentNoteRead,
    status_code=status.HTTP_201_CREATED,
)
def add_note(
    incident_id: uuid.UUID,
    payload: schemas.NoteCreate,
    user: User = AnalystOrAbove,
    service: IncidentService = Depends(get_incident_service),
) -> schemas.IncidentNoteRead:
    note = service.add_note(user, incident_id, payload.body)
    return schemas.IncidentNoteRead.model_validate(note)
