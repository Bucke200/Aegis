"""Manual URL submission endpoints."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select, text
from sqlalchemy.orm import Session

from aegis.api import schemas
from aegis.api.dependencies import ensure_vip_access, get_current_user, require_role, scoped_vip_ids
from aegis.api.services.incidents import IncidentService
from aegis.collectors.manual.service import BLOCKED_ERROR, ManualSubmissionService, MissingProfileHandleError
from aegis.collectors.manual.urls import dedup_key_for, detect_kind, normalize_url, validate_static_url
from aegis.common.config import get_settings
from aegis.common.db import get_session
from aegis.common.models.collected import Account, Item, ItemVip
from aegis.common.models.enums import SubmissionKind, SubmissionStatus, UserRole
from aegis.common.models.incidents import Incident, IncidentVip
from aegis.common.models.ops import User
from aegis.common.models.reference import VIP
from aegis.common.models.submissions import Submission

router = APIRouter(prefix="/submissions", tags=["submissions"])

AnalystOrAbove = Depends(require_role(UserRole.ANALYST, UserRole.LEAD, UserRole.ADMIN))


def get_manual_submission_service() -> ManualSubmissionService:
    return ManualSubmissionService()


def _can_view(session: Session, user: User, row: Submission) -> bool:
    if user.role is UserRole.ADMIN or row.submitted_by == user.id:
        return True
    if user.role is UserRole.LEAD and row.vip_id is not None:
        scopes = scoped_vip_ids(session, user)
        return scopes is not None and row.vip_id in scopes
    return False


def _visible_submission(session: Session, user: User, submission_id: uuid.UUID) -> Submission:
    row = session.get(Submission, submission_id)
    if row is None or not _can_view(session, user, row):
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"submission {submission_id} not found")
    return row


def _incident_visible(session: Session, user: User, incident: Incident) -> bool:
    scopes = scoped_vip_ids(session, user)
    if scopes is None:
        return True
    return (
        session.execute(
            select(IncidentVip.incident_id)
            .where(IncidentVip.incident_id == incident.id)
            .where(IncidentVip.vip_id.in_(scopes))
        ).first()
        is not None
    )


def _rate_limited(session: Session, user: User) -> bool:
    limit = get_settings().submission_rate_per_hour
    if limit <= 0:
        return False
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtext('submission-rate:' || :user_id))"),
        {"user_id": str(user.id)},
    )
    since = datetime.now(UTC) - timedelta(hours=1)
    count = session.execute(
        select(func.count())
        .select_from(Submission)
        .where(Submission.submitted_by == user.id)
        .where(Submission.created_at >= since)
    ).scalar_one()
    return count >= limit


@router.post("", response_model=schemas.SubmissionRead, status_code=status.HTTP_202_ACCEPTED)
async def create_submission(
    payload: schemas.SubmissionCreate,
    background_tasks: BackgroundTasks,
    user: User = AnalystOrAbove,
    session: Session = Depends(get_session),
    service: ManualSubmissionService = Depends(get_manual_submission_service),
) -> schemas.SubmissionRead:
    if payload.vip_id is not None:
        ensure_vip_access(session, user, payload.vip_id)
        if session.get(VIP, payload.vip_id) is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "VIP not found")
    if _rate_limited(session, user):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "rate limit exceeded")

    raw_url = payload.url.strip()
    settings = get_settings()
    try:
        validate_static_url(raw_url, settings)
        normalized_url = normalize_url(raw_url)
    except ValueError:
        try:
            best_effort = normalize_url(raw_url)
        except ValueError:
            best_effort = raw_url[:2048]
        try:
            has_userinfo = "@" in urlsplit(raw_url).netloc
        except ValueError:
            has_userinfo = False
        row = Submission(
            url=best_effort if has_userinfo else raw_url,
            normalized_url=best_effort,
            kind=detect_kind(best_effort),
            submitted_by=user.id,
            vip_id=payload.vip_id,
            note=payload.note,
            analyst_text=payload.analyst_text,
            status=SubmissionStatus.FAILED,
            error=BLOCKED_ERROR,
        )
        session.add(row)
        session.flush()
        session.commit()
        raise HTTPException(422, BLOCKED_ERROR) from None

    row = Submission(
        url=raw_url,
        normalized_url=normalized_url,
        kind=detect_kind(normalized_url),
        submitted_by=user.id,
        vip_id=payload.vip_id,
        note=payload.note,
        analyst_text=payload.analyst_text,
        status=SubmissionStatus.QUEUED,
        item_dedup_key=dedup_key_for(normalized_url),
    )
    session.add(row)
    session.flush()
    submission_id = row.id
    read = schemas.SubmissionRead.model_validate(row)
    session.commit()
    background_tasks.add_task(service.process_submission, submission_id)
    return read


@router.get("", response_model=list[schemas.SubmissionRead])
def list_submissions(
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[schemas.SubmissionRead]:
    stmt = select(Submission).order_by(Submission.created_at.desc(), Submission.id.desc())
    scopes = scoped_vip_ids(session, user)
    if scopes is not None:
        if user.role is UserRole.LEAD:
            stmt = stmt.where(or_(Submission.submitted_by == user.id, Submission.vip_id.in_(scopes)))
        else:
            stmt = stmt.where(Submission.submitted_by == user.id)
    rows = session.execute(stmt.limit(limit)).scalars()
    return [schemas.SubmissionRead.model_validate(row) for row in rows]


@router.get("/{submission_id}", response_model=schemas.SubmissionDetailResponse)
def get_submission(
    submission_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> schemas.SubmissionDetailResponse:
    row = _visible_submission(session, user, submission_id)
    item = None
    incident = None
    if row.item_dedup_key:
        item = session.execute(select(Item).where(Item.dedup_key == row.item_dedup_key)).scalar_one_or_none()
    scopes = scoped_vip_ids(session, user)
    is_submitter = row.submitted_by == user.id
    submission_in_scope = scopes is not None and row.vip_id is not None and row.vip_id in scopes
    item_visible = False
    if item is not None:
        if scopes is None or is_submitter:
            item_visible = True
        else:
            linked = session.execute(select(ItemVip.item_id).where(ItemVip.item_id == item.id)).first() is not None
            if linked:
                item_visible = (
                    session.execute(
                        select(ItemVip.item_id).where(ItemVip.item_id == item.id).where(ItemVip.vip_id.in_(scopes))
                    ).first()
                    is not None
                )
            else:
                item_visible = submission_in_scope
    account = session.get(Account, row.account_id) if row.account_id is not None else None
    profile_in_scope = submission_in_scope and row.kind is SubmissionKind.PROFILE
    if item is not None and item_visible:
        incident_row = session.execute(select(Incident).where(Incident.item_id == item.id)).scalar_one_or_none()
        if incident_row is not None and _incident_visible(session, user, incident_row):
            incident = schemas.IncidentRead.model_validate(IncidentService(session).view_for(user, incident_row))
    return schemas.SubmissionDetailResponse(
        submission=schemas.SubmissionRead.model_validate(row),
        item=schemas.ItemSummary.model_validate(item) if item is not None and item_visible else None,
        incident=incident,
        account=schemas.AccountSummary.model_validate(account)
        if account is not None and (scopes is None or is_submitter or item_visible or profile_in_scope)
        else None,
    )


@router.patch("/{submission_id}", response_model=schemas.SubmissionRead)
async def patch_submission(
    submission_id: uuid.UUID,
    payload: schemas.SubmissionPatch,
    user: User = AnalystOrAbove,
    session: Session = Depends(get_session),
    service: ManualSubmissionService = Depends(get_manual_submission_service),
) -> schemas.SubmissionRead:
    row = session.get(Submission, submission_id)
    if row is None or (user.role is not UserRole.ADMIN and row.submitted_by != user.id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"submission {submission_id} not found")
    if row.status is not SubmissionStatus.NEEDS_TEXT:
        raise HTTPException(status.HTTP_409_CONFLICT, "submission is not awaiting text")
    row.analyst_text = payload.analyst_text
    session.flush()
    session.commit()
    try:
        await service.publish_submission_text(submission_id)
    except MissingProfileHandleError:
        raise HTTPException(422, "missing profile handle") from None
    refreshed = session.execute(
        select(Submission).where(Submission.id == submission_id).execution_options(populate_existing=True)
    ).scalar_one()
    return schemas.SubmissionRead.model_validate(refreshed)
