"""Operational source-health endpoints (authenticated, not VIP-scoped)."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.api import schemas
from aegis.api.dependencies import get_current_user
from aegis.common.db import get_session
from aegis.common.models.collected import SourceHealth
from aegis.common.models.ops import User

router = APIRouter(prefix="/sources", tags=["sources"])


@router.get("/health", response_model=list[schemas.SourceHealthRead])
def list_source_health(
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> list[schemas.SourceHealthRead]:
    rows = session.execute(select(SourceHealth).order_by(SourceHealth.source)).scalars()
    return [schemas.SourceHealthRead.model_validate(row) for row in rows]
