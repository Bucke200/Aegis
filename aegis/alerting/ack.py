"""Alert acknowledgement and Slack signature verification."""

from __future__ import annotations

import hashlib
import hmac
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from aegis.common.audit import record
from aegis.common.models.ops import Alert

SLACK_TIMESTAMP_TOLERANCE_SECONDS = 300


class AlertNotFoundError(LookupError):
    """Raised when an alert does not exist."""


def acknowledge_alert(
    session: Session,
    alert_id: uuid.UUID,
    actor_id: uuid.UUID | None,
    *,
    now: datetime | None = None,
    source: str = "api",
    slack_user_id: str | None = None,
) -> Alert:
    """Acknowledge an alert once; a repeat acknowledgement returns the current state."""

    alert = session.get(Alert, alert_id)
    if alert is None:
        raise AlertNotFoundError(f"alert {alert_id} not found")
    if alert.acknowledged_at is not None:
        return alert
    alert.acknowledged_at = now if now is not None else datetime.now(UTC)
    alert.acknowledged_by = actor_id
    details: dict[str, Any] = {"source": source}
    if slack_user_id is not None:
        details["slack_user_id"] = slack_user_id
    if actor_id is None:
        details["mapped_user"] = False
    record(
        session,
        action="alert.acknowledged",
        target=str(alert.id),
        details=details,
        actor_id=actor_id,
    )
    session.flush()
    return alert


def verify_slack_signature(
    *,
    signing_secret: str,
    timestamp: str | None,
    signature: str | None,
    raw_body: bytes,
    now: datetime | None = None,
) -> bool:
    """Verify a Slack v0 signature over the raw body within five minutes."""

    if not signing_secret or not timestamp or not signature:
        return False
    try:
        timestamp_value = int(timestamp)
    except (TypeError, ValueError):
        return False
    moment = now if now is not None else datetime.now(UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    if abs(int(moment.timestamp()) - timestamp_value) > SLACK_TIMESTAMP_TOLERANCE_SECONDS:
        return False
    base = b"v0:" + timestamp.encode() + b":" + raw_body
    digest = hmac.new(signing_secret.encode(), base, hashlib.sha256).hexdigest()
    return hmac.compare_digest(f"v0:{digest}", signature)
