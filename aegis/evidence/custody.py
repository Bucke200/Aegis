"""Evidence custody logging.

Every access writes a ``custody_log`` row plus an ``audit_log`` row in the
caller's transaction (requirement 17.3). Exactly one target is required: the
database check ``ck_custody_log_target`` enforces it, and this module
validates it before writing so a bad call fails with ``IntegrityError``
without touching either log.
"""

from __future__ import annotations

import uuid

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegis.common.audit import record
from aegis.common.models.enums import CustodyAction, CustodyTargetType
from aegis.common.models.ops import CustodyLog


def _custody_action(action: CustodyAction | str) -> CustodyAction:
    if isinstance(action, CustodyAction):
        return action
    return CustodyAction(action)


def record_access(
    session: Session,
    actor_id: uuid.UUID | None,
    action: CustodyAction | str,
    *,
    artifact_id: uuid.UUID | None = None,
    manifest: tuple[uuid.UUID, int] | None = None,
) -> CustodyLog:
    """Record one evidence access against exactly one artifact or manifest."""

    custody_action = _custody_action(action)
    if (artifact_id is None) == (manifest is None):
        raise IntegrityError(
            "custody_log requires exactly one target",
            None,
            Exception("exactly one of artifact_id and manifest must be given"),
        )

    if artifact_id is not None:
        row = CustodyLog(
            target_type=CustodyTargetType.ARTIFACT,
            artifact_id=artifact_id,
            actor_id=actor_id,
            action=custody_action,
        )
        target = str(artifact_id)
        details: dict[str, object] = {
            "target_type": CustodyTargetType.ARTIFACT.value,
            "artifact_id": str(artifact_id),
            "custody_action": custody_action.value,
        }
    else:
        assert manifest is not None
        manifest_incident_id, manifest_version = manifest
        row = CustodyLog(
            target_type=CustodyTargetType.MANIFEST,
            manifest_incident_id=manifest_incident_id,
            manifest_version=manifest_version,
            actor_id=actor_id,
            action=custody_action,
        )
        target = f"{manifest_incident_id}:v{manifest_version}"
        details = {
            "target_type": CustodyTargetType.MANIFEST.value,
            "manifest_incident_id": str(manifest_incident_id),
            "manifest_version": manifest_version,
            "custody_action": custody_action.value,
        }

    session.add(row)
    record(
        session,
        action=f"evidence.{custody_action.value}",
        target=target,
        details=details,
        actor_id=actor_id,
    )
    session.flush()
    return row
