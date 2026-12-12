"""Build masked alert summaries from database rows, never event text.

An alert for one VIP carries only that VIP, so the names of every other VIP
are redacted from the explanation, the summary and the snippet. The hidden
names come from the whole VIP table rather than from the links of the
incident, because an explanation names every VIP an item links while an
incident links only the VIPs that scored above the incident threshold.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.common.masking import mask_text_preview, redact_vip_names, scoped_vip_names
from aegis.common.models.collected import Item
from aegis.common.models.incidents import Incident, IncidentVip
from aegis.common.models.ops import Alert
from aegis.common.models.reference import VIP

SNIPPET_LIMIT = 280
LEAK_THREAT_TYPE = "leak"


def masked_snippet(
    threat_types: list[str] | None,
    text: str | None,
    hidden_names: Iterable[str] = (),
    visible_names: Iterable[str] = (),
) -> str | None:
    """Masked snippet of at most 280 characters, or None for leak incidents.

    The names of the VIPs the reader may not see are redacted before the
    snippet is cut, so neither the text nor the cut can carry such a name.
    """

    if not text or LEAK_THREAT_TYPE in (threat_types or []):
        return None
    masked = redact_vip_names(mask_text_preview(text), hidden_names, visible_names) or ""
    if not masked.strip():
        return None
    return masked[:SNIPPET_LIMIT]


def render_alert(
    session: Session,
    incident_id: uuid.UUID,
    alert: Alert | None = None,
    *,
    dashboard_base_url: str,
) -> dict[str, Any]:
    """Render the alert summary for one incident from the database."""

    return _render_alert(session, incident_id, alert, dashboard_base_url=dashboard_base_url, scoped=False, allowed=None)


def render_alert_scoped(
    session: Session,
    incident_id: uuid.UUID,
    alert: Alert | None,
    *,
    dashboard_base_url: str,
    allowed_vip_ids: set[uuid.UUID] | None,
) -> dict[str, Any]:
    """Render an alert masked to what a reader with ``allowed_vip_ids`` may see."""

    return _render_alert(
        session,
        incident_id,
        alert,
        dashboard_base_url=dashboard_base_url,
        scoped=True,
        allowed=allowed_vip_ids,
    )


def _render_alert(
    session: Session,
    incident_id: uuid.UUID,
    alert: Alert | None,
    *,
    dashboard_base_url: str,
    scoped: bool,
    allowed: set[uuid.UUID] | None,
) -> dict[str, Any]:
    base = dashboard_base_url.rstrip("/")
    incident = session.get(Incident, incident_id)
    if incident is None:
        return {
            "incident_id": str(incident_id),
            "alert_id": str(alert.id) if alert is not None and alert.id is not None else None,
            "severity": alert.severity.value if alert is not None and alert.severity is not None else None,
            "vip_ids": [str(alert.vip_id)] if alert is not None and alert.vip_id is not None else [],
            "vip_names": [],
            "threat_types": [alert.threat_type] if alert is not None and alert.threat_type else [],
            "threat_type": alert.threat_type if alert is not None else None,
            "explanation": None,
            "platform": None,
            "detected_at": None,
            "dashboard_url": f"{base}/incidents/{incident_id}",
            "incident_ids": [str(value) for value in alert.incident_ids] if alert is not None else [str(incident_id)],
            "group_key": alert.group_key if alert is not None else None,
            "snippet": None,
            "title": "Aegis alert",
            "summary": "Aegis alert",
        }

    if scoped:
        hidden_names, visible_names = scoped_vip_names(session, allowed)
        vip_rows = list(
            session.execute(
                select(VIP.id, VIP.name)
                .join(IncidentVip, IncidentVip.vip_id == VIP.id)
                .where(IncidentVip.incident_id == incident.id)
                .order_by(VIP.name)
            )
        )
        if allowed is None:
            vip_ids = [row_id for row_id, _name in vip_rows]
            vip_names = [name for _row_id, name in vip_rows]
        else:
            vip_ids = [row_id for row_id, _name in vip_rows if row_id in allowed]
            vip_names = [name for row_id, name in vip_rows if row_id in allowed]
    elif alert is not None and alert.vip_id is not None:
        alert_vip = session.get(VIP, alert.vip_id)
        vip_ids = [alert.vip_id]
        vip_names = [alert_vip.name] if alert_vip is not None else []
        hidden_names, visible_names = scoped_vip_names(session, {alert.vip_id})
    else:
        hidden_names = []
        visible_names = []
        vip_names = list(
            session.execute(
                select(VIP.name)
                .join(IncidentVip, IncidentVip.vip_id == VIP.id)
                .where(IncidentVip.incident_id == incident.id)
                .order_by(VIP.name)
            ).scalars()
        )
        vip_ids = list(
            session.execute(
                select(IncidentVip.vip_id).where(IncidentVip.incident_id == incident.id).order_by(IncidentVip.vip_id)
            ).scalars()
        )
    item = session.get(Item, incident.item_id) if incident.item_id is not None else None
    snippet_source = None
    if item is not None:
        snippet_source = item.text or item.ocr_text

    threat_types = list(incident.threat_types or [])
    alert_severity = alert.severity if alert is not None else None
    severity = (alert_severity or incident.severity).value
    threat_label = ", ".join(threat_types) if threat_types else "unspecified"
    vip_label = ", ".join(vip_names) if vip_names else "unknown VIP"
    snippet = masked_snippet(threat_types, snippet_source, hidden_names, visible_names)
    title = f"[{severity}] {threat_label} threat for {vip_label}"
    explanation = redact_vip_names(incident.explanation, hidden_names, visible_names)
    summary = redact_vip_names(incident.explanation or title, hidden_names, visible_names)

    return {
        "incident_id": str(incident.id),
        "alert_id": str(alert.id) if alert is not None and alert.id is not None else None,
        "severity": severity,
        "vip_ids": [str(value) for value in vip_ids],
        "vip_names": vip_names,
        "threat_types": threat_types,
        "threat_type": alert.threat_type if alert is not None else (threat_types[0] if threat_types else None),
        "explanation": explanation,
        "platform": incident.source.value,
        "detected_at": incident.created_at.isoformat() if incident.created_at is not None else None,
        "dashboard_url": f"{base}/incidents/{incident.id}",
        "incident_ids": [str(value) for value in alert.incident_ids] if alert is not None else [str(incident.id)],
        "group_key": alert.group_key if alert is not None else None,
        "snippet": snippet,
        "title": title,
        "summary": summary,
    }
