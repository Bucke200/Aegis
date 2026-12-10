"""Alerting consumer: incident events in, grouped alerts and deliveries out.

Deduplication inserts into ``processed_events`` in the same transaction as
the alert writes, so an at-least-once redelivery takes effect exactly once.
A second task in the same process runs the delivery loop (D-04), sending the
recorded pending deliveries and retrying failures with backoff.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from aegis.alerting.grouping import apply_to_group, group_keys_for_event, lock_group_keys
from aegis.alerting.render import render_alert, render_alert_scoped
from aegis.alerting.rules import evaluate_rule, load_enabled_rules, matched_vip_ids, recipients_for_rule
from aegis.api.dependencies import scoped_vip_ids
from aegis.common.config import get_settings
from aegis.common.db import session_scope
from aegis.common.events import IncidentChange, IncidentEvent, parse_incident_event
from aegis.common.logging import configure_logging, get_logger
from aegis.common.messaging import MessageContext, PermanentMessageError, QueueConsumer, broker_channel
from aegis.common.models.collected import Item
from aegis.common.models.enums import AlertChannel, AlertDeliveryKind, AlertKind
from aegis.common.models.incidents import Incident
from aegis.common.models.ops import Alert, AlertDelivery, ProcessedEvent, User
from aegis.common.topology import ALERTING_INCIDENTS_QUEUE, declare_topology

CONSUMER_NAME = "alerting"


@dataclass(frozen=True)
class ProcessResult:
    """Outcome of processing one incident event."""

    duplicate: bool = False
    alert_ids: list[uuid.UUID] = field(default_factory=list)
    deliveries_created: int = 0


def _fallback_event_id(payload: dict[str, Any]) -> str:
    """Payload-hash dedupe id for headerless producers.

    Identical payloads hash identically, so a headerless redelivery of the
    same content is deduped, but two genuinely distinct events with identical
    payloads would also collapse to one; producers should carry a message id.
    """

    digest = hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()
    return f"payload:{digest}"


def _enrich_from_incident(session: Session, event: IncidentEvent) -> IncidentEvent:
    """Fill missing v1 fields from the incident row before grouping."""

    if event.incident_id is None:
        return event
    incident = session.get(Incident, event.incident_id)
    if incident is None:
        return event
    updates: dict[str, Any] = {}
    if event.account_id is None:
        account_id = incident.account_id
        if account_id is None and incident.item_id is not None:
            account_id = session.execute(
                select(Item.account_id).where(Item.id == incident.item_id)
            ).scalar_one_or_none()
        if account_id is not None:
            updates["account_id"] = account_id
    if event.campaign_id is None and incident.campaign_id is not None:
        updates["campaign_id"] = incident.campaign_id
    if not event.threat_types and incident.threat_types:
        updates["threat_types"] = list(incident.threat_types)
    return event.model_copy(update=updates) if updates else event


def _claim_event(session: Session, event_id: str) -> bool:
    inserted = session.execute(
        pg_insert(ProcessedEvent)
        .values(consumer=CONSUMER_NAME, event_id=event_id)
        .on_conflict_do_nothing(index_elements=["consumer", "event_id"])
        .returning(ProcessedEvent.event_id)
    ).first()
    return inserted is not None


def _assignment_alert(
    session: Session,
    event: IncidentEvent,
    incident_id: uuid.UUID,
    *,
    moment: datetime,
    dashboard_base_url: str,
) -> tuple[Alert | None, int]:
    """Notice only the assignee of an assigned incident, masked to their scope."""

    if event.change is not IncidentChange.ASSIGNED or event.assignee_id is None:
        return None, 0
    assignee = session.get(User, event.assignee_id)
    if assignee is None or not assignee.is_active:
        get_logger("alerting").warning(
            "alert_assignment_skipped_unknown_assignee",
            incident_id=str(incident_id),
            assignee_id=str(event.assignee_id),
        )
        return None, 0
    incident = session.get(Incident, incident_id)
    severity = event.severity
    if severity is None and incident is not None:
        severity = incident.severity
    threat_type = event.threat_types[0] if event.threat_types else None
    if threat_type is None and incident is not None and incident.threat_types:
        threat_type = str(incident.threat_types[0])
    alert = Alert(
        rule_id=None,
        incident_ids=[incident_id],
        group_key=f"assignment:{incident_id}:{assignee.id}",
        vip_id=event.vip_ids[0] if event.vip_ids else None,
        severity=severity,
        threat_type=threat_type,
        kind=AlertKind.ASSIGNMENT,
        window_ends_at=None,
        last_update_sent_at=None,
    )
    session.add(alert)
    session.flush()
    rendered = render_alert_scoped(
        session,
        incident_id,
        alert,
        dashboard_base_url=dashboard_base_url,
        allowed_vip_ids=scoped_vip_ids(session, assignee),
    )
    recipients: list[tuple[AlertChannel, str]] = [(AlertChannel.EMAIL, assignee.email)]
    if assignee.slack_user_id:
        recipients.append((AlertChannel.SLACK, assignee.slack_user_id))
    for channel, address in recipients:
        session.add(
            AlertDelivery(
                alert_id=alert.id,
                channel=channel,
                recipient=address,
                kind=AlertDeliveryKind.ASSIGNMENT,
                rendered=rendered,
            )
        )
    if recipients:
        alert.last_update_sent_at = moment
    session.flush()
    return alert, len(recipients)


def process_event(
    session: Session,
    payload: dict[str, Any],
    *,
    event_id: str | None,
    event_type: str | None = None,
    dashboard_base_url: str,
    now: datetime | None = None,
) -> ProcessResult:
    """Process one incident event inside the caller's transaction.

    Fallback chain for v1 payloads: the payload ``change`` field wins when
    present; otherwise the outbox ``event_type`` header carried by
    ``MessageContext`` (``event_type`` here) classifies a v1 created event.
    A producer of v1 payloads therefore has to publish them with that
    header: a v1 payload carries no change of its own, so a headerless one
    never fires. Dedupe prefers the message id and falls back to a payload
    hash for headerless producers, with the identical-payload limitation
    documented on ``_fallback_event_id``. Missing v2 grouping fields are
    enriched from the incident row, and every group key is advisory-locked
    in sorted order before any open-alert lookup. The window clock is read
    once the locks are held, so a transaction that waited for a group
    measures the window from the moment it took the lock and not from the
    start of its transaction.
    """

    event = parse_incident_event(payload)
    resolved_event_id = event_id or _fallback_event_id(payload)
    if not _claim_event(session, resolved_event_id):
        return ProcessResult(duplicate=True)
    if event.incident_id is None:
        return ProcessResult()
    incident_id = event.incident_id
    event = _enrich_from_incident(session, event)

    event_groups = group_keys_for_event(event)
    lock_group_keys(session, [group_key for _, _, group_key in event_groups])
    moment = now if now is not None else session.execute(select(func.clock_timestamp())).scalar_one()
    keys_by_vip: dict[uuid.UUID, list[tuple[uuid.UUID, str, str]]] = defaultdict(list)
    for vip_id, threat_type, group_key in event_groups:
        keys_by_vip[vip_id].append((vip_id, threat_type, group_key))

    def render_for(alert: Alert, incident_id: uuid.UUID) -> dict[str, Any]:
        return render_alert(session, incident_id, alert, dashboard_base_url=dashboard_base_url)

    alert_ids: list[uuid.UUID] = []
    deliveries_created = 0
    assignment_alert, assignment_deliveries = _assignment_alert(
        session,
        event,
        incident_id,
        moment=moment,
        dashboard_base_url=dashboard_base_url,
    )
    if assignment_alert is not None and assignment_alert.id is not None:
        alert_ids.append(assignment_alert.id)
    deliveries_created += assignment_deliveries
    if event.severity is None:
        session.flush()
        return ProcessResult(alert_ids=alert_ids, deliveries_created=deliveries_created)
    for rule in load_enabled_rules(session):
        matched = matched_vip_ids(session, rule, event)
        if not matched:
            continue
        decisions = evaluate_rule(
            rule,
            event,
            matched_vips=matched,
            moment=moment,
            event_type=event_type,
        )
        if not decisions:
            continue
        recipients = recipients_for_rule(session, rule) if decisions[0].kind is not AlertKind.DIGEST else []
        for decision in decisions:
            for vip_id, threat_type, group_key in keys_by_vip.get(decision.vip_id, []):
                result = apply_to_group(
                    session,
                    rule=rule,
                    vip_id=vip_id,
                    threat_type=threat_type,
                    group_key=group_key,
                    incident_id=incident_id,
                    severity=decision.severity,
                    kind=decision.kind,
                    recipients=recipients,
                    now=moment,
                    render=render_for,
                )
                if result.alert.id is not None and result.alert.id not in alert_ids:
                    alert_ids.append(result.alert.id)
                if result.delivery_kind is not None:
                    deliveries_created += len(recipients)
    session.flush()
    return ProcessResult(alert_ids=alert_ids, deliveries_created=deliveries_created)


class AlertingService:
    """Consumes incident events and records grouped alerts in Postgres."""

    def __init__(self, *, dashboard_base_url: str | None = None) -> None:
        self.dashboard_base_url = dashboard_base_url or get_settings().dashboard_base_url

    async def handle(self, payload: dict[str, Any], context: MessageContext | None = None) -> None:
        """Handle one decoded message, committing alerts before the ack."""

        event_id = context.event_id if context is not None else None
        event_type = context.event_type if context is not None else None
        try:
            await asyncio.to_thread(self._process, payload, event_id, event_type)
        except ValidationError as error:
            raise PermanentMessageError(f"invalid incident event payload: {error}") from error

    def _process(self, payload: dict[str, Any], event_id: str | None, event_type: str | None) -> ProcessResult:
        with session_scope() as session:
            return process_event(
                session,
                payload,
                event_id=event_id,
                event_type=event_type,
                dashboard_base_url=self.dashboard_base_url,
            )


async def run_worker() -> None:
    """Consume ``events.incidents.alerting`` and deliver alerts until stopped."""

    configure_logging()
    log = get_logger("alerting")
    service = AlertingService()
    from aegis.alerting.delivery import run_delivery_loop

    delivery_task = asyncio.create_task(run_delivery_loop())
    try:
        async with broker_channel() as channel:
            await declare_topology(channel)
            consumer = QueueConsumer(
                channel,
                ALERTING_INCIDENTS_QUEUE,
                service.handle,
                pass_message_context=True,
            )
            await consumer.start()
            log.info("alerting_consumer_started")
            await asyncio.Event().wait()
    finally:
        delivery_task.cancel()
        await asyncio.gather(delivery_task, return_exceptions=True)


def main() -> None:
    asyncio.run(run_worker())


if __name__ == "__main__":
    main()
