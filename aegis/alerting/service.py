"""Alerting consumer: incident events in, grouped alerts and deliveries out.

Deduplication inserts into ``processed_events`` in the same transaction as
the alert writes, so an at-least-once redelivery takes effect exactly once.
Sending deliveries is WP-05; this service only records pending deliveries.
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

from aegis.alerting.grouping import apply_to_group, group_keys_for_event
from aegis.alerting.render import render_alert
from aegis.alerting.rules import evaluate_rule, load_enabled_rules, matched_vip_ids, recipients_for_rule
from aegis.common.config import get_settings
from aegis.common.db import session_scope
from aegis.common.events import parse_incident_event
from aegis.common.logging import configure_logging, get_logger
from aegis.common.messaging import MessageContext, PermanentMessageError, QueueConsumer, broker_channel
from aegis.common.models.enums import AlertKind
from aegis.common.models.ops import Alert, ProcessedEvent
from aegis.common.topology import ALERTING_INCIDENTS_QUEUE, declare_topology

CONSUMER_NAME = "alerting"


@dataclass(frozen=True)
class ProcessResult:
    """Outcome of processing one incident event."""

    duplicate: bool = False
    alert_ids: list[uuid.UUID] = field(default_factory=list)
    deliveries_created: int = 0


def _fallback_event_id(payload: dict[str, Any]) -> str:
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()
    return f"payload:{digest}"


def _claim_event(session: Session, event_id: str) -> bool:
    inserted = session.execute(
        pg_insert(ProcessedEvent)
        .values(consumer=CONSUMER_NAME, event_id=event_id)
        .on_conflict_do_nothing(index_elements=["consumer", "event_id"])
        .returning(ProcessedEvent.event_id)
    ).first()
    return inserted is not None


def process_event(
    session: Session,
    payload: dict[str, Any],
    *,
    event_id: str | None,
    event_type: str | None = None,
    dashboard_base_url: str,
    now: datetime | None = None,
) -> ProcessResult:
    """Process one incident event inside the caller's transaction."""

    event = parse_incident_event(payload)
    resolved_event_id = event_id or _fallback_event_id(payload)
    if not _claim_event(session, resolved_event_id):
        return ProcessResult(duplicate=True)
    if event.incident_id is None or event.severity is None:
        return ProcessResult()

    moment = now if now is not None else session.execute(select(func.now())).scalar_one()

    keys_by_vip: dict[uuid.UUID, list[tuple[uuid.UUID, str, str]]] = defaultdict(list)
    for vip_id, threat_type, group_key in group_keys_for_event(event):
        keys_by_vip[vip_id].append((vip_id, threat_type, group_key))

    def render_for(alert: Alert, incident_id: uuid.UUID) -> dict[str, Any]:
        return render_alert(session, incident_id, alert, dashboard_base_url=dashboard_base_url)

    alert_ids: list[uuid.UUID] = []
    deliveries_created = 0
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
                    incident_id=event.incident_id,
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
    """Consume ``events.incidents.alerting`` until stopped."""

    configure_logging()
    log = get_logger("alerting")
    service = AlertingService()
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


def main() -> None:
    asyncio.run(run_worker())


if __name__ == "__main__":
    main()
