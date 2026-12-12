"""Incident events, config changes, and evidence capture requests.

``IncidentEvent`` is the version 2 contract shared by the outbox publisher, the
WebSocket gateway, and alerting (D-02); ``CaptureRequest`` is the job payload
for the capture service (D-01). Consumers must keep accepting version 1
incident payloads, which have no ``schema`` key and fewer fields, until every
producer is upgraded, so ``parse_incident_event`` defaults the missing fields to
``None``. Payloads never carry item text or sensitive values.

``MediaAnalyzedEvent`` deviates from the design's literal "when an item's media
jobs finish" wording: the media worker publishes one event per finishing image
job, or per finishing video job once keyframes were extracted (WP-22), instead
of one per item. There is no attachment-state schema to know when
the last job for an item has finished, skipped jobs carry nothing, and each
event is an idempotent re-score trigger in the analysis worker, so N events for
an N-media item are safe (flagged in WP-21).
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.common.models.collected import Item
from aegis.common.models.enums import CaptureTrigger as CaptureTrigger
from aegis.common.models.enums import IncidentStatus, IncidentSubject, MatchSource, MediaType, Severity
from aegis.common.models.incidents import Incident, IncidentVip


class IncidentChange(StrEnum):
    CREATED = "created"
    RESCORED = "rescored"
    STATUS = "status"
    CONFIRMED = "confirmed"
    ASSIGNED = "assigned"
    NOTE = "note"
    MERGED = "merged"
    CAPTURE = "capture"
    SOURCE_REMOVED = "source_removed"


class IncidentEvent(BaseModel):
    """Version 2 incident event; unknown keys from v1 payloads are preserved."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    schema_version: int = Field(default=2, alias="schema")
    incident_id: uuid.UUID | None = None
    subject_type: IncidentSubject | None = None
    item_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    campaign_id: uuid.UUID | None = None
    vip_ids: list[uuid.UUID] = Field(default_factory=list)
    severity: Severity | None = None
    previous_severity: Severity | None = None
    risk_score: float | None = None
    status: IncidentStatus | None = None
    threat_types: list[str] = Field(default_factory=list)
    change: IncidentChange | None = None
    actor_id: uuid.UUID | None = None
    assignee_id: uuid.UUID | None = None
    merged_into_id: uuid.UUID | None = None


class CaptureRequest(BaseModel):
    """A capture job for the queue ``evidence.capture``."""

    model_config = ConfigDict(populate_by_name=True)

    schema_version: int = Field(default=1, alias="schema")
    request_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    incident_id: uuid.UUID
    subject_type: IncidentSubject
    item_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    trigger: CaptureTrigger
    requested_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class MediaJobKind(StrEnum):
    ITEM_MEDIA = "item_media"
    ACCOUNT_PROFILE = "account_profile"


class MediaJob(BaseModel):
    """A media job for the queue ``media.analyze``.

    For ``s3://`` jobs the original public URL is unknown to the worker, so
    stored rows carry ``source_url=None``; WP-21 collector-side s3 producers
    may add an ``original_url`` field later.
    """

    model_config = ConfigDict(populate_by_name=True)

    schema_version: int = Field(default=1, alias="schema")
    kind: MediaJobKind
    item_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    official_account_id: uuid.UUID | None = None
    url: str
    media_type: MediaType
    platform_media_id: str | None = None
    object_key: str | None = None
    content_sha256: str | None = None


class MediaVipLink(BaseModel):
    """A media reference match that linked an item to a VIP in this job."""

    model_config = ConfigDict(populate_by_name=True)

    vip_id: uuid.UUID
    match_confidence: float
    match_source: MatchSource = MatchSource.MEDIA
    matched_value: str | None = None


class RepurposedMediaRef(BaseModel):
    """The earliest prior occurrence behind a ``repurposed_media`` detection."""

    model_config = ConfigDict(populate_by_name=True)

    score: float
    vip_id: uuid.UUID | None = None
    earliest_media_id: uuid.UUID | None = None
    earliest_item_id: uuid.UUID | None = None
    earliest_first_seen_at: datetime | None = None
    earliest_source: str | None = None
    phash_distance: int | None = None
    cosine: float | None = None


class MediaAnalyzedEvent(BaseModel):
    """Schema 1 completion signal for one finishing image or video job.

    ``ocr_text`` carries the item's full OCR aggregate as of this job (WP-22);
    the analysis worker reads ``items.ocr_text`` from the database for text
    detection and treats this slot as contract/debug payload. ``vip_links``
    and ``repurposed`` describe what the media job's transaction inserted; the
    analysis worker rebuilds its scoring context from the database rather than
    trusting these lists.
    """

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    schema_version: int = Field(default=1, alias="schema")
    item_id: uuid.UUID
    vip_links: list[MediaVipLink] = Field(default_factory=list)
    repurposed: list[RepurposedMediaRef] = Field(default_factory=list)
    ocr_text: str | None = None


class ConfigChangedEvent(BaseModel):
    """Version 1 VIP configuration change event."""

    model_config = ConfigDict(populate_by_name=True)

    schema_version: int = Field(default=1, alias="schema")
    vip_id: uuid.UUID
    config_version: int
    change: str
    changed_fields: list[str] | None = None


class AccountEmbeddedEvent(BaseModel):
    """Schema 1 signal that an account's avatar/bio embeddings are stored.

    Exactly one of ``account_id`` (suspect) and ``official_account_id``
    (official) is set. ``avatar_ready``/``bio_ready`` report which
    embeddings landed; a missing avatar still publishes with
    ``avatar_ready=False`` so partial scoring can proceed.
    """

    model_config = ConfigDict(populate_by_name=True)

    schema_version: int = Field(default=1, alias="schema")
    account_id: uuid.UUID | None = None
    official_account_id: uuid.UUID | None = None
    avatar_ready: bool = False
    bio_ready: bool = False

    @model_validator(mode="after")
    def _exactly_one_subject(self) -> AccountEmbeddedEvent:
        if (self.account_id is None) == (self.official_account_id is None):
            raise ValueError("exactly one of account_id and official_account_id must be set")
        return self


def _account_id_for(session: Session, incident: Incident) -> uuid.UUID | None:
    if incident.account_id is not None:
        return incident.account_id
    if incident.item_id is None:
        return None
    return session.execute(select(Item.account_id).where(Item.id == incident.item_id)).scalar_one_or_none()


def _incident_vip_ids(session: Session, incident: Incident) -> list[uuid.UUID]:
    return list(
        session.execute(
            select(IncidentVip.vip_id).where(IncidentVip.incident_id == incident.id).order_by(IncidentVip.vip_id)
        ).scalars()
    )


def build_incident_event(
    session: Session,
    incident: Incident,
    change: IncidentChange,
    *,
    previous_severity: Severity | None = None,
    actor_id: uuid.UUID | None = None,
    assignee_id: uuid.UUID | None = None,
) -> IncidentEvent:
    """Build the version 2 payload for an incident change."""

    return IncidentEvent(
        incident_id=incident.id,
        subject_type=incident.subject_type,
        item_id=incident.item_id,
        account_id=_account_id_for(session, incident),
        campaign_id=incident.campaign_id,
        vip_ids=_incident_vip_ids(session, incident),
        severity=incident.severity,
        previous_severity=previous_severity,
        risk_score=incident.risk_score,
        status=incident.status,
        threat_types=list(incident.threat_types or []),
        change=change,
        actor_id=actor_id,
        assignee_id=assignee_id,
        merged_into_id=incident.merged_into_id,
    )


def build_capture_request(session: Session, incident: Incident, trigger: CaptureTrigger) -> CaptureRequest:
    """Build a capture job for an incident that reached the capture severity."""

    return CaptureRequest(
        incident_id=incident.id,
        subject_type=incident.subject_type,
        item_id=incident.item_id,
        account_id=_account_id_for(session, incident),
        trigger=trigger,
    )


def parse_incident_event(payload: Mapping[str, Any]) -> IncidentEvent:
    """Parse a version 1 or version 2 payload, filling absent fields with None."""

    data = dict(payload)
    data.setdefault("schema", 1)
    return IncidentEvent.model_validate(data)


def parse_media_job(payload: Mapping[str, Any]) -> MediaJob:
    """Parse a schema v1 media job payload."""

    job = MediaJob.model_validate(dict(payload))
    if job.schema_version != 1:
        raise ValueError(f"unsupported media job schema {job.schema_version}")
    return job


def parse_media_analyzed(payload: Mapping[str, Any]) -> MediaAnalyzedEvent:
    """Parse a schema v1 media-analyzed payload, including WP-22 ``ocr_text`` additions."""

    event = MediaAnalyzedEvent.model_validate(dict(payload))
    if event.schema_version != 1:
        raise ValueError(f"unsupported media analyzed schema {event.schema_version}")
    return event


def parse_config_changed(payload: Mapping[str, Any]) -> ConfigChangedEvent:
    """Parse a config change payload, defaulting a missing schema to version 1."""

    data = dict(payload)
    data.setdefault("schema", 1)
    return ConfigChangedEvent.model_validate(data)


def parse_account_embedded(payload: Mapping[str, Any]) -> AccountEmbeddedEvent:
    """Parse a schema v1 account-embedded payload, defaulting a missing schema to 1."""

    data = dict(payload)
    data.setdefault("schema", 1)
    event = AccountEmbeddedEvent.model_validate(data)
    if event.schema_version != 1:
        raise ValueError(f"unsupported account embedded schema {event.schema_version}")
    return event
