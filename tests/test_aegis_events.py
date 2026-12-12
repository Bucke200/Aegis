"""Unit tests for the incident event and capture request contracts."""

from __future__ import annotations

import uuid

import pytest

from aegis.common.events import (
    CaptureRequest,
    CaptureTrigger,
    IncidentChange,
    IncidentEvent,
    MediaAnalyzedEvent,
    parse_incident_event,
    parse_media_analyzed,
)
from aegis.common.models.enums import IncidentStatus, IncidentSubject, Severity


def test_change_values_match_the_contract() -> None:
    assert {change.value for change in IncidentChange} == {
        "created",
        "rescored",
        "status",
        "confirmed",
        "assigned",
        "note",
        "merged",
        "capture",
        "source_removed",
    }


def test_parse_incident_event_accepts_confirmed() -> None:
    event = parse_incident_event({"schema": 2, "incident_id": str(uuid.uuid4()), "change": "confirmed", "vip_ids": []})

    assert event.change is IncidentChange.CONFIRMED


def test_trigger_values_match_the_contract() -> None:
    assert {trigger.value for trigger in CaptureTrigger} == {
        "created",
        "rescored",
        "item_attached",
        "recapture",
    }


def _payload(change: IncidentChange) -> dict[str, object]:
    return {
        "schema": 2,
        "incident_id": str(uuid.uuid4()),
        "subject_type": "item",
        "item_id": str(uuid.uuid4()),
        "account_id": str(uuid.uuid4()),
        "campaign_id": str(uuid.uuid4()),
        "vip_ids": [str(uuid.uuid4())],
        "severity": "high",
        "previous_severity": "medium",
        "risk_score": 0.81,
        "status": "new",
        "threat_types": ["violent_threat"],
        "change": change.value,
        "actor_id": str(uuid.uuid4()),
        "assignee_id": str(uuid.uuid4()),
    }


@pytest.mark.parametrize("change", list(IncidentChange))
def test_version_2_payloads_validate_against_incident_event(change: IncidentChange) -> None:
    event = parse_incident_event(_payload(change))

    assert event.schema_version == 2
    assert event.change is change
    assert event.severity is Severity.HIGH
    assert event.previous_severity is Severity.MEDIUM
    assert event.subject_type is IncidentSubject.ITEM
    assert event.status is IncidentStatus.NEW


def test_incident_event_round_trips_through_its_payload() -> None:
    event = IncidentEvent.model_validate(_payload(IncidentChange.ASSIGNED))

    payload = event.model_dump(mode="json", by_alias=True)

    assert payload["schema"] == 2
    assert "schema_version" not in payload
    assert set(payload) == {
        "schema",
        "incident_id",
        "subject_type",
        "item_id",
        "account_id",
        "campaign_id",
        "vip_ids",
        "severity",
        "previous_severity",
        "risk_score",
        "status",
        "threat_types",
        "change",
        "actor_id",
        "assignee_id",
        "merged_into_id",
    }
    assert parse_incident_event(payload) == event


def test_version_1_created_payload_parses_with_missing_fields_as_none() -> None:
    incident_id = uuid.uuid4()
    item_id = uuid.uuid4()
    vip_id = uuid.uuid4()
    payload = {
        "incident_id": str(incident_id),
        "item_id": str(item_id),
        "severity": "high",
        "risk_score": 0.8,
        "vip_ids": [str(vip_id)],
    }

    event = parse_incident_event(payload)

    assert event.schema_version == 1
    assert event.incident_id == incident_id
    assert event.item_id == item_id
    assert event.vip_ids == [vip_id]
    assert event.severity is Severity.HIGH
    assert event.change is None
    assert event.subject_type is None
    assert event.previous_severity is None
    assert event.account_id is None
    assert event.campaign_id is None
    assert event.threat_types == []
    assert event.actor_id is None
    assert event.assignee_id is None


def test_version_1_update_payload_parses() -> None:
    payload = {
        "incident_id": str(uuid.uuid4()),
        "severity": "medium",
        "status": "under_review",
        "risk_score": 0.6,
        "vip_ids": [],
    }

    event = parse_incident_event(payload)

    assert event.schema_version == 1
    assert event.status is IncidentStatus.UNDER_REVIEW
    assert event.item_id is None


def test_merged_target_survives_parsing() -> None:
    payload = {
        "incident_id": str(uuid.uuid4()),
        "vip_ids": [],
        "merged_into_id": str(uuid.uuid4()),
    }

    event = parse_incident_event(payload)

    assert event.merged_into_id is not None
    assert event.model_dump(mode="json", by_alias=True)["merged_into_id"] == payload["merged_into_id"]


def test_capture_request_payload_is_versioned_and_identified() -> None:
    incident_id = uuid.uuid4()
    request = CaptureRequest(
        incident_id=incident_id,
        subject_type=IncidentSubject.ITEM,
        item_id=uuid.uuid4(),
        trigger=CaptureTrigger.CREATED,
    )

    payload = request.model_dump(mode="json", by_alias=True)

    assert payload["schema"] == 1
    assert payload["request_id"] == str(request.request_id)
    assert payload["requested_at"]
    assert CaptureRequest.model_validate(payload).incident_id == incident_id


def test_capture_request_requires_an_incident_and_trigger() -> None:
    with pytest.raises(ValueError, match="trigger"):
        CaptureRequest.model_validate({"schema": 1, "incident_id": str(uuid.uuid4()), "subject_type": "item"})


def test_media_analyzed_wp22_style_payload_with_ocr_text_parses_today() -> None:
    vip_id = uuid.uuid4()
    earliest_item_id = uuid.uuid4()
    item_id = uuid.uuid4()
    payload = {
        "schema": 1,
        "item_id": str(item_id),
        "vip_links": [
            {"vip_id": str(vip_id), "match_confidence": 0.8, "match_source": "media", "matched_value": "reference/x"}
        ],
        "repurposed": [
            {
                "score": 0.6,
                "vip_id": None,
                "earliest_item_id": str(earliest_item_id),
                "earliest_first_seen_at": "2026-01-01T00:00:00+00:00",
                "earliest_source": "replay",
                "phash_distance": 0,
                "cosine": None,
            }
        ],
        "ocr_text": "text read from the image by a future OCR stage",
    }

    event = parse_media_analyzed(payload)

    assert event.schema_version == 1
    assert event.item_id == item_id
    assert event.vip_links[0].vip_id == vip_id
    assert event.vip_links[0].match_confidence == 0.8
    assert event.repurposed[0].earliest_item_id == earliest_item_id
    assert event.ocr_text == "text read from the image by a future OCR stage"
    assert MediaAnalyzedEvent.model_validate(event.model_dump(mode="json", by_alias=True)) == event


def test_media_analyzed_defaults_and_rejects_schema_2() -> None:
    event = parse_media_analyzed({"schema": 1, "item_id": str(uuid.uuid4())})
    assert event.vip_links == []
    assert event.repurposed == []
    assert event.ocr_text is None
    with pytest.raises(ValueError, match="unsupported media analyzed schema"):
        parse_media_analyzed({"schema": 2, "item_id": str(uuid.uuid4())})
