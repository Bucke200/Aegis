"""Tests for structured logging and its sensitive-value scrubber."""

from __future__ import annotations

import json
import uuid

from aegis.common.logging import configure_logging, get_logger, scrub_sensitive_values


def test_configure_logging_and_emit() -> None:
    configure_logging("INFO")
    logger = get_logger("aegis.test")
    logger.info("smoke_test_event", answer=42)


def test_get_logger_without_name() -> None:
    logger = get_logger()
    assert logger is not None


def test_scrub_sensitive_values_masks_raw_values_everywhere() -> None:
    event = {
        "event": "call 9876543210 about victim@example.test",
        "email": "victim@example.test",
        "aadhaar": "123456789012",
        "nested": {"phone": "98765 43210", "values": ["pan ABCDE1234F", 3, "c816c086-bfdd-4477-8d5a-030856c29595"]},
        "incident_id": "12345678-9abc-4def-8abc-1234567890ab",
        "timestamp": "2026-10-13T01:02:03Z",
        "level": "info",
    }

    scrubbed = scrub_sensitive_values(None, "info", event)
    serialized = json.dumps(scrubbed)

    for raw in ("9876543210", "98765 43210", "victim@example.test", "123456789012", "ABCDE1234F"):
        assert raw not in serialized
    assert "[masked]" in serialized
    assert scrubbed["incident_id"] == event["incident_id"]
    assert scrubbed["timestamp"] == event["timestamp"]
    assert scrubbed["level"] == "info"
    assert scrubbed["nested"]["values"][1] == 3
    assert scrubbed["nested"]["values"][2] == "c816c086-bfdd-4477-8d5a-030856c29595"


def test_scrubbed_logging_output_contains_no_raw_values(capsys) -> None:
    configure_logging("INFO")
    logger = get_logger(f"aegis.test.scrub.{uuid.uuid4().hex[:8]}")

    logger.info(
        "detected leak",
        phone="9876543210",
        email="victim@example.test",
        aadhaar="1234 5678 9012",
        secret="AKIA" + "TESTFAKE12345678",
    )

    captured = capsys.readouterr()
    output = captured.out + captured.err
    for raw in ("9876543210", "victim@example.test", "1234 5678 9012", "AKIA" + "TESTFAKE12345678"):
        assert raw not in output
    lines = [line for line in output.splitlines() if "detected leak" in line]
    assert lines
    payload = json.loads(lines[-1])
    assert payload["phone"] == "[masked]"
    assert "detected leak" in payload["event"]
