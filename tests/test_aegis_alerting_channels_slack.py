"""Slack channel tests through a mocked Slack Web API."""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest
import respx
from httpx import Response

from aegis.alerting.channels import ChannelError
from aegis.alerting.channels.slack import SlackChannel
from aegis.common.config import Settings
from aegis.common.models.enums import AlertChannel
from aegis.common.models.ops import AlertDelivery

ALERT_ID = str(uuid.uuid4())


def _rendered() -> dict[str, Any]:
    return {
        "title": "[critical] violent_threat threat for Example VIP",
        "summary": "Critical risk mentioning [masked].",
        "severity": "critical",
        "vip_ids": [str(uuid.uuid4())],
        "vip_names": ["Example VIP"],
        "threat_types": ["violent_threat"],
        "explanation": "Critical risk mentioning [masked].",
        "platform": "telegram",
        "detected_at": "2026-10-13T11:05:00+00:00",
        "dashboard_url": "http://localhost:5173/incidents/example",
        "snippet": "contact [masked] soon",
        "alert_id": ALERT_ID,
    }


def _delivery(recipient: str = "C123456") -> AlertDelivery:
    return AlertDelivery(
        alert_id=uuid.UUID(ALERT_ID),
        channel=AlertChannel.SLACK,
        recipient=recipient,
    )


def _settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "_env_file": None,
        "slack_bot_token": "xoxb-test-token",
        "slack_webhook_url": "",
        "slack_api_base_url": "https://slack.com",
    }
    values.update(overrides)
    return Settings(**values)


def _payload_of(route: respx.Route) -> dict[str, Any]:
    request = route.calls.last.request
    assert request.content is not None
    return json.loads(request.content.decode())


@respx.mock
async def test_slack_send_posts_block_kit_with_ack_button() -> None:
    route = respx.post("https://slack.com/api/chat.postMessage").mock(
        return_value=Response(200, json={"ok": True, "channel": "C123456", "ts": "1700000000.000100"})
    )
    channel = SlackChannel(_settings())
    reference = await channel.send(_delivery(), _rendered())
    assert reference == {"channel": "C123456", "ts": "1700000000.000100"}
    payload = _payload_of(route)
    assert payload["channel"] == "C123456"
    assert payload["text"] == "[critical] violent_threat threat for Example VIP"
    blocks_text = json.dumps(payload["blocks"])
    assert "Example VIP" in blocks_text
    assert "violent_threat" in blocks_text
    assert "critical" in blocks_text
    assert "Open in Aegis" in blocks_text
    assert "http://localhost:5173/incidents/example" in blocks_text
    actions = [block for block in payload["blocks"] if block["type"] == "actions"]
    assert actions
    buttons = actions[0]["elements"]
    ack_buttons = [button for button in buttons if button.get("action_id") == "ack"]
    assert len(ack_buttons) == 1
    assert ack_buttons[0]["value"] == ALERT_ID
    assert ack_buttons[0]["text"]["text"] == "Acknowledge"
    assert "9000000000" not in blocks_text


@respx.mock
async def test_slack_update_posts_thread_reply() -> None:
    route = respx.post("https://slack.com/api/chat.postMessage").mock(
        return_value=Response(200, json={"ok": True, "channel": "C123456", "ts": "1700000060.000200"})
    )
    channel = SlackChannel(_settings())
    reference = await channel.send_update(
        _delivery(),
        _rendered(),
        previous_external_ref={"channel": "C123456", "ts": "1700000000.000100"},
    )
    assert reference["ts"] == "1700000060.000200"
    payload = _payload_of(route)
    assert payload["thread_ts"] == "1700000000.000100"
    assert payload["channel"] == "C123456"
    assert payload["text"].startswith("Update:")


@respx.mock
async def test_slack_base_url_comes_from_setting() -> None:
    route = respx.post("http://slack-mock.test/api/chat.postMessage").mock(
        return_value=Response(200, json={"ok": True, "channel": "C9", "ts": "1.1"})
    )
    channel = SlackChannel(_settings(slack_api_base_url="http://slack-mock.test"))
    reference = await channel.send(_delivery("C9"), _rendered())
    assert reference["ts"] == "1.1"
    assert _payload_of(route)["channel"] == "C9"


@respx.mock
async def test_slack_webhook_fallback_has_no_ack_button() -> None:
    route = respx.post("https://hooks.slack.com/services/T000/B000/XXXX").mock(return_value=Response(200, text="ok"))
    channel = SlackChannel(
        _settings(slack_bot_token="", slack_webhook_url="https://hooks.slack.com/services/T000/B000/XXXX")
    )
    reference = await channel.send(_delivery(), _rendered())
    assert reference == {"webhook": True}
    payload = _payload_of(route)
    dumped = json.dumps(payload)
    assert '"action_id": "ack"' not in dumped
    assert "Example VIP" in dumped


@respx.mock
async def test_slack_update_acknowledged_rewrites_message() -> None:
    route = respx.post("https://slack.com/api/chat.update").mock(
        return_value=Response(200, json={"ok": True, "channel": "C123456", "ts": "1700000000.000100"})
    )
    channel = SlackChannel(_settings())
    await channel.update_acknowledged(
        channel="C123456",
        ts="1700000000.000100",
        rendered=_rendered(),
        acknowledged_by="Analyst One",
    )
    payload = _payload_of(route)
    assert payload["channel"] == "C123456"
    assert payload["ts"] == "1700000000.000100"
    dumped = json.dumps(payload["blocks"])
    assert "Acknowledged by Analyst One" in dumped
    assert '"action_id": "ack"' not in dumped


@respx.mock
async def test_slack_api_error_raises_channel_error() -> None:
    respx.post("https://slack.com/api/chat.postMessage").mock(
        return_value=Response(200, json={"ok": False, "error": "channel_not_found"})
    )
    channel = SlackChannel(_settings())
    with pytest.raises(ChannelError, match="channel_not_found"):
        await channel.send(_delivery(), _rendered())


async def test_slack_without_token_or_webhook_raises() -> None:
    channel = SlackChannel(_settings(slack_bot_token="", slack_webhook_url=""))
    with pytest.raises(ChannelError, match="slack_bot_token"):
        await channel.send(_delivery(), _rendered())
