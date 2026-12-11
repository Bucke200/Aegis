"""Slack delivery channel over the Web API, with a webhook fallback."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import httpx

from aegis.alerting.channels import ChannelError
from aegis.alerting.channels._common import alert_entries, is_digest, title_for
from aegis.common.config import Settings
from aegis.common.logging import get_logger
from aegis.common.models.ops import AlertDelivery

MAX_DIGEST_ENTRIES = 10
SECTION_LIMIT = 3000

_log = get_logger("alerting.slack")


def _truncate(value: str, limit: int = SECTION_LIMIT) -> str:
    if len(value) <= limit:
        return value
    return value[: limit - 1] + "…"


def _escape_mrkdwn(value: str) -> str:
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _section(text: str) -> dict[str, Any]:
    return {"type": "section", "text": {"type": "mrkdwn", "text": _truncate(_escape_mrkdwn(text))}}


def _entry_text(entry: Mapping[str, Any]) -> str:
    parts: list[str] = []
    title = entry.get("title")
    if isinstance(title, str) and title.strip():
        parts.append(f"*{title}*")
    severity = entry.get("severity")
    vip_names = entry.get("vip_names")
    threat_types = entry.get("threat_types")
    details: list[str] = []
    if isinstance(severity, str) and severity:
        details.append(f"Severity: {severity}")
    if isinstance(vip_names, list) and vip_names:
        details.append(f"VIP: {', '.join(str(name) for name in vip_names)}")
    if isinstance(threat_types, list) and threat_types:
        details.append(f"Threat types: {', '.join(str(item) for item in threat_types)}")
    if details:
        parts.append(" · ".join(details))
    for key in ("summary", "explanation"):
        value = entry.get(key)
        if isinstance(value, str) and value.strip():
            parts.append(value)
            break
    snippet = entry.get("snippet")
    if isinstance(snippet, str) and snippet.strip():
        parts.append(f"Snippet: {snippet}")
    platform = entry.get("platform")
    detected_at = entry.get("detected_at")
    meta: list[str] = []
    if isinstance(platform, str) and platform:
        meta.append(f"Platform: {platform}")
    if isinstance(detected_at, str) and detected_at:
        meta.append(f"Detected: {detected_at}")
    if meta:
        parts.append(" · ".join(meta))
    return "\n".join(parts)


def _actions(entry: Mapping[str, Any], *, include_ack: bool) -> dict[str, Any] | None:
    elements: list[dict[str, Any]] = []
    dashboard_url = entry.get("dashboard_url")
    if isinstance(dashboard_url, str) and dashboard_url:
        elements.append(
            {
                "type": "button",
                "text": {"type": "plain_text", "text": "Open in Aegis"},
                "url": dashboard_url,
                "action_id": "open",
            }
        )
    alert_id = entry.get("alert_id")
    if include_ack and isinstance(alert_id, str) and alert_id:
        elements.append(
            {
                "type": "button",
                "text": {"type": "plain_text", "text": "Acknowledge"},
                "style": "primary",
                "action_id": "ack",
                "value": alert_id,
            }
        )
    if not elements:
        return None
    return {"type": "actions", "elements": elements}


def build_blocks(
    rendered: Mapping[str, Any],
    *,
    include_ack: bool,
    update: bool = False,
    acknowledged_by: str | None = None,
) -> list[dict[str, Any]]:
    """Block Kit blocks for a stored render."""

    entries = alert_entries(rendered)
    blocks: list[dict[str, Any]] = []
    if is_digest(rendered):
        shown = entries[:MAX_DIGEST_ENTRIES]
        blocks.append(_section(f"*{title_for(rendered)}*"))
        summary = rendered.get("summary")
        if isinstance(summary, str) and summary.strip():
            blocks.append(_section(summary))
        for entry in shown:
            text = _entry_text(entry)
            if text:
                blocks.append(_section(text))
            actions = _actions(entry, include_ack=False)
            if actions is not None:
                blocks.append(actions)
        if len(entries) > MAX_DIGEST_ENTRIES:
            blocks.append(_section(f"…and {len(entries) - MAX_DIGEST_ENTRIES} more alerts in this digest."))
    else:
        entry = entries[0] if entries else rendered
        heading = title_for(rendered)
        if update:
            heading = f"Update: {heading}"
        text = _entry_text(entry)
        if text.startswith("*"):
            first_newline = text.find("\n")
            rest = text[first_newline + 1 :] if first_newline >= 0 else ""
            heading_text = f"*{heading}*"
            blocks.append(_section(f"{heading_text}\n{rest}" if rest else heading_text))
        elif text:
            blocks.append(_section(f"*{heading}*\n{text}"))
        else:
            blocks.append(_section(f"*{heading}*"))
        actions = _actions(entry, include_ack=include_ack)
        if actions is not None:
            blocks.append(actions)
    if acknowledged_by is not None:
        blocks.append(_section(f"Acknowledged by {acknowledged_by}"))
    return blocks


class SlackChannel:
    """Post alerts to Slack with the bot token, or a webhook when unset."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.base_url = settings.slack_api_base_url.rstrip("/")

    @property
    def _has_bot(self) -> bool:
        return bool(self.settings.slack_bot_token.get_secret_value())

    async def send(self, delivery: AlertDelivery, rendered: Mapping[str, Any]) -> dict[str, Any]:
        """Post a new Slack message and return its channel and timestamp."""

        return await self._post(delivery, rendered, thread_ts=None, update=False)

    async def send_update(
        self,
        delivery: AlertDelivery,
        rendered: Mapping[str, Any],
        previous_external_ref: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Post an update as a thread reply to the original message."""

        thread_ts = None
        channel = delivery.recipient
        if previous_external_ref is not None:
            stored_thread_ts = previous_external_ref.get("thread_ts")
            previous_ts = previous_external_ref.get("ts")
            if isinstance(stored_thread_ts, str) and stored_thread_ts:
                thread_ts = stored_thread_ts
            elif isinstance(previous_ts, str) and previous_ts:
                thread_ts = previous_ts
            previous_channel = previous_external_ref.get("channel")
            if isinstance(previous_channel, str) and previous_channel:
                channel = previous_channel
        return await self._post(delivery, rendered, thread_ts=thread_ts, update=True, channel=channel)

    async def update_acknowledged(
        self,
        *,
        channel: str,
        ts: str,
        rendered: Mapping[str, Any],
        acknowledged_by: str,
    ) -> dict[str, Any]:
        """Rewrite a posted message to show who acknowledged the alert."""

        if not self._has_bot:
            raise ChannelError("slack_bot_token is not configured")
        payload = {
            "channel": channel,
            "ts": ts,
            "text": title_for(rendered),
            "blocks": build_blocks(rendered, include_ack=False, acknowledged_by=acknowledged_by),
        }
        return await self._api("chat.update", payload)

    async def _post(
        self,
        delivery: AlertDelivery,
        rendered: Mapping[str, Any],
        *,
        thread_ts: str | None,
        update: bool,
        channel: str | None = None,
    ) -> dict[str, Any]:
        text = title_for(rendered)
        if update and not is_digest(rendered):
            text = f"Update: {text}"
        if self._has_bot:
            target_channel = channel if channel is not None else delivery.recipient
            resolved_channel = await self._resolve_channel(target_channel)
            payload: dict[str, Any] = {
                "channel": resolved_channel,
                "text": text,
                "blocks": build_blocks(rendered, include_ack=True, update=update),
            }
            if thread_ts is not None:
                payload["thread_ts"] = thread_ts
            data = await self._api("chat.postMessage", payload)
            result_channel = data.get("channel")
            result_ts = data.get("ts")
            reference: dict[str, Any] = {
                "channel": result_channel if isinstance(result_channel, str) else resolved_channel,
            }
            if isinstance(result_ts, str):
                reference["ts"] = result_ts
                reference["thread_ts"] = thread_ts if thread_ts is not None else result_ts
            elif thread_ts is not None:
                reference["thread_ts"] = thread_ts
            return reference
        webhook_url = self.settings.slack_webhook_url
        if webhook_url:
            payload = {
                "text": text,
                "blocks": build_blocks(rendered, include_ack=False, update=update),
            }
            async with httpx.AsyncClient(timeout=15) as client:
                response = await client.post(webhook_url, json=payload)
                response.raise_for_status()
            return {"webhook": True}
        raise ChannelError("neither slack_bot_token nor slack_webhook_url is configured")

    async def _resolve_channel(self, address: str) -> str:
        """Resolve a delivery address to a Slack channel or DM id for this send."""

        if address.startswith(("U", "W")):
            data = await self._api("conversations.open", {"users": address})
            channel = data.get("channel")
            if isinstance(channel, dict):
                channel_id = channel.get("id")
                if isinstance(channel_id, str) and channel_id:
                    return channel_id
            raise ChannelError("slack conversations.open failed: missing channel id")
        if address.startswith(("D", "C")):
            return address
        _log.warning("slack_channel_address_passthrough", channel=address)
        return address

    async def _api(self, method: str, payload: dict[str, Any]) -> dict[str, Any]:
        token = self.settings.slack_bot_token.get_secret_value()
        async with httpx.AsyncClient(timeout=15) as client:
            response = await client.post(
                f"{self.base_url}/api/{method}",
                json=payload,
                headers={"Authorization": f"Bearer {token}"},
            )
            response.raise_for_status()
        data = response.json()
        if isinstance(data, dict) and data.get("ok") is False:
            error = data.get("error")
            raise ChannelError(f"slack {method} failed: {error if isinstance(error, str) else 'unknown error'}")
        return data if isinstance(data, dict) else {}
