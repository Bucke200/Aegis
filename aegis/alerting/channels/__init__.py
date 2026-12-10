"""Delivery channels for alerts."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol

from aegis.common.config import Settings, get_settings
from aegis.common.models.enums import AlertChannel
from aegis.common.models.ops import AlertDelivery


class ChannelError(RuntimeError):
    """Raised when a channel cannot deliver a message."""


class Channel(Protocol):
    """One delivery channel: send an alert and later an update to it."""

    async def send(self, delivery: AlertDelivery, rendered: Mapping[str, Any]) -> dict[str, Any]: ...

    async def send_update(
        self,
        delivery: AlertDelivery,
        rendered: Mapping[str, Any],
        previous_external_ref: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]: ...


def build_channels(settings: Settings | None = None) -> dict[AlertChannel, Channel]:
    """Build the email and Slack channels for the given settings."""

    from aegis.alerting.channels.email import EmailChannel
    from aegis.alerting.channels.slack import SlackChannel

    resolved = settings if settings is not None else get_settings()
    return {
        AlertChannel.EMAIL: EmailChannel(resolved),
        AlertChannel.SLACK: SlackChannel(resolved),
    }
