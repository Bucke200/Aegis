"""SMTP email delivery channel."""

from __future__ import annotations

import asyncio
import html
import smtplib
import ssl
from collections.abc import Mapping
from email.message import EmailMessage
from email.utils import make_msgid
from typing import Any

from aegis.alerting.channels import ChannelError
from aegis.alerting.channels._common import alert_entries, entry_lines, is_digest, title_for
from aegis.common.config import Settings
from aegis.common.models.ops import AlertDelivery

DEFAULT_FROM = "aegis@localhost"
DEFAULT_DOMAIN = "aegis.local"


def _domain_for(sender: str) -> str:
    if "@" in sender:
        domain = sender.rsplit("@", 1)[1].strip().strip(">")
        if domain:
            return domain
    return DEFAULT_DOMAIN


def _plain_body(rendered: Mapping[str, Any], *, update: bool) -> str:
    entries = alert_entries(rendered)
    lines: list[str] = []
    heading = title_for(rendered)
    if update and not is_digest(rendered):
        lines.append(f"Update: {heading}")
    else:
        lines.append(heading)
    summary = rendered.get("summary")
    if is_digest(rendered) and isinstance(summary, str) and summary.strip():
        lines.append(summary)
    for entry in entries:
        lines.append("")
        entry_content = entry_lines(entry)
        if entry_content:
            entry_content = entry_content[1:]
        lines.extend(entry_content)
        if not entry_content:
            lines.append(heading)
    return "\n".join(lines) + "\n"


def _html_body(rendered: Mapping[str, Any], *, update: bool) -> str:
    entries = alert_entries(rendered)
    heading = title_for(rendered)
    if update and not is_digest(rendered):
        heading = f"Update: {heading}"
    parts = [f"<h1>{html.escape(heading)}</h1>"]
    summary = rendered.get("summary")
    if is_digest(rendered) and isinstance(summary, str) and summary.strip():
        parts.append(f"<p>{html.escape(summary)}</p>")
    for entry in entries:
        lines = entry_lines(entry)
        if lines:
            lines = lines[1:]
        parts.append("<ul>")
        for line in lines:
            parts.append(f"<li>{html.escape(line)}</li>")
        parts.append("</ul>")
    return "\n".join(parts) + "\n"


class EmailChannel:
    """Send alerts over SMTP, threading updates into the original message."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    async def send(self, delivery: AlertDelivery, rendered: Mapping[str, Any]) -> dict[str, Any]:
        """Send a new alert email and return its Message-ID reference."""

        return await asyncio.to_thread(self._send_sync, delivery, rendered, None, False)

    async def send_update(
        self,
        delivery: AlertDelivery,
        rendered: Mapping[str, Any],
        previous_external_ref: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Send an update email replying to the original Message-ID."""

        return await asyncio.to_thread(self._send_sync, delivery, rendered, previous_external_ref, True)

    def _send_sync(
        self,
        delivery: AlertDelivery,
        rendered: Mapping[str, Any],
        previous_external_ref: Mapping[str, Any] | None,
        update: bool,
    ) -> dict[str, Any]:
        settings = self.settings
        if not settings.smtp_host:
            raise ChannelError("smtp_host is not configured")
        sender = settings.smtp_from or DEFAULT_FROM
        message_id = make_msgid(domain=_domain_for(sender))
        message = EmailMessage()
        message["From"] = sender
        message["To"] = delivery.recipient
        subject = title_for(rendered)
        if update and not is_digest(rendered):
            subject = f"Update: {subject}"
        message["Subject"] = subject
        message["Message-ID"] = message_id
        if update and previous_external_ref is not None:
            previous_id = previous_external_ref.get("message_id")
            if isinstance(previous_id, str) and previous_id:
                message["In-Reply-To"] = previous_id
                message["References"] = previous_id
        message.set_content(_plain_body(rendered, update=update))
        message.add_alternative(_html_body(rendered, update=update), subtype="html")

        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=30) as smtp:
            if settings.smtp_starttls:
                smtp.starttls(context=ssl.create_default_context())
            if settings.smtp_user:
                smtp.login(settings.smtp_user, settings.smtp_password.get_secret_value())
            smtp.send_message(message)
        return {"message_id": message_id}
