"""Email channel tests through an in-process SMTP sink."""

from __future__ import annotations

import email
import smtplib
import socket
import uuid
from email import policy
from email.message import EmailMessage
from typing import Any

import pytest
from aiosmtpd.controller import Controller

from aegis.alerting.channels.email import EmailChannel
from aegis.common.config import Settings
from aegis.common.models.enums import AlertChannel
from aegis.common.models.ops import AlertDelivery


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


class _Sink:
    def __init__(self) -> None:
        self.envelopes: list[Any] = []

    async def handle_DATA(self, server: Any, session: Any, envelope: Any) -> str:
        self.envelopes.append(envelope)
        return "250 OK"


def _settings(port: int, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "_env_file": None,
        "smtp_host": "127.0.0.1",
        "smtp_port": port,
        "smtp_from": "aegis@example.test",
        "smtp_user": "",
        "smtp_starttls": False,
    }
    values.update(overrides)
    return Settings(**values)


def _rendered() -> dict[str, Any]:
    return {
        "title": "[high] violent_threat threat for Example VIP",
        "summary": "High risk threat mentioning [masked].",
        "severity": "high",
        "vip_ids": [str(uuid.uuid4())],
        "vip_names": ["Example VIP"],
        "threat_types": ["violent_threat"],
        "explanation": "High risk threat mentioning [masked].",
        "platform": "telegram",
        "detected_at": "2026-10-13T11:05:00+00:00",
        "dashboard_url": "http://localhost:5173/incidents/example",
        "snippet": "contact [masked] soon",
        "alert_id": str(uuid.uuid4()),
    }


def _delivery(recipient: str = "team@example.test") -> AlertDelivery:
    return AlertDelivery(
        alert_id=uuid.uuid4(),
        channel=AlertChannel.EMAIL,
        recipient=recipient,
    )


async def test_email_send_stores_message_id_and_bodies() -> None:
    sink = _Sink()
    port = _free_port()
    controller = Controller(sink, hostname="127.0.0.1", port=port)
    controller.start()
    try:
        channel = EmailChannel(_settings(port))
        delivery = _delivery()
        reference = await channel.send(delivery, _rendered())
        assert len(sink.envelopes) == 1
        envelope = sink.envelopes[0]
        assert envelope.rcpt_tos == ["team@example.test"]
        raw = envelope.content.decode() if isinstance(envelope.content, (bytes, bytearray)) else str(envelope.content)
        message = email.message_from_string(raw, policy=policy.default)
        assert message["Message-ID"] == reference["message_id"]
        assert message["Subject"] == "[high] violent_threat threat for Example VIP"
        assert message["From"] == "aegis@example.test"
        assert "[masked]" in raw
        assert "9000000000" not in raw
        assert "someone@" not in raw
        payloads = []
        if message.is_multipart():
            payloads = [part.get_content() for part in message.walk() if not part.is_multipart()]
        assert any("[high]" in payload and "Example VIP" in payload for payload in payloads)
        assert any("<h1>" in payload for payload in payloads)
    finally:
        controller.stop()


async def test_email_update_replies_to_original_message_id() -> None:
    sink = _Sink()
    port = _free_port()
    controller = Controller(sink, hostname="127.0.0.1", port=port)
    controller.start()
    try:
        channel = EmailChannel(_settings(port))
        delivery = _delivery()
        first_reference = await channel.send(delivery, _rendered())
        second_reference = await channel.send_update(
            delivery,
            _rendered(),
            previous_external_ref=first_reference,
        )
        assert len(sink.envelopes) == 2
        raw_second = sink.envelopes[1].content.decode()
        message = email.message_from_string(raw_second)
        assert message["In-Reply-To"] == first_reference["message_id"]
        assert message["References"] == first_reference["message_id"]
        assert message["Message-ID"] == second_reference["message_id"]
        assert message["Message-ID"] != first_reference["message_id"]
        assert message["Subject"].startswith("Update:")
    finally:
        controller.stop()


class _FakeSMTP:
    instances: list[_FakeSMTP] = []

    def __init__(self, host: str, port: int, timeout: float | None = None) -> None:
        self.host = host
        self.port = port
        self.starttls_calls = 0
        self.login_calls: list[tuple[str, str]] = []
        self.sent: list[EmailMessage] = []
        _FakeSMTP.instances.append(self)

    def __enter__(self) -> _FakeSMTP:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def starttls(self, *, context: object = None) -> None:
        self.starttls_calls += 1

    def login(self, user: str, password: str) -> None:
        self.login_calls.append((user, password))

    def send_message(self, message: EmailMessage) -> None:
        self.sent.append(message)


async def test_email_starttls_and_login_follow_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    _FakeSMTP.instances.clear()
    monkeypatch.setattr(smtplib, "SMTP", _FakeSMTP)
    plain = EmailChannel(
        _settings(2525, smtp_host="smtp.example.test", smtp_port=587, smtp_starttls=False, smtp_user="user1")
    )
    await plain.send(_delivery(), _rendered())
    secure = EmailChannel(
        _settings(2526, smtp_host="smtp.example.test", smtp_port=587, smtp_starttls=True, smtp_user="user1")
    )
    await secure.send(_delivery(), _rendered())
    assert len(_FakeSMTP.instances) == 2
    assert _FakeSMTP.instances[0].starttls_calls == 0
    assert _FakeSMTP.instances[1].starttls_calls == 1
    assert _FakeSMTP.instances[0].login_calls == [("user1", "")]
    assert _FakeSMTP.instances[1].login_calls == [("user1", "")]
    assert _FakeSMTP.instances[0].sent[0]["To"] == "team@example.test"
