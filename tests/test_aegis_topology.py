"""Unit tests for the RabbitMQ topology and messaging helpers."""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from typing import Any, cast
from unittest.mock import Mock

import pytest
from aio_pika import DeliveryMode
from aio_pika.abc import AbstractIncomingMessage

from aegis.common.messaging import (
    ATTEMPTS_HEADER,
    PermanentMessageError,
    Producer,
    QueueConsumer,
    RetryPolicy,
    attempts_of,
    broker_channel,
    decode_message,
    encode_message,
    message_context_of,
)
from aegis.common.topology import (
    ACCOUNT_EMBEDDED,
    ACCOUNT_EMBEDDED_ROUTING_KEY,
    ALERTING_INCIDENTS_QUEUE,
    CONFIG_RECOMPUTE,
    EVENTS_ACCOUNTS,
    EVENTS_CONFIG,
    EVENTS_INCIDENTS,
    EVIDENCE_CAPTURE,
    INCIDENT_EVENT_QUEUES,
    ITEMS_NORMALIZED,
    ITEMS_RAW,
    PRIORITY_QUEUES,
    QUORUM,
    WORK_QUEUES,
    WS_INCIDENTS_QUEUE,
    dead_letter_queue,
    declare_topology,
    retry_delay_seconds,
    retry_queue,
    retry_queue_arguments,
    work_queue_arguments,
)

RABBITMQ_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_RABBITMQ_URL"),
    reason="AEGIS_TEST_RABBITMQ_URL is not set",
)


def test_names_and_exchanges() -> None:
    assert ITEMS_RAW in WORK_QUEUES
    assert ITEMS_NORMALIZED in WORK_QUEUES
    assert ACCOUNT_EMBEDDED in WORK_QUEUES
    assert CONFIG_RECOMPUTE in WORK_QUEUES
    assert retry_queue(ITEMS_RAW) == "items.raw.retry"
    assert dead_letter_queue(ITEMS_RAW) == "items.raw.dlq"
    assert (EVENTS_INCIDENTS, EVENTS_ACCOUNTS, EVENTS_CONFIG) == (
        "events.incidents",
        "events.accounts",
        "events.config",
    )
    assert ACCOUNT_EMBEDDED_ROUTING_KEY == "account.embedded"
    assert CONFIG_RECOMPUTE == "config.recompute"


def test_incident_event_queues_have_retry_and_dlq_names() -> None:
    assert INCIDENT_EVENT_QUEUES == (WS_INCIDENTS_QUEUE, ALERTING_INCIDENTS_QUEUE)
    for queue_name in INCIDENT_EVENT_QUEUES:
        assert retry_queue(queue_name) == f"{queue_name}.retry"
        assert dead_letter_queue(queue_name) == f"{queue_name}.dlq"
        assert retry_queue_arguments(queue_name)["x-dead-letter-routing-key"] == queue_name
    assert retry_queue(ALERTING_INCIDENTS_QUEUE) == "events.incidents.alerting.retry"
    assert dead_letter_queue(ALERTING_INCIDENTS_QUEUE) == "events.incidents.alerting.dlq"


def test_work_queue_arguments_include_priority() -> None:
    assert work_queue_arguments(ITEMS_RAW) == {"x-queue-type": "quorum"}
    assert work_queue_arguments(ITEMS_NORMALIZED) == {"x-max-priority": 2}
    assert PRIORITY_QUEUES[ITEMS_NORMALIZED] == 2


def test_evidence_capture_queue_has_delivery_limit_and_dead_letter_exchange() -> None:
    arguments = work_queue_arguments(EVIDENCE_CAPTURE)
    assert arguments["x-queue-type"] == "quorum"
    assert arguments["x-delivery-limit"] == 1000
    assert arguments["x-dead-letter-exchange"] == ""
    assert arguments["x-dead-letter-routing-key"] == dead_letter_queue(EVIDENCE_CAPTURE)
    assert dead_letter_queue(EVIDENCE_CAPTURE) == "evidence.capture.dlq"


def test_retry_queue_dead_letters_to_the_work_queue() -> None:
    arguments = retry_queue_arguments(ITEMS_RAW)
    assert arguments["x-dead-letter-exchange"] == ""
    assert arguments["x-dead-letter-routing-key"] == ITEMS_RAW


def test_retry_delay_is_exponential_and_capped() -> None:
    assert retry_delay_seconds(1) == 5
    assert retry_delay_seconds(2) == 10
    assert retry_delay_seconds(3) == 20
    assert retry_delay_seconds(10) == 300
    with pytest.raises(ValueError, match="attempt"):
        retry_delay_seconds(0)


def test_retry_policy() -> None:
    policy = RetryPolicy(max_attempts=3)
    assert policy.exhausted(3) is True
    assert policy.exhausted(2) is False
    assert policy.delay_for(2) == 10


def test_encode_message_is_persistent_json() -> None:
    message = encode_message({"a": 1}, {"kind": "test"})
    assert message.delivery_mode == DeliveryMode.PERSISTENT
    assert message.content_type == "application/json"
    assert message.headers == {"kind": "test"}


def test_attempts_header_default_and_set() -> None:
    message = Mock()
    message.headers = {}
    assert attempts_of(message) == 0
    message.headers = {ATTEMPTS_HEADER: 2}
    assert attempts_of(message) == 2


def test_message_context_carries_event_id_and_type() -> None:
    message = Mock()
    message.message_id = "event-123"
    message.headers = {"event_type": "incident.created"}

    context = message_context_of(message)

    assert context.event_id == "event-123"
    assert context.event_type == "incident.created"


def test_decode_message_rejects_non_object() -> None:
    message = Mock()
    message.body = b"[1, 2]"
    with pytest.raises(ValueError, match="JSON object"):
        decode_message(message)


class _DeclaredQueue:
    def __init__(self, name: str) -> None:
        self.name = name

    async def bind(self, exchange: Any, routing_key: str = "") -> None:
        return None


class _DeclaredExchange:
    pass


class _RecordingChannel:
    def __init__(self) -> None:
        self.queues: dict[str, dict[str, Any]] = {}

    async def declare_queue(self, name: str, *, durable: bool = True, arguments: Any = None) -> _DeclaredQueue:
        self.queues[name] = dict(arguments or {})
        return _DeclaredQueue(name)

    async def declare_exchange(self, name: str, exchange_type: str, *, durable: bool = True) -> _DeclaredExchange:
        return _DeclaredExchange()


async def test_declare_topology_declares_evidence_capture_with_limit_and_dead_letter_exchange() -> None:
    channel = _RecordingChannel()

    await declare_topology(cast(Any, channel))

    arguments = channel.queues[EVIDENCE_CAPTURE]
    assert arguments["x-queue-type"] == "quorum"
    assert arguments["x-delivery-limit"] == 1000
    assert arguments["x-dead-letter-exchange"] == ""
    assert arguments["x-dead-letter-routing-key"] == "evidence.capture.dlq"
    assert channel.queues["evidence.capture.dlq"] == {"x-queue-type": "quorum"}


async def test_declare_topology_declares_retry_and_dlq_for_embedded_and_recompute() -> None:
    channel = _RecordingChannel()

    await declare_topology(cast(Any, channel))

    for queue_name in (ACCOUNT_EMBEDDED, CONFIG_RECOMPUTE):
        assert channel.queues[queue_name] == {"x-queue-type": "quorum"}
        assert channel.queues[dead_letter_queue(queue_name)] == {"x-queue-type": "quorum"}
        assert channel.queues[retry_queue(queue_name)] == retry_queue_arguments(queue_name)


@RABBITMQ_REQUIRED
async def test_declare_topology_is_idempotent_on_a_fresh_broker() -> None:
    async with broker_channel(os.environ["AEGIS_TEST_RABBITMQ_URL"]) as channel:
        await declare_topology(channel)
        await declare_topology(channel)
        queue = await channel.declare_queue(
            EVIDENCE_CAPTURE,
            durable=True,
            arguments=cast(Any, work_queue_arguments(EVIDENCE_CAPTURE)),
        )
        assert queue is not None


@RABBITMQ_REQUIRED
async def test_failing_alerting_handler_lands_in_alerting_dlq() -> None:
    marker = uuid.uuid4().hex
    async with broker_channel(os.environ["AEGIS_TEST_RABBITMQ_URL"]) as channel:
        topology = await declare_topology(channel)
        alerting_queue = await channel.declare_queue(ALERTING_INCIDENTS_QUEUE, durable=True, arguments=dict(QUORUM))
        dlq = await channel.declare_queue(
            dead_letter_queue(ALERTING_INCIDENTS_QUEUE), durable=True, arguments=dict(QUORUM)
        )
        retry = await channel.declare_queue(
            retry_queue(ALERTING_INCIDENTS_QUEUE),
            durable=True,
            arguments=retry_queue_arguments(ALERTING_INCIDENTS_QUEUE),
        )
        await alerting_queue.purge()
        await dlq.purge()
        await retry.purge()

        async def failing_handler(payload: dict[str, Any]) -> None:
            raise RuntimeError("alerting handler failed")

        consumer = QueueConsumer(
            channel,
            ALERTING_INCIDENTS_QUEUE,
            failing_handler,
            retry_policy=RetryPolicy(max_attempts=1, base_delay_seconds=0.1, max_delay_seconds=1),
            arguments=dict(QUORUM),
        )
        await consumer.start()
        try:
            await Producer(channel).publish(
                topology.incidents,
                "incident.created",
                {"marker": marker},
                headers={"event_type": "incident.created"},
            )
            found: AbstractIncomingMessage | None = None
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 15.0
            while found is None and loop.time() < deadline:
                message = await dlq.get(fail=False, timeout=0.5)
                if message is not None:
                    if json.loads(message.body.decode()).get("marker") == marker:
                        found = message
                    else:
                        await message.ack()
            assert found is not None
            assert attempts_of(found) == 1
            await found.ack()
        finally:
            await alerting_queue.purge()
            await dlq.purge()
            await retry.purge()


class _FakeExchange:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.published: list[tuple[bytes, str]] = []

    async def publish(self, message: Any, routing_key: str = "") -> None:
        self.events.append("publish")
        self.published.append((message.body, routing_key))


class _FakeChannel:
    def __init__(self, events: list[str]) -> None:
        self.default_exchange = _FakeExchange(events)


class _FakeMessage:
    def __init__(self, body: bytes, headers: dict[str, Any] | None = None) -> None:
        self.body = body
        self.headers = headers or {}
        self.priority = None
        self.message_id = None
        self.acked = False

    async def ack(self) -> None:
        self.acked = True


async def test_on_exhausted_fires_once_in_dlq_branch_and_acks() -> None:
    events: list[str] = []
    channel = _FakeChannel(events)
    seen: list[tuple[dict[str, Any] | None, Exception]] = []

    async def on_exhausted(payload: dict[str, Any] | None, error: Exception) -> None:
        events.append("callback")
        seen.append((payload, error))

    async def handler(payload: dict[str, Any]) -> None:
        raise RuntimeError("handler failed")

    consumer = QueueConsumer(
        cast(Any, channel),
        "test.queue",
        handler,
        retry_policy=RetryPolicy(max_attempts=1),
        on_exhausted=on_exhausted,
    )
    message = _FakeMessage(b'{"hello": "world"}')
    await consumer._handle_failure(cast(Any, message), RuntimeError("handler failed"))

    assert seen == [({"hello": "world"}, seen[0][1])]
    assert isinstance(seen[0][1], RuntimeError)
    assert channel.default_exchange.published == [(b'{"hello": "world"}', "test.queue.dlq")]
    assert events == ["publish", "callback"]
    assert message.acked is True


async def test_on_exhausted_fires_for_permanent_message() -> None:
    events: list[str] = []
    channel = _FakeChannel(events)
    seen: list[tuple[dict[str, Any] | None, Exception]] = []

    async def on_exhausted(payload: dict[str, Any] | None, error: Exception) -> None:
        seen.append((payload, error))

    async def handler(payload: dict[str, Any]) -> None:
        raise PermanentMessageError("invalid payload")

    consumer = QueueConsumer(
        cast(Any, channel),
        "test.queue",
        handler,
        retry_policy=RetryPolicy(max_attempts=5),
        on_exhausted=on_exhausted,
    )
    message = _FakeMessage(b'{"bad": true}')
    await consumer._handle_failure(cast(Any, message), PermanentMessageError("invalid payload"), permanent=True)

    assert len(seen) == 1
    assert seen[0][0] == {"bad": True}
    assert isinstance(seen[0][1], PermanentMessageError)
    assert channel.default_exchange.published[0][1] == "test.queue.dlq"
    assert message.acked is True


async def test_on_exhausted_callback_error_does_not_block_ack() -> None:
    events: list[str] = []
    channel = _FakeChannel(events)

    async def on_exhausted(payload: dict[str, Any] | None, error: Exception) -> None:
        raise RuntimeError("callback failed")

    async def handler(payload: dict[str, Any]) -> None:
        raise RuntimeError("handler failed")

    consumer = QueueConsumer(
        cast(Any, channel),
        "test.queue",
        handler,
        retry_policy=RetryPolicy(max_attempts=1),
        on_exhausted=on_exhausted,
    )
    message = _FakeMessage(b'{"hello": "world"}')
    await consumer._handle_failure(cast(Any, message), RuntimeError("handler failed"))

    assert channel.default_exchange.published[0][1] == "test.queue.dlq"
    assert message.acked is True


async def test_on_exhausted_not_fired_before_exhaustion() -> None:
    events: list[str] = []
    channel = _FakeChannel(events)
    calls = 0

    async def on_exhausted(payload: dict[str, Any] | None, error: Exception) -> None:
        nonlocal calls
        calls += 1

    async def handler(payload: dict[str, Any]) -> None:
        raise RuntimeError("handler failed")

    consumer = QueueConsumer(
        cast(Any, channel),
        "test.queue",
        handler,
        retry_policy=RetryPolicy(max_attempts=5),
        on_exhausted=on_exhausted,
    )
    message = _FakeMessage(b'{"hello": "world"}')
    await consumer._handle_failure(cast(Any, message), RuntimeError("handler failed"))

    assert calls == 0
    assert channel.default_exchange.published[0][1] == "test.queue.retry"
    assert message.acked is True


def test_message_context_carries_attempts() -> None:
    message = Mock()
    message.message_id = "event-9"
    message.headers = {ATTEMPTS_HEADER: 3}

    context = message_context_of(message)

    assert context.attempts == 3
