"""Alert delivery loop tests (Postgres)."""

from __future__ import annotations

import asyncio
import os
import uuid
from collections import Counter
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session

import aegis.alerting.delivery as delivery_module
from aegis.alerting.channels import ChannelError
from aegis.alerting.delivery import (
    BACKOFF_SECONDS,
    LEASE_SECONDS,
    STALE_SEND_ERROR,
    claim_due_batch,
    claim_due_deliveries,
    deliver_due,
    mark_sent,
    process_delivery,
    refresh_lease,
)
from aegis.common.models.enums import (
    AlertChannel,
    AlertDeliveryKind,
    AlertDeliveryStatus,
    AlertKind,
    Severity,
)
from aegis.common.models.ops import Alert, AlertDelivery

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

BASE_TIME = datetime(2026, 12, 11, 10, 0, tzinfo=UTC)


class Fixture:
    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self.alert_ids: list[uuid.UUID] = []
        self.delivery_ids: list[uuid.UUID] = []

    def cleanup(self) -> None:
        with Session(self.engine) as session:
            session.rollback()
            if self.delivery_ids:
                session.execute(delete(AlertDelivery).where(AlertDelivery.id.in_(self.delivery_ids)))
            if self.alert_ids:
                session.execute(delete(Alert).where(Alert.id.in_(self.alert_ids)))
            session.commit()


def _make_delivery(
    fixture: Fixture,
    session: Session,
    *,
    channel: AlertChannel = AlertChannel.EMAIL,
    recipient: str = "team@example.test",
    kind: AlertDeliveryKind = AlertDeliveryKind.INITIAL,
    status: AlertDeliveryStatus = AlertDeliveryStatus.PENDING,
    rendered: dict[str, Any] | None = None,
    external_ref: dict[str, Any] | None = None,
) -> AlertDelivery:
    alert = Alert(
        incident_ids=[uuid.uuid4()],
        group_key=f"test-delivery-{uuid.uuid4().hex}",
        severity=Severity.CRITICAL,
        kind=AlertKind.IMMEDIATE,
    )
    session.add(alert)
    session.flush()
    fixture.alert_ids.append(alert.id)
    delivery = AlertDelivery(
        alert_id=alert.id,
        channel=channel,
        recipient=recipient,
        kind=kind,
        status=status,
        rendered=rendered
        if rendered is not None
        else {"title": "[critical] threat", "severity": "critical", "alert_id": str(alert.id)},
        external_ref=external_ref,
    )
    session.add(delivery)
    session.flush()
    fixture.delivery_ids.append(delivery.id)
    return delivery


class FakeChannel:
    def __init__(self, *, fail_times: int = 0) -> None:
        self.fail_times = fail_times
        self.send_calls: list[str] = []
        self.update_calls: list[tuple[str, dict[str, Any] | None]] = []

    async def send(self, delivery: AlertDelivery, rendered: Mapping[str, Any]) -> dict[str, Any]:
        self.send_calls.append(str(delivery.id))
        if self.fail_times > 0:
            self.fail_times -= 1
            raise ChannelError("smtp unavailable")
        return {"message_id": "<fake@example.test>"}

    async def send_update(
        self,
        delivery: AlertDelivery,
        rendered: Mapping[str, Any],
        previous_external_ref: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.update_calls.append((str(delivery.id), dict(previous_external_ref) if previous_external_ref else None))
        if self.fail_times > 0:
            self.fail_times -= 1
            raise ChannelError("smtp unavailable")
        return {"message_id": "<fake-update@example.test>"}


class MutableClock:
    """A clock the test advances to simulate a slow provider."""

    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now = self.now + timedelta(seconds=seconds)


class SlowChannel:
    """A channel that advances the clock and blocks on one chosen send."""

    def __init__(self, clock: MutableClock, release: asyncio.Event, blocked: asyncio.Event, *, block_on: int) -> None:
        self.clock = clock
        self.release = release
        self.blocked = blocked
        self.block_on = block_on
        self.send_calls: list[str] = []

    async def send(self, delivery: AlertDelivery, rendered: Mapping[str, Any]) -> dict[str, Any]:
        self.send_calls.append(str(delivery.id))
        self.clock.advance(30)
        if len(self.send_calls) == self.block_on:
            self.blocked.set()
            await self.release.wait()
        return {"message_id": "<fake@example.test>"}

    async def send_update(
        self,
        delivery: AlertDelivery,
        rendered: Mapping[str, Any],
        previous_external_ref: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return await self.send(delivery, rendered)


class GatedChannel:
    """A channel that advances the clock and blocks successive sends on gates.

    The first ``skip`` sends proceed, and each later send takes the next
    gate: the gate is entered and the send waits until its release is set.
    """

    def __init__(
        self,
        clock: MutableClock,
        gates: list[tuple[asyncio.Event, asyncio.Event]],
        *,
        skip: int = 0,
    ) -> None:
        self.clock = clock
        self.gates = list(gates)
        self.skip = skip
        self.send_calls: list[str] = []

    async def send(self, delivery: AlertDelivery, rendered: Mapping[str, Any]) -> dict[str, Any]:
        self.send_calls.append(str(delivery.id))
        self.clock.advance(31)
        if self.skip > 0:
            self.skip -= 1
            return {"message_id": "<fake@example.test>"}
        if self.gates:
            entered, release = self.gates.pop(0)
            entered.set()
            await release.wait()
        return {"message_id": "<fake@example.test>"}

    async def send_update(
        self,
        delivery: AlertDelivery,
        rendered: Mapping[str, Any],
        previous_external_ref: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return await self.send(delivery, rendered)


def _load(engine: Engine, delivery_id: uuid.UUID) -> AlertDelivery:
    with Session(engine) as session:
        row = session.get(AlertDelivery, delivery_id)
        assert row is not None
        session.expunge(row)
        return row


@DB_REQUIRED
async def test_delivery_success_marks_sent(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            delivery = _make_delivery(fixture, session)
            session.commit()
            delivery_id = delivery.id
        fake = FakeChannel()
        with Session(pg_engine) as session:
            claimed = await deliver_due(
                session,
                channels={AlertChannel.EMAIL: fake},
                now=BASE_TIME,
                max_attempts=6,
                dashboard_base_url="http://localhost:5173",
                clock=lambda: BASE_TIME,
            )
            session.commit()
        assert claimed == 1
        assert len(fake.send_calls) == 1
        row = _load(pg_engine, delivery_id)
        assert row.status is AlertDeliveryStatus.SENT
        assert row.sent_at == BASE_TIME
        assert row.external_ref == {"message_id": "<fake@example.test>"}
        assert row.attempts == 0
        assert row.next_attempt_at is None
    finally:
        fixture.cleanup()


@DB_REQUIRED
async def test_delivery_retry_backoff_then_terminal(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            delivery = _make_delivery(fixture, session)
            session.commit()
            delivery_id = delivery.id

        fake = FakeChannel(fail_times=10)
        channels = {AlertChannel.EMAIL: fake}

        async def run_at(moment: datetime) -> int:
            with Session(pg_engine) as session:
                count = await deliver_due(
                    session,
                    channels=channels,
                    now=moment,
                    max_attempts=3,
                    dashboard_base_url="http://localhost:5173",
                    clock=lambda: moment,
                )
                session.commit()
                return count

        assert await run_at(BASE_TIME) == 1
        row = _load(pg_engine, delivery_id)
        assert row.attempts == 1
        assert row.status is AlertDeliveryStatus.PENDING
        assert row.next_attempt_at == BASE_TIME + timedelta(seconds=BACKOFF_SECONDS[0])
        assert row.last_error is not None
        assert "smtp unavailable" in row.last_error

        assert await run_at(BASE_TIME + timedelta(seconds=10)) == 0
        assert len(fake.send_calls) == 1

        second_due = BASE_TIME + timedelta(seconds=BACKOFF_SECONDS[0])
        assert await run_at(second_due) == 1
        row = _load(pg_engine, delivery_id)
        assert row.attempts == 2
        assert row.next_attempt_at == second_due + timedelta(seconds=BACKOFF_SECONDS[1])

        third_due = second_due + timedelta(seconds=BACKOFF_SECONDS[1])
        assert await run_at(third_due) == 1
        row = _load(pg_engine, delivery_id)
        assert row.attempts == 3
        assert row.status is AlertDeliveryStatus.FAILED
        assert row.next_attempt_at is None
        assert row.last_error is not None
        assert "smtp unavailable" in row.last_error

        assert await run_at(third_due + timedelta(hours=1)) == 0
        assert len(fake.send_calls) == 3
    finally:
        fixture.cleanup()


@DB_REQUIRED
async def test_two_claimers_never_double_send(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            delivery = _make_delivery(fixture, session)
            session.commit()
            delivery_id = delivery.id

        fake = FakeChannel()
        channels = {AlertChannel.EMAIL: fake}
        session_a = Session(pg_engine)
        session_b = Session(pg_engine)
        try:
            token_a, claimed_a = claim_due_deliveries(session_a, now=BASE_TIME)
            assert [claimed.id for claimed in claimed_a] == [delivery_id]
            token_b, claimed_b = claim_due_deliveries(session_b, now=BASE_TIME)
            assert claimed_b == []
            await process_delivery(
                session_a,
                claimed_a[0],
                token=token_a,
                channels=channels,
                now=BASE_TIME,
                dashboard_base_url="http://localhost:5173",
            )
            session_a.commit()
            _, claimed_b_after = claim_due_deliveries(session_b, now=BASE_TIME)
            assert claimed_b_after == []
            session_b.rollback()
        finally:
            session_a.close()
            session_b.close()
        assert len(fake.send_calls) == 1
        assert _load(pg_engine, delivery_id).status is AlertDeliveryStatus.SENT
    finally:
        fixture.cleanup()


@DB_REQUIRED
async def test_update_delivery_uses_previous_reference(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            initial = _make_delivery(
                fixture,
                session,
                kind=AlertDeliveryKind.INITIAL,
                status=AlertDeliveryStatus.SENT,
                external_ref={"message_id": "<original@example.test>"},
            )
            initial.sent_at = BASE_TIME
            update = _make_delivery(fixture, session, kind=AlertDeliveryKind.UPDATE)
            update.alert_id = initial.alert_id
            session.flush()
            fixture.delivery_ids.append(update.id)
            session.commit()
            update_id = update.id
            initial_id = initial.id

        fake = FakeChannel()
        with Session(pg_engine) as session:
            claimed = await deliver_due(
                session,
                channels={AlertChannel.EMAIL: fake},
                now=BASE_TIME + timedelta(minutes=5),
                max_attempts=6,
                dashboard_base_url="http://localhost:5173",
            )
            session.commit()
        assert claimed == 1
        assert fake.update_calls == [(str(update_id), {"message_id": "<original@example.test>"})]
        assert fake.send_calls == []
        assert _load(pg_engine, update_id).status is AlertDeliveryStatus.SENT
        assert _load(pg_engine, initial_id).status is AlertDeliveryStatus.SENT
    finally:
        fixture.cleanup()


@DB_REQUIRED
async def test_undue_pending_delivery_is_not_claimed(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            delivery = _make_delivery(fixture, session)
            delivery.next_attempt_at = BASE_TIME + timedelta(minutes=5)
            session.commit()
        fake = FakeChannel()
        with Session(pg_engine) as session:
            claimed = claim_due_deliveries(session, now=BASE_TIME)
            session.rollback()
        assert claimed[1] == []
        assert fake.send_calls == []
    finally:
        fixture.cleanup()


@DB_REQUIRED
async def test_second_update_still_threads_to_initial_message(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            initial = _make_delivery(
                fixture,
                session,
                channel=AlertChannel.SLACK,
                kind=AlertDeliveryKind.INITIAL,
                status=AlertDeliveryStatus.SENT,
                external_ref={"channel": "D123456", "ts": "T0", "thread_ts": "T0"},
            )
            initial.sent_at = BASE_TIME
            first_update = _make_delivery(
                fixture,
                session,
                channel=AlertChannel.SLACK,
                kind=AlertDeliveryKind.UPDATE,
                status=AlertDeliveryStatus.SENT,
                external_ref={"channel": "D123456", "ts": "T1", "thread_ts": "T0"},
            )
            first_update.alert_id = initial.alert_id
            first_update.sent_at = BASE_TIME + timedelta(minutes=1)
            second_update = _make_delivery(
                fixture,
                session,
                channel=AlertChannel.SLACK,
                kind=AlertDeliveryKind.UPDATE,
            )
            second_update.alert_id = initial.alert_id
            session.flush()
            fixture.delivery_ids.extend([first_update.id, second_update.id])
            session.commit()
            second_update_id = second_update.id

        fake = FakeChannel()
        with Session(pg_engine) as session:
            claimed = await deliver_due(
                session,
                channels={AlertChannel.SLACK: fake},
                now=BASE_TIME + timedelta(minutes=5),
                max_attempts=6,
                dashboard_base_url="http://localhost:5173",
            )
            session.commit()
        assert claimed == 1
        assert fake.update_calls == [(str(second_update_id), {"channel": "D123456", "ts": "T0", "thread_ts": "T0"})]
        assert fake.send_calls == []
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_claim_batch_commits_and_releases_locks(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            delivery = _make_delivery(fixture, session)
            session.commit()
            delivery_id = delivery.id

        factory = lambda: Session(pg_engine)  # noqa: E731
        token, claimed_ids = claim_due_batch(factory, now=BASE_TIME)
        assert claimed_ids == [delivery_id]
        row = _load(pg_engine, delivery_id)
        assert row.status is AlertDeliveryStatus.SENDING
        assert row.updated_at == BASE_TIME
        assert row.claim_token == token

        other = Session(pg_engine)
        try:
            locked = other.execute(
                select(AlertDelivery).where(AlertDelivery.id == delivery_id).with_for_update(nowait=True)
            ).scalar_one()
            assert locked.id == delivery_id
            other.rollback()
            assert claim_due_deliveries(other, now=BASE_TIME)[1] == []
            other.rollback()
        finally:
            other.close()
    finally:
        fixture.cleanup()


@DB_REQUIRED
async def test_mark_sent_crash_redelivers_after_lease(pg_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            delivery = _make_delivery(fixture, session)
            session.commit()
            delivery_id = delivery.id

        def failing_mark_sent(
            session: Session,
            delivery_id: uuid.UUID,
            token: uuid.UUID,
            reference: object,
            *,
            now: datetime,
        ) -> bool:
            raise RuntimeError("mark sent exploded")

        fake = FakeChannel()
        channels = {AlertChannel.EMAIL: fake}
        monkeypatch.setattr(delivery_module, "mark_sent", failing_mark_sent)
        with Session(pg_engine) as session:
            claimed = await deliver_due(
                session,
                channels=channels,
                now=BASE_TIME,
                max_attempts=6,
                dashboard_base_url="http://localhost:5173",
                clock=lambda: BASE_TIME,
            )
            session.commit()
        assert claimed == 1
        assert len(fake.send_calls) == 1
        row = _load(pg_engine, delivery_id)
        assert row.status is AlertDeliveryStatus.SENDING
        assert row.attempts == 0
        monkeypatch.undo()

        with Session(pg_engine) as session:
            early = await deliver_due(
                session,
                channels=channels,
                now=BASE_TIME + timedelta(seconds=LEASE_SECONDS - 60),
                max_attempts=6,
                dashboard_base_url="http://localhost:5173",
                clock=lambda: BASE_TIME + timedelta(seconds=LEASE_SECONDS - 60),
            )
            session.commit()
        assert early == 0
        assert len(fake.send_calls) == 1

        with Session(pg_engine) as session:
            recovered = await deliver_due(
                session,
                channels=channels,
                now=BASE_TIME + timedelta(seconds=LEASE_SECONDS + 1),
                max_attempts=6,
                dashboard_base_url="http://localhost:5173",
                clock=lambda: BASE_TIME + timedelta(seconds=LEASE_SECONDS + 1),
            )
            session.commit()
        assert recovered == 1
        assert len(fake.send_calls) == 2
        row = _load(pg_engine, delivery_id)
        assert row.status is AlertDeliveryStatus.SENT
        assert row.attempts == 1
        assert row.external_ref == {"message_id": "<fake@example.test>"}
    finally:
        fixture.cleanup()


@DB_REQUIRED
async def test_stale_reclaim_fails_after_max_attempts(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    max_attempts = 3
    try:
        with Session(pg_engine) as session:
            delivery = _make_delivery(fixture, session)
            session.commit()
            delivery_id = delivery.id

        for _ in range(max_attempts):
            with Session(pg_engine) as session:
                _, claimed = claim_due_deliveries(session, now=BASE_TIME, max_attempts=max_attempts)
                claimed_ids = [row.id for row in claimed]
                session.commit()
            assert claimed_ids == [delivery_id]
            with Session(pg_engine) as session:
                row = session.get(AlertDelivery, delivery_id)
                assert row is not None
                row.updated_at = BASE_TIME - timedelta(seconds=LEASE_SECONDS + 1)
                session.commit()

        fake = FakeChannel()
        with Session(pg_engine) as session:
            claimed = await deliver_due(
                session,
                channels={AlertChannel.EMAIL: fake},
                now=BASE_TIME,
                max_attempts=max_attempts,
                dashboard_base_url="http://localhost:5173",
                clock=lambda: BASE_TIME,
            )
            session.commit()
        assert claimed == 0
        assert fake.send_calls == []
        row = _load(pg_engine, delivery_id)
        assert row.status is AlertDeliveryStatus.FAILED
        assert row.attempts == max_attempts
        assert row.next_attempt_at is None
        assert row.last_error == STALE_SEND_ERROR

        with Session(pg_engine) as session:
            again = await deliver_due(
                session,
                channels={AlertChannel.EMAIL: fake},
                now=BASE_TIME + timedelta(hours=1),
                max_attempts=max_attempts,
                dashboard_base_url="http://localhost:5173",
                clock=lambda: BASE_TIME + timedelta(hours=1),
            )
            session.commit()
        assert again == 0
        assert fake.send_calls == []
    finally:
        fixture.cleanup()


@DB_REQUIRED
async def test_lease_refresh_keeps_slow_batch_unreclaimable(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            delivery_ids = []
            for _ in range(5):
                delivery_ids.append(_make_delivery(fixture, session).id)
            session.commit()

        clock = MutableClock(BASE_TIME)
        release = asyncio.Event()
        blocked = asyncio.Event()
        fake = SlowChannel(clock, release, blocked, block_on=5)
        factory = lambda: Session(pg_engine)  # noqa: E731

        first = asyncio.create_task(
            deliver_due(
                factory,
                channels={AlertChannel.EMAIL: fake},
                now=BASE_TIME,
                max_attempts=6,
                dashboard_base_url="http://localhost:5173",
                clock=clock,
            )
        )
        await asyncio.wait_for(blocked.wait(), timeout=15)
        with Session(pg_engine) as session:
            second = await deliver_due(
                session,
                channels={AlertChannel.EMAIL: fake},
                now=clock(),
                max_attempts=6,
                dashboard_base_url="http://localhost:5173",
                clock=clock,
            )
            session.commit()
        assert second == 0
        assert len(fake.send_calls) == 5

        release.set()
        assert await asyncio.wait_for(first, timeout=15) == 5
        assert len(fake.send_calls) == 5
        assert sorted(fake.send_calls) == sorted(str(value) for value in delivery_ids)
        for delivery_id in delivery_ids:
            assert _load(pg_engine, delivery_id).status is AlertDeliveryStatus.SENT
    finally:
        fixture.cleanup()


@DB_REQUIRED
def test_claim_token_blocks_a_reclaimed_row(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            delivery_ids = [_make_delivery(fixture, session).id for _ in range(3)]
            session.commit()
        first_id, second_id, third_id = delivery_ids
        factory = lambda: Session(pg_engine)  # noqa: E731

        with Session(pg_engine) as session:
            token_a, claimed = claim_due_deliveries(session, now=BASE_TIME)
            claimed_ids = [row.id for row in claimed]
            session.commit()
        assert sorted(claimed_ids) == sorted(delivery_ids)
        assert refresh_lease(factory, first_id, token=token_a, now=BASE_TIME + timedelta(seconds=60)) is True

        stale_moment = BASE_TIME + timedelta(seconds=LEASE_SECONDS + 1)
        with Session(pg_engine) as session:
            token_b, reclaimed = claim_due_deliveries(session, now=stale_moment)
            reclaimed_ids = [row.id for row in reclaimed]
            session.commit()
        assert token_b != token_a
        assert sorted(reclaimed_ids) == sorted([second_id, third_id])

        assert refresh_lease(factory, second_id, token=token_a, now=stale_moment) is False
        with Session(pg_engine) as session:
            assert (
                mark_sent(session, second_id, token_a, {"message_id": "<stale@example.test>"}, now=stale_moment)
                is False
            )
            session.commit()
        row = _load(pg_engine, second_id)
        assert row.status is AlertDeliveryStatus.SENDING
        assert row.sent_at is None
        assert row.external_ref is None
        assert row.claim_token == token_b

        assert refresh_lease(factory, second_id, token=token_b, now=stale_moment) is True
    finally:
        fixture.cleanup()


@DB_REQUIRED
async def test_claim_token_prevents_a_second_send_after_a_reclaim(pg_engine: Engine) -> None:
    fixture = Fixture(pg_engine)
    try:
        with Session(pg_engine) as session:
            delivery_ids = [_make_delivery(fixture, session).id for _ in range(6)]
            session.commit()

        clock = MutableClock(BASE_TIME)
        first_entered = asyncio.Event()
        first_release = asyncio.Event()
        second_entered = asyncio.Event()
        second_release = asyncio.Event()
        fake = GatedChannel(
            clock,
            [(first_entered, first_release), (second_entered, second_release)],
            skip=4,
        )
        factory = lambda: Session(pg_engine)  # noqa: E731

        first = asyncio.create_task(
            deliver_due(
                factory,
                channels={AlertChannel.EMAIL: fake},
                now=BASE_TIME,
                max_attempts=6,
                dashboard_base_url="http://localhost:5173",
                clock=clock,
            )
        )
        await asyncio.wait_for(first_entered.wait(), timeout=15)

        second = asyncio.create_task(
            deliver_due(
                factory,
                channels={AlertChannel.EMAIL: fake},
                now=clock(),
                max_attempts=6,
                dashboard_base_url="http://localhost:5173",
                clock=clock,
            )
        )
        await asyncio.wait_for(second_entered.wait(), timeout=15)

        first_release.set()
        await asyncio.wait_for(first, timeout=15)
        second_release.set()
        await asyncio.wait_for(second, timeout=15)

        counts = Counter(fake.send_calls)
        assert sorted(counts) == sorted(str(value) for value in delivery_ids)
        assert set(counts.values()) == {1}
        for delivery_id in delivery_ids:
            assert _load(pg_engine, delivery_id).status is AlertDeliveryStatus.SENT
    finally:
        fixture.cleanup()


def test_backoff_schedule_matches_plan() -> None:
    assert BACKOFF_SECONDS == (30, 60, 120, 240, 480)
