"""Source-removed classifier and job transition tests."""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import delete, select
from sqlalchemy.orm import Session
from test_aegis_evidence_api import FakeStorage

from aegis.api.services.evidence import EvidenceService
from aegis.common.events import IncidentChange, parse_incident_event
from aegis.common.models.collected import Account, Item
from aegis.common.models.enums import (
    DiscoveredVia,
    EvidenceKind,
    IncidentEventType,
    IncidentSubject,
    ItemType,
    RemovalResult,
    RemovalStage,
    Severity,
    Source,
    UserRole,
)
from aegis.common.models.incidents import Incident, IncidentEvent
from aegis.common.models.ops import AuditLog, CustodyLog, Outbox, SourceRemovalCheck, User
from aegis.common.models.reference import VIP
from aegis.common.safe_fetch import BlockedDestinationError, FetchError, FetchResult
from aegis.evidence.removal import classify_status, run_checks
from aegis.evidence.store import store_artifact

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

CREATED = datetime(2026, 10, 13, 12, 0, 0, tzinfo=UTC)


def _result(url: str, status: int, body: bytes = b"") -> FetchResult:
    return FetchResult(
        final_url=url,
        status=status,
        headers=httpx.Headers(),
        body=body,
        content_type="text/html",
        redirects=0,
        peer_ip="203.0.113.10",
    )


class FakeFetcher:
    def __init__(self, outcomes: dict[str, Any] | None = None) -> None:
        self.outcomes: dict[str, list[Any]] = {}
        for url, outcome in (outcomes or {}).items():
            self.outcomes[url] = list(outcome) if isinstance(outcome, list) else [outcome]
        self.calls: list[str] = []

    async def fetch(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        accept: str | None = None,
        method: str = "GET",
        proxy: str | None = None,
    ) -> FetchResult:
        self.calls.append(url)
        queue = self.outcomes.get(url)
        if not queue:
            raise AssertionError(f"unexpected fetch for {url}")
        outcome = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


@contextmanager
def _factory(pg_engine: Any) -> Iterator[Session]:
    session = Session(pg_engine, expire_on_commit=False)
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def _scope_factory(pg_engine: Any) -> Any:
    return lambda: _factory(pg_engine)


class Harness:
    def __init__(self, pg_engine: Any) -> None:
        self.pg_engine = pg_engine
        self.storage = FakeStorage()
        self.item_ids: list[uuid.UUID] = []
        self.incident_ids: list[uuid.UUID] = []
        self.account_ids: list[uuid.UUID] = []
        self.vip_ids: list[uuid.UUID] = []
        self.user_ids: list[uuid.UUID] = []

    def __enter__(self) -> Harness:
        return self

    def __exit__(self, *exc: object) -> None:
        with Session(self.pg_engine) as session:
            session.rollback()
            for incident_id in self.incident_ids:
                session.execute(delete(Outbox).where(Outbox.payload["incident_id"].astext == str(incident_id)))
            for user_id in self.user_ids:
                session.execute(delete(AuditLog).where(AuditLog.actor_id == user_id))
                session.execute(delete(CustodyLog).where(CustodyLog.actor_id == user_id))
            for incident_id in self.incident_ids:
                session.execute(delete(Incident).where(Incident.id == incident_id))
            for item_id in self.item_ids:
                session.execute(delete(Item).where(Item.id == item_id))
            for account_id in self.account_ids:
                session.execute(delete(Account).where(Account.id == account_id))
            for vip_id in self.vip_ids:
                session.execute(delete(VIP).where(VIP.id == vip_id))
            for user_id in self.user_ids:
                session.execute(delete(User).where(User.id == user_id))
            session.commit()

    def make_item_incident(
        self,
        *,
        url: str | None = "https://example.invalid/post/1",
        severity: Severity = Severity.HIGH,
    ) -> tuple[uuid.UUID, uuid.UUID]:
        with Session(self.pg_engine) as session:
            item = Item(
                source=Source.TELEGRAM,
                platform_item_id=f"rm-{uuid.uuid4().hex}",
                dedup_key=f"rm-{uuid.uuid4().hex}",
                item_type=ItemType.POST,
                url=url,
            )
            session.add(item)
            session.flush()
            incident = Incident(
                subject_type=IncidentSubject.ITEM,
                item_id=item.id,
                source=Source.TELEGRAM,
                severity=severity,
                risk_score=0.8,
                threat_types=["violent_threat"],
                created_at=CREATED,
            )
            session.add(incident)
            session.commit()
            self.item_ids.append(item.id)
            self.incident_ids.append(incident.id)
            return incident.id, item.id

    def make_account_incident(self) -> tuple[uuid.UUID, uuid.UUID]:
        with Session(self.pg_engine) as session:
            vip = VIP(name=f"Removal Vip {uuid.uuid4().hex[:8]}")
            session.add(vip)
            session.flush()
            account = Account(
                source=Source.GITHUB,
                platform_account_id=f"gh-{uuid.uuid4().hex[:8]}",
                handle="gone-user",
                discovered_via=DiscoveredVia.AUTHORED_ITEM,
            )
            session.add(account)
            session.flush()
            incident = Incident(
                subject_type=IncidentSubject.ACCOUNT,
                account_id=account.id,
                subject_vip_id=vip.id,
                source=Source.GITHUB,
                severity=Severity.CRITICAL,
                risk_score=0.95,
                threat_types=["impersonation"],
                created_at=CREATED,
            )
            session.add(incident)
            session.commit()
            self.vip_ids.append(vip.id)
            self.account_ids.append(account.id)
            self.incident_ids.append(incident.id)
            return incident.id, account.id

    def checks(self, incident_id: uuid.UUID) -> list[SourceRemovalCheck]:
        with Session(self.pg_engine) as session:
            return list(
                session.execute(
                    select(SourceRemovalCheck)
                    .where(SourceRemovalCheck.incident_id == incident_id)
                    .order_by(SourceRemovalCheck.due_at)
                )
                .scalars()
                .all()
            )

    def run(self, fetcher: FakeFetcher, *, now: datetime) -> Any:
        return run_checks(
            session_scope_factory=_scope_factory(self.pg_engine),
            fetcher=fetcher,
            now=now,
        )


@pytest.mark.parametrize(
    ("status", "body", "url", "expected"),
    [
        (404, b"", "https://example.invalid/x", RemovalResult.REMOVED),
        (410, b"", "https://example.invalid/x", RemovalResult.REMOVED),
        (200, b"Content unavailable", "https://t.me/somechannel", RemovalResult.REMOVED),
        (200, b"hello world", "https://t.me/somechannel", RemovalResult.PRESENT),
        (200, b"Content unavailable", "https://example.invalid/post", RemovalResult.PRESENT),
        (403, b"bot wall", "https://example.invalid/x", RemovalResult.PRESENT),
        (500, b"error", "https://github.com/gone-user", RemovalResult.PRESENT),
        (200, b"profile", "https://github.com/gone-user", RemovalResult.PRESENT),
    ],
)
def test_classify_status(status: int, body: bytes, url: str, expected: RemovalResult) -> None:
    assert classify_status(status, body, url) is expected


@DB_REQUIRED
def test_404_marks_removed_with_event_outbox_and_evidence_kept(pg_engine) -> None:
    url = "https://example.invalid/post/1"
    with Harness(pg_engine) as harness:
        incident_id, item_id = harness.make_item_incident(url=url)
        with Session(pg_engine) as session:
            artifact = store_artifact(
                session, harness.storage, incident_id, EvidenceKind.RAW, b"source-bytes", "application/json"
            )
            artifact_id = artifact.id
            session.commit()
            admin = User(
                email=f"rm-admin-{uuid.uuid4().hex[:8]}@example.test",
                password_hash="x",
                role=UserRole.ADMIN,
            )
            session.add(admin)
            session.commit()
            admin_id = admin.id
            harness.user_ids.append(admin_id)

        fetcher = FakeFetcher({url: _result(url, 404)})
        stats = harness.run(fetcher, now=CREATED + timedelta(hours=2))
        assert stats.seeded == 3
        assert stats.removed == 1

        rows = harness.checks(incident_id)
        assert [(row.stage, row.result) for row in rows] == [
            (RemovalStage.ONE_HOUR, RemovalResult.REMOVED),
            (RemovalStage.ONE_DAY, None),
            (RemovalStage.SEVEN_DAYS, None),
        ]
        assert rows[0].http_status == 404
        assert rows[0].attempts == 1

        with Session(pg_engine) as session:
            incident = session.get(Incident, incident_id)
            item = session.get(Item, item_id)
            assert incident is not None
            assert item is not None
            assert incident.source_removed is True
            assert item.removed_at is not None
            events = list(
                session.execute(select(IncidentEvent).where(IncidentEvent.incident_id == incident_id)).scalars()
            )
            assert [event.event_type for event in events] == [IncidentEventType.SOURCE_REMOVED]
            payloads = list(
                session.execute(
                    select(Outbox.payload).where(Outbox.payload["incident_id"].astext == str(incident_id))
                ).scalars()
            )
            assert len(payloads) == 1
            assert parse_incident_event(payloads[0]).change is IncidentChange.SOURCE_REMOVED

            service = EvidenceService(session, harness.storage)
            admin_user = session.get(User, admin_id)
            assert admin_user is not None
            download = service.download_artifact(admin_user, artifact_id, "attachment")
            assert b"".join(download.stream) == b"source-bytes"

        again = harness.run(fetcher, now=CREATED + timedelta(hours=3))
        assert again.checked == 0
        assert fetcher.calls == [url]
        with Session(pg_engine) as session:
            assert (
                session.execute(select(IncidentEvent).where(IncidentEvent.incident_id == incident_id)).scalars().all()
            )


@DB_REQUIRED
def test_410_tombstone_and_account_profile_removed(pg_engine) -> None:
    gone = "https://example.invalid/gone"
    telegram = "https://t.me/somechannel/7"
    with Harness(pg_engine) as harness:
        first_id, _ = harness.make_item_incident(url=gone)
        second_id, _ = harness.make_item_incident(url=telegram)
        third_id, _ = harness.make_account_incident()
        fetcher = FakeFetcher(
            {
                gone: _result(gone, 410),
                telegram: _result(telegram, 200, b"<p>Content unavailable</p>"),
                "https://github.com/gone-user": _result("https://github.com/gone-user", 404),
            }
        )
        stats = harness.run(fetcher, now=CREATED + timedelta(hours=2))
        assert stats.removed == 3
        for incident_id in (first_id, second_id, third_id):
            with Session(pg_engine) as session:
                incident = session.get(Incident, incident_id)
                assert incident is not None
                assert incident.source_removed is True


@DB_REQUIRED
def test_403_is_present_not_removed(pg_engine) -> None:
    url = "https://example.invalid/walled"
    with Harness(pg_engine) as harness:
        incident_id, item_id = harness.make_item_incident(url=url)
        fetcher = FakeFetcher({url: _result(url, 403, b"bot wall")})
        stats = harness.run(fetcher, now=CREATED + timedelta(hours=2))
        assert stats.present == 1
        row = harness.checks(incident_id)[0]
        assert row.result is RemovalResult.PRESENT
        assert row.http_status == 403
        with Session(pg_engine) as session:
            incident = session.get(Incident, incident_id)
            item = session.get(Item, item_id)
            assert incident is not None
            assert item is not None
            assert incident.source_removed is False
            assert item.removed_at is None


@DB_REQUIRED
def test_network_error_unknown_then_retries(pg_engine) -> None:
    url = "https://example.invalid/flaky"
    with Harness(pg_engine) as harness:
        incident_id, _ = harness.make_item_incident(url=url)
        fetcher = FakeFetcher({url: [FetchError("boom"), _result(url, 404)]})
        first = harness.run(fetcher, now=CREATED + timedelta(hours=2))
        assert first.unknown == 1
        row = harness.checks(incident_id)[0]
        assert row.result is RemovalResult.UNKNOWN
        assert row.attempts == 1
        with Session(pg_engine) as session:
            incident = session.get(Incident, incident_id)
            assert incident is not None
            assert incident.source_removed is False

        second = harness.run(fetcher, now=CREATED + timedelta(hours=3))
        assert second.removed == 1
        row = harness.checks(incident_id)[0]
        assert row.result is RemovalResult.REMOVED
        assert row.attempts == 2
        assert fetcher.calls == [url, url]


@DB_REQUIRED
def test_blocked_destination_is_terminal_unknown(pg_engine) -> None:
    url = "https://example.invalid/blocked"
    with Harness(pg_engine) as harness:
        incident_id, _ = harness.make_item_incident(url=url)
        fetcher = FakeFetcher({url: BlockedDestinationError("nope")})
        harness.run(fetcher, now=CREATED + timedelta(hours=2))
        row = harness.checks(incident_id)[0]
        assert row.result is RemovalResult.UNKNOWN
        assert row.attempts == 3
        harness.run(fetcher, now=CREATED + timedelta(hours=3))
        assert fetcher.calls == [url]


@DB_REQUIRED
def test_severity_gate_and_no_url(pg_engine) -> None:
    with Harness(pg_engine) as harness:
        low_id, _ = harness.make_item_incident(severity=Severity.MEDIUM)
        high_id, _ = harness.make_item_incident(url=None)
        fetcher = FakeFetcher({})
        stats = harness.run(fetcher, now=CREATED + timedelta(hours=2))
        assert harness.checks(low_id) == []
        seeded = harness.checks(high_id)
        assert len(seeded) == 3
        assert seeded[0].result is RemovalResult.UNKNOWN
        assert seeded[0].attempts == 3
        assert stats.unknown == 1
        assert fetcher.calls == []

        with Session(pg_engine) as session:
            incident = session.get(Incident, high_id)
            assert incident is not None
            incident.severity = Severity.LOW
            session.commit()
        harness.run(fetcher, now=CREATED + timedelta(days=2))
        assert fetcher.calls == []


@DB_REQUIRED
def test_seeding_is_idempotent(pg_engine) -> None:
    with Harness(pg_engine) as harness:
        incident_id, _ = harness.make_item_incident()
        fetcher = FakeFetcher({})
        harness.run(fetcher, now=CREATED)
        harness.run(fetcher, now=CREATED)
        rows = harness.checks(incident_id)
        assert [row.stage for row in rows] == [
            RemovalStage.ONE_HOUR,
            RemovalStage.ONE_DAY,
            RemovalStage.SEVEN_DAYS,
        ]
        assert [row.due_at for row in rows] == [
            CREATED + timedelta(hours=1),
            CREATED + timedelta(hours=24),
            CREATED + timedelta(days=7),
        ]
