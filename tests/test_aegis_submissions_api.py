"""Manual submission API, service, and SSRF-at-the-submission-layer tests."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
import structlog
from fastapi.testclient import TestClient
from sqlalchemy import delete, event, func, select, update
from sqlalchemy.orm import Session
from structlog.testing import capture_logs

from aegis.api.main import app
from aegis.api.routers.submissions import get_manual_submission_service
from aegis.api.security import create_access_token
from aegis.api.services.users import UserService
from aegis.collectors.manual.jobs import expire_stuck
from aegis.collectors.manual.service import ManualSubmissionService
from aegis.collectors.manual.urls import dedup_key_for
from aegis.common.config import Settings
from aegis.common.db import get_session
from aegis.common.models.collected import Account, Item, ItemEngagementSnapshot, ItemVersion, ItemVip
from aegis.common.models.enums import (
    AliasKind,
    DiscoveredVia,
    ItemType,
    MatchSource,
    Source,
    SubmissionKind,
    SubmissionStatus,
    UserRole,
)
from aegis.common.models.ops import AuditLog, Outbox, User
from aegis.common.models.reference import VIP, VipAlias
from aegis.common.models.submissions import Submission
from aegis.common.safe_fetch import FetchError, FetchResult, FetchTooLargeError, SafeFetcher, TooManyRedirectsError
from aegis.common.schemas import load_item
from aegis.detectors.mentions import resolve_for_item
from aegis.pipeline.analysis import finalize_analysis, prepare_analysis
from aegis.pipeline.normalizer import HIGH_PRIORITY, Normalizer

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)
RABBIT_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_RABBITMQ_URL"),
    reason="AEGIS_TEST_RABBITMQ_URL is not set",
)

FIXTURES = Path(__file__).parent / "fixtures" / "manual"


def _pg_scope(pg_engine: Any) -> Any:
    @contextmanager
    def scope() -> Iterator[Session]:
        session = Session(pg_engine, expire_on_commit=False)
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    return scope


class FakeFetcher:
    def __init__(self) -> None:
        self.responses: dict[str, FetchResult] = {}
        self.errors: dict[str, Exception] = {}
        self.calls: list[str] = []
        self.default_status = 404
        self.default_body = b"missing"

    async def fetch(self, url: str, *, accept: str | None = None) -> FetchResult:
        self.calls.append(url)
        if url in self.errors:
            raise self.errors[url]
        if url in self.responses:
            return self.responses[url]
        return FetchResult(
            final_url=url,
            status=self.default_status,
            headers=httpx.Headers({"content-type": "text/plain"}),
            body=self.default_body,
            content_type="text/plain",
            redirects=0,
            peer_ip="93.184.216.34",
        )


class FakeProducer:
    def __init__(self) -> None:
        self.messages: list[tuple[str, bytes, dict[str, Any]]] = []
        self.attempts = 0
        self.fail = False

    async def publish_raw(
        self,
        queue_name: str,
        body: bytes,
        *,
        headers: dict[str, Any] | None = None,
        priority: int | None = None,
        expiration_seconds: int | None = None,
    ) -> None:
        self.attempts += 1
        if self.fail:
            raise RuntimeError("broker down")
        self.messages.append((queue_name, body, dict(headers or {})))


def _result(url: str, body: bytes, *, status: int = 200, content_type: str = "text/html") -> FetchResult:
    return FetchResult(
        final_url=url,
        status=status,
        headers=httpx.Headers({"content-type": content_type}),
        body=body,
        content_type=content_type,
        redirects=0,
        peer_ip="93.184.216.34",
    )


def _redirected(final_url: str, body: bytes) -> FetchResult:
    return FetchResult(
        final_url=final_url,
        status=200,
        headers=httpx.Headers({"content-type": "text/html"}),
        body=body,
        content_type="text/html",
        redirects=1,
        peer_ip="93.184.216.34",
    )


def _cleanup_context(pg_engine: Any, user_ids: list[uuid.UUID], vip_ids: list[uuid.UUID], suffix: str) -> None:
    with Session(pg_engine) as session:
        try:
            item_ids = list(session.execute(select(Item.id).where(Item.platform_item_id.like(f"%{suffix}%"))).scalars())
            if item_ids:
                outbox_rows = list(session.execute(select(Outbox)).scalars())
                for row in outbox_rows:
                    if str(row.payload.get("item_id")) in {str(item_id) for item_id in item_ids}:
                        session.delete(row)
                session.execute(delete(Item).where(Item.id.in_(item_ids)))
            session.execute(delete(Account).where(Account.platform_account_id.like(f"%{suffix}%")))
            session.execute(delete(AuditLog).where(AuditLog.actor_id.in_(user_ids)))
            session.execute(delete(Submission).where(Submission.submitted_by.in_(user_ids)))
            session.execute(delete(VIP).where(VIP.id.in_(vip_ids)))
            session.execute(delete(User).where(User.id.in_(user_ids)))
            session.commit()
        except Exception:
            session.rollback()
            raise


@pytest.fixture
def stdlib_structlog() -> Iterator[None]:
    previous = structlog.get_config()
    structlog.configure(
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.make_filtering_bound_logger(logging.DEBUG),
    )
    try:
        yield
    finally:
        structlog.configure(**previous)


@pytest.fixture
def harness(pg_engine) -> SimpleNamespace:
    fetcher = FakeFetcher()
    producer = FakeProducer()
    scope = _pg_scope(pg_engine)
    service = ManualSubmissionService(session_scope_factory=scope, fetcher=fetcher, producer=producer)
    return SimpleNamespace(fetcher=fetcher, producer=producer, service=service, pg_scope=scope)


@pytest.fixture
def client(pg_engine, harness: SimpleNamespace) -> Iterator[TestClient]:
    def override_session() -> Iterator[Session]:
        session = Session(bind=pg_engine, expire_on_commit=False)
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    app.dependency_overrides[get_session] = override_session
    app.dependency_overrides[get_manual_submission_service] = lambda: harness.service
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()


@pytest.fixture
def context(pg_engine) -> Iterator[dict[str, Any]]:
    suffix = uuid.uuid4().hex[:8]
    with Session(pg_engine) as session:
        users = UserService(session)
        created: dict[str, User] = {}
        for key, role in (
            ("admin", UserRole.ADMIN),
            ("lead", UserRole.LEAD),
            ("lead_unscoped", UserRole.LEAD),
            ("analyst", UserRole.ANALYST),
            ("viewer", UserRole.VIEWER),
        ):
            created[key] = users.create_user(
                email=f"{key}-{suffix}@example.test",
                password="password",
                role=role,
            )
        vip_a = VIP(name=f"Vip A {suffix}")
        vip_b = VIP(name=f"Vip B {suffix}")
        session.add_all([vip_a, vip_b])
        session.flush()
        users.set_scope(created["lead"].id, vip_a.id)
        users.set_scope(created["analyst"].id, vip_a.id)
        session.commit()
        ctx: dict[str, Any] = {
            "tokens": {key: create_access_token(user.id, user.role.value) for key, user in created.items()},
            "user_ids": {key: user.id for key, user in created.items()},
            "vip_a": vip_a.id,
            "vip_b": vip_b.id,
            "suffix": suffix,
        }
    try:
        yield ctx
    finally:
        _cleanup_context(pg_engine, list(ctx["user_ids"].values()), [ctx["vip_a"], ctx["vip_b"]], suffix)


def _auth(ctx: dict[str, Any], role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {ctx['tokens'][role]}"}


def _row(pg_engine: Any, submission_id: uuid.UUID) -> Submission:
    with Session(pg_engine) as session:
        row = session.get(Submission, submission_id)
        assert row is not None
        session.expunge(row)
        return row


def _result_for(url: str) -> FetchResult:
    return _result(url, (FIXTURES / "generic.html").read_bytes())


def test_submission_rate_default() -> None:
    assert Settings(_env_file=None).submission_rate_per_hour == 30


@DB_REQUIRED
def test_generic_submission_publishes_validated_item(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    url = f"https://example.test/articles/sample-{suffix}"
    harness.fetcher.responses[url] = _result_for(url)

    response = client.post(
        "/submissions",
        json={"url": url, "vip_id": str(context["vip_a"]), "note": "check this"},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["status"] == "queued"
    assert body["normalized_url"] == url
    assert body["item_dedup_key"] == dedup_key_for(url)
    submission_id = uuid.UUID(body["id"])

    row = _row(pg_engine, submission_id)
    assert row.status is SubmissionStatus.PUBLISHED
    assert row.extractor == "generic"
    assert harness.fetcher.calls == [url]
    assert len(harness.producer.messages) == 1
    queue_name, payload_bytes, headers = harness.producer.messages[0]
    assert queue_name == "items.raw"
    assert headers == {"source": "manual"}
    payload_text = payload_bytes.decode()
    assert "<html" not in payload_text.lower()
    item = load_item(json.loads(payload_text))
    assert item.source is Source.MANUAL
    assert item.collection.connector == "manual"
    assert item.platform_item_id == url
    assert "Mira Sen" in item.content.text
    assert item.raw["submission_id"] == str(submission_id)
    assert item.raw["url"] == url
    assert item.raw["final_url"] == url
    assert item.raw["http_status"] == 200
    assert item.raw["extractor"] == "generic"
    assert item.raw["fetched_at"] is not None
    assert item.raw["note"] == "check this"

    detail = client.get(f"/submissions/{submission_id}", headers=_auth(context, "analyst"))
    assert detail.status_code == 200, detail.text
    assert detail.json()["submission"]["status"] == "published"
    assert detail.json()["item"] is None

    with Session(pg_engine) as session:
        audit_count = session.execute(
            select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.actor_id == context["user_ids"]["analyst"])
            .where(AuditLog.action == "POST /submissions")
        ).scalar_one()
    assert audit_count >= 1


@DB_REQUIRED
def test_blocked_host_needs_text_without_fetch_then_patch_publishes(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    response = client.post(
        "/submissions",
        json={"url": "https://x.com/someuser/status/123"},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 202, response.text
    submission_id = uuid.UUID(response.json()["id"])
    row = _row(pg_engine, submission_id)
    assert row.status is SubmissionStatus.NEEDS_TEXT
    assert harness.fetcher.calls == []
    assert harness.producer.attempts == 0

    denied = client.patch(
        f"/submissions/{submission_id}",
        json={"analyst_text": "Fictional sample post text about Mira Sen"},
        headers=_auth(context, "lead"),
    )
    assert denied.status_code == 404
    assert denied.json() == {"detail": f"submission {submission_id} not found"}

    patched = client.patch(
        f"/submissions/{submission_id}",
        json={"analyst_text": "Fictional sample post text about Mira Sen"},
        headers=_auth(context, "analyst"),
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["status"] == "published"
    assert harness.fetcher.calls == []
    assert len(harness.producer.messages) == 1
    item = load_item(json.loads(harness.producer.messages[0][1]))
    assert item.content.text == "Fictional sample post text about Mira Sen"
    assert item.author.platform_account_id == "someuser"
    assert item.author.handle == "someuser"
    assert item.raw["extractor"] == "analyst_text"
    assert item.raw["http_status"] is None

    again = client.patch(
        f"/submissions/{submission_id}",
        json={"analyst_text": "another fictional text"},
        headers=_auth(context, "analyst"),
    )
    assert again.status_code == 409


@DB_REQUIRED
def test_needs_text_when_extraction_empty_then_patch_without_refetch(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    url = f"https://example.test/articles/empty-{suffix}"
    harness.fetcher.responses[url] = _result(url, b"", status=200)

    response = client.post("/submissions", json={"url": url}, headers=_auth(context, "analyst"))
    assert response.status_code == 202, response.text
    submission_id = uuid.UUID(response.json()["id"])
    assert _row(pg_engine, submission_id).status is SubmissionStatus.NEEDS_TEXT
    assert harness.fetcher.calls == [url]

    patched = client.patch(
        f"/submissions/{submission_id}",
        json={"analyst_text": "Fictional analyst text for the empty page"},
        headers=_auth(context, "analyst"),
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["status"] == "published"
    assert harness.fetcher.calls == [url]
    item = load_item(json.loads(harness.producer.messages[0][1]))
    assert item.content.text == "Fictional analyst text for the empty page"
    assert item.raw["extractor"] == "generic"


@DB_REQUIRED
def test_analyst_text_bypasses_fetch_and_publishes(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    url = f"https://example.test/articles/broken-{suffix}"
    harness.fetcher.responses[url] = _result(url, b"server error", status=500)

    response = client.post(
        "/submissions",
        json={"url": url, "analyst_text": "Analyst supplied fictional text"},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 202, response.text
    submission_id = uuid.UUID(response.json()["id"])
    row = _row(pg_engine, submission_id)
    assert row.status is SubmissionStatus.PUBLISHED
    assert harness.fetcher.calls == []
    item = load_item(json.loads(harness.producer.messages[0][1]))
    assert item.content.text == "Analyst supplied fictional text"
    assert item.raw["http_status"] is None
    assert item.raw["extractor"] == "analyst_text"


@DB_REQUIRED
def test_hard_fetch_http_500_without_analyst_text_fails(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    url = f"https://example.test/articles/hard500-{suffix}"
    harness.fetcher.responses[url] = _result(url, b"server error", status=500)

    response = client.post("/submissions", json={"url": url}, headers=_auth(context, "analyst"))
    assert response.status_code == 202, response.text
    row = _row(pg_engine, uuid.UUID(response.json()["id"]))
    assert row.status is SubmissionStatus.FAILED
    assert row.error == "fetch failed"
    assert harness.producer.messages == []


@DB_REQUIRED
@pytest.mark.parametrize(
    "error",
    [
        FetchError("connect timeout secret-detail"),
        FetchTooLargeError("response body secret-detail exceeds cap"),
        TooManyRedirectsError("redirect loop secret-detail"),
    ],
)
def test_hard_fetch_errors_fail_without_needs_text(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine, error: Exception
) -> None:
    suffix = context["suffix"]
    url = f"https://example.test/articles/hard-{suffix}-{type(error).__name__}"
    harness.fetcher.errors[url] = error

    response = client.post("/submissions", json={"url": url}, headers=_auth(context, "analyst"))
    assert response.status_code == 202, response.text
    row = _row(pg_engine, uuid.UUID(response.json()["id"]))
    assert row.status is SubmissionStatus.FAILED
    assert row.error == "fetch failed"
    assert "secret-detail" not in (row.error or "")
    assert harness.producer.messages == []


@DB_REQUIRED
def test_profile_submission_creates_manual_profile_account_without_item(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    login = f"fictional-dev-{suffix}"
    api_url = f"https://api.github.com/users/{login}"
    payload = json.loads((FIXTURES / "github-user.json").read_text(encoding="utf-8"))
    payload["login"] = login
    harness.fetcher.responses[api_url] = _result(api_url, json.dumps(payload).encode(), content_type="application/json")

    response = client.post(
        "/submissions",
        json={"url": f"https://github.com/{login}", "vip_id": str(context["vip_a"])},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 202, response.text
    submission_id = uuid.UUID(response.json()["id"])
    row = _row(pg_engine, submission_id)
    assert row.status is SubmissionStatus.PUBLISHED
    assert row.account_id is not None
    assert harness.producer.messages == []

    with Session(pg_engine) as session:
        account = session.get(Account, row.account_id)
        assert account is not None
        assert account.source is Source.MANUAL
        assert account.platform_account_id == login.lower()
        assert account.discovered_via is DiscoveredVia.MANUAL_PROFILE
        assert account.handle == login
        assert account.followers == 12
        account_id = account.id

    detail = client.get(f"/submissions/{submission_id}", headers=_auth(context, "admin"))
    assert detail.status_code == 200, detail.text
    assert detail.json()["item"] is None
    assert detail.json()["account"]["id"] == str(account_id)

    again = client.post(
        "/submissions",
        json={"url": f"https://github.com/{login}"},
        headers=_auth(context, "analyst"),
    )
    assert again.status_code == 202, again.text
    assert _row(pg_engine, uuid.UUID(again.json()["id"])).account_id == account_id
    assert harness.producer.messages == []


@DB_REQUIRED
def test_profile_upsert_preserves_existing_provenance_and_handle(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    login = f"fictional-canon-{suffix}"
    platform_id = login.lower()
    account_id: uuid.UUID | None = None
    try:
        with Session(pg_engine) as session:
            account = Account(
                source=Source.MANUAL,
                platform_account_id=platform_id,
                handle="Canon",
                display_name="Old Canon Name",
                bio="old fictional bio",
                discovered_via=DiscoveredVia.AUTHORED_ITEM,
                self_labels=[],
            )
            session.add(account)
            session.flush()
            account_id = account.id
            session.commit()

        api_url = f"https://api.github.com/users/{login}"
        payload = json.loads((FIXTURES / "github-user.json").read_text(encoding="utf-8"))
        payload["login"] = login
        harness.fetcher.responses[api_url] = _result(
            api_url, json.dumps(payload).encode(), content_type="application/json"
        )

        response = client.post(
            "/submissions",
            json={"url": f"https://github.com/{login}"},
            headers=_auth(context, "analyst"),
        )
        assert response.status_code == 202, response.text
        row = _row(pg_engine, uuid.UUID(response.json()["id"]))
        assert row.status is SubmissionStatus.PUBLISHED
        assert row.account_id == account_id
        with Session(pg_engine) as session:
            preserved = session.get(Account, account_id)
            assert preserved is not None
            assert preserved.discovered_via is DiscoveredVia.AUTHORED_ITEM
            assert preserved.handle == "Canon"
            assert preserved.followers == 12
            assert preserved.bio == "Fictional developer building sample tools."
    finally:
        if account_id is not None:
            with Session(pg_engine) as session:
                session.execute(delete(Account).where(Account.id == account_id))
                session.commit()


@DB_REQUIRED
def test_blocked_host_profile_analyst_text_publishes_without_fetch_and_dedupes_account(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    handle = f"fictional-profile-{suffix}"
    first = client.post(
        "/submissions",
        json={"url": f"https://x.com/{handle}", "analyst_text": "Fictional first profile bio"},
        headers=_auth(context, "analyst"),
    )
    assert first.status_code == 202, first.text
    second = client.post(
        "/submissions",
        json={"url": f"https://x.com/{handle}", "analyst_text": "Fictional second profile bio"},
        headers=_auth(context, "analyst"),
    )
    assert second.status_code == 202, second.text
    assert harness.fetcher.calls == []
    assert harness.producer.messages == []
    first_row = _row(pg_engine, uuid.UUID(first.json()["id"]))
    second_row = _row(pg_engine, uuid.UUID(second.json()["id"]))
    assert first_row.status is SubmissionStatus.PUBLISHED
    assert second_row.status is SubmissionStatus.PUBLISHED
    assert first_row.account_id is not None
    assert second_row.account_id == first_row.account_id
    with Session(pg_engine) as session:
        count = session.execute(
            select(func.count())
            .select_from(Account)
            .where(Account.source == Source.MANUAL)
            .where(Account.platform_account_id == handle)
        ).scalar_one()
        assert count == 1
        account = session.get(Account, first_row.account_id)
        assert account is not None
        assert account.bio == "Fictional second profile bio"
        assert account.discovered_via is DiscoveredVia.MANUAL_PROFILE


@DB_REQUIRED
def test_publish_failure_does_not_mark_published(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    url = f"https://example.test/articles/publish-fails-{suffix}"
    harness.fetcher.responses[url] = _result_for(url)
    harness.producer.fail = True

    response = client.post(
        "/submissions",
        json={"url": url, "analyst_text": "Fictional text that cannot publish"},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 202, response.text
    row = _row(pg_engine, uuid.UUID(response.json()["id"]))
    assert row.status is SubmissionStatus.FAILED
    assert row.error == "could not publish submission"
    assert "broker" not in (row.error or "")
    assert harness.producer.attempts == 1
    assert harness.producer.messages == []


@DB_REQUIRED
def test_submit_scope_and_role_denials(client: TestClient, context: dict[str, Any], harness: SimpleNamespace) -> None:
    suffix = context["suffix"]
    url = f"https://example.test/articles/scoped-{suffix}"

    viewer = client.post("/submissions", json={"url": url}, headers=_auth(context, "viewer"))
    assert viewer.status_code == 403

    analyst_foreign = client.post(
        "/submissions",
        json={"url": url, "vip_id": str(context["vip_b"])},
        headers=_auth(context, "analyst"),
    )
    assert analyst_foreign.status_code == 403

    lead_unscoped = client.post(
        "/submissions",
        json={"url": url, "vip_id": str(context["vip_a"])},
        headers=_auth(context, "lead_unscoped"),
    )
    assert lead_unscoped.status_code == 403

    lead_scoped = client.post(
        "/submissions",
        json={"url": url, "vip_id": str(context["vip_a"])},
        headers=_auth(context, "lead"),
    )
    assert lead_scoped.status_code == 202, lead_scoped.text

    admin_any = client.post(
        "/submissions",
        json={"url": url, "vip_id": str(context["vip_b"])},
        headers=_auth(context, "admin"),
    )
    assert admin_any.status_code == 202, admin_any.text
    assert harness.producer.messages == []


@DB_REQUIRED
def test_list_and_detail_scope(client: TestClient, context: dict[str, Any], harness: SimpleNamespace) -> None:
    suffix = context["suffix"]
    url_a = f"https://example.test/articles/list-a-{suffix}"
    url_b = f"https://example.test/articles/list-b-{suffix}"
    harness.fetcher.default_status = 200
    harness.fetcher.default_body = b""
    first = client.post(
        "/submissions",
        json={"url": url_a, "vip_id": str(context["vip_a"])},
        headers=_auth(context, "analyst"),
    )
    second = client.post(
        "/submissions",
        json={"url": url_b, "vip_id": str(context["vip_b"])},
        headers=_auth(context, "admin"),
    )
    assert first.status_code == 202, first.text
    assert second.status_code == 202, second.text
    first_id = first.json()["id"]
    second_id = second.json()["id"]

    lead_list = client.get("/submissions", headers=_auth(context, "lead"))
    assert lead_list.status_code == 200
    lead_ids = {row["id"] for row in lead_list.json()}
    assert first_id in lead_ids
    assert second_id not in lead_ids

    analyst_list = client.get("/submissions", headers=_auth(context, "analyst"))
    assert {row["id"] for row in analyst_list.json()} == {first_id}

    unscoped_list = client.get("/submissions", headers=_auth(context, "lead_unscoped"))
    assert unscoped_list.json() == []

    viewer_list = client.get("/submissions", headers=_auth(context, "viewer"))
    assert viewer_list.json() == []

    assert client.get(f"/submissions/{first_id}", headers=_auth(context, "lead")).status_code == 200
    assert client.get(f"/submissions/{first_id}", headers=_auth(context, "lead_unscoped")).status_code == 404
    assert client.get(f"/submissions/{first_id}", headers=_auth(context, "viewer")).status_code == 404
    assert client.get(f"/submissions/{second_id}", headers=_auth(context, "analyst")).status_code == 404
    assert client.get(f"/submissions/{second_id}", headers=_auth(context, "admin")).status_code == 200


@DB_REQUIRED
def test_detail_item_scope_stricter_itemvip_rule(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    host = f"example-{suffix}.test"
    url = f"https://{host}/articles/detail-scope-{suffix}"
    own_text = f"Fictional submission own text {suffix}"
    item_text = f"Fictional B only item text {suffix}"
    item_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    try:
        created = client.post(
            "/submissions",
            json={"url": url, "vip_id": str(context["vip_a"]), "analyst_text": own_text},
            headers=_auth(context, "analyst"),
        )
        assert created.status_code == 202, created.text
        submission_id = uuid.UUID(created.json()["id"])
        with Session(pg_engine) as session:
            account = Account(
                source=Source.MANUAL,
                platform_account_id=f"detail-scope-{suffix}",
                handle="DetailScope",
                discovered_via=DiscoveredVia.MANUAL_PROFILE,
                self_labels=[],
            )
            session.add(account)
            session.flush()
            account_id = account.id
            item = Item(
                dedup_key=dedup_key_for(url),
                source=Source.MANUAL,
                platform_item_id=url,
                account_id=account_id,
                item_type=ItemType.POST,
                url=url,
                text=item_text,
                engagement={},
                relations={},
                raw={},
            )
            session.add(item)
            session.flush()
            item_id = item.id
            session.add(
                ItemVip(
                    item_id=item_id,
                    vip_id=context["vip_b"],
                    match_confidence=1.0,
                    match_source=MatchSource.HANDLE,
                )
            )
            submission = session.get(Submission, submission_id)
            assert submission is not None
            submission.account_id = account_id
            session.commit()

        hidden = client.get(f"/submissions/{submission_id}", headers=_auth(context, "lead"))
        assert hidden.status_code == 200, hidden.text
        assert hidden.json()["submission"]["analyst_text"] == own_text
        assert hidden.json()["item"] is None
        assert hidden.json()["account"] is None
        assert hidden.json()["incident"] is None
        assert item_text not in hidden.text

        with Session(pg_engine) as session:
            session.add(
                ItemVip(
                    item_id=item_id,
                    vip_id=context["vip_a"],
                    match_confidence=1.0,
                    match_source=MatchSource.HANDLE,
                )
            )
            session.commit()

        visible = client.get(f"/submissions/{submission_id}", headers=_auth(context, "lead"))
        assert visible.status_code == 200, visible.text
        assert visible.json()["item"]["text"] == item_text
        assert visible.json()["account"]["id"] == str(account_id)
    finally:
        if item_id is not None:
            with Session(pg_engine) as session:
                session.execute(delete(Item).where(Item.id == item_id))
                session.commit()
        if account_id is not None:
            with Session(pg_engine) as session:
                session.execute(delete(Account).where(Account.id == account_id))
                session.commit()


@DB_REQUIRED
def test_submitter_sees_own_item_and_account_without_itemvip_link(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    url = f"https://example-{suffix}.test/articles/submitter-scope-{suffix}"
    item_text = f"Fictional submitter item text {suffix}"
    item_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    try:
        created = client.post(
            "/submissions",
            json={"url": url, "analyst_text": f"Fictional submitter text {suffix}"},
            headers=_auth(context, "lead"),
        )
        assert created.status_code == 202, created.text
        submission_id = uuid.UUID(created.json()["id"])
        with Session(pg_engine) as session:
            account = Account(
                source=Source.MANUAL,
                platform_account_id=f"submitter-scope-{suffix}",
                handle="SubmitterScope",
                discovered_via=DiscoveredVia.MANUAL_PROFILE,
                self_labels=[],
            )
            session.add(account)
            session.flush()
            account_id = account.id
            item = Item(
                dedup_key=dedup_key_for(url),
                source=Source.MANUAL,
                platform_item_id=url,
                account_id=account_id,
                item_type=ItemType.POST,
                url=url,
                text=item_text,
                engagement={},
                relations={},
                raw={},
            )
            session.add(item)
            session.flush()
            item_id = item.id
            submission = session.get(Submission, submission_id)
            assert submission is not None
            submission.account_id = account_id
            session.commit()

        detail = client.get(f"/submissions/{submission_id}", headers=_auth(context, "lead"))
        assert detail.status_code == 200, detail.text
        assert detail.json()["item"]["id"] == str(item_id)
        assert detail.json()["item"]["text"] == item_text
        assert detail.json()["account"]["id"] == str(account_id)

        admin_detail = client.get(f"/submissions/{submission_id}", headers=_auth(context, "admin"))
        assert admin_detail.status_code == 200, admin_detail.text
        assert admin_detail.json()["item"]["id"] == str(item_id)
        assert admin_detail.json()["account"]["id"] == str(account_id)
    finally:
        if item_id is not None:
            with Session(pg_engine) as session:
                session.execute(delete(Item).where(Item.id == item_id))
                session.commit()
        if account_id is not None:
            with Session(pg_engine) as session:
                session.execute(delete(Account).where(Account.id == account_id))
                session.commit()


@DB_REQUIRED
def test_submitter_sees_own_profile_account(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    login = f"fictional-lead-profile-{suffix}"
    api_url = f"https://api.github.com/users/{login}"
    payload = json.loads((FIXTURES / "github-user.json").read_text(encoding="utf-8"))
    payload["login"] = login
    harness.fetcher.responses[api_url] = _result(api_url, json.dumps(payload).encode(), content_type="application/json")

    created = client.post(
        "/submissions",
        json={"url": f"https://github.com/{login}"},
        headers=_auth(context, "lead"),
    )
    assert created.status_code == 202, created.text
    submission_id = uuid.UUID(created.json()["id"])
    row = _row(pg_engine, submission_id)
    assert row.status is SubmissionStatus.PUBLISHED
    assert row.account_id is not None

    detail = client.get(f"/submissions/{submission_id}", headers=_auth(context, "lead"))
    assert detail.status_code == 200, detail.text
    assert detail.json()["item"] is None
    assert detail.json()["account"]["id"] == str(row.account_id)


@DB_REQUIRED
def test_scoped_lead_sees_the_unlinked_item_of_a_scoped_submission(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    url = f"https://example-{suffix}.test/articles/scoped-item-{suffix}"
    item_text = f"Fictional scoped item text {suffix}"
    item_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    try:
        created = client.post(
            "/submissions",
            json={"url": url, "vip_id": str(context["vip_a"]), "analyst_text": f"Fictional scoped text {suffix}"},
            headers=_auth(context, "analyst"),
        )
        assert created.status_code == 202, created.text
        submission_id = uuid.UUID(created.json()["id"])
        with Session(pg_engine) as session:
            account = Account(
                source=Source.MANUAL,
                platform_account_id=f"scoped-item-{suffix}",
                handle="ScopedItem",
                discovered_via=DiscoveredVia.MANUAL_PROFILE,
                self_labels=[],
            )
            session.add(account)
            session.flush()
            account_id = account.id
            item = Item(
                dedup_key=dedup_key_for(url),
                source=Source.MANUAL,
                platform_item_id=url,
                account_id=account_id,
                item_type=ItemType.POST,
                url=url,
                text=item_text,
                engagement={},
                relations={},
                raw={},
            )
            session.add(item)
            session.flush()
            item_id = item.id
            submission = session.get(Submission, submission_id)
            assert submission is not None
            submission.account_id = account_id
            session.commit()

        detail = client.get(f"/submissions/{submission_id}", headers=_auth(context, "lead"))
        assert detail.status_code == 200, detail.text
        assert detail.json()["item"]["id"] == str(item_id)
        assert detail.json()["item"]["text"] == item_text
        assert detail.json()["account"]["id"] == str(account_id)

        unscoped = client.get(f"/submissions/{submission_id}", headers=_auth(context, "lead_unscoped"))
        assert unscoped.status_code == 404
    finally:
        if item_id is not None:
            with Session(pg_engine) as session:
                session.execute(delete(Item).where(Item.id == item_id))
                session.commit()
        if account_id is not None:
            with Session(pg_engine) as session:
                session.execute(delete(Account).where(Account.id == account_id))
                session.commit()


@DB_REQUIRED
def test_scoped_lead_sees_the_profile_account_of_a_scoped_submission(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    login = f"fictional-scoped-profile-{suffix}"
    api_url = f"https://api.github.com/users/{login}"
    payload = json.loads((FIXTURES / "github-user.json").read_text(encoding="utf-8"))
    payload["login"] = login
    harness.fetcher.responses[api_url] = _result(api_url, json.dumps(payload).encode(), content_type="application/json")

    created = client.post(
        "/submissions",
        json={"url": f"https://github.com/{login}", "vip_id": str(context["vip_a"])},
        headers=_auth(context, "analyst"),
    )
    assert created.status_code == 202, created.text
    submission_id = uuid.UUID(created.json()["id"])
    row = _row(pg_engine, submission_id)
    assert row.status is SubmissionStatus.PUBLISHED
    assert row.account_id is not None

    detail = client.get(f"/submissions/{submission_id}", headers=_auth(context, "lead"))
    assert detail.status_code == 200, detail.text
    assert detail.json()["item"] is None
    assert detail.json()["account"]["id"] == str(row.account_id)

    unscoped = client.get(f"/submissions/{submission_id}", headers=_auth(context, "lead_unscoped"))
    assert unscoped.status_code == 404


@DB_REQUIRED
def test_patch_existence_oracle_and_admin_still_works(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace
) -> None:
    suffix = context["suffix"]
    created = client.post(
        "/submissions",
        json={"url": f"https://x.com/oracleuser-{suffix}/status/123"},
        headers=_auth(context, "analyst"),
    )
    assert created.status_code == 202, created.text
    submission_id = uuid.UUID(created.json()["id"])

    other = client.patch(
        f"/submissions/{submission_id}",
        json={"analyst_text": "Fictional patch attempt by another user"},
        headers=_auth(context, "lead"),
    )
    assert other.status_code == 404
    assert other.json() == {"detail": f"submission {submission_id} not found"}

    missing_id = uuid.uuid4()
    missing = client.patch(
        f"/submissions/{missing_id}",
        json={"analyst_text": "Fictional patch attempt for a missing submission"},
        headers=_auth(context, "analyst"),
    )
    assert missing.status_code == 404
    assert missing.json()["detail"].replace(str(missing_id), "<id>") == other.json()["detail"].replace(
        str(submission_id), "<id>"
    )

    admin = client.patch(
        f"/submissions/{submission_id}",
        json={"analyst_text": "Fictional admin supplied text"},
        headers=_auth(context, "admin"),
    )
    assert admin.status_code == 200, admin.text
    assert admin.json()["status"] == "published"


@DB_REQUIRED
def test_profile_without_derivable_handle_fails_terminally(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    created = client.post(
        "/submissions",
        json={"url": "https://facebook.com/profile.php"},
        headers=_auth(context, "analyst"),
    )
    assert created.status_code == 202, created.text
    submission_id = uuid.UUID(created.json()["id"])
    row = _row(pg_engine, submission_id)
    assert row.status is SubmissionStatus.FAILED
    assert row.error == "submission failed"
    assert harness.fetcher.calls == []

    patched = client.patch(
        f"/submissions/{submission_id}",
        json={"analyst_text": "Fictional profile bio without a handle"},
        headers=_auth(context, "analyst"),
    )
    assert patched.status_code == 409, patched.text
    assert _row(pg_engine, submission_id).status is SubmissionStatus.FAILED


@DB_REQUIRED
def test_profile_analyst_text_without_handle_fails_terminally(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    created = client.post(
        "/submissions",
        json={"url": "https://facebook.com/profile.php", "analyst_text": "Fictional profile bio"},
        headers=_auth(context, "analyst"),
    )
    assert created.status_code == 202, created.text
    submission_id = uuid.UUID(created.json()["id"])
    row = _row(pg_engine, submission_id)
    assert row.status is SubmissionStatus.FAILED
    assert row.error == "submission failed"
    assert harness.producer.messages == []
    assert harness.fetcher.calls == []


@DB_REQUIRED
def test_facebook_numeric_profile_id_publishes_one_account(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    numeric_id = str(int(context["suffix"], 16))
    url = f"https://facebook.com/profile.php?id={numeric_id}"
    try:
        created = client.post(
            "/submissions",
            json={"url": url, "analyst_text": "Fictional facebook profile bio"},
            headers=_auth(context, "analyst"),
        )
        assert created.status_code == 202, created.text
        submission_id = uuid.UUID(created.json()["id"])
        row = _row(pg_engine, submission_id)
        assert row.status is SubmissionStatus.PUBLISHED
        assert row.account_id is not None
        assert harness.fetcher.calls == []

        with Session(pg_engine) as session:
            account = session.get(Account, row.account_id)
            assert account is not None
            assert account.platform_account_id == numeric_id
            assert account.source is Source.FACEBOOK
            assert account.discovered_via is DiscoveredVia.MANUAL_PROFILE
            assert account.bio == "Fictional facebook profile bio"
            count = session.execute(
                select(func.count()).select_from(Account).where(Account.platform_account_id == numeric_id)
            ).scalar_one()
            assert count == 1
    finally:
        with Session(pg_engine) as session:
            session.execute(delete(Account).where(Account.platform_account_id == numeric_id))
            session.commit()


@DB_REQUIRED
def test_patch_profile_without_handle_marks_the_row_failed(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    url = "https://facebook.com/profile.php"
    with Session(pg_engine) as session:
        row = Submission(
            url=url,
            normalized_url=url,
            kind=SubmissionKind.PROFILE,
            submitted_by=context["user_ids"]["analyst"],
            status=SubmissionStatus.NEEDS_TEXT,
        )
        session.add(row)
        session.commit()
        submission_id = row.id

    patched = client.patch(
        f"/submissions/{submission_id}",
        json={"analyst_text": "Fictional profile bio without a handle"},
        headers=_auth(context, "analyst"),
    )
    assert patched.status_code == 422, patched.text
    assert patched.json() == {"detail": "missing profile handle"}
    row = _row(pg_engine, submission_id)
    assert row.status is SubmissionStatus.FAILED
    assert row.error == "missing profile handle"


@DB_REQUIRED
def test_rate_limit_at_31st(client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine) -> None:
    suffix = context["suffix"]
    analyst_id = context["user_ids"]["analyst"]
    with Session(pg_engine) as session:
        for index in range(30):
            url = f"https://example.test/seed-{suffix}-{index}"
            session.add(
                Submission(
                    url=url,
                    normalized_url=url,
                    kind=SubmissionKind.UNKNOWN,
                    submitted_by=analyst_id,
                    status=SubmissionStatus.FAILED,
                    error="fetch failed",
                )
            )
        session.commit()

    response = client.post(
        "/submissions",
        json={"url": f"https://example.test/articles/over-limit-{suffix}"},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 429, response.text
    assert response.json()["detail"] == "rate limit exceeded"
    with Session(pg_engine) as session:
        count = session.execute(
            select(func.count()).select_from(Submission).where(Submission.submitted_by == analyst_id)
        ).scalar_one()
    assert count == 30


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/admin",
        "http://127.0.0.1./path",
        "http://127。0。0。1/path",
        "http://127．0．0．1/path",
        "http://127｡0｡0｡1/path",
        "http://10.0.0.5/path",
        "http://[::1]/path",
        "http://169.254.169.254/latest/meta-data/",
        "http://2130706433/",
        "http://user:pass@example.test/path",
        "ftp://example.test/file",
        "http://example.test:8080/path",
        "http://localhost/admin",
    ],
)
@DB_REQUIRED
def test_static_ssrf_rejects_record_failed_without_fetch(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine, url: str
) -> None:
    response = client.post("/submissions", json={"url": url}, headers=_auth(context, "analyst"))
    assert response.status_code == 422, response.text
    assert response.json() == {"detail": "URL is not allowed"}
    host = urlsplit(url).hostname or ""
    if host and host not in {"example.test", "localhost"}:
        assert host not in response.text
    assert harness.fetcher.calls == []
    assert harness.producer.attempts == 0

    with Session(pg_engine) as session:
        rows = list(
            session.execute(
                select(Submission)
                .where(Submission.submitted_by == context["user_ids"]["analyst"])
                .where(Submission.status == SubmissionStatus.FAILED)
            ).scalars()
        )
        assert len(rows) == 1
        assert rows[0].error == "URL is not allowed"
        row_id = rows[0].id
    detail = client.get(f"/submissions/{row_id}", headers=_auth(context, "analyst"))
    assert detail.status_code == 200
    assert detail.json()["submission"]["status"] == "failed"


@DB_REQUIRED
def test_submission_input_bounds(client: TestClient, context: dict[str, Any], harness: SimpleNamespace) -> None:
    too_long_text = client.post(
        "/submissions",
        json={"url": "https://example.test/articles/bounds", "analyst_text": "x" * 50_001},
        headers=_auth(context, "analyst"),
    )
    assert too_long_text.status_code == 422
    too_long_note = client.post(
        "/submissions",
        json={"url": "https://example.test/articles/bounds", "note": "n" * 2001},
        headers=_auth(context, "analyst"),
    )
    assert too_long_note.status_code == 422
    too_long_url = client.post(
        "/submissions",
        json={"url": "https://example.test/" + "a" * 2048},
        headers=_auth(context, "analyst"),
    )
    assert too_long_url.status_code == 422
    assert harness.fetcher.calls == []
    assert harness.producer.messages == []


@DB_REQUIRED
def test_extracted_author_controls_are_stripped_before_publish(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    url = f"https://example.test/articles/author-controls-{suffix}"
    html = (FIXTURES / "generic.html").read_text(encoding="utf-8").replace("Sample Gazette", "Sample Gazette\x00")
    harness.fetcher.responses[url] = _result(url, html.encode("utf-8"))

    item_id: uuid.UUID | None = None
    try:
        response = client.post("/submissions", json={"url": url}, headers=_auth(context, "analyst"))
        assert response.status_code == 202, response.text
        submission_id = uuid.UUID(response.json()["id"])
        row = _row(pg_engine, submission_id)
        assert row.status is SubmissionStatus.PUBLISHED
        assert row.error is None
        payload = json.loads(harness.producer.messages[0][1])
        item = load_item(payload)
        assert item.author.display_name == "Sample Gazette"
        assert "\x00" not in item.author.display_name

        with Session(pg_engine) as session:
            normalized = Normalizer().normalize(session, payload)
            item_id = uuid.UUID(normalized.item_id)
            account = session.get(Account, normalized.account_id)
            assert account is not None
            assert account.display_name == "Sample Gazette"
            assert "\x00" not in (account.display_name or "")
            session.commit()
    finally:
        if item_id is not None:
            with Session(pg_engine) as session:
                session.execute(delete(Item).where(Item.id == item_id))
                session.execute(delete(Account).where(Account.platform_account_id == f"unknown:example-{suffix}.test"))
                session.commit()


@DB_REQUIRED
def test_control_chars_in_url_are_rejected_before_storage(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    response = client.post(
        "/submissions",
        json={"url": "https://example.test/articles/controls\x00url"},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 422, response.text
    assert harness.fetcher.calls == []
    assert harness.producer.attempts == 0
    with Session(pg_engine) as session:
        count = session.execute(
            select(func.count())
            .select_from(Submission)
            .where(Submission.submitted_by == context["user_ids"]["analyst"])
        ).scalar_one()
    assert count == 0


@DB_REQUIRED
def test_control_chars_stripped_from_analyst_text_and_note(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    url = f"https://example.test/articles/controls-{suffix}"
    response = client.post(
        "/submissions",
        json={
            "url": url,
            "analyst_text": "Fictional\x00 text\x01 with\x85 controls\tkept\nlines",
            "note": "note\x02 with\x00 controls",
        },
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 202, response.text
    row = _row(pg_engine, uuid.UUID(response.json()["id"]))
    assert row.status is SubmissionStatus.PUBLISHED
    assert row.analyst_text is not None
    assert "\x00" not in row.analyst_text
    assert row.note is not None
    assert "\x00" not in row.note
    assert "\t" in (row.analyst_text or "")
    assert "\n" in (row.analyst_text or "")
    item = load_item(json.loads(harness.producer.messages[0][1]))
    assert "\x00" not in item.content.text
    assert "\x00" not in str(item.raw["note"])


@DB_REQUIRED
async def test_service_strips_control_chars_from_stored_row(
    context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    url = f"https://example.test/articles/service-controls-{suffix}"
    with Session(pg_engine) as session:
        row = Submission(
            url=url,
            normalized_url=url,
            kind=SubmissionKind.UNKNOWN,
            submitted_by=context["user_ids"]["analyst"],
            analyst_text="Direct\x01 fictional\x07 text",
            note="direct\x02 note",
            status=SubmissionStatus.QUEUED,
            item_dedup_key=dedup_key_for(url),
        )
        session.add(row)
        session.commit()
        submission_id = row.id
    result = await harness.service.process_submission(submission_id)
    assert result is SubmissionStatus.PUBLISHED
    stored = _row(pg_engine, submission_id)
    assert stored.analyst_text is not None
    assert "\x01" not in stored.analyst_text
    assert "\x07" not in stored.analyst_text
    assert stored.note is not None
    assert "\x02" not in stored.note
    item = load_item(json.loads(harness.producer.messages[0][1]))
    assert "\x01" not in item.content.text
    assert "\x02" not in str(item.raw["note"])


@DB_REQUIRED
def test_malformed_bracketed_ipv6_is_generic_422_with_failed_row(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    response = client.post("/submissions", json={"url": "http://[::1"}, headers=_auth(context, "analyst"))
    assert response.status_code == 422, response.text
    assert response.json() == {"detail": "URL is not allowed"}
    assert harness.fetcher.calls == []
    with Session(pg_engine) as session:
        row = session.execute(
            select(Submission).where(Submission.submitted_by == context["user_ids"]["analyst"])
        ).scalar_one()
        assert row.status is SubmissionStatus.FAILED
        assert row.error == "URL is not allowed"


@DB_REQUIRED
def test_dedup_resubmit_same_normalized_url(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    host = f"example-{suffix}.test"
    normalized = f"https://{host}/articles/dup-{suffix}"
    harness.fetcher.responses[normalized] = _result_for(normalized)
    item_id: uuid.UUID | None = None
    try:
        first = client.post(
            "/submissions",
            json={"url": f"https://{host.upper()}/articles/dup-{suffix}?utm_source=x#frag"},
            headers=_auth(context, "analyst"),
        )
        assert first.status_code == 202, first.text
        with Session(pg_engine) as session:
            normalized_result = Normalizer().normalize(session, json.loads(harness.producer.messages[0][1]))
            item_id = uuid.UUID(normalized_result.item_id)
            session.commit()
        second = client.post("/submissions", json={"url": normalized}, headers=_auth(context, "analyst"))
        assert second.status_code == 202, second.text
        assert first.json()["normalized_url"] == normalized
        assert second.json()["normalized_url"] == normalized
        assert first.json()["item_dedup_key"] == second.json()["item_dedup_key"]
        assert _row(pg_engine, uuid.UUID(second.json()["id"])).status is SubmissionStatus.PUBLISHED
        assert len(harness.producer.messages) == 1
        dedup_keys = {load_item(json.loads(body)).dedup_key for _queue, body, _headers in harness.producer.messages}
        assert len(dedup_keys) == 1
    finally:
        if item_id is not None:
            with Session(pg_engine) as session:
                session.execute(delete(Item).where(Item.id == item_id))
                session.execute(delete(Account).where(Account.platform_account_id == f"unknown:{host}"))
                session.commit()


@DB_REQUIRED
def test_duplicate_manual_submission_first_wins_and_keeps_own_text(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    host = f"example-{suffix}.test"
    url = f"https://{host}/articles/first-wins-{suffix}"
    text_a = f"Fictional first submission text {suffix}"
    text_b = f"Fictional second submission text {suffix}"
    item_id: uuid.UUID | None = None
    try:
        first = client.post(
            "/submissions",
            json={"url": url, "vip_id": str(context["vip_a"]), "analyst_text": text_a},
            headers=_auth(context, "analyst"),
        )
        assert first.status_code == 202, first.text
        first_id = uuid.UUID(first.json()["id"])
        first_payload = json.loads(harness.producer.messages[0][1])
        with Session(pg_engine) as session:
            normalized_result = Normalizer().normalize(session, first_payload)
            item_id = uuid.UUID(normalized_result.item_id)
            session.add(
                ItemVip(
                    item_id=item_id,
                    vip_id=context["vip_a"],
                    match_confidence=1.0,
                    match_source=MatchSource.HANDLE,
                )
            )
            session.commit()

        second = client.post(
            "/submissions",
            json={"url": url, "vip_id": str(context["vip_a"]), "analyst_text": text_b},
            headers=_auth(context, "analyst"),
        )
        assert second.status_code == 202, second.text
        second_id = uuid.UUID(second.json()["id"])
        second_row = _row(pg_engine, second_id)
        assert second_row.status is SubmissionStatus.PUBLISHED
        assert second_row.analyst_text == text_b
        assert second_row.item_dedup_key == dedup_key_for(url)
        assert len(harness.producer.messages) == 1

        with Session(pg_engine) as session:
            item = session.get(Item, item_id)
            assert item is not None
            assert item.text == text_a
            assert item.raw["submission_id"] == str(first_id)
            version_count = session.execute(
                select(func.count()).select_from(ItemVersion).where(ItemVersion.item_id == item_id)
            ).scalar_one()
            assert version_count == 0

        race_payload = dict(first_payload)
        race_payload["content"] = {**first_payload["content"], "text": text_b}
        race_payload["engagement"] = {"likes": 999, "shares": 0, "replies": 0, "views": None}
        with Session(pg_engine) as session:
            race_result = Normalizer().normalize(session, race_payload)
            assert race_result.edited is False
            item = session.get(Item, item_id)
            assert item is not None
            assert item.text == text_a
            assert item.engagement["likes"] == 999
            version_count = session.execute(
                select(func.count()).select_from(ItemVersion).where(ItemVersion.item_id == item_id)
            ).scalar_one()
            assert version_count == 0
            snapshot_count = session.execute(
                select(func.count())
                .select_from(ItemEngagementSnapshot)
                .where(ItemEngagementSnapshot.item_id == item_id)
            ).scalar_one()
            assert snapshot_count == 1
            session.commit()

        detail = client.get(f"/submissions/{second_id}", headers=_auth(context, "analyst"))
        assert detail.status_code == 200, detail.text
        assert detail.json()["submission"]["analyst_text"] == text_b
        assert detail.json()["item"]["text"] == text_a
    finally:
        if item_id is not None:
            with Session(pg_engine) as session:
                session.execute(delete(Item).where(Item.id == item_id))
                session.execute(delete(Account).where(Account.platform_account_id == f"unknown:{host}"))
                session.commit()


@DB_REQUIRED
def test_pipeline_turns_manual_threat_into_incident_at_high_priority(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    host = f"example-{suffix}.test"
    url = f"https://{host}/articles/threat-{suffix}"
    harness.fetcher.responses[url] = _result_for(url)
    alias = f"asha example {suffix}"
    with Session(pg_engine) as session:
        session.add(VipAlias(vip_id=context["vip_a"], alias=alias, kind=AliasKind.NAME, is_ambiguous=False))
        session.commit()

    item_id: uuid.UUID | None = None
    try:
        response = client.post(
            "/submissions",
            json={
                "url": url,
                "vip_id": str(context["vip_a"]),
                "analyst_text": f"I will shoot {alias} with a gun tomorrow",
            },
            headers=_auth(context, "analyst"),
        )
        assert response.status_code == 202, response.text
        submission_id = uuid.UUID(response.json()["id"])
        payload = json.loads(harness.producer.messages[0][1])

        with Session(pg_engine) as session:
            normalized = Normalizer().normalize(session, payload)
            assert normalized.priority == HIGH_PRIORITY
            item_id = uuid.UUID(normalized.item_id)
            item = session.get(Item, item_id)
            assert item is not None
            assert item.account_id is not None
            account = session.get(Account, item.account_id)
            assert account is not None
            account.followers = 100_000
            session.flush()
            resolve_for_item(session, item)
            session.flush()
            analysis_context = prepare_analysis(session, {"item_id": str(item_id)})
            assert analysis_context is not None
            assert {link.vip_id for link in analysis_context.links} == {context["vip_a"]}
            outcome = finalize_analysis(session, analysis_context, degraded=True)
            assert outcome.incident_id is not None
            session.commit()
            incident_id = outcome.incident_id

        detail = client.get(f"/submissions/{submission_id}", headers=_auth(context, "admin"))
        assert detail.status_code == 200, detail.text
        assert detail.json()["item"]["id"] == str(item_id)
        assert detail.json()["incident"]["id"] == str(incident_id)
    finally:
        if item_id is not None:
            with Session(pg_engine) as session:
                session.execute(delete(Outbox).where(Outbox.payload["item_id"].astext == str(item_id)))
                session.execute(delete(Item).where(Item.id == item_id))
                session.execute(delete(Account).where(Account.platform_account_id == f"unknown:{host}"))
                session.commit()


@DB_REQUIRED
def test_unicode_dot_blocked_host_needs_text_without_fetch(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    response = client.post(
        "/submissions",
        json={"url": "https://x。com/someuser/status/123"},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["normalized_url"] == "https://x.com/someuser/status/123"
    row = _row(pg_engine, uuid.UUID(body["id"]))
    assert row.status is SubmissionStatus.NEEDS_TEXT
    assert harness.fetcher.calls == []
    assert harness.producer.attempts == 0


@DB_REQUIRED
def test_trailing_unicode_dot_host_matches_plain_host(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    response = client.post(
        "/submissions",
        json={"url": "https://x.com。/someuser/status/123"},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["normalized_url"] == "https://x.com/someuser/status/123"
    assert body["item_dedup_key"] == dedup_key_for("https://x.com/someuser/status/123")
    row = _row(pg_engine, uuid.UUID(body["id"]))
    assert row.status is SubmissionStatus.NEEDS_TEXT
    assert harness.fetcher.calls == []


@DB_REQUIRED
def test_unicode_dot_telegram_host_routes_to_telegram_extractor(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    embed_url = "https://t.me/fictionalchannel/42?embed=1"
    harness.fetcher.responses[embed_url] = _result(embed_url, (FIXTURES / "telegram-post.html").read_bytes())

    response = client.post(
        "/submissions",
        json={"url": "https://t。me/fictionalchannel/42"},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["normalized_url"] == "https://t.me/fictionalchannel/42"
    row = _row(pg_engine, uuid.UUID(body["id"]))
    assert row.status is SubmissionStatus.PUBLISHED
    assert row.extractor == "telegram"
    assert harness.fetcher.calls == [embed_url]


@DB_REQUIRED
def test_unicode_dot_github_host_routes_to_github_extractor(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    raw_url = "https://raw.githubusercontent.com/fictional-dev/sample-repo/main/sample.txt"
    harness.fetcher.responses[raw_url] = _result(
        raw_url, (FIXTURES / "github-code.txt").read_bytes(), content_type="text/plain"
    )

    response = client.post(
        "/submissions",
        json={"url": "https://github。com/fictional-dev/sample-repo/blob/main/sample.txt"},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["normalized_url"] == "https://github.com/fictional-dev/sample-repo/blob/main/sample.txt"
    row = _row(pg_engine, uuid.UUID(body["id"]))
    assert row.status is SubmissionStatus.PUBLISHED
    assert row.extractor == "github"
    assert harness.fetcher.calls == [raw_url]


@DB_REQUIRED
def test_percent_encoded_host_is_rejected_without_fetch(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    response = client.post(
        "/submissions",
        json={"url": "https://x%2ecom/someuser/status/123"},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 422, response.text
    assert response.json() == {"detail": "URL is not allowed"}
    assert harness.fetcher.calls == []
    assert harness.producer.attempts == 0
    with Session(pg_engine) as session:
        row = session.execute(
            select(Submission).where(Submission.submitted_by == context["user_ids"]["analyst"])
        ).scalar_one()
        assert row.status is SubmissionStatus.FAILED
        assert row.error == "URL is not allowed"


@DB_REQUIRED
def test_telegram_invite_url_creates_no_account(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    response = client.post(
        "/submissions",
        json={"url": "https://t.me/+AbCd123", "analyst_text": "Fictional invite link text"},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["kind"] == "unknown"
    row = _row(pg_engine, uuid.UUID(body["id"]))
    assert row.status is SubmissionStatus.PUBLISHED
    item = load_item(json.loads(harness.producer.messages[0][1]))
    assert item.author.platform_account_id == "unknown:t.me"
    assert item.author.handle == "@unknown:t.me"
    with Session(pg_engine) as session:
        count = session.execute(
            select(func.count()).select_from(Account).where(Account.platform_account_id.like("%AbCd123%"))
        ).scalar_one()
    assert count == 0


@DB_REQUIRED
def test_telegram_joinchat_url_creates_no_author(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    embed_url = "https://t.me/joinchat/fictionaltoken?embed=1"
    harness.fetcher.responses[embed_url] = _result(embed_url, (FIXTURES / "telegram-post.html").read_bytes())

    response = client.post(
        "/submissions",
        json={"url": "https://t.me/joinchat/fictionaltoken"},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["kind"] == "unknown"
    row = _row(pg_engine, uuid.UUID(body["id"]))
    assert row.status is SubmissionStatus.PUBLISHED
    item = load_item(json.loads(harness.producer.messages[0][1]))
    assert item.author.platform_account_id == "unknown:t.me"
    assert item.author.handle == "@unknown:t.me"
    with Session(pg_engine) as session:
        count = session.execute(
            select(func.count()).select_from(Account).where(Account.platform_account_id == "joinchat")
        ).scalar_one()
    assert count == 0


@DB_REQUIRED
@pytest.mark.parametrize(
    "url",
    [
        "https://t.me/s/+AbCd123",
        "https://t.me/s/joinchat/123",
        "https://t.me/s/login/123",
    ],
)
def test_telegram_preview_reserved_paths_create_no_account(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine, url: str
) -> None:
    embed_url = f"{url}?embed=1"
    harness.fetcher.responses[embed_url] = _result(embed_url, (FIXTURES / "telegram-post.html").read_bytes())

    response = client.post("/submissions", json={"url": url}, headers=_auth(context, "analyst"))
    assert response.status_code == 202, response.text
    body = response.json()
    row = _row(pg_engine, uuid.UUID(body["id"]))
    assert row.status is SubmissionStatus.PUBLISHED
    item = load_item(json.loads(harness.producer.messages[0][1]))
    assert item.author.platform_account_id == "unknown:t.me"
    assert item.author.handle == "@unknown:t.me"
    with Session(pg_engine) as session:
        count = session.execute(
            select(func.count())
            .select_from(Account)
            .where(Account.platform_account_id.in_(["joinchat", "login", "+AbCd123"]))
        ).scalar_one()
    assert count == 0


@DB_REQUIRED
def test_telegram_public_posts_still_publish_with_channel_author(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    embed_url = "https://t.me/s/fictionalchannel/42?embed=1"
    harness.fetcher.responses[embed_url] = _result(embed_url, (FIXTURES / "telegram-post.html").read_bytes())

    response = client.post(
        "/submissions",
        json={"url": "https://t.me/s/fictionalchannel/42"},
        headers=_auth(context, "analyst"),
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["kind"] == "post"
    row = _row(pg_engine, uuid.UUID(body["id"]))
    assert row.status is SubmissionStatus.PUBLISHED
    assert row.extractor == "telegram"
    item = load_item(json.loads(harness.producer.messages[0][1]))
    assert item.author.platform_account_id == "fictionalchannel"
    assert item.author.handle == "@fictionalchannel"
    assert harness.fetcher.calls == [embed_url]


@DB_REQUIRED
def test_resubmission_of_a_removed_item_links_without_republishing(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    url = f"https://example-{suffix}.test/articles/removed-{suffix}"
    removed_text = f"Fictional removed item text {suffix}"
    item_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    try:
        with Session(pg_engine) as session:
            account = Account(
                source=Source.MANUAL,
                platform_account_id=f"removed-{suffix}",
                handle="Removed",
                discovered_via=DiscoveredVia.MANUAL_PROFILE,
                self_labels=[],
            )
            session.add(account)
            session.flush()
            account_id = account.id
            item = Item(
                dedup_key=dedup_key_for(url),
                source=Source.MANUAL,
                platform_item_id=url,
                account_id=account_id,
                item_type=ItemType.POST,
                url=url,
                text=removed_text,
                engagement={},
                relations={},
                raw={},
                removed_at=datetime.now(UTC),
            )
            session.add(item)
            session.flush()
            item_id = item.id
            session.commit()

        response = client.post(
            "/submissions",
            json={"url": url, "analyst_text": f"Fictional resubmission text {suffix}"},
            headers=_auth(context, "analyst"),
        )
        assert response.status_code == 202, response.text
        submission_id = uuid.UUID(response.json()["id"])
        row = _row(pg_engine, submission_id)
        assert row.status is SubmissionStatus.PUBLISHED
        assert row.item_dedup_key == dedup_key_for(url)
        assert harness.fetcher.calls == []
        assert harness.producer.messages == []

        with Session(pg_engine) as session:
            item = session.get(Item, item_id)
            assert item is not None
            assert item.removed_at is not None
            assert item.text == removed_text
            version_count = session.execute(
                select(func.count()).select_from(ItemVersion).where(ItemVersion.item_id == item_id)
            ).scalar_one()
            assert version_count == 0
    finally:
        if item_id is not None:
            with Session(pg_engine) as session:
                session.execute(delete(Item).where(Item.id == item_id))
                session.commit()
        if account_id is not None:
            with Session(pg_engine) as session:
                session.execute(delete(Account).where(Account.id == account_id))
                session.commit()


@DB_REQUIRED
def test_rate_limit_allows_one_of_two_concurrent_posts(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    analyst_id = context["user_ids"]["analyst"]
    with Session(pg_engine) as session:
        for index in range(29):
            url = f"https://example.test/seed-{suffix}-{index}"
            session.add(
                Submission(
                    url=url,
                    normalized_url=url,
                    kind=SubmissionKind.UNKNOWN,
                    submitted_by=analyst_id,
                    status=SubmissionStatus.FAILED,
                    error="fetch failed",
                )
            )
        session.commit()

    start = threading.Barrier(2)
    at_the_lock = threading.Barrier(2)
    statuses: list[int] = []
    guard = threading.Lock()

    def before_cursor_execute(conn, cursor, statement, parameters, context, executemany) -> None:
        if "pg_advisory_xact_lock" in statement:
            at_the_lock.wait(timeout=30)

    def post(target: TestClient, index: int) -> None:
        start.wait(timeout=30)
        response = target.post(
            "/submissions",
            json={"url": f"https://example.test/articles/concurrent-{suffix}-{index}"},
            headers=_auth(context, "analyst"),
        )
        with guard:
            statuses.append(response.status_code)

    event.listen(pg_engine, "before_cursor_execute", before_cursor_execute)
    try:
        with TestClient(app) as first, TestClient(app) as second:
            threads = [
                threading.Thread(target=post, args=(first, 0)),
                threading.Thread(target=post, args=(second, 1)),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=60)
    finally:
        event.remove(pg_engine, "before_cursor_execute", before_cursor_execute)

    assert sorted(statuses) == [202, 429]

    with Session(pg_engine) as session:
        session.execute(
            update(Submission)
            .where(Submission.submitted_by == analyst_id)
            .values(created_at=datetime.now(UTC) - timedelta(hours=2))
        )
        session.commit()

    again = client.post(
        "/submissions",
        json={"url": f"https://example.test/articles/after-limit-{suffix}"},
        headers=_auth(context, "analyst"),
    )
    assert again.status_code == 202, again.text


@DB_REQUIRED
@pytest.mark.parametrize(
    "final_url",
    [
        "https://x.com/someuser/status/123",
        "https://x。com/someuser/status/123",
        "https://www.instagram.com/someuser/",
    ],
)
def test_fetch_that_ends_at_a_blocked_host_publishes_nothing(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine, final_url: str
) -> None:
    suffix = context["suffix"]
    url = f"https://shortener-{suffix}.test/abc"
    harness.fetcher.responses[url] = _redirected(final_url, (FIXTURES / "generic.html").read_bytes())

    response = client.post("/submissions", json={"url": url}, headers=_auth(context, "analyst"))
    assert response.status_code == 202, response.text
    submission_id = uuid.UUID(response.json()["id"])
    row = _row(pg_engine, submission_id)
    assert row.status is SubmissionStatus.NEEDS_TEXT
    assert row.error is None
    assert harness.producer.messages == []
    assert harness.producer.attempts == 0

    with Session(pg_engine) as session:
        item_count = session.execute(
            select(func.count()).select_from(Item).where(Item.platform_item_id == url)
        ).scalar_one()
        account_count = session.execute(
            select(func.count())
            .select_from(Account)
            .where(Account.platform_account_id == f"unknown:shortener-{suffix}.test")
        ).scalar_one()
    assert item_count == 0
    assert account_count == 0


@DB_REQUIRED
def test_fetch_that_ends_at_another_public_host_publishes(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    host = f"shortener-{suffix}.test"
    url = f"https://{host}/abc"
    final_url = f"https://{host}/articles/final-{suffix}"
    harness.fetcher.responses[url] = _redirected(final_url, (FIXTURES / "generic.html").read_bytes())

    response = client.post("/submissions", json={"url": url}, headers=_auth(context, "analyst"))
    assert response.status_code == 202, response.text
    submission_id = uuid.UUID(response.json()["id"])
    row = _row(pg_engine, submission_id)
    assert row.status is SubmissionStatus.PUBLISHED
    assert len(harness.producer.messages) == 1
    item = load_item(json.loads(harness.producer.messages[0][1]))
    assert item.url == url
    assert item.raw["final_url"] == final_url
    assert "Mira Sen" in item.content.text


@DB_REQUIRED
@pytest.mark.parametrize(
    "url",
    [
        "https://ｘ.com/someuser/status/123",
        "https://ｘ。com/someuser/status/123",
    ],
)
def test_fullwidth_blocked_host_needs_text_without_fetch(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine, url: str
) -> None:
    response = client.post("/submissions", json={"url": url}, headers=_auth(context, "analyst"))
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["normalized_url"] == "https://x.com/someuser/status/123"
    row = _row(pg_engine, uuid.UUID(body["id"]))
    assert row.status is SubmissionStatus.NEEDS_TEXT
    assert harness.fetcher.calls == []
    assert harness.producer.attempts == 0


@DB_REQUIRED
@pytest.mark.parametrize(
    "url",
    [
        "http://。/path",
        "http://./path",
        "https://example_test.test/articles/one",
    ],
)
def test_host_that_cannot_be_encoded_is_rejected_without_fetch(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine, url: str
) -> None:
    response = client.post("/submissions", json={"url": url}, headers=_auth(context, "analyst"))
    assert response.status_code == 422, response.text
    assert response.json() == {"detail": "URL is not allowed"}
    assert harness.fetcher.calls == []
    assert harness.producer.attempts == 0
    with Session(pg_engine) as session:
        rows = list(
            session.execute(
                select(Submission)
                .where(Submission.submitted_by == context["user_ids"]["analyst"])
                .where(Submission.status == SubmissionStatus.FAILED)
            ).scalars()
        )
        assert len(rows) == 1
        assert rows[0].error == "URL is not allowed"


@DB_REQUIRED
def test_profile_author_of_control_characters_falls_back_to_the_unknown_author(
    client: TestClient, context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    login = f"fictional-control-{suffix}"
    api_url = f"https://api.github.com/users/{login}"
    payload = json.loads((FIXTURES / "github-user.json").read_text(encoding="utf-8"))
    payload["login"] = "\x00\x01"
    harness.fetcher.responses[api_url] = _result(api_url, json.dumps(payload).encode(), content_type="application/json")

    try:
        created = client.post(
            "/submissions",
            json={"url": f"https://github.com/{login}"},
            headers=_auth(context, "analyst"),
        )
        assert created.status_code == 202, created.text
        submission_id = uuid.UUID(created.json()["id"])
        row = _row(pg_engine, submission_id)
        assert row.status is SubmissionStatus.PUBLISHED
        assert row.account_id is not None
        with Session(pg_engine) as session:
            account = session.get(Account, row.account_id)
            assert account is not None
            assert account.platform_account_id == "unknown:github.com"
            assert account.handle == "unknown:github.com"
    finally:
        with Session(pg_engine) as session:
            session.execute(delete(Account).where(Account.platform_account_id == "unknown:github.com"))
            session.commit()


@DB_REQUIRED
def test_expire_stuck_logs_the_ids_of_the_rows_it_failed(
    context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    analyst_id = context["user_ids"]["analyst"]
    ids: list[uuid.UUID] = []
    with Session(pg_engine) as session:
        for key, status in (
            ("stale_queued", SubmissionStatus.QUEUED),
            ("stale_fetched", SubmissionStatus.FETCHED),
        ):
            url = f"https://example.test/expire-ids-{key}-{suffix}"
            row = Submission(
                url=url,
                normalized_url=url,
                kind=SubmissionKind.UNKNOWN,
                submitted_by=analyst_id,
                status=status,
            )
            session.add(row)
            session.flush()
            ids.append(row.id)
        session.execute(
            update(Submission)
            .where(Submission.id == ids[0])
            .values(created_at=datetime.now(UTC) - timedelta(minutes=11))
        )
        session.execute(
            update(Submission)
            .where(Submission.id == ids[1])
            .values(updated_at=datetime.now(UTC) - timedelta(minutes=11))
        )
        session.commit()

    with capture_logs() as logs:
        expired = expire_stuck(session_scope_factory=harness.pg_scope, now=datetime.now(UTC))

    records = [record for record in logs if record.get("event") == "submissions_expired"]
    assert records
    assert records[0]["count"] == expired
    assert len(records[0]["submission_ids"]) == expired
    assert sorted(records[0]["submission_ids"]) == sorted(str(submission_id) for submission_id in ids)


@DB_REQUIRED
def test_expire_stuck_job_fails_only_stale_queued_and_fetched(
    context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    analyst_id = context["user_ids"]["analyst"]
    now = datetime.now(UTC)
    ids: dict[str, uuid.UUID] = {}
    with Session(pg_engine) as session:
        for key, status in (
            ("stale", SubmissionStatus.QUEUED),
            ("fresh", SubmissionStatus.QUEUED),
            ("stale_fetched", SubmissionStatus.FETCHED),
            ("fresh_fetched", SubmissionStatus.FETCHED),
            ("old_needs_text", SubmissionStatus.NEEDS_TEXT),
        ):
            url = f"https://example.test/expire-{key}-{suffix}"
            row = Submission(
                url=url,
                normalized_url=url,
                kind=SubmissionKind.UNKNOWN,
                submitted_by=analyst_id,
                status=status,
            )
            session.add(row)
            session.flush()
            ids[key] = row.id
        session.execute(
            update(Submission)
            .where(Submission.id.in_([ids["stale"], ids["old_needs_text"]]))
            .values(created_at=now - timedelta(minutes=11))
        )
        session.execute(
            update(Submission)
            .where(Submission.id == ids["stale_fetched"])
            .values(updated_at=now - timedelta(minutes=11))
        )
        session.commit()

    expired = expire_stuck(session_scope_factory=harness.pg_scope, now=now)
    assert expired == 2
    stale = _row(pg_engine, ids["stale"])
    assert stale.status is SubmissionStatus.FAILED
    assert stale.error == "submission expired before processing"
    stale_fetched = _row(pg_engine, ids["stale_fetched"])
    assert stale_fetched.status is SubmissionStatus.FAILED
    assert stale_fetched.error == "submission expired before processing"
    assert _row(pg_engine, ids["fresh"]).status is SubmissionStatus.QUEUED
    assert _row(pg_engine, ids["fresh_fetched"]).status is SubmissionStatus.FETCHED
    assert _row(pg_engine, ids["old_needs_text"]).status is SubmissionStatus.NEEDS_TEXT


@DB_REQUIRED
def test_expire_stuck_logs_the_failed_submission_ids(
    context: dict[str, Any], harness: SimpleNamespace, pg_engine, caplog, stdlib_structlog
) -> None:
    suffix = context["suffix"]
    url = f"https://example.test/expire-log-{suffix}"
    with Session(pg_engine) as session:
        row = Submission(
            url=url,
            normalized_url=url,
            kind=SubmissionKind.UNKNOWN,
            submitted_by=context["user_ids"]["analyst"],
            status=SubmissionStatus.QUEUED,
            item_dedup_key=dedup_key_for(url),
        )
        session.add(row)
        session.commit()
        submission_id = row.id

    stale_moment = datetime.now(UTC) - timedelta(minutes=11)
    service = ManualSubmissionService(
        session_scope_factory=harness.pg_scope,
        fetcher=harness.fetcher,
        producer=harness.producer,
        clock=lambda: stale_moment,
    )
    service._update(submission_id, status=SubmissionStatus.FETCHED)

    with Session(pg_engine) as session:
        fetched = session.get(Submission, submission_id)
        assert fetched is not None
        assert fetched.status is SubmissionStatus.FETCHED
        assert fetched.updated_at < datetime.now(UTC) - timedelta(minutes=10)

    with caplog.at_level(logging.INFO):
        expired = expire_stuck(session_scope_factory=harness.pg_scope, now=datetime.now(UTC))

    assert expired >= 1
    row = _row(pg_engine, submission_id)
    assert row.status is SubmissionStatus.FAILED
    assert row.error == "submission expired before processing"
    records = [record for record in caplog.records if "submissions_expired" in record.getMessage()]
    assert records
    assert str(submission_id) in records[0].getMessage()


@DB_REQUIRED
async def test_dns_rebinding_blocked_in_background_path(
    context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    calls: list[str] = []

    async def resolver(host: str, port: int) -> list[str]:
        calls.append(host)
        return ["93.184.216.34"] if len(calls) == 1 else ["127.0.0.1"]

    url = f"https://rebind-{suffix}.test/articles/one"
    with Session(pg_engine) as session:
        row = Submission(
            url=url,
            normalized_url=url,
            kind=SubmissionKind.UNKNOWN,
            submitted_by=context["user_ids"]["analyst"],
            status=SubmissionStatus.QUEUED,
            item_dedup_key=dedup_key_for(url),
        )
        session.add(row)
        session.commit()
        submission_id = row.id

    service = ManualSubmissionService(
        session_scope_factory=harness.pg_scope,
        fetcher=SafeFetcher(Settings(), resolver=resolver),
        producer=harness.producer,
    )
    result = await service.process_submission(submission_id)
    assert result is SubmissionStatus.FAILED
    failed = _row(pg_engine, submission_id)
    assert failed.status is SubmissionStatus.FAILED
    assert failed.error == "URL is not allowed"
    assert harness.producer.attempts == 0
    assert len(calls) >= 2


class _RedirectHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        if self.path.startswith("/redirect"):
            body = b""
            self.send_response(302)
            self.send_header("location", "http://169.254.169.254/latest")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            body = b"ok"
            self.send_response(200)
            self.send_header("content-type", "text/plain")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


@DB_REQUIRED
async def test_redirect_to_private_blocked_in_background_path(
    context: dict[str, Any], harness: SimpleNamespace, pg_engine
) -> None:
    suffix = context["suffix"]
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = int(httpd.server_address[1])
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:

        async def resolver(host: str, resolver_port: int) -> list[str]:
            return ["127.0.0.1"]

        url = f"http://redirect-{suffix}.test:{port}/redirect"
        with Session(pg_engine) as session:
            row = Submission(
                url=url,
                normalized_url=url,
                kind=SubmissionKind.UNKNOWN,
                submitted_by=context["user_ids"]["analyst"],
                status=SubmissionStatus.QUEUED,
                item_dedup_key=dedup_key_for(url),
            )
            session.add(row)
            session.commit()
            submission_id = row.id

        fetcher = SafeFetcher(
            Settings(fetch_allowed_ports=f"80,443,{port}"),
            resolver=resolver,
            allow_cidrs_for_tests=["127.0.0.1/32"],
        )
        service = ManualSubmissionService(
            session_scope_factory=harness.pg_scope,
            fetcher=fetcher,
            producer=harness.producer,
        )
        result = await service.process_submission(submission_id)
        assert result is SubmissionStatus.FAILED
        failed = _row(pg_engine, submission_id)
        assert failed.error == "URL is not allowed"
        assert harness.producer.attempts == 0
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


@DB_REQUIRED
@RABBIT_REQUIRED
async def test_broker_lands_on_items_raw(context: dict[str, Any], harness: SimpleNamespace, pg_engine) -> None:
    from aegis.common.messaging import Producer, broker_channel
    from aegis.common.topology import ITEMS_RAW, declare_topology, work_queue_arguments

    suffix = context["suffix"]
    url = f"https://example.test/articles/broker-{suffix}"
    harness.fetcher.responses[url] = _result_for(url)
    with Session(pg_engine) as session:
        row = Submission(
            url=url,
            normalized_url=url,
            kind=SubmissionKind.UNKNOWN,
            submitted_by=context["user_ids"]["analyst"],
            status=SubmissionStatus.QUEUED,
            item_dedup_key=dedup_key_for(url),
        )
        session.add(row)
        session.commit()
        submission_id = row.id

    rabbit_url = os.environ["AEGIS_TEST_RABBITMQ_URL"]
    async with broker_channel(rabbit_url) as channel:
        await declare_topology(channel)
        service = ManualSubmissionService(
            session_scope_factory=harness.pg_scope,
            fetcher=harness.fetcher,
            producer=Producer(channel),
        )
        result = await service.process_submission(submission_id)
        assert result is SubmissionStatus.PUBLISHED
        queue = await channel.declare_queue(ITEMS_RAW, durable=True, arguments=work_queue_arguments(ITEMS_RAW))
        message = None
        for _ in range(50):
            message = await queue.get(fail=False, timeout=0.2)
            if message is not None:
                break
            await asyncio.sleep(0.1)
        assert message is not None
        payload = json.loads(message.body.decode())
        assert payload["platform_item_id"] == url
        await message.ack()
    assert _row(pg_engine, submission_id).status is SubmissionStatus.PUBLISHED
