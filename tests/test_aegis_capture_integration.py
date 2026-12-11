"""Capture integration tests against the Compose stack.

Run with ``AEGIS_INTEGRATION=1`` plus ``AEGIS_TEST_DATABASE_URL``,
``AEGIS_TEST_RABBITMQ_URL``, and a reachable MinIO, for example via
``make integration`` extended to this module; see ``tests/test_aegis_durability.py``
for the same gating pattern. Without those the tests skip with explicit
reasons. No test reaches a live external site except the optional public-URL
check, which skips when the machine has no internet.

The live-proxy tests are gated separately on ``CAPTURE_TEST_PROXY_URL`` and
their target URL, because the WP-17 compose slice owns the live Squid proof:
it sets ``CAPTURE_TEST_PROXY_URL`` to the proxy endpoint and
``CAPTURE_TEST_PRIVATE_URL`` to a private-range target the proxy can route to
on port 80. They need neither the database nor the broker.
"""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session

from aegis.common.config import Settings, get_settings
from aegis.common.events import CaptureRequest
from aegis.common.messaging import Producer, QueueConsumer, RetryPolicy, broker_channel
from aegis.common.models.collected import Account, Item
from aegis.common.models.enums import (
    CaptureStatus,
    CaptureTrigger,
    DiscoveredVia,
    IncidentSubject,
    ItemType,
    Source,
)
from aegis.common.models.incidents import Incident
from aegis.common.models.ops import EvidenceCapture, EvidenceManifest, Outbox
from aegis.common.safe_fetch import FetchError, SafeFetcher
from aegis.common.storage import ObjectStorage
from aegis.common.topology import EVIDENCE_CAPTURE, declare_topology
from aegis.evidence.browser import PageCaptureError, PageCaptureResult, PlaywrightRenderer
from aegis.evidence.capture import CaptureService

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _stack_skip_reason() -> str:
    missing: list[str] = []
    if os.environ.get("AEGIS_INTEGRATION") != "1":
        missing.append("AEGIS_INTEGRATION=1")
    if not os.environ.get("AEGIS_TEST_DATABASE_URL"):
        missing.append("AEGIS_TEST_DATABASE_URL")
    if not os.environ.get("AEGIS_TEST_RABBITMQ_URL"):
        missing.append("AEGIS_TEST_RABBITMQ_URL")
    return f"the Compose stack tests need {', '.join(missing)}"


STACK_REQUIRED = pytest.mark.skipif(
    os.environ.get("AEGIS_INTEGRATION") != "1"
    or not os.environ.get("AEGIS_TEST_DATABASE_URL")
    or not os.environ.get("AEGIS_TEST_RABBITMQ_URL"),
    reason=_stack_skip_reason(),
)
LIVE_PROXY_DENY_REQUIRED = pytest.mark.skipif(
    not (os.environ.get("CAPTURE_TEST_PROXY_URL") and os.environ.get("CAPTURE_TEST_PRIVATE_URL")),
    reason=(
        "CAPTURE_TEST_PROXY_URL and CAPTURE_TEST_PRIVATE_URL are not set "
        "(the WP-17 compose slice provides the live Squid proxy and the private-range target)"
    ),
)
LIVE_PROXY_CAPTURE_REQUIRED = pytest.mark.skipif(
    not (os.environ.get("CAPTURE_TEST_PROXY_URL") and os.environ.get("CAPTURE_TEST_PUBLIC_URL")),
    reason=(
        "CAPTURE_TEST_PROXY_URL and CAPTURE_TEST_PUBLIC_URL are not set "
        "(the WP-17 compose slice provides the live Squid proxy and the fixture host URL)"
    ),
)

PROXY_DENIAL_MARKERS = ("HTTP 403", "err_access_denied")


class FakeRenderer:
    async def capture_page(self, url: str) -> PageCaptureResult:
        return PageCaptureResult(
            screenshot=b"\x89PNG\r\n\x1a\nintegration", html="<html>integration fixture</html>", final_url=url
        )

    async def close(self) -> None:
        return None


class FakeFetcher:
    async def fetch(self, url: str, **kwargs: Any) -> Any:
        raise AssertionError(f"unexpected fetch for {url}")


@STACK_REQUIRED
async def test_capture_request_flows_to_manifest_v1_in_minio(db_session: Session, pg_engine: Engine) -> None:
    settings = get_settings()
    try:
        storage = ObjectStorage.from_settings(settings)
        storage.client.list_buckets()
    except Exception as exc:
        pytest.skip(f"MinIO is not reachable for the integration stack: {exc}")

    account = Account(
        source=Source.REPLAY,
        platform_account_id=f"integration-{uuid.uuid4().hex[:12]}",
        handle="integration_user",
        discovered_via=DiscoveredVia.AUTHORED_ITEM,
    )
    db_session.add(account)
    db_session.flush()
    item = Item(
        source=Source.REPLAY,
        platform_item_id=uuid.uuid4().hex,
        dedup_key=uuid.uuid4().hex,
        item_type=ItemType.POST,
        account_id=account.id,
        url="https://example.invalid/post/integration",
        raw={"text": "integration fixture"},
    )
    db_session.add(item)
    db_session.flush()
    incident = Incident(subject_type=IncidentSubject.ITEM, item_id=item.id, source=Source.REPLAY)
    db_session.add(incident)
    db_session.commit()

    request = CaptureRequest(
        incident_id=incident.id,
        subject_type=IncidentSubject.ITEM,
        item_id=item.id,
        trigger=CaptureTrigger.CREATED,
    )
    service = CaptureService(
        renderer=FakeRenderer(),
        fetcher=FakeFetcher(),
        storage=storage,
        settings=Settings(capture_egress_proxy=""),
        session_factory=lambda: Session(pg_engine),
    )
    try:
        async with broker_channel(os.environ["AEGIS_TEST_RABBITMQ_URL"]) as channel:
            await declare_topology(channel)
            await channel.set_qos(prefetch_count=1)
            consumer = QueueConsumer(
                channel,
                EVIDENCE_CAPTURE,
                service.handle,
                retry_policy=RetryPolicy(max_attempts=5),
                pass_message_context=True,
                on_exhausted=service.handle_exhausted,
            )
            await consumer.start()
            await Producer(channel).publish_raw(
                EVIDENCE_CAPTURE,
                json.dumps(request.model_dump(mode="json", by_alias=True)).encode(),
                headers={"event_id": str(request.request_id)},
            )

            capture: EvidenceCapture | None = None
            for _ in range(75):
                with Session(pg_engine) as poll_session:
                    capture = poll_session.execute(
                        select(EvidenceCapture).where(EvidenceCapture.request_id == request.request_id)
                    ).scalar_one_or_none()
                    if capture is not None and capture.status in {
                        CaptureStatus.SUCCEEDED,
                        CaptureStatus.PARTIAL,
                        CaptureStatus.FAILED,
                    }:
                        break
                await asyncio.sleep(0.2)
            assert capture is not None
            assert capture.status in {CaptureStatus.SUCCEEDED, CaptureStatus.PARTIAL}
            assert capture.manifest_version == 1

            with Session(pg_engine) as poll_session:
                manifest = poll_session.execute(
                    select(EvidenceManifest).where(EvidenceManifest.incident_id == incident.id)
                ).scalar_one()
            stored = storage.get_bytes(storage.evidence_bucket, manifest.manifest_object_key)
            assert json.loads(stored)["version"] == 1
    finally:
        db_session.rollback()
        outbox_rows = db_session.execute(select(Outbox)).scalars().all()
        for row in outbox_rows:
            if row.payload.get("incident_id") == str(incident.id):
                db_session.delete(row)
        db_session.execute(delete(Incident).where(Incident.id == incident.id))
        db_session.execute(delete(Item).where(Item.id == item.id))
        db_session.execute(delete(Account).where(Account.id == account.id))
        db_session.commit()


async def _started_proxy_renderer(proxy: str) -> PlaywrightRenderer:
    renderer = PlaywrightRenderer(
        Settings(capture_egress_proxy=proxy, capture_timeout_seconds=10),
        proxy=proxy,
    )
    try:
        await renderer.start()
    except Exception as exc:
        reason = f"[BROWSER] Chromium is not available; run playwright install chromium: {exc}"
        if os.environ.get("AEGIS_SLICE_REQUIRE_STACK") == "1":
            pytest.fail(f"Chromium launch failed but AEGIS_SLICE_REQUIRE_STACK=1: {reason}")
        pytest.skip(reason)
    return renderer


@LIVE_PROXY_DENY_REQUIRED
async def test_playwright_via_live_proxy_denies_private_destination() -> None:
    """A private-range destination is refused by the live Squid proxy.

    The target is the URL the WP-17 compose slice publishes as
    ``CAPTURE_TEST_PRIVATE_URL``: an ``http`` private-range address the proxy
    itself can route to on port 80, so the refusal comes from the proxy's
    destination policy and not from an unroutable address. The proxy denial
    surfaces either as the proxy's HTTP 403 response page or as Chromium's
    ``net::ERR_ACCESS_DENIED``; a connection refusal or a timeout is not a
    denial and fails the assertion.
    """

    proxy = os.environ["CAPTURE_TEST_PROXY_URL"]
    private_url = os.environ["CAPTURE_TEST_PRIVATE_URL"]
    if urlsplit(private_url).scheme.lower() != "http":
        pytest.skip(
            "CAPTURE_TEST_PRIVATE_URL must use the http scheme (port-80 private target): "
            "https CONNECT tunnel errors carry no denial marker"
        )
    renderer = await _started_proxy_renderer(proxy)
    try:
        with pytest.raises(PageCaptureError) as denial:
            await renderer.capture_page(private_url)
    finally:
        await renderer.close()
    message = str(denial.value)
    assert any(marker.lower() in message.lower() for marker in PROXY_DENIAL_MARKERS), message


@LIVE_PROXY_CAPTURE_REQUIRED
async def test_playwright_via_live_proxy_captures_public_fixture() -> None:
    """The live proxy still serves a reachable fixture host (WP-17 slice)."""

    public_url = os.environ["CAPTURE_TEST_PUBLIC_URL"]
    renderer = await _started_proxy_renderer(os.environ["CAPTURE_TEST_PROXY_URL"])
    try:
        result = await renderer.capture_page(public_url)
    finally:
        await renderer.close()
    assert result.screenshot[:8] == PNG_SIGNATURE


# The SafeFetcher tests below prove SafeFetcher's local pre-proxy destination
# checks only; they do NOT prove Squid enforcement. Live-Squid proof is owned
# by WP-17 (see the gated Playwright-via-proxy tests above).
@STACK_REQUIRED
async def test_safefetcher_pre_proxy_checks_refuse_metadata_and_private_destinations() -> None:
    proxy = get_settings().capture_egress_proxy
    if not proxy:
        pytest.skip("AEGIS_CAPTURE_EGRESS_PROXY is not configured for a running egress proxy")
    fetcher = SafeFetcher(get_settings())
    for url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://localhost/latest/meta-data/",
    ):
        with pytest.raises(FetchError):
            await fetcher.fetch(url, proxy=proxy)


@STACK_REQUIRED
async def test_safefetcher_pre_proxy_public_url_or_skip_without_internet() -> None:
    proxy = get_settings().capture_egress_proxy
    if not proxy:
        pytest.skip("AEGIS_CAPTURE_EGRESS_PROXY is not configured for a running egress proxy")
    settings = Settings(capture_egress_proxy=proxy)
    fetcher = SafeFetcher(settings)
    try:
        result = await fetcher.fetch("https://example.com/", proxy=proxy)
    except (FetchError, httpx.HTTPError) as exc:
        pytest.skip(f"public URL via proxy unavailable (no internet?): {exc}")
    assert result.status == 200
