"""[BROWSER] capture tests against a local fixture page.

These run only when Playwright's Chromium is installed. Without it they skip
with an explicit reason; CI installs neither and the skips stay visible.
"""

from __future__ import annotations

import threading
import uuid
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, cast

import pytest
from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session

from aegis.common.config import Settings
from aegis.common.events import CaptureRequest
from aegis.common.models.collected import Account, Item
from aegis.common.models.enums import CaptureTrigger, DiscoveredVia, EvidenceKind, IncidentSubject, ItemType, Source
from aegis.common.models.incidents import Incident
from aegis.common.models.ops import EvidenceArtifact, EvidenceManifest, Outbox
from aegis.common.storage import StoredObject, sha256_hex
from aegis.evidence.browser import PlaywrightRenderer
from aegis.evidence.capture import CaptureService

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "web"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


class FakeStorage:
    def __init__(self) -> None:
        self.evidence_bucket = "aegis-evidence"
        self.media_bucket = "aegis-media"
        self.objects: dict[tuple[str, str], bytes] = {}

    def put_bytes(
        self,
        bucket: str,
        object_key: str,
        data: bytes,
        *,
        content_type: str = "application/octet-stream",
        retention_days: int | None = None,
    ) -> StoredObject:
        self.objects[(bucket, object_key)] = bytes(data)
        return StoredObject(bucket=bucket, object_key=object_key, sha256=sha256_hex(data), size=len(data))

    def get_bytes(self, bucket: str, object_key: str) -> bytes:
        return self.objects[(bucket, object_key)]


class UnusedFetcher:
    async def fetch(self, url: str, **kwargs: Any) -> Any:
        raise AssertionError(f"unexpected fetch for {url}")


class _QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return None


@pytest.fixture
def fixture_url() -> Any:
    handler = partial(_QuietHandler, directory=str(FIXTURE_DIR))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/index.html"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


async def _started_renderer() -> PlaywrightRenderer:
    try:
        import playwright  # noqa: F401
    except ImportError as exc:
        pytest.skip(f"[BROWSER] playwright is not installed; run uv sync --group capture: {exc}")
    renderer = PlaywrightRenderer(Settings(capture_egress_proxy="", capture_timeout_seconds=10))
    try:
        await renderer.start()
    except Exception as exc:
        pytest.skip(f"[BROWSER] Chromium is not available; run playwright install chromium: {exc}")
    return renderer


async def test_playwright_renderer_captures_fixture_page(fixture_url: str) -> None:
    renderer = await _started_renderer()
    try:
        result = await renderer.capture_page(fixture_url)
    finally:
        await renderer.close()

    assert result.screenshot[:8] == PNG_SIGNATURE
    assert "Aegis capture fixture" in result.html
    assert result.final_url.startswith("http://127.0.0.1:")


async def test_browser_capture_writes_png_html_and_manifest_v1(
    db_session: Session, pg_engine: Engine, fixture_url: str
) -> None:
    renderer = await _started_renderer()
    storage = FakeStorage()
    account = Account(
        source=Source.REPLAY,
        platform_account_id=f"fixture-{uuid.uuid4().hex[:12]}",
        handle="fixture_user",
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
        url=fixture_url,
        raw={"text": "fixture"},
    )
    db_session.add(item)
    db_session.flush()
    incident = Incident(subject_type=IncidentSubject.ITEM, item_id=item.id, source=Source.REPLAY)
    db_session.add(incident)
    db_session.commit()
    try:
        service = CaptureService(
            renderer=renderer,
            fetcher=UnusedFetcher(),
            storage=cast(Any, storage),
            settings=Settings(capture_egress_proxy="", capture_timeout_seconds=10),
            session_factory=lambda: Session(pg_engine),
        )
        request = CaptureRequest(
            incident_id=incident.id,
            subject_type=IncidentSubject.ITEM,
            item_id=item.id,
            trigger=CaptureTrigger.CREATED,
        )
        await service.handle(request.model_dump(mode="json", by_alias=True))

        db_session.expire_all()
        artifacts = (
            db_session.execute(select(EvidenceArtifact).where(EvidenceArtifact.incident_id == incident.id))
            .scalars()
            .all()
        )
        kinds = {artifact.kind for artifact in artifacts}
        assert EvidenceKind.SCREENSHOT in kinds
        assert EvidenceKind.HTML in kinds
        screenshot = next(artifact for artifact in artifacts if artifact.kind is EvidenceKind.SCREENSHOT)
        assert storage.get_bytes(storage.evidence_bucket, screenshot.object_key)[:8] == PNG_SIGNATURE

        manifest = db_session.execute(
            select(EvidenceManifest).where(EvidenceManifest.incident_id == incident.id)
        ).scalar_one()
        assert manifest.version == 1
    finally:
        await renderer.close()
        db_session.rollback()
        outbox_rows = db_session.execute(select(Outbox)).scalars().all()
        for row in outbox_rows:
            if row.payload.get("incident_id") == str(incident.id):
                db_session.delete(row)
        db_session.execute(delete(Incident).where(Incident.id == incident.id))
        db_session.execute(delete(Item).where(Item.id == item.id))
        db_session.execute(delete(Account).where(Account.id == account.id))
        db_session.commit()
