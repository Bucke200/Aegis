"""Capture service tests: pure orchestration with fakes and DB-backed persistence.

Pure tests run everywhere. DB-backed tests use the ``db_session`` fixture and
skip cleanly when ``AEGIS_TEST_DATABASE_URL`` is not set.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, cast

import httpx
import pytest
from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session

import aegis.evidence.capture as capture_module
from aegis.common.config import Settings
from aegis.common.events import CaptureRequest
from aegis.common.messaging import MessageContext, PermanentMessageError
from aegis.common.models.collected import Account, Item
from aegis.common.models.enums import (
    CaptureStatus,
    CaptureTrigger,
    DiscoveredVia,
    EvidenceKind,
    IncidentEventType,
    IncidentSubject,
    ItemType,
    Source,
)
from aegis.common.models.incidents import Incident, IncidentEvent
from aegis.common.models.ops import EvidenceArtifact, EvidenceCapture, EvidenceManifest, Outbox
from aegis.common.models.reference import VIP
from aegis.common.safe_fetch import FetchResult
from aegis.common.storage import StoredObject, sha256_hex
from aegis.evidence.browser import PageCaptureResult
from aegis.evidence.capture import (
    CaptureService,
    CaptureSourceData,
    collect_artifacts,
    media_urls_from_raw,
    parse_capture_request,
    profile_url_for_source,
    run_capture_worker,
    validate_capture_egress,
    validate_capture_sandbox,
    validate_capture_startup,
)

PNG_BYTES = b"\x89PNG\r\n\x1a\nfake-png"
MEDIA_URL = "https://cdn.example.invalid/media.png"
AVATAR_URL = "https://cdn.example.invalid/avatar.jpg"


class FakeRenderer:
    def __init__(
        self, *, fail: bool = False, html: str | None = "<html>fixture</html>", html_too_large: bool = False
    ) -> None:
        self.fail = fail
        self.html = html
        self.html_too_large = html_too_large
        self.calls: list[str] = []

    async def capture_page(self, url: str) -> PageCaptureResult:
        self.calls.append(url)
        if self.fail:
            raise RuntimeError("dns failed for fixture")
        extra: dict[str, bool] = {"html_too_large": True} if self.html_too_large else {}
        return PageCaptureResult(screenshot=PNG_BYTES, html=self.html, final_url=url, **extra)

    async def close(self) -> None:
        return None


class FakeFetcher:
    def __init__(self, responses: dict[str, FetchResult] | None = None, *, fail_urls: set[str] | None = None) -> None:
        self.responses = responses or {}
        self.fail_urls = fail_urls or set()
        self.calls: list[tuple[str, int | None, str | None]] = []

    async def fetch(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        accept: str | None = None,
        method: str = "GET",
        proxy: str | None = None,
    ) -> FetchResult:
        self.calls.append((url, max_bytes, proxy))
        if url in self.fail_urls:
            raise RuntimeError("connection failed")
        if url in self.responses:
            return self.responses[url]
        return FetchResult(
            final_url=url,
            status=200,
            headers=httpx.Headers({"content-type": "image/png"}),
            body=b"fetched-bytes",
            content_type="image/png",
            redirects=0,
            peer_ip="203.0.113.10",
        )


class FakeAvatarResolver:
    def __init__(self, url: str | None) -> None:
        self.url = url
        self.calls = 0

    async def resolve(self, account_snapshot: Any) -> str | None:
        self.calls += 1
        return self.url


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


def _snapshot() -> dict[str, Any]:
    return {"id": str(uuid.uuid4()), "source": "telegram", "handle": "fixture_user", "vip_scores": []}


def _item_data() -> CaptureSourceData:
    return CaptureSourceData(
        subject_type=IncidentSubject.ITEM,
        item_url="https://example.invalid/post/1",
        item_raw={"text": "fixture", "media": [{"url": MEDIA_URL, "type": "image"}]},
        account_snapshot=_snapshot(),
        account_source="telegram",
        account_handle="fixture_user",
    )


def _kinds(artifacts: Any) -> set[EvidenceKind]:
    return {artifact.kind for artifact in artifacts}


async def test_item_matrix_collects_all_artifacts() -> None:
    renderer = FakeRenderer()
    fetcher = FakeFetcher()
    collected = await collect_artifacts(
        subject_type=IncidentSubject.ITEM,
        trigger=CaptureTrigger.CREATED,
        data=_item_data(),
        renderer=renderer,
        fetcher=fetcher,
        avatar_resolver=FakeAvatarResolver(None),
        media_max_bytes=25_000_000,
        html_max_bytes=10_000_000,
        fetcher_proxy="http://egress-proxy:3128",
    )

    assert collected.errors == []
    assert _kinds(collected.artifacts) == {
        EvidenceKind.RAW,
        EvidenceKind.SCREENSHOT,
        EvidenceKind.HTML,
        EvidenceKind.MEDIA,
        EvidenceKind.ACCOUNT_SNAPSHOT,
    }
    assert collected.source_url == "https://example.invalid/post/1"
    assert fetcher.calls == [(MEDIA_URL, 25_000_000, "http://egress-proxy:3128")]


async def test_item_page_failure_is_partial_with_other_artifacts() -> None:
    collected = await collect_artifacts(
        subject_type=IncidentSubject.ITEM,
        trigger=CaptureTrigger.CREATED,
        data=_item_data(),
        renderer=FakeRenderer(fail=True),
        fetcher=FakeFetcher(),
        avatar_resolver=FakeAvatarResolver(None),
        media_max_bytes=25_000_000,
        html_max_bytes=10_000_000,
        fetcher_proxy=None,
    )

    assert _kinds(collected.artifacts) == {EvidenceKind.RAW, EvidenceKind.MEDIA, EvidenceKind.ACCOUNT_SNAPSHOT}
    assert any("page_capture_failed" in error for error in collected.errors)


async def test_html_over_the_cap_skips_html_and_retains_screenshot() -> None:
    collected = await collect_artifacts(
        subject_type=IncidentSubject.ITEM,
        trigger=CaptureTrigger.CREATED,
        data=_item_data(),
        renderer=FakeRenderer(html="<html>" + "x" * 100 + "</html>"),
        fetcher=FakeFetcher(),
        avatar_resolver=FakeAvatarResolver(None),
        media_max_bytes=25_000_000,
        html_max_bytes=100,
        fetcher_proxy=None,
    )

    assert EvidenceKind.HTML not in _kinds(collected.artifacts)
    assert EvidenceKind.SCREENSHOT in _kinds(collected.artifacts)
    assert "html_too_large" in collected.errors
    assert not any("page_capture_failed" in error for error in collected.errors)


async def test_html_too_large_flag_skips_html_and_retains_screenshot() -> None:
    collected = await collect_artifacts(
        subject_type=IncidentSubject.ITEM,
        trigger=CaptureTrigger.CREATED,
        data=_item_data(),
        renderer=FakeRenderer(html=None, html_too_large=True),
        fetcher=FakeFetcher(),
        avatar_resolver=FakeAvatarResolver(None),
        media_max_bytes=25_000_000,
        html_max_bytes=10_000_000,
        fetcher_proxy=None,
    )

    assert EvidenceKind.HTML not in _kinds(collected.artifacts)
    assert EvidenceKind.SCREENSHOT in _kinds(collected.artifacts)
    assert "html_too_large" in collected.errors
    assert collected.source_url == "https://example.invalid/post/1"


async def test_html_at_the_cap_is_stored() -> None:
    html = "<html>" + "x" * 100 + "</html>"
    collected = await collect_artifacts(
        subject_type=IncidentSubject.ITEM,
        trigger=CaptureTrigger.CREATED,
        data=_item_data(),
        renderer=FakeRenderer(html=html),
        fetcher=FakeFetcher(),
        avatar_resolver=FakeAvatarResolver(None),
        media_max_bytes=25_000_000,
        html_max_bytes=len(html.encode()),
        fetcher_proxy=None,
    )

    assert EvidenceKind.HTML in _kinds(collected.artifacts)
    assert EvidenceKind.SCREENSHOT in _kinds(collected.artifacts)
    assert collected.errors == []


async def test_media_fetch_failure_recorded_and_other_media_skipped_types_ignored() -> None:
    data = CaptureSourceData(
        subject_type=IncidentSubject.ITEM,
        item_url="https://example.invalid/post/2",
        item_raw={
            "media": [
                {"url": "https://cdn.example.invalid/file.pdf", "type": "file"},
                MEDIA_URL,
                "https://cdn.example.invalid/clip.mp4",
            ]
        },
        account_snapshot=_snapshot(),
        account_source="telegram",
        account_handle="fixture_user",
    )
    fetcher = FakeFetcher(fail_urls={MEDIA_URL})
    collected = await collect_artifacts(
        subject_type=IncidentSubject.ITEM,
        trigger=CaptureTrigger.RESCORED,
        data=data,
        renderer=FakeRenderer(),
        fetcher=fetcher,
        avatar_resolver=FakeAvatarResolver(None),
        media_max_bytes=25_000_000,
        html_max_bytes=10_000_000,
        fetcher_proxy=None,
    )

    fetched_urls = [call[0] for call in fetcher.calls]
    assert "https://cdn.example.invalid/file.pdf" not in fetched_urls
    assert any("media_fetch_failed" in error for error in collected.errors)


async def test_account_matrix_uses_profile_template_and_avatar() -> None:
    renderer = FakeRenderer()
    data = CaptureSourceData(
        subject_type=IncidentSubject.ACCOUNT,
        item_url=None,
        item_raw=None,
        account_snapshot=_snapshot(),
        account_source="telegram",
        account_handle="@Fixture_User",
    )
    collected = await collect_artifacts(
        subject_type=IncidentSubject.ACCOUNT,
        trigger=CaptureTrigger.CREATED,
        data=data,
        renderer=renderer,
        fetcher=FakeFetcher(),
        avatar_resolver=FakeAvatarResolver(AVATAR_URL),
        media_max_bytes=25_000_000,
        html_max_bytes=10_000_000,
        fetcher_proxy=None,
    )

    assert renderer.calls == ["https://t.me/Fixture_User"]
    assert collected.errors == []
    assert _kinds(collected.artifacts) == {
        EvidenceKind.SCREENSHOT,
        EvidenceKind.HTML,
        EvidenceKind.AVATAR,
        EvidenceKind.ACCOUNT_SNAPSHOT,
    }


async def test_account_unknown_source_skips_page_and_succeeds_with_avatar() -> None:
    renderer = FakeRenderer()
    data = CaptureSourceData(
        subject_type=IncidentSubject.ACCOUNT,
        item_url=None,
        item_raw=None,
        account_snapshot=_snapshot(),
        account_source="facebook",
        account_handle="fixture",
    )
    collected = await collect_artifacts(
        subject_type=IncidentSubject.ACCOUNT,
        trigger=CaptureTrigger.CREATED,
        data=data,
        renderer=renderer,
        fetcher=FakeFetcher(),
        avatar_resolver=FakeAvatarResolver(AVATAR_URL),
        media_max_bytes=25_000_000,
        html_max_bytes=10_000_000,
        fetcher_proxy=None,
    )

    assert renderer.calls == []
    assert collected.errors == []
    assert _kinds(collected.artifacts) == {EvidenceKind.AVATAR, EvidenceKind.ACCOUNT_SNAPSHOT}


async def test_account_unresolvable_avatar_is_noted() -> None:
    data = CaptureSourceData(
        subject_type=IncidentSubject.ACCOUNT,
        item_url=None,
        item_raw=None,
        account_snapshot=_snapshot(),
        account_source="github",
        account_handle="fixture-user",
    )
    collected = await collect_artifacts(
        subject_type=IncidentSubject.ACCOUNT,
        trigger=CaptureTrigger.RECAPTURE,
        data=data,
        renderer=FakeRenderer(),
        fetcher=FakeFetcher(),
        avatar_resolver=FakeAvatarResolver(None),
        media_max_bytes=25_000_000,
        html_max_bytes=10_000_000,
        fetcher_proxy=None,
    )

    assert "avatar_unresolvable" in collected.errors
    assert EvidenceKind.AVATAR not in _kinds(collected.artifacts)


async def test_account_item_attached_captures_item_page_set() -> None:
    renderer = FakeRenderer()
    collected = await collect_artifacts(
        subject_type=IncidentSubject.ACCOUNT,
        trigger=CaptureTrigger.ITEM_ATTACHED,
        data=_item_data(),
        renderer=renderer,
        fetcher=FakeFetcher(),
        avatar_resolver=FakeAvatarResolver(None),
        media_max_bytes=25_000_000,
        html_max_bytes=10_000_000,
        fetcher_proxy=None,
    )

    assert renderer.calls == ["https://example.invalid/post/1"]
    assert EvidenceKind.RAW in _kinds(collected.artifacts)
    assert EvidenceKind.SCREENSHOT in _kinds(collected.artifacts)
    assert EvidenceKind.AVATAR not in _kinds(collected.artifacts)


async def test_collect_with_no_artifacts_signals_all_failed() -> None:
    data = CaptureSourceData(
        subject_type=IncidentSubject.ITEM,
        item_url=None,
        item_raw=None,
        account_snapshot=None,
        account_source=None,
        account_handle=None,
    )
    collected = await collect_artifacts(
        subject_type=IncidentSubject.ITEM,
        trigger=CaptureTrigger.CREATED,
        data=data,
        renderer=FakeRenderer(fail=True),
        fetcher=FakeFetcher(),
        avatar_resolver=FakeAvatarResolver(None),
        media_max_bytes=25_000_000,
        html_max_bytes=10_000_000,
        fetcher_proxy=None,
    )

    assert collected.artifacts == []
    assert collected.errors


class _FakeLog:
    def __init__(self) -> None:
        self.warnings: list[tuple[str, dict[str, Any]]] = []
        self.infos: list[tuple[str, dict[str, Any]]] = []
        self.errors: list[tuple[str, dict[str, Any]]] = []

    def warning(self, event: str, **kwargs: Any) -> None:
        self.warnings.append((event, kwargs))

    def info(self, event: str, **kwargs: Any) -> None:
        self.infos.append((event, kwargs))

    def error(self, event: str, **kwargs: Any) -> None:
        self.errors.append((event, kwargs))


def test_validate_capture_egress_refuses_empty_proxy_without_allow() -> None:
    for environment in ("production", "development"):
        settings = Settings(
            environment=environment,
            capture_egress_proxy="",
            capture_allow_direct_egress=False,
        )
        log = _FakeLog()
        with pytest.raises(SystemExit, match="capture egress proxy is not configured"):
            validate_capture_egress(settings, logger=log)
        assert [event for event, _kwargs in log.errors] == ["capture_egress_not_configured"]


def test_validate_capture_egress_warns_when_direct_egress_allowed() -> None:
    log = _FakeLog()
    settings = Settings(environment="production", capture_egress_proxy="", capture_allow_direct_egress=True)

    validate_capture_egress(settings, logger=log)

    assert [event for event, _kwargs in log.warnings] == ["capture_direct_egress_allowed"]


def test_validate_capture_egress_accepts_configured_proxy() -> None:
    log = _FakeLog()
    settings = Settings(capture_egress_proxy="http://egress-proxy:3128", capture_allow_direct_egress=False)

    validate_capture_egress(settings, logger=log)

    assert log.warnings == []


def test_validate_capture_sandbox_refuses_disabled_in_production() -> None:
    log = _FakeLog()
    settings = Settings(environment="production", capture_chromium_sandbox=False)

    with pytest.raises(SystemExit, match="Chromium sandbox must stay enabled in production"):
        validate_capture_sandbox(settings, logger=log)

    assert [event for event, _kwargs in log.errors] == ["capture_chromium_sandbox_disabled_in_production"]
    assert log.warnings == []


def test_validate_capture_sandbox_warns_when_disabled_outside_production() -> None:
    log = _FakeLog()
    settings = Settings(environment="development", capture_chromium_sandbox=False)

    validate_capture_sandbox(settings, logger=log)

    assert [event for event, _kwargs in log.warnings] == ["chromium_sandbox_disabled"]
    assert log.errors == []


def test_validate_capture_sandbox_accepts_enabled_in_production() -> None:
    log = _FakeLog()
    settings = Settings(environment="production", capture_chromium_sandbox=True)

    validate_capture_sandbox(settings, logger=log)

    assert log.warnings == []
    assert log.errors == []


def test_validate_capture_startup_runs_both_guards() -> None:
    settings = Settings(
        environment="production",
        capture_egress_proxy="http://egress-proxy:3128",
        capture_chromium_sandbox=False,
    )

    with pytest.raises(SystemExit, match="Chromium sandbox must stay enabled in production"):
        validate_capture_startup(settings, logger=_FakeLog())


async def test_run_capture_worker_refuses_disabled_sandbox_in_production_before_broker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        capture_module,
        "get_settings",
        lambda: Settings(
            environment="production",
            capture_egress_proxy="http://egress-proxy:3128",
            capture_chromium_sandbox=False,
        ),
    )

    def _broker_channel_must_not_be_called() -> Any:
        raise AssertionError("broker must not be reached when sandbox validation refuses")

    monkeypatch.setattr(capture_module, "broker_channel", _broker_channel_must_not_be_called)
    renderer = FakeRenderer()

    with pytest.raises(SystemExit, match="Chromium sandbox must stay enabled in production"):
        await run_capture_worker(renderer=renderer)
    assert renderer.calls == []


async def test_run_capture_worker_refuses_before_consuming(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        capture_module,
        "get_settings",
        lambda: Settings(environment="production", capture_egress_proxy="", capture_allow_direct_egress=False),
    )

    def _broker_channel_must_not_be_called() -> Any:
        raise AssertionError("broker must not be reached when egress validation refuses")

    monkeypatch.setattr(capture_module, "broker_channel", _broker_channel_must_not_be_called)
    renderer = FakeRenderer()

    with pytest.raises(SystemExit, match="capture egress proxy is not configured"):
        await run_capture_worker(renderer=renderer)
    assert renderer.calls == []


async def test_run_capture_worker_warns_and_reaches_broker_when_direct_allowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    log = _FakeLog()
    monkeypatch.setattr(capture_module, "get_logger", lambda _name=None: log)
    monkeypatch.setattr(
        capture_module,
        "get_settings",
        lambda: Settings(environment="production", capture_egress_proxy="", capture_allow_direct_egress=True),
    )

    @asynccontextmanager
    async def _broker_channel_reached() -> AsyncIterator[Any]:
        raise RuntimeError("broker reached")
        yield None

    monkeypatch.setattr(capture_module, "broker_channel", _broker_channel_reached)

    class _FakeService:
        async def handle(self, payload: dict[str, Any]) -> None:
            return None

        async def handle_exhausted(self, payload: dict[str, Any] | None, error: Exception) -> None:
            return None

    with pytest.raises(RuntimeError, match="broker reached"):
        await run_capture_worker(service=cast(Any, _FakeService()), renderer=FakeRenderer())

    assert "capture_direct_egress_allowed" in [event for event, _kwargs in log.warnings]


async def test_svg_media_skipped_and_png_stored() -> None:
    svg_url = "https://cdn.example.invalid/icon.svg"
    png_url = "https://cdn.example.invalid/photo.png"
    data = CaptureSourceData(
        subject_type=IncidentSubject.ITEM,
        item_url="https://example.invalid/post/3",
        item_raw={"text": "fixture", "media": [{"url": svg_url, "type": "image"}, {"url": png_url, "type": "image"}]},
        account_snapshot=_snapshot(),
        account_source="telegram",
        account_handle="fixture_user",
    )
    fetcher = FakeFetcher(
        responses={
            svg_url: FetchResult(
                final_url=svg_url,
                status=200,
                headers=httpx.Headers({"content-type": "image/svg+xml"}),
                body=b"<svg>fixture</svg>",
                content_type="image/svg+xml",
                redirects=0,
                peer_ip="203.0.113.10",
            ),
            png_url: FetchResult(
                final_url=png_url,
                status=200,
                headers=httpx.Headers({"content-type": "image/png"}),
                body=b"png-bytes",
                content_type="image/png",
                redirects=0,
                peer_ip="203.0.113.10",
            ),
        }
    )

    collected = await collect_artifacts(
        subject_type=IncidentSubject.ITEM,
        trigger=CaptureTrigger.CREATED,
        data=data,
        renderer=FakeRenderer(),
        fetcher=fetcher,
        avatar_resolver=FakeAvatarResolver(None),
        media_max_bytes=25_000_000,
        html_max_bytes=10_000_000,
        fetcher_proxy=None,
    )

    media_artifacts = [artifact for artifact in collected.artifacts if artifact.kind is EvidenceKind.MEDIA]
    assert [artifact.data for artifact in media_artifacts] == [b"png-bytes"]
    assert any(f"media_type_not_allowed: {svg_url}" in error for error in collected.errors)


async def test_avatar_svg_rejected_by_image_allowlist() -> None:
    avatar_url = "https://cdn.example.invalid/avatar.svg"
    data = CaptureSourceData(
        subject_type=IncidentSubject.ACCOUNT,
        item_url=None,
        item_raw=None,
        account_snapshot=_snapshot(),
        account_source="github",
        account_handle="fixture-user",
    )
    fetcher = FakeFetcher(
        responses={
            avatar_url: FetchResult(
                final_url=avatar_url,
                status=200,
                headers=httpx.Headers({"content-type": "image/svg+xml"}),
                body=b"<svg>fixture</svg>",
                content_type="image/svg+xml",
                redirects=0,
                peer_ip="203.0.113.10",
            )
        }
    )

    collected = await collect_artifacts(
        subject_type=IncidentSubject.ACCOUNT,
        trigger=CaptureTrigger.CREATED,
        data=data,
        renderer=FakeRenderer(),
        fetcher=fetcher,
        avatar_resolver=FakeAvatarResolver(avatar_url),
        media_max_bytes=25_000_000,
        html_max_bytes=10_000_000,
        fetcher_proxy=None,
    )

    assert EvidenceKind.AVATAR not in _kinds(collected.artifacts)
    assert any("avatar_type_not_allowed" in error for error in collected.errors)


async def test_media_candidate_list_capped_at_twenty() -> None:
    media = [{"url": f"https://cdn.example.invalid/m{i}.png", "type": "image"} for i in range(25)]
    data = CaptureSourceData(
        subject_type=IncidentSubject.ITEM,
        item_url="https://example.invalid/post/4",
        item_raw={"media": media},
        account_snapshot=_snapshot(),
        account_source="telegram",
        account_handle="fixture_user",
    )
    fetcher = FakeFetcher()

    collected = await collect_artifacts(
        subject_type=IncidentSubject.ITEM,
        trigger=CaptureTrigger.CREATED,
        data=data,
        renderer=FakeRenderer(),
        fetcher=fetcher,
        avatar_resolver=FakeAvatarResolver(None),
        media_max_bytes=25_000_000,
        html_max_bytes=10_000_000,
        fetcher_proxy=None,
    )

    assert len(fetcher.calls) == 20
    assert "media_truncated: 5 skipped" in collected.errors


async def test_media_deadline_skips_remaining_media() -> None:
    data = CaptureSourceData(
        subject_type=IncidentSubject.ITEM,
        item_url="https://example.invalid/post/5",
        item_raw={
            "media": [
                {"url": "https://cdn.example.invalid/a.png", "type": "image"},
                {"url": "https://cdn.example.invalid/b.png", "type": "image"},
                {"url": "https://cdn.example.invalid/c.png", "type": "image"},
            ]
        },
        account_snapshot=_snapshot(),
        account_source="telegram",
        account_handle="fixture_user",
    )
    fetcher = FakeFetcher()

    collected = await collect_artifacts(
        subject_type=IncidentSubject.ITEM,
        trigger=CaptureTrigger.CREATED,
        data=data,
        renderer=FakeRenderer(),
        fetcher=fetcher,
        avatar_resolver=FakeAvatarResolver(None),
        media_max_bytes=25_000_000,
        html_max_bytes=10_000_000,
        fetcher_proxy=None,
        capture_deadline=time.monotonic() - 1,
    )

    assert fetcher.calls == []
    assert "media_skipped_deadline: 3" in collected.errors
    assert EvidenceKind.MEDIA not in _kinds(collected.artifacts)


async def test_avatar_deadline_skips_the_avatar_fetch() -> None:
    data = CaptureSourceData(
        subject_type=IncidentSubject.ACCOUNT,
        item_url=None,
        item_raw=None,
        account_snapshot=_snapshot(),
        account_source="github",
        account_handle="fixture-user",
    )
    fetcher = FakeFetcher()

    collected = await collect_artifacts(
        subject_type=IncidentSubject.ACCOUNT,
        trigger=CaptureTrigger.CREATED,
        data=data,
        renderer=FakeRenderer(),
        fetcher=fetcher,
        avatar_resolver=FakeAvatarResolver(AVATAR_URL),
        media_max_bytes=25_000_000,
        html_max_bytes=10_000_000,
        fetcher_proxy=None,
        capture_deadline=time.monotonic() - 1,
    )

    assert fetcher.calls == []
    assert EvidenceKind.AVATAR not in _kinds(collected.artifacts)
    assert "avatar_skipped_deadline: 1" in collected.errors


def test_profile_url_templates() -> None:
    assert profile_url_for_source("telegram", "@alice") == "https://t.me/alice"
    assert profile_url_for_source("github", "alice-dev") == "https://github.com/alice-dev"
    assert profile_url_for_source("x", "alice") == "https://x.com/alice"
    assert profile_url_for_source("facebook", "alice") is None
    assert profile_url_for_source("telegram", "") is None
    assert profile_url_for_source(None, "alice") is None


def test_media_urls_from_raw_tolerant_lookup() -> None:
    assert media_urls_from_raw(None) == []
    assert media_urls_from_raw({"media": "nope"}) == []
    assert media_urls_from_raw(
        {
            "media": [
                "https://cdn.example.invalid/a.png",
                {"src": "https://cdn.example.invalid/b.mp4", "media_type": "video"},
                {"no_url": True},
                42,
            ]
        }
    ) == [
        ("https://cdn.example.invalid/a.png", None),
        ("https://cdn.example.invalid/b.mp4", "video"),
    ]


async def test_malformed_capture_request_is_permanent() -> None:
    service = CaptureService(
        renderer=FakeRenderer(),
        fetcher=FakeFetcher(),
        storage=cast(Any, FakeStorage()),
        settings=Settings(),
    )
    with pytest.raises(PermanentMessageError):
        await service.handle({"not": "a capture request"})

    payload = CaptureRequest(
        incident_id=uuid.uuid4(), subject_type=IncidentSubject.ITEM, trigger=CaptureTrigger.CREATED
    ).model_dump(mode="json", by_alias=True)
    payload["schema"] = 2
    with pytest.raises(PermanentMessageError):
        await service.handle(payload)


def test_parse_capture_request_accepts_schema_v1() -> None:
    payload = CaptureRequest(
        incident_id=uuid.uuid4(), subject_type=IncidentSubject.ACCOUNT, trigger=CaptureTrigger.RECAPTURE
    ).model_dump(mode="json", by_alias=True)
    request = parse_capture_request(payload)
    assert request.schema_version == 1
    assert request.trigger is CaptureTrigger.RECAPTURE


def _cleanup(
    session: Session,
    incident_id: uuid.UUID | None,
    item_id: uuid.UUID | None = None,
    account_id: uuid.UUID | None = None,
    vip_id: uuid.UUID | None = None,
) -> None:
    session.rollback()
    outbox_rows = session.execute(select(Outbox)).scalars().all()
    for row in outbox_rows:
        if incident_id is not None and row.payload.get("incident_id") == str(incident_id):
            session.delete(row)
    session.flush()
    if incident_id is not None:
        session.execute(delete(Incident).where(Incident.id == incident_id))
    if item_id is not None:
        session.execute(delete(Item).where(Item.id == item_id))
    if account_id is not None:
        session.execute(delete(Account).where(Account.id == account_id))
    if vip_id is not None:
        session.execute(delete(VIP).where(VIP.id == vip_id))
    session.commit()


def _make_account(session: Session, handle: str = "fixture_user") -> Account:
    account = Account(
        source=Source.TELEGRAM,
        platform_account_id=f"fixture-{uuid.uuid4().hex[:12]}",
        handle=handle,
        discovered_via=DiscoveredVia.AUTHORED_ITEM,
    )
    session.add(account)
    session.flush()
    return account


def _make_item(session: Session, account_id: uuid.UUID | None) -> Item:
    item = Item(
        source=Source.TELEGRAM,
        platform_item_id=uuid.uuid4().hex,
        dedup_key=uuid.uuid4().hex,
        item_type=ItemType.POST,
        account_id=account_id,
        url="https://example.invalid/post/1",
        raw={"text": "fixture", "media": [{"url": MEDIA_URL, "type": "image"}]},
    )
    session.add(item)
    session.flush()
    return item


def _service(
    pg_engine: Engine,
    renderer: FakeRenderer,
    fetcher: FakeFetcher,
    storage: FakeStorage,
    resolver: FakeAvatarResolver | None = None,
    timeout_seconds: int = 30,
    html_max_bytes: int = 10_000_000,
) -> CaptureService:
    return CaptureService(
        renderer=renderer,
        fetcher=fetcher,
        storage=cast(Any, storage),
        settings=Settings(
            capture_media_max_bytes=25_000_000,
            capture_egress_proxy="",
            capture_timeout_seconds=timeout_seconds,
            capture_html_max_bytes=html_max_bytes,
        ),
        avatar_resolver=resolver or FakeAvatarResolver(None),
        session_factory=lambda: Session(pg_engine),
    )


async def test_item_capture_persists_manifest_events_and_outbox(db_session: Session, pg_engine: Engine) -> None:
    storage = FakeStorage()
    account = _make_account(db_session)
    item = _make_item(db_session, account.id)
    incident = Incident(subject_type=IncidentSubject.ITEM, item_id=item.id, source=Source.TELEGRAM)
    db_session.add(incident)
    db_session.commit()
    try:
        service = _service(pg_engine, FakeRenderer(), FakeFetcher(), storage)
        request = CaptureRequest(
            incident_id=incident.id,
            subject_type=IncidentSubject.ITEM,
            item_id=item.id,
            trigger=CaptureTrigger.CREATED,
        )
        await service.handle(request.model_dump(mode="json", by_alias=True))

        db_session.expire_all()
        capture = db_session.execute(
            select(EvidenceCapture).where(EvidenceCapture.request_id == request.request_id)
        ).scalar_one()
        assert capture.status is CaptureStatus.SUCCEEDED
        assert capture.attempts == 1
        assert capture.manifest_version == 1
        assert capture.last_error is None

        artifacts = (
            db_session.execute(select(EvidenceArtifact).where(EvidenceArtifact.incident_id == incident.id))
            .scalars()
            .all()
        )
        assert {artifact.kind for artifact in artifacts} == {
            EvidenceKind.RAW,
            EvidenceKind.SCREENSHOT,
            EvidenceKind.HTML,
            EvidenceKind.MEDIA,
            EvidenceKind.ACCOUNT_SNAPSHOT,
        }

        manifest = db_session.execute(
            select(EvidenceManifest).where(EvidenceManifest.incident_id == incident.id)
        ).scalar_one()
        stored_manifest = json.loads(storage.get_bytes(storage.evidence_bucket, manifest.manifest_object_key))
        assert stored_manifest["version"] == 1
        assert stored_manifest["source_url"] == "https://example.invalid/post/1"
        assert len(stored_manifest["artifacts"]) == 5

        events = (
            db_session.execute(select(IncidentEvent).where(IncidentEvent.incident_id == incident.id)).scalars().all()
        )
        assert [event.event_type for event in events] == [IncidentEventType.CAPTURE_COMPLETED]
        assert events[0].actor_id is None

        outbox_rows = [
            row
            for row in db_session.execute(select(Outbox)).scalars().all()
            if row.payload.get("incident_id") == str(incident.id)
        ]
        assert len(outbox_rows) == 1
        assert outbox_rows[0].event_type == "incident.updated"
        assert outbox_rows[0].payload["change"] == "capture"
    finally:
        _cleanup(db_session, incident.id, item.id, account.id)


async def test_partial_capture_records_page_error(db_session: Session, pg_engine: Engine) -> None:
    storage = FakeStorage()
    account = _make_account(db_session)
    item = _make_item(db_session, account.id)
    incident = Incident(subject_type=IncidentSubject.ITEM, item_id=item.id, source=Source.TELEGRAM)
    db_session.add(incident)
    db_session.commit()
    try:
        service = _service(pg_engine, FakeRenderer(fail=True), FakeFetcher(), storage)
        request = CaptureRequest(
            incident_id=incident.id,
            subject_type=IncidentSubject.ITEM,
            item_id=item.id,
            trigger=CaptureTrigger.CREATED,
        )
        await service.handle(request.model_dump(mode="json", by_alias=True))

        db_session.expire_all()
        capture = db_session.execute(
            select(EvidenceCapture).where(EvidenceCapture.request_id == request.request_id)
        ).scalar_one()
        assert capture.status is CaptureStatus.PARTIAL
        assert capture.last_error is not None
        assert "page_capture_failed" in capture.last_error
        assert capture.manifest_version == 1
        artifacts = (
            db_session.execute(select(EvidenceArtifact).where(EvidenceArtifact.incident_id == incident.id))
            .scalars()
            .all()
        )
        assert {artifact.kind for artifact in artifacts} == {
            EvidenceKind.RAW,
            EvidenceKind.MEDIA,
            EvidenceKind.ACCOUNT_SNAPSHOT,
        }
    finally:
        _cleanup(db_session, incident.id, item.id, account.id)


async def test_oversized_html_capture_is_partial_and_retains_screenshot(db_session: Session, pg_engine: Engine) -> None:
    storage = FakeStorage()
    account = _make_account(db_session)
    item = _make_item(db_session, account.id)
    incident = Incident(subject_type=IncidentSubject.ITEM, item_id=item.id, source=Source.TELEGRAM)
    db_session.add(incident)
    db_session.commit()
    try:
        service = _service(
            pg_engine,
            FakeRenderer(html=None, html_too_large=True),
            FakeFetcher(),
            storage,
            html_max_bytes=100,
        )
        request = CaptureRequest(
            incident_id=incident.id,
            subject_type=IncidentSubject.ITEM,
            item_id=item.id,
            trigger=CaptureTrigger.CREATED,
        )
        await service.handle(request.model_dump(mode="json", by_alias=True))

        db_session.expire_all()
        capture = db_session.execute(
            select(EvidenceCapture).where(EvidenceCapture.request_id == request.request_id)
        ).scalar_one()
        assert capture.status is CaptureStatus.PARTIAL
        assert capture.last_error is not None
        assert "html_too_large" in capture.last_error
        artifacts = (
            db_session.execute(select(EvidenceArtifact).where(EvidenceArtifact.incident_id == incident.id))
            .scalars()
            .all()
        )
        kinds = {artifact.kind for artifact in artifacts}
        assert EvidenceKind.SCREENSHOT in kinds
        assert EvidenceKind.HTML not in kinds
    finally:
        _cleanup(db_session, incident.id, item.id, account.id)


async def test_idempotent_redelivery_and_recapture_new_manifest(db_session: Session, pg_engine: Engine) -> None:
    storage = FakeStorage()
    renderer = FakeRenderer()
    account = _make_account(db_session)
    item = _make_item(db_session, account.id)
    incident = Incident(subject_type=IncidentSubject.ITEM, item_id=item.id, source=Source.TELEGRAM)
    db_session.add(incident)
    db_session.commit()
    try:
        service = _service(pg_engine, renderer, FakeFetcher(), storage)
        request = CaptureRequest(
            incident_id=incident.id,
            subject_type=IncidentSubject.ITEM,
            item_id=item.id,
            trigger=CaptureTrigger.CREATED,
        )
        payload = request.model_dump(mode="json", by_alias=True)
        await service.handle(payload, MessageContext(event_id=None, attempts=0))
        await service.handle(payload, MessageContext(event_id=None, attempts=1))

        db_session.expire_all()
        manifests = (
            db_session.execute(select(EvidenceManifest).where(EvidenceManifest.incident_id == incident.id))
            .scalars()
            .all()
        )
        assert len(manifests) == 1
        assert renderer.calls == ["https://example.invalid/post/1"]

        recapture = CaptureRequest(
            incident_id=incident.id,
            subject_type=IncidentSubject.ITEM,
            item_id=item.id,
            trigger=CaptureTrigger.RECAPTURE,
        )
        await service.handle(
            recapture.model_dump(mode="json", by_alias=True), MessageContext(event_id=None, attempts=0)
        )

        db_session.expire_all()
        manifests = list(
            db_session.execute(
                select(EvidenceManifest)
                .where(EvidenceManifest.incident_id == incident.id)
                .order_by(EvidenceManifest.version)
            )
            .scalars()
            .all()
        )
        assert [manifest.version for manifest in manifests] == [1, 2]
        assert manifests[1].prev_manifest_sha256 == manifests[0].manifest_sha256
        captures = (
            db_session.execute(select(EvidenceCapture).where(EvidenceCapture.incident_id == incident.id))
            .scalars()
            .all()
        )
        assert len(captures) == 2
    finally:
        _cleanup(db_session, incident.id, item.id, account.id)


async def test_exhausted_path_records_failed_capture(db_session: Session, pg_engine: Engine) -> None:
    storage = FakeStorage()
    account = _make_account(db_session)
    item = _make_item(db_session, account.id)
    incident = Incident(subject_type=IncidentSubject.ITEM, item_id=item.id, source=Source.TELEGRAM)
    db_session.add(incident)
    db_session.commit()
    try:
        service = _service(pg_engine, FakeRenderer(fail=True), FakeFetcher(), storage)
        request = CaptureRequest(
            incident_id=incident.id,
            subject_type=IncidentSubject.ITEM,
            item_id=item.id,
            trigger=CaptureTrigger.CREATED,
        )
        await service.handle_exhausted(request.model_dump(mode="json", by_alias=True), RuntimeError("render exploded"))

        db_session.expire_all()
        capture = db_session.execute(
            select(EvidenceCapture).where(EvidenceCapture.request_id == request.request_id)
        ).scalar_one()
        assert capture.status is CaptureStatus.FAILED
        assert capture.attempts == 5
        assert capture.last_error is not None
        assert "render exploded" in capture.last_error
        assert capture.finished_at is not None

        events = (
            db_session.execute(select(IncidentEvent).where(IncidentEvent.incident_id == incident.id)).scalars().all()
        )
        assert [event.event_type for event in events] == [IncidentEventType.CAPTURE_FAILED]

        outbox_rows = [
            row
            for row in db_session.execute(select(Outbox)).scalars().all()
            if row.payload.get("incident_id") == str(incident.id)
        ]
        assert len(outbox_rows) == 1
        assert outbox_rows[0].payload["change"] == "capture"
        manifests = (
            db_session.execute(select(EvidenceManifest).where(EvidenceManifest.incident_id == incident.id))
            .scalars()
            .all()
        )
        assert manifests == []

        await service.handle_exhausted(request.model_dump(mode="json", by_alias=True), RuntimeError("render exploded"))

        db_session.expire_all()
        events = (
            db_session.execute(select(IncidentEvent).where(IncidentEvent.incident_id == incident.id)).scalars().all()
        )
        assert [event.event_type for event in events] == [IncidentEventType.CAPTURE_FAILED]
        outbox_rows = [
            row
            for row in db_session.execute(select(Outbox)).scalars().all()
            if row.payload.get("incident_id") == str(incident.id)
        ]
        assert len(outbox_rows) == 1
    finally:
        _cleanup(db_session, incident.id, item.id, account.id)


async def test_account_capture_persists_avatar(db_session: Session, pg_engine: Engine) -> None:
    storage = FakeStorage()
    account = _make_account(db_session)
    vip = VIP(name=f"fixture-vip-{uuid.uuid4().hex[:8]}")
    db_session.add(vip)
    db_session.flush()
    incident = Incident(
        subject_type=IncidentSubject.ACCOUNT,
        account_id=account.id,
        subject_vip_id=vip.id,
        source=Source.TELEGRAM,
    )
    db_session.add(incident)
    db_session.commit()
    try:
        service = _service(pg_engine, FakeRenderer(), FakeFetcher(), storage, resolver=FakeAvatarResolver(AVATAR_URL))
        request = CaptureRequest(
            incident_id=incident.id,
            subject_type=IncidentSubject.ACCOUNT,
            account_id=account.id,
            trigger=CaptureTrigger.CREATED,
        )
        await service.handle(request.model_dump(mode="json", by_alias=True))

        db_session.expire_all()
        capture = db_session.execute(
            select(EvidenceCapture).where(EvidenceCapture.request_id == request.request_id)
        ).scalar_one()
        assert capture.status is CaptureStatus.SUCCEEDED
        artifacts = (
            db_session.execute(select(EvidenceArtifact).where(EvidenceArtifact.incident_id == incident.id))
            .scalars()
            .all()
        )
        assert {artifact.kind for artifact in artifacts} == {
            EvidenceKind.SCREENSHOT,
            EvidenceKind.HTML,
            EvidenceKind.AVATAR,
            EvidenceKind.ACCOUNT_SNAPSHOT,
        }
    finally:
        _cleanup(db_session, incident.id, None, account.id, vip.id)


async def test_account_capture_with_expired_deadline_skips_the_avatar(db_session: Session, pg_engine: Engine) -> None:
    storage = FakeStorage()
    account = _make_account(db_session)
    vip = VIP(name=f"fixture-vip-{uuid.uuid4().hex[:8]}")
    db_session.add(vip)
    db_session.flush()
    incident = Incident(
        subject_type=IncidentSubject.ACCOUNT,
        account_id=account.id,
        subject_vip_id=vip.id,
        source=Source.TELEGRAM,
    )
    db_session.add(incident)
    db_session.commit()
    fetcher = FakeFetcher()
    try:
        service = _service(
            pg_engine,
            FakeRenderer(),
            fetcher,
            storage,
            resolver=FakeAvatarResolver(AVATAR_URL),
            timeout_seconds=0,
        )
        request = CaptureRequest(
            incident_id=incident.id,
            subject_type=IncidentSubject.ACCOUNT,
            account_id=account.id,
            trigger=CaptureTrigger.CREATED,
        )
        await service.handle(request.model_dump(mode="json", by_alias=True))

        db_session.expire_all()
        capture = db_session.execute(
            select(EvidenceCapture).where(EvidenceCapture.request_id == request.request_id)
        ).scalar_one()
        assert capture.status is CaptureStatus.PARTIAL
        assert capture.last_error is not None
        assert "avatar_skipped_deadline" in capture.last_error
        assert fetcher.calls == []
        artifacts = (
            db_session.execute(select(EvidenceArtifact).where(EvidenceArtifact.incident_id == incident.id))
            .scalars()
            .all()
        )
        assert EvidenceKind.AVATAR not in {artifact.kind for artifact in artifacts}
    finally:
        _cleanup(db_session, incident.id, None, account.id, vip.id)


def test_locked_capture_row_reselects_after_concurrent_insert(db_session: Session, pg_engine: Engine) -> None:
    account = _make_account(db_session)
    vip = VIP(name=f"fixture-vip-{uuid.uuid4().hex[:8]}")
    db_session.add(vip)
    db_session.flush()
    incident = Incident(
        subject_type=IncidentSubject.ACCOUNT,
        account_id=account.id,
        subject_vip_id=vip.id,
        source=Source.TELEGRAM,
    )
    db_session.add(incident)
    db_session.commit()
    request = CaptureRequest(
        incident_id=incident.id,
        subject_type=IncidentSubject.ACCOUNT,
        account_id=account.id,
        trigger=CaptureTrigger.CREATED,
    )
    service = _service(pg_engine, FakeRenderer(), FakeFetcher(), FakeStorage())
    session1 = Session(pg_engine)
    thread_result: dict[str, Any] = {}
    try:
        first = EvidenceCapture(
            incident_id=incident.id,
            request_id=request.request_id,
            trigger=request.trigger,
            status=CaptureStatus.QUEUED,
            attempts=0,
        )
        session1.add(first)
        session1.flush()
        first_id = first.id

        def _worker() -> None:
            session2 = Session(pg_engine)
            try:
                row = service._locked_capture_row(session2, request)
                thread_result["id"] = row.id
                thread_result["request_id"] = row.request_id
                session2.commit()
            except Exception as exc:
                thread_result["error"] = repr(exc)
            finally:
                session2.close()

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        time.sleep(1.0)
        session1.commit()
        thread.join(timeout=15)

        assert not thread.is_alive()
        assert "error" not in thread_result, thread_result.get("error")
        assert thread_result["id"] == first_id
        assert thread_result["request_id"] == request.request_id
    finally:
        session1.rollback()
        session1.close()
        _cleanup(db_session, incident.id, None, account.id, vip.id)
