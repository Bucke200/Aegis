"""Media worker tests: fakes for fetching and ClamAV, DB cases on Postgres.

Pure tests (contracts, sniffing, the INSTREAM client against an in-process
fake clamd) run everywhere. Worker cases that need an ``items`` row use the
``db_session`` fixture and skip when ``AEGIS_TEST_DATABASE_URL`` is not set.
"""

from __future__ import annotations

import asyncio
import os
import socket
import struct
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session

from aegis.common.config import Settings
from aegis.common.events import MediaJobKind, parse_media_job
from aegis.common.media_types import ALLOWED_MEDIA_CONTENT_TYPES
from aegis.common.messaging import PermanentMessageError
from aegis.common.models.collected import Account, Item, Media
from aegis.common.models.enums import DiscoveredVia, ItemType, MediaType, Source
from aegis.common.safe_fetch import FetchError, FetchResult, FetchTooLargeError
from aegis.common.storage import StoredObject, media_object_key, sha256_hex
from aegis.evidence.capture import ALLOWED_MEDIA_CONTENT_TYPES as CAPTURE_ALLOWED_MEDIA_CONTENT_TYPES
from aegis.pipeline.clamav import ClamAvClient, ClamScanOutcome, ClamUnavailableError
from aegis.pipeline.fetch_models import MARKER_NAME, fetch_models, model_specs
from aegis.pipeline.media import MediaService, sniff_content_type

DB_REQUIRED = pytest.mark.skipif(
    not os.environ.get("AEGIS_TEST_DATABASE_URL"),
    reason="AEGIS_TEST_DATABASE_URL is not set",
)

PNG_BYTES = b"\x89PNG\r\n\x1a\nfake-png-payload"
JPEG_BYTES = b"\xff\xd8\xff\xe0fake-jpeg-payload"
GIF_BYTES = b"GIF89afake-gif-payload"
WEBP_BYTES = b"RIFF\x10\x00\x00\x00WEBPVP8 fake"
MP4_BYTES = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42mp41fake"
WEBM_BYTES = b"\x1a\x45\xdf\xa3\x42\x82\x88webm\x42\x87\x82\x44\x6bfake"
EXE_BYTES = b"MZ\x90\x00fake-exe-payload"
HTML_BYTES = b"<html><body>t.me page</body></html>"
EICAR_BYTES = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
MEDIA_URL = "https://cdn.example.invalid/media.png"


def _fetch_result(
    body: bytes, *, content_type: str = "image/png", status: int = 200, url: str = MEDIA_URL
) -> FetchResult:
    return FetchResult(
        final_url=url,
        status=status,
        headers=httpx.Headers({"content-type": content_type}),
        body=body,
        content_type=content_type,
        redirects=0,
        peer_ip="203.0.113.10",
    )


class FakeFetcher:
    def __init__(self, responses: dict[str, FetchResult] | None = None) -> None:
        self.responses = responses or {}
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
        result = self.responses.get(url)
        if result is None:
            result = _fetch_result(PNG_BYTES, url=url)
        if max_bytes is not None and len(result.body) > max_bytes:
            raise FetchTooLargeError(f"response body exceeds {max_bytes} bytes")
        return result


class FakeStorage:
    def __init__(self) -> None:
        self.media_bucket = "aegis-media"
        self.objects: dict[tuple[str, str], bytes] = {}
        self.content_types: dict[tuple[str, str], str] = {}
        self.put_calls: list[tuple[str, str]] = []

    def put_bytes(
        self,
        bucket: str,
        object_key: str,
        data: bytes,
        *,
        content_type: str = "application/octet-stream",
        retention_days: int | None = None,
    ) -> StoredObject:
        self.put_calls.append((bucket, object_key))
        self.objects[(bucket, object_key)] = bytes(data)
        self.content_types[(bucket, object_key)] = content_type
        return StoredObject(bucket=bucket, object_key=object_key, sha256=sha256_hex(data), size=len(data))

    def get_bytes(self, bucket: str, object_key: str) -> bytes:
        return self.objects[(bucket, object_key)]


class FakeClamd:
    def __init__(self, *, garbage: bool = False) -> None:
        self.garbage = garbage
        self.received = b""
        self.connections = 0
        self._server: asyncio.Server | None = None
        self.port = 0

    async def start(self) -> FakeClamd:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        header = await reader.readexactly(len(b"zINSTREAM\x00"))
        assert header == b"zINSTREAM\x00"
        data = bytearray()
        while True:
            (length,) = struct.unpack("!I", await reader.readexactly(4))
            if length == 0:
                break
            data.extend(await reader.readexactly(length))
        self.received = bytes(data)
        if self.garbage:
            response = b"stream: ???\x00"
        elif b"EICAR" in data:
            response = b"stream: Eicar-Test-Signature FOUND\x00"
        else:
            response = b"stream: OK\x00"
        writer.write(response)
        await writer.drain()
        writer.close()


@asynccontextmanager
async def fake_clamd(*, garbage: bool = False) -> AsyncIterator[FakeClamd]:
    server = await FakeClamd(garbage=garbage).start()
    try:
        yield server
    finally:
        await server.close()


def _closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


def _clam_client(port: int) -> ClamAvClient:
    return ClamAvClient(Settings(clamav_host="127.0.0.1", clamav_port=port, clamav_timeout_seconds=5.0))


def _job(item_id: uuid.UUID, url: str = MEDIA_URL, **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": 1,
        "kind": "item_media",
        "item_id": str(item_id),
        "url": url,
        "media_type": "image",
        "platform_media_id": "media-1",
    }
    payload.update(overrides)
    return payload


def _service(
    pg_engine: Engine,
    *,
    fetcher: FakeFetcher,
    storage: FakeStorage,
    scanner: Any,
    settings: Settings | None = None,
) -> MediaService:
    return MediaService(
        fetcher=fetcher,
        storage=storage,  # type: ignore[arg-type]
        scanner=scanner,
        settings=settings or Settings(),
        session_factory=lambda: Session(pg_engine),
    )


def _create_item(db_session: Session) -> tuple[Account, Item]:
    suffix = uuid.uuid4().hex[:12]
    account = Account(
        source=Source.REPLAY,
        platform_account_id=f"media-{suffix}",
        handle="media_user",
        discovered_via=DiscoveredVia.AUTHORED_ITEM,
    )
    db_session.add(account)
    db_session.flush()
    item = Item(
        source=Source.REPLAY,
        platform_item_id=f"post-{suffix}",
        dedup_key=uuid.uuid4().hex,
        item_type=ItemType.POST,
        account_id=account.id,
        url="https://example.invalid/post/media",
        raw={"text": "fixture"},
    )
    db_session.add(item)
    db_session.commit()
    db_session.refresh(account)
    db_session.refresh(item)
    return account, item


def _cleanup(db_session: Session, *items: Item) -> None:
    db_session.rollback()
    account_ids = {item.account_id for item in items if item.account_id is not None}
    for item in items:
        db_session.execute(delete(Media).where(Media.item_id == item.id))
        db_session.execute(delete(Media).where(Media.first_seen_item_id == item.id))
        db_session.execute(delete(Item).where(Item.id == item.id))
    for account_id in account_ids:
        db_session.execute(delete(Account).where(Account.id == account_id))
    db_session.commit()


def _media_rows(pg_engine: Engine, content_sha256: str) -> list[Media]:
    with Session(pg_engine) as session:
        return list(session.execute(select(Media).where(Media.content_sha256 == content_sha256)).scalars())


def test_capture_allowlist_is_the_shared_one() -> None:
    assert CAPTURE_ALLOWED_MEDIA_CONTENT_TYPES is ALLOWED_MEDIA_CONTENT_TYPES


def test_media_job_parses_defaults_and_rejects_schema_2() -> None:
    job = parse_media_job(_job(uuid.uuid4()))
    assert job.kind is MediaJobKind.ITEM_MEDIA
    assert job.schema_version == 1
    assert job.media_type is MediaType.IMAGE
    with pytest.raises(ValueError, match="unsupported media job schema"):
        parse_media_job(_job(uuid.uuid4(), schema=2))


def test_sniff_content_type_uses_magic_prefix() -> None:
    assert sniff_content_type(PNG_BYTES) == "image/png"
    assert sniff_content_type(JPEG_BYTES) == "image/jpeg"
    assert sniff_content_type(GIF_BYTES) == "image/gif"
    assert sniff_content_type(WEBP_BYTES) == "image/webp"
    assert sniff_content_type(MP4_BYTES) == "video/mp4"
    assert sniff_content_type(WEBM_BYTES) == "video/webm"
    assert sniff_content_type(EXE_BYTES) == "application/x-msdownload"
    assert sniff_content_type(HTML_BYTES) is None


async def test_clamav_client_clean_and_chunked() -> None:
    async with fake_clamd() as server:
        data = PNG_BYTES + b"x" * (1024 * 1024)
        result = await _clam_client(server.port).scan(data)
        assert result.outcome is ClamScanOutcome.CLEAN
        assert result.infected is False
        assert server.received == data


async def test_clamav_client_found_eicar() -> None:
    async with fake_clamd() as server:
        result = await _clam_client(server.port).scan(PNG_BYTES + EICAR_BYTES)
        assert result.infected is True
        assert result.virus_name is not None
        assert "Eicar" in result.virus_name


async def test_clamav_client_garbage_response_is_unavailable() -> None:
    async with fake_clamd(garbage=True) as server:
        with pytest.raises(ClamUnavailableError):
            await _clam_client(server.port).scan(PNG_BYTES)


async def test_clamav_client_refused_is_unavailable() -> None:
    with pytest.raises(ClamUnavailableError):
        await _clam_client(_closed_port()).scan(PNG_BYTES)


async def test_malformed_job_is_permanent() -> None:
    service = MediaService(
        fetcher=FakeFetcher(),
        storage=FakeStorage(),  # type: ignore[arg-type]
        scanner=_clam_client(_closed_port()),
        settings=Settings(),
        session_factory=lambda: (_ for _ in ()).throw(AssertionError("db must not be touched")),
    )
    with pytest.raises(PermanentMessageError):
        await service.handle({"schema": 1, "kind": "item_media"})


async def test_account_profile_job_is_noop() -> None:
    fetcher = FakeFetcher()
    service = MediaService(
        fetcher=fetcher,
        storage=FakeStorage(),  # type: ignore[arg-type]
        scanner=_clam_client(_closed_port()),
        settings=Settings(),
        session_factory=lambda: (_ for _ in ()).throw(AssertionError("db must not be touched")),
    )
    await service.handle(
        {
            "schema": 1,
            "kind": "account_profile",
            "account_id": str(uuid.uuid4()),
            "url": "https://cdn.example.invalid/avatar.png",
            "media_type": "image",
            "platform_media_id": "avatar-1",
        }
    )
    assert fetcher.calls == []


def test_fetch_models_skips_when_populated(tmp_path: Path) -> None:
    for spec in model_specs("unitary/multilingual-toxic-xlm-roberta"):
        marker = tmp_path / spec.directory / MARKER_NAME
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("present\n", encoding="utf-8")

    def fail(target: Path) -> None:
        raise AssertionError(f"downloader must not run for populated model {target}")

    fetched = fetch_models(tmp_path, downloaders={spec.name: fail for spec in model_specs("m")})
    assert fetched == []


def test_fetch_models_downloads_missing_once(tmp_path: Path) -> None:
    calls: list[str] = []

    def record(name: str) -> Any:
        def download(target: Path) -> None:
            calls.append(name)
            (target / "weights.bin").write_bytes(b"weights")

        return download

    downloaders = {spec.name: record(spec.name) for spec in model_specs("m")}
    fetched = fetch_models(tmp_path, toxicity_model="m", downloaders=downloaders)
    assert fetched == [spec.name for spec in model_specs("m")]
    assert fetch_models(tmp_path, toxicity_model="m", downloaders=downloaders) == []
    assert calls == fetched


@DB_REQUIRED
async def test_happy_path_stores_row_and_object(db_session: Session, pg_engine: Engine) -> None:
    account, item = _create_item(db_session)
    storage = FakeStorage()
    fetcher = FakeFetcher()
    try:
        async with fake_clamd() as server:
            service = _service(pg_engine, fetcher=fetcher, storage=storage, scanner=_clam_client(server.port))
            await service.handle(_job(item.id))
            assert server.received == PNG_BYTES
        sha = sha256_hex(PNG_BYTES)
        rows = _media_rows(pg_engine, sha)
        assert len(rows) == 1
        row = rows[0]
        assert row.item_id == item.id
        assert row.first_seen_item_id == item.id
        assert row.object_key == media_object_key(sha)
        assert row.type is MediaType.IMAGE
        assert row.mime_type == "image/png"
        assert row.size_bytes == len(PNG_BYTES)
        assert row.source_url == MEDIA_URL
        assert row.first_seen_at is not None
        assert storage.objects[("aegis-media", media_object_key(sha))] == PNG_BYTES
        assert storage.content_types[("aegis-media", media_object_key(sha))] == "image/png"
        assert fetcher.calls == [(MEDIA_URL, 25_000_000, None)]
    finally:
        _cleanup(db_session, item)


@DB_REQUIRED
async def test_dedup_keeps_one_object_and_earliest_first_seen(db_session: Session, pg_engine: Engine) -> None:
    account, first = _create_item(db_session)
    second_account, second = _create_item(db_session)
    storage = FakeStorage()
    fetcher = FakeFetcher()
    try:
        async with fake_clamd() as server:
            service = _service(pg_engine, fetcher=fetcher, storage=storage, scanner=_clam_client(server.port))
            await service.handle(_job(first.id, platform_media_id="m1"))
            await service.handle(_job(second.id, url="https://cdn.example.invalid/other.png", platform_media_id="m2"))
        sha = sha256_hex(PNG_BYTES)
        rows = _media_rows(pg_engine, sha)
        assert len(rows) == 1
        assert rows[0].first_seen_item_id == first.id
        assert rows[0].item_id == first.id
        assert storage.put_calls == [("aegis-media", media_object_key(sha))]
    finally:
        _cleanup(db_session, first, second)


@DB_REQUIRED
async def test_oversize_is_skipped(db_session: Session, pg_engine: Engine) -> None:
    account, item = _create_item(db_session)
    storage = FakeStorage()
    try:
        async with fake_clamd() as server:
            service = _service(
                pg_engine,
                fetcher=FakeFetcher(),
                storage=storage,
                scanner=_clam_client(server.port),
                settings=Settings(media_max_image_bytes=4),
            )
            await service.handle(_job(item.id))
            assert server.connections == 0
        assert _media_rows(pg_engine, sha256_hex(PNG_BYTES)) == []
        assert storage.objects == {}
    finally:
        _cleanup(db_session, item)


@DB_REQUIRED
async def test_sniff_mismatch_header_lie_is_rejected(db_session: Session, pg_engine: Engine) -> None:
    account, item = _create_item(db_session)
    storage = FakeStorage()
    fetcher = FakeFetcher({MEDIA_URL: _fetch_result(EXE_BYTES, content_type="image/png")})
    try:
        async with fake_clamd() as server:
            service = _service(pg_engine, fetcher=fetcher, storage=storage, scanner=_clam_client(server.port))
            await service.handle(_job(item.id))
            assert server.connections == 0
        assert _media_rows(pg_engine, sha256_hex(EXE_BYTES)) == []
        assert storage.objects == {}
    finally:
        _cleanup(db_session, item)


@DB_REQUIRED
async def test_telegram_page_html_is_not_stored(db_session: Session, pg_engine: Engine) -> None:
    account, item = _create_item(db_session)
    storage = FakeStorage()
    url = "https://t.me/somechannel/42"
    fetcher = FakeFetcher({url: _fetch_result(HTML_BYTES, content_type="text/html", url=url)})
    try:
        async with fake_clamd() as server:
            service = _service(pg_engine, fetcher=fetcher, storage=storage, scanner=_clam_client(server.port))
            await service.handle(_job(item.id, url=url))
        assert _media_rows(pg_engine, sha256_hex(HTML_BYTES)) == []
        assert storage.objects == {}
    finally:
        _cleanup(db_session, item)


@DB_REQUIRED
async def test_eicar_found_is_not_stored(db_session: Session, pg_engine: Engine) -> None:
    account, item = _create_item(db_session)
    body = PNG_BYTES + EICAR_BYTES
    storage = FakeStorage()
    fetcher = FakeFetcher({MEDIA_URL: _fetch_result(body)})
    try:
        async with fake_clamd() as server:
            service = _service(pg_engine, fetcher=fetcher, storage=storage, scanner=_clam_client(server.port))
            await service.handle(_job(item.id))
            assert server.received == body
        assert _media_rows(pg_engine, sha256_hex(body)) == []
        assert storage.objects == {}
    finally:
        _cleanup(db_session, item)


@DB_REQUIRED
async def test_clamd_refused_is_retryable_and_stores_nothing(db_session: Session, pg_engine: Engine) -> None:
    account, item = _create_item(db_session)
    storage = FakeStorage()
    try:
        service = _service(
            pg_engine,
            fetcher=FakeFetcher(),
            storage=storage,
            scanner=_clam_client(_closed_port()),
        )
        with pytest.raises(ClamUnavailableError):
            await service.handle(_job(item.id))
        assert _media_rows(pg_engine, sha256_hex(PNG_BYTES)) == []
        assert storage.objects == {}
    finally:
        _cleanup(db_session, item)


@DB_REQUIRED
async def test_missing_item_is_permanent(db_session: Session, pg_engine: Engine) -> None:
    fetcher = FakeFetcher()
    service = _service(
        pg_engine,
        fetcher=fetcher,
        storage=FakeStorage(),
        scanner=_clam_client(_closed_port()),
    )
    with pytest.raises(PermanentMessageError):
        await service.handle(_job(uuid.uuid4()))
    assert fetcher.calls == []


@DB_REQUIRED
async def test_http_error_is_retryable(db_session: Session, pg_engine: Engine) -> None:
    account, item = _create_item(db_session)
    fetcher = FakeFetcher({MEDIA_URL: _fetch_result(b"nope", status=403)})
    try:
        service = _service(
            pg_engine,
            fetcher=fetcher,
            storage=FakeStorage(),
            scanner=_clam_client(_closed_port()),
        )
        with pytest.raises(FetchError):
            await service.handle(_job(item.id))
    finally:
        _cleanup(db_session, item)


@DB_REQUIRED
async def test_s3_prestored_object_creates_row_without_refetch(db_session: Session, pg_engine: Engine) -> None:
    account, item = _create_item(db_session)
    sha = sha256_hex(PNG_BYTES)
    key = media_object_key(sha)
    storage = FakeStorage()
    storage.objects[("aegis-media", key)] = PNG_BYTES
    fetcher = FakeFetcher()
    try:
        async with fake_clamd() as server:
            service = _service(pg_engine, fetcher=fetcher, storage=storage, scanner=_clam_client(server.port))
            await service.handle(_job(item.id, url=f"s3://aegis-media/{key}", object_key=key, content_sha256=sha))
        rows = _media_rows(pg_engine, sha)
        assert len(rows) == 1
        assert rows[0].object_key == key
        assert fetcher.calls == []
        assert storage.put_calls == []
    finally:
        _cleanup(db_session, item)
