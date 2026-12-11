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
import sys
import types
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from io import BytesIO
from pathlib import Path
from typing import Any

import httpx
import pytest
from PIL import Image
from sqlalchemy import Engine, delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegis.common.config import Settings
from aegis.common.events import MediaJobKind, parse_media_job
from aegis.common.images import hash_image
from aegis.common.media_types import ALLOWED_MEDIA_CONTENT_TYPES
from aegis.common.messaging import PermanentMessageError
from aegis.common.models.collected import Account, Item, Media
from aegis.common.models.enums import DiscoveredVia, ItemType, MediaType, Source
from aegis.common.safe_fetch import FetchError, FetchResult, FetchTooLargeError
from aegis.common.storage import MissingObjectError, StoredObject, media_object_key, sha256_hex
from aegis.detectors import toxicity as toxicity_module
from aegis.detectors.toxicity import TransformersToxicityScorer
from aegis.evidence.capture import ALLOWED_MEDIA_CONTENT_TYPES as CAPTURE_ALLOWED_MEDIA_CONTENT_TYPES
from aegis.pipeline import fetch_models as fetch_models_module
from aegis.pipeline.clamav import ClamAvClient, ClamScanOutcome, ClamUnavailableError
from aegis.pipeline.embedding import OpenClipEmbedder
from aegis.pipeline.fetch_models import MARKER_NAME, fetch_models, model_specs
from aegis.pipeline.media import MediaService, _is_content_sha_unique_violation, sniff_content_type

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
        self.calls: list[str] = []
        self.declared_sizes: dict[tuple[str, str], int] = {}

    def stat_size(self, bucket: str, object_key: str) -> int:
        self.calls.append("stat_size")
        declared = self.declared_sizes.get((bucket, object_key))
        if declared is not None:
            return declared
        stored = self.objects.get((bucket, object_key))
        if stored is None:
            raise MissingObjectError(f"object not found: {bucket}/{object_key}")
        return len(stored)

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
        self.calls.append("get_bytes")
        stored = self.objects.get((bucket, object_key))
        if stored is None:
            raise MissingObjectError(f"object not found: {bucket}/{object_key}")
        return stored


class FakeOcrEngine:
    def __init__(self, text: str = "") -> None:
        self.text = text
        self.calls: list[bytes] = []

    def recognize(self, data: bytes) -> str:
        self.calls.append(data)
        return self.text


class FakeFrameExtractor:
    def __init__(self, frames: list[bytes] | None = None) -> None:
        self.frames = frames or []
        self.calls: list[bytes] = []

    def extract(self, data: bytes) -> list[bytes]:
        self.calls.append(data)
        return list(self.frames)


class _RecordingLog:
    def __init__(self) -> None:
        self.infos: list[tuple[str, dict[str, Any]]] = []

    def info(self, event: str, **kwargs: Any) -> None:
        self.infos.append((event, kwargs))


class _FakeDiag:
    def __init__(self, constraint_name: str | None) -> None:
        self.constraint_name = constraint_name


class _FakeOrig(Exception):
    def __init__(self, pgcode: str, message: str, constraint_name: str | None = None) -> None:
        super().__init__(message)
        self.pgcode = pgcode
        self.diag = _FakeDiag(constraint_name) if constraint_name is not None else None


class _FakeResult:
    def __init__(self, value: Any) -> None:
        self._value = value

    def scalar_one_or_none(self) -> Any:
        return self._value


class _FakeSession:
    """Session stand-in whose flush raises a preset IntegrityError."""

    def __init__(self, *, flush_error: IntegrityError, reselect: Any) -> None:
        self._flush_error = flush_error
        self._reselect = reselect
        self._execute_count = 0

    def execute(self, statement: Any) -> _FakeResult:
        self._execute_count += 1
        return _FakeResult(None if self._execute_count == 1 else self._reselect)

    @contextmanager
    def begin_nested(self) -> Any:
        yield

    def add(self, row: Any) -> None:
        pass

    def flush(self) -> None:
        raise self._flush_error

    def commit(self) -> None:
        pass

    def rollback(self) -> None:
        pass

    def close(self) -> None:
        pass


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
    embedder: Any = None,
    ocr_engine: Any = None,
    frame_extractor: Any = None,
    publish_media_analyzed: Any = None,
) -> MediaService:
    return MediaService(
        fetcher=fetcher,
        storage=storage,  # type: ignore[arg-type]
        scanner=scanner,
        settings=settings or Settings(),
        session_factory=lambda: Session(pg_engine),
        embedder=embedder,
        ocr_engine=ocr_engine if ocr_engine is not None else FakeOcrEngine(),
        frame_extractor=frame_extractor if frame_extractor is not None else FakeFrameExtractor(),
        publish_media_analyzed=publish_media_analyzed,
    )


def _png_bytes() -> bytes:
    image = Image.new("RGB", (64, 64))
    pixels = image.load()
    for x in range(64):
        for y in range(64):
            pixels[x, y] = ((x * 4) % 256, (y * 4) % 256, 128)
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


class FakeEmbedder:
    def __init__(self, vector: list[float] | None = None) -> None:
        self.vector = vector if vector is not None else [1.0] + [0.0] * 511
        self.calls: list[bytes] = []

    def embed(self, data: bytes) -> list[float]:
        self.calls.append(data)
        return list(self.vector)


class ExplodingEmbedder:
    def embed(self, data: bytes) -> list[float]:
        raise AssertionError("embedder must not run for deferred fingerprinting")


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


def test_clamav_parse_real_reply_bytes() -> None:
    clean = ClamAvClient._parse_response(b"stream: OK\x00")
    assert clean.outcome is ClamScanOutcome.CLEAN
    assert clean.infected is False
    found = ClamAvClient._parse_response(b"stream: Eicar-Test-Signature FOUND\x00")
    assert found.infected is True
    assert found.virus_name == "Eicar-Test-Signature"
    main_db = ClamAvClient._parse_response(b"stream: Win.Test.EICAR_HDB-1 FOUND\x00")
    assert main_db.infected is True
    assert main_db.virus_name == "Win.Test.EICAR_HDB-1"
    with pytest.raises(ClamUnavailableError):
        ClamAvClient._parse_response(b"INSTREAM size limit exceeded. ERROR\x00")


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
        ocr_engine=FakeOcrEngine(),
        frame_extractor=FakeFrameExtractor(),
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
        ocr_engine=FakeOcrEngine(),
        frame_extractor=FakeFrameExtractor(),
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


def _record_downloader(name: str, calls: list[str]) -> Any:
    def download(target: Path) -> None:
        calls.append(name)
        (target / "weights.bin").write_bytes(b"weights")

    return download


def _non_paddle_downloaders(calls: list[str]) -> dict[str, Any]:
    return {
        spec.name: _record_downloader(spec.name, calls)
        for spec in model_specs("m")
        if not spec.name.startswith("paddleocr")
    }


def test_paddleocr_download_lands_in_target_and_writes_marker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PADDLE_OCR_BASE_DIR", raising=False)
    monkeypatch.delenv("PADDLE_PDX_CACHE_HOME", raising=False)
    seen_cache_homes: list[str | None] = []
    seen_pdx_homes: list[str | None] = []

    class FakePaddleOCR:
        def __init__(self, lang: str | None = None, use_gpu: bool = False) -> None:
            cache_home = os.environ.get("PADDLE_OCR_BASE_DIR")
            seen_cache_homes.append(cache_home)
            seen_pdx_homes.append(os.environ.get("PADDLE_PDX_CACHE_HOME"))
            assert cache_home is not None
            model_path = Path(cache_home) / f"model-{lang}.pdparams"
            model_path.parent.mkdir(parents=True, exist_ok=True)
            model_path.write_bytes(b"weights")

    stub = types.ModuleType("paddleocr")
    stub.PaddleOCR = FakePaddleOCR  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "paddleocr", stub)
    calls: list[str] = []
    fetched = fetch_models(tmp_path, toxicity_model="m", downloaders=_non_paddle_downloaders(calls))
    assert fetched == [spec.name for spec in model_specs("m")]
    assert seen_cache_homes == [str(tmp_path / "paddleocr-en"), str(tmp_path / "paddleocr-hi")]
    assert seen_pdx_homes == seen_cache_homes
    assert "PADDLE_OCR_BASE_DIR" not in os.environ
    assert "PADDLE_PDX_CACHE_HOME" not in os.environ
    for lang in ("en", "hi"):
        target = tmp_path / f"paddleocr-{lang}"
        payloads = [path for path in target.rglob("*") if path.is_file() and path.name != MARKER_NAME]
        assert payloads
        assert all(path.stat().st_size > 0 for path in payloads)
        assert (target / MARKER_NAME).exists()


def test_paddleocr_second_language_lands_in_own_target_with_frozen_module_base_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PADDLE_OCR_BASE_DIR", str(tmp_path / "paddleocr-en"))
    monkeypatch.setenv("PADDLE_PDX_CACHE_HOME", str(tmp_path / "paddleocr-en"))
    paddle_module = types.ModuleType("paddleocr.paddleocr")
    paddle_module.BASE_DIR = os.environ["PADDLE_OCR_BASE_DIR"]  # type: ignore[attr-defined]

    class FakePaddleOCR:
        def __init__(self, lang: str | None = None, use_gpu: bool = False) -> None:
            model_path = Path(paddle_module.BASE_DIR) / "whl" / f"model-{lang}.pdparams"  # type: ignore[attr-defined]
            model_path.parent.mkdir(parents=True, exist_ok=True)
            model_path.write_bytes(b"weights")

    paddle_module.PaddleOCR = FakePaddleOCR  # type: ignore[attr-defined]
    stub = types.ModuleType("paddleocr")
    stub.PaddleOCR = FakePaddleOCR  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "paddleocr", stub)
    monkeypatch.setitem(sys.modules, "paddleocr.paddleocr", paddle_module)
    default_home = tmp_path / "default-cache"
    default_home.mkdir()
    monkeypatch.setattr(fetch_models_module, "_paddle_default_cache_home", lambda: default_home)
    calls: list[str] = []
    fetched = fetch_models(tmp_path, toxicity_model="m", downloaders=_non_paddle_downloaders(calls))
    assert fetched == [spec.name for spec in model_specs("m")]
    assert (tmp_path / "paddleocr-en" / "whl" / "model-en.pdparams").read_bytes() == b"weights"
    assert (tmp_path / "paddleocr-hi" / "whl" / "model-hi.pdparams").read_bytes() == b"weights"
    assert not (tmp_path / "paddleocr-en" / "whl" / "model-hi.pdparams").exists()
    assert not (tmp_path / "paddleocr-hi" / "whl" / "model-en.pdparams").exists()
    for lang in ("en", "hi"):
        assert (tmp_path / f"paddleocr-{lang}" / MARKER_NAME).exists()


def test_paddleocr_junk_in_target_without_new_files_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for lang in ("en", "hi"):
        target = tmp_path / f"paddleocr-{lang}"
        target.mkdir(parents=True)
        (target / "junk.txt").write_bytes(b"junk")

    class FakePaddleOCR:
        def __init__(self, lang: str | None = None, use_gpu: bool = False) -> None:
            pass

    stub = types.ModuleType("paddleocr")
    stub.PaddleOCR = FakePaddleOCR  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "paddleocr", stub)
    default_home = tmp_path / "default-cache"
    default_home.mkdir()
    monkeypatch.setattr(fetch_models_module, "_paddle_default_cache_home", lambda: default_home)
    calls: list[str] = []
    with pytest.raises(RuntimeError, match="paddleocr-en"):
        fetch_models(tmp_path, toxicity_model="m", downloaders=_non_paddle_downloaders(calls))
    assert calls == ["openclip-vit-b-32", "toxicity-xlm-r", "sentence-embedding"]
    for lang in ("en", "hi"):
        assert not (tmp_path / f"paddleocr-{lang}" / MARKER_NAME).exists()


def test_sentence_embedding_download_uses_cache_dir_not_local_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: list[dict[str, Any]] = []

    def snapshot_download(repo_id: str, **kwargs: Any) -> str:
        captured.append({"repo_id": repo_id, **kwargs})
        target = Path(kwargs.get("cache_dir") or kwargs["local_dir"])
        target.mkdir(parents=True, exist_ok=True)
        (target / "weights.bin").write_bytes(b"weights")
        return str(target)

    stub = types.ModuleType("huggingface_hub")
    stub.snapshot_download = snapshot_download  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "huggingface_hub", stub)
    spec = next(item for item in model_specs("m") if item.name == "sentence-embedding")
    spec.download(tmp_path / "sentence-embedding")
    assert captured == [
        {"repo_id": fetch_models_module.SENTENCE_EMBEDDING_MODEL, "cache_dir": str(tmp_path / "sentence-embedding")}
    ]
    assert "local_dir" not in captured[0]


def test_paddleocr_falls_back_to_copying_from_default_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    default_home = tmp_path / "default-cache"
    default_home.mkdir()

    class FakePaddleOCR:
        def __init__(self, lang: str | None = None, use_gpu: bool = False) -> None:
            model_path = default_home / f"{lang}" / "model.pdparams"
            model_path.parent.mkdir(parents=True, exist_ok=True)
            model_path.write_bytes(b"weights")

    stub = types.ModuleType("paddleocr")
    stub.PaddleOCR = FakePaddleOCR  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "paddleocr", stub)
    monkeypatch.setattr(fetch_models_module, "_paddle_default_cache_home", lambda: default_home)
    calls: list[str] = []
    fetched = fetch_models(tmp_path, toxicity_model="m", downloaders=_non_paddle_downloaders(calls))
    assert fetched == [spec.name for spec in model_specs("m")]
    for lang in ("en", "hi"):
        target = tmp_path / f"paddleocr-{lang}"
        assert (target / lang / "model.pdparams").read_bytes() == b"weights"
        assert (target / MARKER_NAME).exists()


def test_fetch_models_continues_after_paddle_failure_without_marker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class BoomPaddleOCR:
        def __init__(self, lang: str | None = None, use_gpu: bool = False) -> None:
            raise RuntimeError("paddle boom")

    stub = types.ModuleType("paddleocr")
    stub.PaddleOCR = BoomPaddleOCR  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "paddleocr", stub)
    calls: list[str] = []
    with pytest.raises(RuntimeError, match="paddleocr-en"):
        fetch_models(tmp_path, toxicity_model="m", downloaders=_non_paddle_downloaders(calls))
    assert calls == ["openclip-vit-b-32", "toxicity-xlm-r", "sentence-embedding"]
    for name in ("openclip-vit-b-32", "toxicity-xlm-r", "sentence-embedding"):
        directory = next(spec.directory for spec in model_specs("m") if spec.name == name)
        assert (tmp_path / directory / MARKER_NAME).exists()
        assert (tmp_path / directory / "weights.bin").exists()
    for lang in ("en", "hi"):
        assert not (tmp_path / f"paddleocr-{lang}" / MARKER_NAME).exists()


def test_fetch_models_main_returns_nonzero_and_lists_failures(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(*args: Any, **kwargs: Any) -> list[str]:
        raise RuntimeError("failed to download models: paddleocr-en (RuntimeError: paddle boom)")

    monkeypatch.setattr(fetch_models_module, "fetch_models", boom)
    assert fetch_models_module.main() == 1
    assert "paddleocr-en" in capsys.readouterr().err


def _fake_transformers(captured: list[dict[str, Any]]) -> types.ModuleType:
    module = types.ModuleType("transformers")

    def pipeline(task: str, model: str | None = None, top_k: int | None = None, **kwargs: Any) -> Any:
        captured.append({"task": task, "model": model, "top_k": top_k, **kwargs})
        return lambda text: [{"label": "toxic", "score": 0.9}]

    module.pipeline = pipeline  # type: ignore[attr-defined]
    return module


def test_toxicity_loader_passes_cache_dir_when_snapshot_exists(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []
    monkeypatch.setitem(sys.modules, "transformers", _fake_transformers(captured))
    monkeypatch.setattr(
        toxicity_module,
        "get_settings",
        lambda: Settings(_env_file=None, models_dir=str(tmp_path)),
    )
    (tmp_path / "toxicity-xlm-r").mkdir()
    scorer = TransformersToxicityScorer(model="unitary/multilingual-toxic-xlm-roberta")
    assert captured[0]["model_kwargs"] == {"cache_dir": str(tmp_path / "toxicity-xlm-r")}
    assert scorer.score("harsh words") == 0.9


def test_toxicity_loader_omits_cache_dir_when_snapshot_absent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []
    monkeypatch.setitem(sys.modules, "transformers", _fake_transformers(captured))
    monkeypatch.setattr(
        toxicity_module,
        "get_settings",
        lambda: Settings(_env_file=None, models_dir=str(tmp_path)),
    )
    scorer = TransformersToxicityScorer(model="unitary/multilingual-toxic-xlm-roberta")
    assert "cache_dir" not in captured[0].get("model_kwargs", {})
    assert scorer.score("harsh words") == 0.9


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
        assert rows[0].source_url is None
        assert fetcher.calls == []
        assert storage.put_calls == []
        assert storage.calls == ["stat_size", "get_bytes"]
    finally:
        _cleanup(db_session, item)


def _obtain_service(storage: FakeStorage) -> MediaService:
    return MediaService(
        fetcher=FakeFetcher(),
        storage=storage,  # type: ignore[arg-type]
        scanner=_clam_client(_closed_port()),
        settings=Settings(),
        session_factory=lambda: (_ for _ in ()).throw(AssertionError("db must not be touched")),
        ocr_engine=FakeOcrEngine(),
        frame_extractor=FakeFrameExtractor(),
    )


async def test_s3_oversize_stat_before_read_is_not_materialized() -> None:
    sha = sha256_hex(PNG_BYTES)
    key = media_object_key(sha)
    storage = FakeStorage()
    storage.objects[("aegis-media", key)] = PNG_BYTES
    storage.declared_sizes[("aegis-media", key)] = 10**12
    job = parse_media_job(_job(uuid.uuid4(), url=f"s3://aegis-media/{key}", object_key=key, content_sha256=sha))
    obtained = await _obtain_service(storage)._obtain(job, 1024)
    assert obtained is None
    assert storage.calls == ["stat_size"]


async def test_s3_missing_object_is_permanent() -> None:
    sha = sha256_hex(PNG_BYTES)
    key = media_object_key(sha)
    storage = FakeStorage()
    job = parse_media_job(_job(uuid.uuid4(), url=f"s3://aegis-media/{key}", object_key=key, content_sha256=sha))
    with pytest.raises(PermanentMessageError):
        await _obtain_service(storage)._obtain(job, 1024)
    assert storage.calls == ["stat_size"]


@pytest.mark.parametrize(
    ("url", "object_key", "content_sha256"),
    [
        ("s3://aegis-media/media/" + "a" * 64, "../evidence/secret", None),
        ("s3://aegis-media/media/" + "a" * 64, "other/key", None),
        ("s3://aegis-media/media/" + "a" * 64, "media/nothex", None),
        ("s3://aegis-media/media/" + "a" * 64, "media/" + "A" * 64, None),
        ("s3://aegis-media/other/key", None, None),
        ("s3://aegis-media/../evidence/secret", None, None),
        ("s3://aegis-media/media/" + "A" * 64, None, None),
    ],
)
async def test_s3_invalid_object_key_is_permanent_before_read(
    url: str, object_key: str | None, content_sha256: str | None
) -> None:
    storage = FakeStorage()
    job = parse_media_job(_job(uuid.uuid4(), url=url, object_key=object_key, content_sha256=content_sha256))
    with pytest.raises(PermanentMessageError):
        await _obtain_service(storage)._obtain(job, 1024)
    assert storage.calls == []


def test_content_sha_unique_violation_requires_23505_and_constraint() -> None:
    def violation(pgcode: str, constraint: str | None, message: str = "duplicate key") -> IntegrityError:
        return IntegrityError("INSERT INTO media", {}, _FakeOrig(pgcode, message, constraint))

    assert _is_content_sha_unique_violation(violation("23505", "media_content_sha256_key"))
    assert not _is_content_sha_unique_violation(violation("23503", "media_item_id_fkey"))
    assert not _is_content_sha_unique_violation(violation("23505", "media_pkey"))
    assert _is_content_sha_unique_violation(
        violation("23505", None, 'duplicate key violates unique constraint "media_content_sha256_key"')
    )


def _persist_with_flush_error(error: IntegrityError, reselect: Any) -> tuple[_RecordingLog, MediaService]:
    log = _RecordingLog()
    session = _FakeSession(flush_error=error, reselect=reselect)
    service = MediaService(
        fetcher=FakeFetcher(),
        storage=FakeStorage(),  # type: ignore[arg-type]
        scanner=_clam_client(_closed_port()),
        settings=Settings(),
        session_factory=lambda: session,  # type: ignore[arg-type]
        ocr_engine=FakeOcrEngine(),
        frame_extractor=FakeFrameExtractor(),
    )
    service.log = log  # type: ignore[assignment]
    return log, service


def _existing_media(item_id: uuid.UUID, sha: str) -> Media:
    return Media(
        item_id=item_id,
        first_seen_item_id=item_id,
        content_sha256=sha,
        object_key=media_object_key(sha),
        type=MediaType.IMAGE,
        mime_type="image/png",
        size_bytes=len(PNG_BYTES),
        source_url=None,
    )


def test_fk_violation_propagates_without_dedup() -> None:
    item_id = uuid.uuid4()
    sha = sha256_hex(PNG_BYTES)
    error = IntegrityError(
        "INSERT INTO media",
        {},
        _FakeOrig("23503", "insert or update violates foreign key media_item_id_fkey", "media_item_id_fkey"),
    )
    log, service = _persist_with_flush_error(error, _existing_media(item_id, sha))
    job = parse_media_job(_job(item_id, url=f"s3://aegis-media/{media_object_key(sha)}"))
    with pytest.raises(IntegrityError):
        service._persist(job, PNG_BYTES, "image/png", sha, media_object_key(sha), None)
    assert [event for event, _ in log.infos] == []


def test_unique_violation_with_no_reselect_propagates() -> None:
    item_id = uuid.uuid4()
    sha = sha256_hex(PNG_BYTES)
    error = IntegrityError(
        "INSERT INTO media",
        {},
        _FakeOrig("23505", "duplicate key media_content_sha256_key", "media_content_sha256_key"),
    )
    log, service = _persist_with_flush_error(error, None)
    job = parse_media_job(_job(item_id, url=f"s3://aegis-media/{media_object_key(sha)}"))
    with pytest.raises(IntegrityError):
        service._persist(job, PNG_BYTES, "image/png", sha, media_object_key(sha), None)
    assert [event for event, _ in log.infos] == []


def test_concurrent_unique_violation_dedupes_to_existing_row() -> None:
    item_id = uuid.uuid4()
    sha = sha256_hex(PNG_BYTES)
    error = IntegrityError(
        "INSERT INTO media",
        {},
        _FakeOrig("23505", "duplicate key media_content_sha256_key", "media_content_sha256_key"),
    )
    log, service = _persist_with_flush_error(error, _existing_media(item_id, sha))
    job = parse_media_job(_job(item_id, url=f"s3://aegis-media/{media_object_key(sha)}"))
    service._persist(job, PNG_BYTES, "image/png", sha, media_object_key(sha), None)
    assert [event for event, _ in log.infos] == ["media_dedup_concurrent"]


def test_openclip_embedder_is_lazy_and_uses_fetch_models_cache_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, Any] = {}

    class FakeTensor:
        def unsqueeze(self, dim: int) -> FakeTensor:
            assert dim == 0
            return self

    class FakeFeatures:
        def tolist(self) -> list[list[float]]:
            return [[3.0, 4.0] + [0.0] * 510]

    class FakeModel:
        def eval(self) -> None:
            captured["eval"] = True

        def encode_image(self, tensor: Any) -> FakeFeatures:
            captured["tensor"] = tensor
            return FakeFeatures()

    def create_model_and_transforms(*args: Any, **kwargs: Any) -> tuple[Any, Any, Any]:
        captured["args"] = args
        captured["kwargs"] = kwargs
        return FakeModel(), None, lambda image: FakeTensor()

    open_clip_stub = types.ModuleType("open_clip")
    open_clip_stub.create_model_and_transforms = create_model_and_transforms  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "open_clip", open_clip_stub)

    torch_stub = types.ModuleType("torch")

    @contextmanager
    def no_grad() -> Iterator[None]:
        yield

    torch_stub.no_grad = no_grad  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "torch", torch_stub)

    embedder = OpenClipEmbedder(models_dir=tmp_path)
    assert embedder.loaded is False
    assert captured == {}

    vector = embedder.embed(_png_bytes())

    assert embedder.loaded is True
    assert captured["args"] == ("ViT-B-32",)
    assert captured["kwargs"] == {
        "pretrained": "openai",
        "cache_dir": str(tmp_path / "openclip-vit-b-32"),
    }
    assert vector[:2] == pytest.approx([0.6, 0.8])
    assert len(vector) == 512


@DB_REQUIRED
async def test_image_job_stores_phash_dhash_and_embedding(db_session: Session, pg_engine: Engine) -> None:
    account, item = _create_item(db_session)
    body = _png_bytes()
    storage = FakeStorage()
    fetcher = FakeFetcher({MEDIA_URL: _fetch_result(body, content_type="image/png")})
    embedder = FakeEmbedder()
    ocr_engine = FakeOcrEngine()
    published: list[Any] = []

    async def publish(event: Any) -> None:
        published.append(event)

    try:
        async with fake_clamd() as server:
            service = _service(
                pg_engine,
                fetcher=fetcher,
                storage=storage,
                scanner=_clam_client(server.port),
                embedder=embedder,
                ocr_engine=ocr_engine,
                publish_media_analyzed=publish,
            )
            await service.handle(_job(item.id))
        sha = sha256_hex(body)
        rows = _media_rows(pg_engine, sha)
        assert len(rows) == 1
        expected_phash, expected_dhash = hash_image(body)
        assert rows[0].phash == expected_phash
        assert rows[0].dhash == expected_dhash
        assert rows[0].embedding is not None
        assert list(rows[0].embedding)[:3] == pytest.approx([1.0, 0.0, 0.0])
        assert len(list(rows[0].embedding)) == 512
        assert embedder.calls == [body]
        assert ocr_engine.calls == [body]
        assert len(published) == 1
        assert published[0].item_id == item.id
        assert published[0].schema_version == 1
        assert published[0].vip_links == []
        assert published[0].repurposed == []
        assert published[0].ocr_text is None
    finally:
        _cleanup(db_session, item)


@DB_REQUIRED
async def test_video_job_leaves_fingerprint_null(db_session: Session, pg_engine: Engine) -> None:
    account, item = _create_item(db_session)
    storage = FakeStorage()
    fetcher = FakeFetcher({MEDIA_URL: _fetch_result(MP4_BYTES, content_type="video/mp4")})
    published: list[Any] = []

    async def publish(event: Any) -> None:
        published.append(event)

    frame_extractor = FakeFrameExtractor()
    try:
        async with fake_clamd() as server:
            service = _service(
                pg_engine,
                fetcher=fetcher,
                storage=storage,
                scanner=_clam_client(server.port),
                embedder=ExplodingEmbedder(),
                frame_extractor=frame_extractor,
                publish_media_analyzed=publish,
            )
            await service.handle(_job(item.id, media_type="video"))
        assert frame_extractor.calls == [MP4_BYTES]
        rows = _media_rows(pg_engine, sha256_hex(MP4_BYTES))
        assert len(rows) == 1
        assert rows[0].mime_type == "video/mp4"
        assert rows[0].phash is None
        assert rows[0].dhash is None
        assert rows[0].embedding is None
        assert published == []
    finally:
        _cleanup(db_session, item)
