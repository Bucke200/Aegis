"""Async ClamAV INSTREAM client over TCP.

Any connect, protocol, or timeout failure raises :class:`ClamUnavailableError`
so callers can treat the scan as retryable and fail closed: unscanned content
is never stored.
"""

from __future__ import annotations

import asyncio
import contextlib
import struct
from dataclasses import dataclass
from enum import StrEnum

from aegis.common.config import Settings, get_settings

_CHUNK_SIZE = 1024 * 1024


class ClamUnavailableError(RuntimeError):
    """ClamAV could not be reached or returned an unusable response."""


class ClamScanOutcome(StrEnum):
    CLEAN = "clean"
    INFECTED = "infected"


@dataclass(frozen=True, slots=True)
class ClamScanResult:
    outcome: ClamScanOutcome
    virus_name: str | None = None

    @property
    def infected(self) -> bool:
        return self.outcome is ClamScanOutcome.INFECTED


class ClamAvClient:
    """Scan bytes through clamd's ``INSTREAM`` command."""

    def __init__(self, settings: Settings | None = None) -> None:
        resolved = settings if settings is not None else get_settings()
        self._host = resolved.clamav_host
        self._port = resolved.clamav_port
        self._timeout = resolved.clamav_timeout_seconds

    async def scan(self, data: bytes) -> ClamScanResult:
        """Return the scan outcome, raising ``ClamUnavailableError`` on any failure."""

        try:
            async with asyncio.timeout(self._timeout):
                reader, writer = await asyncio.open_connection(self._host, self._port)
                try:
                    writer.write(b"zINSTREAM\x00")
                    for start in range(0, len(data), _CHUNK_SIZE):
                        chunk = data[start : start + _CHUNK_SIZE]
                        writer.write(struct.pack("!I", len(chunk)))
                        writer.write(chunk)
                    writer.write(struct.pack("!I", 0))
                    await writer.drain()
                    response = await reader.readuntil(b"\x00")
                finally:
                    writer.close()
                    with contextlib.suppress(OSError):
                        await writer.wait_closed()
        except (OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as error:
            raise ClamUnavailableError(f"clamav unavailable: {error}") from error
        return self._parse_response(response)

    @staticmethod
    def _parse_response(response: bytes) -> ClamScanResult:
        text = response.decode("utf-8", errors="replace").strip().rstrip("\x00").strip()
        if text.endswith("OK"):
            return ClamScanResult(ClamScanOutcome.CLEAN)
        if "FOUND" in text:
            name = text.split(":", 1)[-1].rsplit("FOUND", 1)[0].strip() or None
            return ClamScanResult(ClamScanOutcome.INFECTED, virus_name=name)
        raise ClamUnavailableError(f"unexpected clamav response: {text!r}")
