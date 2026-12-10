"""Canonical evidence manifests.

The manifest dict follows the design shape and its canonical bytes are the
exact bytes stored in object storage, so the SHA-256 recorded in Postgres is
the hash of the stored object.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from aegis import __version__


def format_rfc3339(value: datetime | str) -> str:
    """Format a timestamp as RFC 3339 UTC; strings are passed through unchanged."""

    if isinstance(value, str):
        return value
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _string_value(value: object) -> str:
    if isinstance(value, StrEnum):
        return value.value
    return str(value)


def build_manifest(
    *,
    incident_id: uuid.UUID | str,
    version: int,
    prev_manifest_sha256: str | None,
    source_url: str | None,
    captured_at: datetime | str,
    artifacts: Iterable[Mapping[str, Any]],
    capturer: str | None = None,
) -> dict[str, Any]:
    """Build a manifest dict listing every artifact captured so far.

    ``captured_at`` is injected by the caller and never computed here, so a
    manifest rebuilt from identical inputs is byte-identical. Artifacts are
    ordered by ``(captured_at, kind, sha256)``; each input mapping may carry a
    ``captured_at`` used only for that ordering.
    """

    entries: list[dict[str, Any]] = []
    for artifact in artifacts:
        captured_value = artifact.get("captured_at")
        entries.append(
            {
                "kind": _string_value(artifact["kind"]),
                "object_key": str(artifact["object_key"]),
                "sha256": str(artifact["sha256"]),
                "size": int(artifact["size"]),
                "_captured_at": format_rfc3339(captured_value) if captured_value is not None else "",
            }
        )
    entries.sort(key=lambda entry: (entry["_captured_at"], entry["kind"], entry["sha256"]))
    public_artifacts = [
        {
            "kind": entry["kind"],
            "object_key": entry["object_key"],
            "sha256": entry["sha256"],
            "size": entry["size"],
        }
        for entry in entries
    ]
    return {
        "incident_id": str(incident_id),
        "version": version,
        "prev_manifest_sha256": prev_manifest_sha256,
        "source_url": source_url,
        "captured_at": format_rfc3339(captured_at),
        "capturer": capturer if capturer is not None else f"aegis-capture/{__version__}",
        "artifacts": public_artifacts,
    }


def canonical_manifest_bytes(manifest: Mapping[str, Any]) -> bytes:
    """Return the canonical bytes stored for a manifest."""

    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
