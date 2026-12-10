"""Pure unit tests for canonical evidence manifests."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from aegis import __version__
from aegis.common.storage import sha256_hex
from aegis.evidence.manifest import build_manifest, canonical_manifest_bytes

INCIDENT_ID = uuid.UUID("12345678-1234-5678-1234-567812345678")
CAPTURED_AT = datetime(2026, 10, 13, 12, 30, 0, tzinfo=UTC)


def _artifacts() -> list[dict[str, object]]:
    return [
        {
            "kind": "screenshot",
            "object_key": "evidence/x/screenshot/bbb",
            "sha256": "b" * 64,
            "size": 222,
            "captured_at": datetime(2026, 10, 13, 12, 0, 1, tzinfo=UTC),
        },
        {
            "kind": "raw",
            "object_key": "evidence/x/raw/aaa",
            "sha256": "a" * 64,
            "size": 111,
            "captured_at": datetime(2026, 10, 13, 12, 0, 0, tzinfo=UTC),
        },
        {
            "kind": "html",
            "object_key": "evidence/x/html/aaa",
            "sha256": "a" * 64,
            "size": 333,
            "captured_at": datetime(2026, 10, 13, 12, 0, 0, tzinfo=UTC),
        },
    ]


def _build() -> dict[str, Any]:
    return build_manifest(
        incident_id=INCIDENT_ID,
        version=2,
        prev_manifest_sha256="f" * 64,
        source_url="https://example.invalid/post/1",
        captured_at=CAPTURED_AT,
        artifacts=_artifacts(),
    )


def test_manifest_rebuild_is_byte_identical() -> None:
    first = _build()
    second = _build()

    assert first == second
    assert canonical_manifest_bytes(first) == canonical_manifest_bytes(second)
    assert sha256_hex(canonical_manifest_bytes(first)) == sha256_hex(canonical_manifest_bytes(second))


def test_manifest_shape_and_artifact_order() -> None:
    manifest = _build()

    assert manifest["incident_id"] == str(INCIDENT_ID)
    assert manifest["version"] == 2
    assert manifest["prev_manifest_sha256"] == "f" * 64
    assert manifest["source_url"] == "https://example.invalid/post/1"
    assert manifest["captured_at"] == "2026-10-13T12:30:00Z"
    assert manifest["capturer"] == f"aegis-capture/{__version__}"
    artifacts = manifest["artifacts"]
    assert isinstance(artifacts, list)
    assert [(entry["kind"], entry["sha256"]) for entry in artifacts] == [
        ("html", "a" * 64),
        ("raw", "a" * 64),
        ("screenshot", "b" * 64),
    ]
    assert all(set(entry) == {"kind", "object_key", "sha256", "size"} for entry in artifacts)


def test_canonical_bytes_are_stable_and_tamper_changes_hash() -> None:
    manifest = _build()
    canonical = canonical_manifest_bytes(manifest)

    parsed = json.loads(canonical)
    assert canonical_manifest_bytes(parsed) == canonical

    tampered = bytes([canonical[0] ^ 0x01]) + canonical[1:]
    assert sha256_hex(tampered) != sha256_hex(canonical)

    altered = dict(manifest)
    altered["prev_manifest_sha256"] = "0" * 64
    assert sha256_hex(canonical_manifest_bytes(altered)) != sha256_hex(canonical)
