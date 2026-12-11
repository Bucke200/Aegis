"""Pure-Python verification tests for exported evidence ZIPs."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import uuid
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from aegis.evidence.manifest import build_manifest, canonical_manifest_bytes
from aegis.evidence.verify import VerifyCategory, main, verify_export

INCIDENT_ID = uuid.uuid4()
SOURCE_URL = "https://example.invalid/post/1"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _artifact(kind: str, data: bytes) -> dict[str, object]:
    return {
        "kind": kind,
        "object_key": f"evidence/{INCIDENT_ID}/{kind}/{_sha(data)}",
        "sha256": _sha(data),
        "size": len(data),
        "captured_at": datetime(2026, 10, 13, 12, 0, 0, tzinfo=UTC),
        "_data": data,
    }


def _entries(kind: str, sha: str) -> str:
    ext = {"screenshot": "png", "html": "html", "raw": "json"}.get(kind, "bin")
    return f"artifacts/{kind}/{sha}.{ext}"


def _valid_zip(path: Path, *, mutate: str | None = None) -> Path:
    first = _artifact("screenshot", b"shot-one")
    second = _artifact("html", b"<html>two</html>")
    manifest_one = build_manifest(
        incident_id=INCIDENT_ID,
        version=1,
        prev_manifest_sha256=None,
        source_url=SOURCE_URL,
        captured_at=datetime(2026, 10, 13, 12, 0, 0, tzinfo=UTC),
        artifacts=[first],
    )
    bytes_one = canonical_manifest_bytes(manifest_one)
    manifest_two = build_manifest(
        incident_id=INCIDENT_ID,
        version=2,
        prev_manifest_sha256=_sha(bytes_one),
        source_url=SOURCE_URL,
        captured_at=datetime(2026, 10, 13, 12, 5, 0, tzinfo=UTC),
        artifacts=[first, second],
    )
    bytes_two = canonical_manifest_bytes(manifest_two)

    manifest_records = [
        {"version": 1, "manifest_sha256": _sha(bytes_one), "prev_manifest_sha256": None, "entry": "manifests/v1.json"},
        {
            "version": 2,
            "manifest_sha256": _sha(bytes_two),
            "prev_manifest_sha256": _sha(bytes_one),
            "entry": "manifests/v2.json",
        },
    ]

    v1_bytes = bytes_one
    v2_bytes = bytes_two
    artifact_blobs: dict[str, bytes] = {
        _entries("screenshot", str(first["sha256"])): bytes(first["_data"]),
        _entries("html", str(second["sha256"])): bytes(second["_data"]),
    }
    if mutate == "tamper_artifact":
        entry = _entries("screenshot", str(first["sha256"]))
        data = artifact_blobs[entry]
        artifact_blobs[entry] = bytes([data[0] ^ 0x01]) + data[1:]
    elif mutate == "delete_artifact":
        artifact_blobs.pop(_entries("screenshot", str(first["sha256"])))
    elif mutate == "edit_v1":
        edited = json.loads(bytes_one)
        edited["source_url"] = "https://example.invalid/other"
        v1_bytes = canonical_manifest_bytes(edited)
    elif mutate == "break_chain":
        edited = json.loads(bytes_two)
        edited["prev_manifest_sha256"] = "0" * 64
        v2_bytes = canonical_manifest_bytes(edited)
        manifest_records[1]["manifest_sha256"] = _sha(v2_bytes)
        manifest_records[1]["prev_manifest_sha256"] = "0" * 64

    metadata = {
        "schema": 1,
        "incident_id": str(INCIDENT_ID),
        "exported_at": "2026-10-13T12:10:00Z",
        "exporter_id": None,
        "exporter_email": None,
        "manifests": manifest_records,
        "artifacts": [
            {
                "kind": "screenshot",
                "sha256": first["sha256"],
                "size": first["size"],
                "entry": _entries("screenshot", str(first["sha256"])),
            },
            {
                "kind": "html",
                "sha256": second["sha256"],
                "size": second["size"],
                "entry": _entries("html", str(second["sha256"])),
            },
        ],
    }

    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("summary.pdf", b"%PDF-fake")
        archive.writestr("VERIFY.md", "# verify\n")
        for entry, blob in artifact_blobs.items():
            archive.writestr(entry, blob)
        archive.writestr("manifests/v1.json", v1_bytes)
        archive.writestr("manifests/v2.json", v2_bytes)
        archive.writestr("export.json", json.dumps(metadata))
    return path


def _categories(report) -> set[VerifyCategory]:
    return {failure.category for failure in report.failures}


def test_round_trip_passes(tmp_path: Path) -> None:
    path = _valid_zip(tmp_path / "export.zip")
    report = verify_export(path)
    assert report.ok, report.render()
    assert report.manifest_count == 2
    assert report.artifact_count == 2
    assert main([str(path)]) == 0


def test_cli_subprocess_exit_codes(tmp_path: Path) -> None:
    path = _valid_zip(tmp_path / "ok.zip")
    ok = subprocess.run(
        [sys.executable, "-m", "aegis.evidence.verify", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0
    assert "OK" in ok.stdout

    tampered = _valid_zip(tmp_path / "bad.zip", mutate="tamper_artifact")
    bad = subprocess.run(
        [sys.executable, "-m", "aegis.evidence.verify", str(tampered)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode != 0
    assert "tampered" in bad.stdout


def test_flipped_artifact_byte_is_tampered(tmp_path: Path) -> None:
    report = verify_export(_valid_zip(tmp_path / "export.zip", mutate="tamper_artifact"))
    assert not report.ok
    assert VerifyCategory.TAMPERED in _categories(report)
    assert any("artifacts/screenshot/" in failure.location for failure in report.failures)


def test_edited_earlier_manifest_is_tampered(tmp_path: Path) -> None:
    report = verify_export(_valid_zip(tmp_path / "export.zip", mutate="edit_v1"))
    assert not report.ok
    assert VerifyCategory.TAMPERED in _categories(report)
    assert any(failure.location == "manifests/v1.json" for failure in report.failures)


def test_missing_artifact_is_missing_not_tampered(tmp_path: Path) -> None:
    report = verify_export(_valid_zip(tmp_path / "export.zip", mutate="delete_artifact"))
    assert not report.ok
    assert VerifyCategory.MISSING in _categories(report)
    assert all(failure.category is not VerifyCategory.TAMPERED for failure in report.failures)
    assert any("artifacts/screenshot/" in failure.location for failure in report.failures)


def test_broken_prev_hash_is_chain_broken(tmp_path: Path) -> None:
    report = verify_export(_valid_zip(tmp_path / "export.zip", mutate="break_chain"))
    assert not report.ok
    assert VerifyCategory.CHAIN_BROKEN in _categories(report)
    assert any(failure.location == "manifests/v2.json" for failure in report.failures)


def test_hostile_zip_fails_cleanly(tmp_path: Path) -> None:
    path = tmp_path / "hostile.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("../evil.txt", b"evil")
        archive.writestr("export.json", b"{}")
    report = verify_export(path)
    assert not report.ok
    assert main([str(path)]) != 0
    assert not (tmp_path / "evil.txt").exists()
    assert not (tmp_path.parent / "evil.txt").exists()
