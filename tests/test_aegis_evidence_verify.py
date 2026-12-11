"""Pure-Python verification tests for exported evidence ZIPs."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import time
import uuid
import warnings
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from aegis.evidence.manifest import build_manifest, canonical_manifest_bytes
from aegis.evidence.verify import MAX_FAILURES, VerifyCategory, _one_line, main, verify_export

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


def _local_data_start(payload: bytearray, info: zipfile.ZipInfo) -> int:
    offset = info.header_offset
    assert bytes(payload[offset : offset + 4]) == b"PK\x03\x04"
    filename_len = int.from_bytes(payload[offset + 26 : offset + 28], "little")
    extra_len = int.from_bytes(payload[offset + 28 : offset + 30], "little")
    return offset + 30 + filename_len + extra_len


def _flip_entry_bytes(zip_path: Path, entry: str) -> None:
    payload = bytearray(zip_path.read_bytes())
    with zipfile.ZipFile(zip_path) as archive:
        info = archive.getinfo(entry)
    data_start = _local_data_start(payload, info)
    for index in range(data_start, min(data_start + info.compress_size, data_start + 16)):
        payload[index] ^= 0xFF
    zip_path.write_bytes(bytes(payload))


def _patch_compression_method(zip_path: Path, entry: str, method: int) -> None:
    payload = bytearray(zip_path.read_bytes())
    with zipfile.ZipFile(zip_path) as archive:
        info = archive.getinfo(entry)
    payload[info.header_offset + 8 : info.header_offset + 10] = method.to_bytes(2, "little")
    index = 0
    while True:
        index = payload.find(b"PK\x01\x02", index)
        if index < 0:
            break
        filename_len = int.from_bytes(payload[index + 28 : index + 30], "little")
        filename = bytes(payload[index + 46 : index + 46 + filename_len]).decode()
        local_offset = int.from_bytes(payload[index + 42 : index + 46], "little")
        if filename == entry and local_offset == info.header_offset:
            payload[index + 10 : index + 12] = method.to_bytes(2, "little")
        index += 4
    zip_path.write_bytes(bytes(payload))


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


def test_empty_manifests_zip_is_invalid(tmp_path: Path) -> None:
    path = tmp_path / "empty-manifests.zip"
    metadata = {"incident_id": str(INCIDENT_ID), "manifests": [], "artifacts": []}
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("summary.pdf", b"%PDF-fake")
        archive.writestr("VERIFY.md", "# verify\n")
        archive.writestr("export.json", json.dumps(metadata))
    report = verify_export(path)
    assert not report.ok
    assert VerifyCategory.INVALID in _categories(report)
    assert main([str(path)]) == 2


def test_huge_manifest_version_is_invalid_without_looping(tmp_path: Path) -> None:
    path = tmp_path / "huge-version.zip"
    metadata = {
        "incident_id": str(INCIDENT_ID),
        "manifests": [
            {
                "version": 10**9,
                "manifest_sha256": "0" * 64,
                "prev_manifest_sha256": None,
                "entry": "manifests/v1000000000.json",
            }
        ],
        "artifacts": [],
    }
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("summary.pdf", b"%PDF-fake")
        archive.writestr("VERIFY.md", "# verify\n")
        archive.writestr("export.json", json.dumps(metadata))
    started = time.monotonic()
    report = verify_export(path)
    elapsed = time.monotonic() - started
    assert elapsed < 2
    assert not report.ok
    assert VerifyCategory.INVALID in _categories(report)
    assert any("out of range" in failure.message for failure in report.failures)
    assert main([str(path)]) == 2


def test_manifest_version_gap_is_chain_broken_naming_missing_version(tmp_path: Path) -> None:
    path = tmp_path / "gap.zip"
    first = _artifact("screenshot", b"shot-one")
    manifest_one = build_manifest(
        incident_id=INCIDENT_ID,
        version=1,
        prev_manifest_sha256=None,
        source_url=SOURCE_URL,
        captured_at=datetime(2026, 10, 13, 12, 0, 0, tzinfo=UTC),
        artifacts=[first],
    )
    bytes_one = canonical_manifest_bytes(manifest_one)
    manifest_three = build_manifest(
        incident_id=INCIDENT_ID,
        version=3,
        prev_manifest_sha256=_sha(bytes_one),
        source_url=SOURCE_URL,
        captured_at=datetime(2026, 10, 13, 12, 10, 0, tzinfo=UTC),
        artifacts=[first],
    )
    bytes_three = canonical_manifest_bytes(manifest_three)
    metadata = {
        "incident_id": str(INCIDENT_ID),
        "manifests": [
            {
                "version": 1,
                "manifest_sha256": _sha(bytes_one),
                "prev_manifest_sha256": None,
                "entry": "manifests/v1.json",
            },
            {
                "version": 3,
                "manifest_sha256": _sha(bytes_three),
                "prev_manifest_sha256": _sha(bytes_one),
                "entry": "manifests/v3.json",
            },
        ],
        "artifacts": [
            {
                "kind": "screenshot",
                "sha256": first["sha256"],
                "size": first["size"],
                "entry": _entries("screenshot", str(first["sha256"])),
            }
        ],
    }
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("summary.pdf", b"%PDF-fake")
        archive.writestr("VERIFY.md", "# verify\n")
        archive.writestr(_entries("screenshot", str(first["sha256"])), first["_data"])
        archive.writestr("manifests/v1.json", bytes_one)
        archive.writestr("manifests/v3.json", bytes_three)
        archive.writestr("export.json", json.dumps(metadata))
    report = verify_export(path)
    assert not report.ok
    assert _categories(report) == {VerifyCategory.CHAIN_BROKEN}
    assert any(
        failure.category is VerifyCategory.CHAIN_BROKEN and failure.location == "manifests/v2.json"
        for failure in report.failures
    )


def test_failure_cap_truncates_many_failures(tmp_path: Path) -> None:
    path = tmp_path / "many-failures.zip"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(path, "w") as archive:
            for index in range(300):
                archive.writestr(f"dup-{index}.txt", b"one")
                archive.writestr(f"dup-{index}.txt", b"two")
            archive.writestr("export.json", b"{}")
    report = verify_export(path)
    assert not report.ok
    assert len(report.failures) <= MAX_FAILURES + 1
    assert "truncated" in report.failures[-1].message


def test_corrupt_deflate_entry_is_invalid_not_a_crash(tmp_path: Path) -> None:
    source = _valid_zip(tmp_path / "stored.zip")
    path = tmp_path / "corrupt.zip"
    with (
        zipfile.ZipFile(source) as source_archive,
        zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive,
    ):
        for name in source_archive.namelist():
            archive.writestr(name, source_archive.read(name))
    assert verify_export(path).ok
    _flip_entry_bytes(path, "manifests/v1.json")
    report = verify_export(path)
    assert not report.ok
    assert VerifyCategory.INVALID in _categories(report)
    assert any(failure.location == "manifests/v1.json" for failure in report.failures)
    assert main([str(path)]) == 2


def test_unsupported_compression_entry_is_invalid_not_a_crash(tmp_path: Path) -> None:
    path = _valid_zip(tmp_path / "method99.zip")
    _patch_compression_method(path, "manifests/v1.json", 99)
    report = verify_export(path)
    assert not report.ok
    assert VerifyCategory.INVALID in _categories(report)
    assert any(
        failure.category is VerifyCategory.INVALID and failure.location == "manifests/v1.json"
        for failure in report.failures
    )
    assert main([str(path)]) == 2


def test_control_characters_in_entry_names_never_reach_output(tmp_path: Path, capsys) -> None:
    path = tmp_path / "esc.zip"
    name = "evil\x1b[31mname.txt"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(name, b"one")
            archive.writestr(name, b"two")
            archive.writestr("export.json", b"{}")
    report = verify_export(path)
    assert "\x1b" not in report.render()
    assert main([str(path)]) != 0
    output = capsys.readouterr().out
    assert "\x1b" not in output
    assert "evil" in output
    assert _one_line("a\x1b\x00\x7f\x85b\r\n\t c") == "a b c"
