"""Offline verification of an exported evidence ZIP.

The verifier never extracts entries to filesystem paths taken from the ZIP:
entries are only looked up by the names the export format defines and hashed
as streams, with per-entry and total size caps, so a hostile archive fails
cleanly instead of exhausting memory or escaping the target directory.
Manifest versions above ``MAX_ENTRIES`` are rejected as out of range without
allocating per-version state, gap checks walk the sorted present versions
only, and collected failures are capped at ``MAX_FAILURES`` plus one
truncated marker, so an attacker-controlled version number or entry count
cannot turn verification into unbounded work or output.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

MAX_ENTRY_BYTES = 256 * 1024 * 1024
MAX_TOTAL_BYTES = 1024 * 1024 * 1024
MAX_TEXT_ENTRY_BYTES = 16 * 1024 * 1024
MAX_ENTRIES = 10_000
MAX_FAILURES = 100
_CHUNK_BYTES = 64 * 1024
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_KIND_RE = re.compile(r"\A[a-z][a-z0-9_]*\Z")
_MANIFEST_RE = re.compile(r"\Amanifests/v([0-9]+)\.json\Z")
_ARTIFACT_EXT_RE = re.compile(r"\A[A-Za-z0-9]+\Z")


class VerifyCategory(StrEnum):
    TAMPERED = "tampered"
    MISSING = "missing"
    CHAIN_BROKEN = "chain_broken"
    INVALID = "invalid"


@dataclass(frozen=True, slots=True)
class VerifyFailure:
    category: VerifyCategory
    location: str
    message: str

    def line(self) -> str:
        return f"{self.category.value}: {_one_line(self.location)}: {_one_line(self.message)}"


@dataclass(slots=True)
class VerifyReport:
    zip_path: str
    failures: list[VerifyFailure] = field(default_factory=list)
    manifest_count: int = 0
    artifact_count: int = 0
    failures_truncated_logged: bool = False

    @property
    def ok(self) -> bool:
        return not self.failures

    def add(self, category: VerifyCategory, location: str, message: str) -> None:
        if self.failures_truncated_logged:
            return
        if len(self.failures) >= MAX_FAILURES:
            self.failures.append(
                VerifyFailure(
                    category=VerifyCategory.INVALID,
                    location="<zip>",
                    message=f"failure list truncated after {MAX_FAILURES} failures; further failures suppressed",
                )
            )
            self.failures_truncated_logged = True
            return
        self.failures.append(VerifyFailure(category=category, location=location, message=message))

    def render(self) -> str:
        if self.ok:
            return f"OK: {_one_line(self.zip_path)} verified ({self.manifest_count} manifest(s), {self.artifact_count} artifact(s))"
        lines = [f"FAIL: {_one_line(self.zip_path)}"]
        lines.extend(f"  {failure.line()}" for failure in self.failures)
        return "\n".join(lines)


def _one_line(value: object) -> str:
    text = _CONTROL_CHARS_RE.sub(" ", str(value))
    return " ".join(text.split())[:300]


def _is_sha256(value: object) -> bool:
    return isinstance(value, str) and bool(_SHA256_RE.match(value))


class _Budget:
    def __init__(self) -> None:
        self.total = 0
        self.exceeded = False


def verify_export(zip_path: str | Path) -> VerifyReport:
    """Verify an export ZIP and return a structured report."""

    report = VerifyReport(zip_path=str(zip_path))
    path = Path(zip_path)
    if not path.is_file():
        report.add(VerifyCategory.INVALID, str(path), "export ZIP not found")
        return report
    try:
        archive = zipfile.ZipFile(path)
    except Exception as exc:
        report.add(VerifyCategory.INVALID, str(path), f"not a readable ZIP archive: {exc}")
        return report

    with archive:
        names = archive.namelist()
        if len(names) > MAX_ENTRIES:
            report.add(VerifyCategory.INVALID, "<zip>", f"archive has more than {MAX_ENTRIES} entries")
            return report
        duplicates = [name for name, count in Counter(names).items() if count > 1]
        for name in sorted(duplicates):
            report.add(VerifyCategory.TAMPERED, name, "duplicate ZIP entry")
        name_set = set(names)
        budget = _Budget()

        def read_entry(name: str, cap: int) -> bytes | None:
            if name not in name_set:
                report.add(VerifyCategory.MISSING, name, "entry is missing from the archive")
                return None
            if budget.exceeded:
                return None
            try:
                info = archive.getinfo(name)
            except KeyError:
                report.add(VerifyCategory.MISSING, name, "entry is missing from the archive")
                return None
            if info.file_size > cap:
                report.add(
                    VerifyCategory.INVALID,
                    name,
                    f"entry declares {info.file_size} bytes, above the {cap} byte cap",
                )
                return None
            chunks: list[bytes] = []
            total = 0
            try:
                with archive.open(info) as stream:
                    while True:
                        chunk = stream.read(_CHUNK_BYTES)
                        if not chunk:
                            break
                        total += len(chunk)
                        budget.total += len(chunk)
                        if total > cap:
                            report.add(VerifyCategory.INVALID, name, f"entry exceeds the {cap} byte cap")
                            return None
                        if budget.total > MAX_TOTAL_BYTES:
                            budget.exceeded = True
                            report.add(
                                VerifyCategory.INVALID,
                                name,
                                f"archive decompresses beyond the {MAX_TOTAL_BYTES} byte total cap",
                            )
                            return None
                        chunks.append(chunk)
            except Exception as exc:
                report.add(VerifyCategory.INVALID, name, f"entry cannot be read: {exc}")
                return None
            return b"".join(chunks)

        def hash_entry(name: str) -> tuple[str, int] | None:
            if name not in name_set:
                report.add(VerifyCategory.MISSING, name, "entry is missing from the archive")
                return None
            if budget.exceeded:
                return None
            try:
                info = archive.getinfo(name)
            except KeyError:
                report.add(VerifyCategory.MISSING, name, "entry is missing from the archive")
                return None
            if info.file_size > MAX_ENTRY_BYTES:
                report.add(
                    VerifyCategory.INVALID,
                    name,
                    f"entry declares {info.file_size} bytes, above the {MAX_ENTRY_BYTES} byte cap",
                )
                return None
            digest = hashlib.sha256()
            total = 0
            try:
                with archive.open(info) as stream:
                    while True:
                        chunk = stream.read(_CHUNK_BYTES)
                        if not chunk:
                            break
                        total += len(chunk)
                        budget.total += len(chunk)
                        if total > MAX_ENTRY_BYTES:
                            report.add(
                                VerifyCategory.INVALID,
                                name,
                                f"entry exceeds the {MAX_ENTRY_BYTES} byte cap",
                            )
                            return None
                        if budget.total > MAX_TOTAL_BYTES:
                            budget.exceeded = True
                            report.add(
                                VerifyCategory.INVALID,
                                name,
                                f"archive decompresses beyond the {MAX_TOTAL_BYTES} byte total cap",
                            )
                            return None
                        digest.update(chunk)
            except Exception as exc:
                report.add(VerifyCategory.INVALID, name, f"entry cannot be read: {exc}")
                return None
            return digest.hexdigest(), total

        export_bytes = read_entry("export.json", MAX_TEXT_ENTRY_BYTES)
        if export_bytes is None:
            return report
        try:
            export_data = json.loads(export_bytes)
        except (UnicodeDecodeError, ValueError):
            report.add(VerifyCategory.INVALID, "export.json", "export.json is not valid JSON")
            return report
        if not isinstance(export_data, dict):
            report.add(VerifyCategory.INVALID, "export.json", "export.json must be a JSON object")
            return report
        incident_id = export_data.get("incident_id")
        if not isinstance(incident_id, str) or not incident_id:
            report.add(VerifyCategory.INVALID, "export.json", "export.json has no incident_id")
            return report

        if "summary.pdf" not in name_set:
            report.add(VerifyCategory.MISSING, "summary.pdf", "entry is missing from the archive")
        if "VERIFY.md" not in name_set:
            report.add(VerifyCategory.MISSING, "VERIFY.md", "entry is missing from the archive")

        raw_manifests = export_data.get("manifests")
        if not isinstance(raw_manifests, list) or not raw_manifests:
            report.add(VerifyCategory.INVALID, "export.json", "export.json records no manifests")
            return report
        records: dict[int, dict[str, Any]] = {}
        for raw in raw_manifests:
            if not isinstance(raw, dict):
                report.add(VerifyCategory.INVALID, "export.json", "a manifest record is not an object")
                continue
            version = raw.get("version")
            if not isinstance(version, int) or isinstance(version, bool) or version < 1:
                report.add(VerifyCategory.INVALID, "export.json", "a manifest record has no valid version")
                continue
            if version in records:
                report.add(VerifyCategory.INVALID, "export.json", f"duplicate manifest version {version}")
                continue
            records[version] = raw
        if not records:
            return report
        sorted_versions = sorted(records)
        max_version = sorted_versions[-1]
        if max_version > MAX_ENTRIES:
            report.add(
                VerifyCategory.INVALID,
                "export.json",
                f"manifest version out of range: version {max_version} exceeds the maximum of {MAX_ENTRIES}",
            )
            return report

        def add_missing_versions(start: int, stop: int) -> bool:
            for missing_version in range(start, stop):
                report.add(
                    VerifyCategory.CHAIN_BROKEN,
                    f"manifests/v{missing_version}.json",
                    "manifest version is missing from the recorded chain",
                )
                if report.failures_truncated_logged:
                    return True
            return False

        truncated = sorted_versions[0] != 1 and add_missing_versions(1, sorted_versions[0])
        if not truncated:
            for previous_version, current_version in zip(sorted_versions, sorted_versions[1:], strict=False):
                if current_version != previous_version + 1 and add_missing_versions(
                    previous_version + 1, current_version
                ):
                    break

        manifest_hashes: dict[int, str] = {}
        parsed_manifests: dict[int, dict[str, Any]] = {}
        for version in sorted(records):
            record = records[version]
            entry = f"manifests/v{version}.json"
            recorded_entry = record.get("entry")
            if recorded_entry is not None and recorded_entry != entry:
                report.add(
                    VerifyCategory.TAMPERED,
                    entry,
                    "export.json records a different entry name for this manifest",
                )
            recorded_sha = record.get("manifest_sha256")
            if not _is_sha256(recorded_sha):
                report.add(VerifyCategory.INVALID, entry, "export.json has no valid manifest SHA-256")
                continue
            data = read_entry(entry, MAX_TEXT_ENTRY_BYTES)
            if data is None:
                continue
            actual_sha = hashlib.sha256(data).hexdigest()
            manifest_hashes[version] = actual_sha
            if actual_sha != recorded_sha:
                report.add(
                    VerifyCategory.TAMPERED,
                    entry,
                    f"manifest hash mismatch: export.json records {recorded_sha}, archive contains {actual_sha}",
                )
            try:
                parsed = json.loads(data)
            except (UnicodeDecodeError, ValueError):
                report.add(VerifyCategory.INVALID, entry, "manifest is not valid JSON")
                continue
            if not isinstance(parsed, dict):
                report.add(VerifyCategory.INVALID, entry, "manifest must be a JSON object")
                continue
            parsed_manifests[version] = parsed
            if parsed.get("version") != version:
                report.add(VerifyCategory.TAMPERED, entry, "manifest version field does not match its entry")
            if parsed.get("incident_id") != incident_id:
                report.add(VerifyCategory.TAMPERED, entry, "manifest incident_id does not match export.json")
            recorded_prev = record.get("prev_manifest_sha256")
            if recorded_prev is not None and not _is_sha256(recorded_prev):
                report.add(VerifyCategory.INVALID, entry, "export.json has no valid prev_manifest_sha256")
            elif parsed.get("prev_manifest_sha256") != recorded_prev:
                report.add(
                    VerifyCategory.TAMPERED,
                    entry,
                    "manifest prev_manifest_sha256 does not match export.json",
                )

        for version in sorted(parsed_manifests):
            parsed_prev = parsed_manifests[version].get("prev_manifest_sha256")
            if version == 1:
                if parsed_prev is not None:
                    report.add(
                        VerifyCategory.CHAIN_BROKEN,
                        f"manifests/v{version}.json",
                        "version 1 must have a null prev_manifest_sha256",
                    )
                continue
            previous_hash = manifest_hashes.get(version - 1)
            if previous_hash is None:
                continue
            if parsed_prev != previous_hash:
                report.add(
                    VerifyCategory.CHAIN_BROKEN,
                    f"manifests/v{version}.json",
                    f"prev_manifest_sha256 does not match the SHA-256 of manifests/v{version - 1}.json",
                )
            recorded_prev = records[version].get("prev_manifest_sha256")
            if recorded_prev != previous_hash:
                report.add(
                    VerifyCategory.TAMPERED,
                    "export.json",
                    f"recorded prev_manifest_sha256 for version {version} does not match "
                    f"the SHA-256 of manifests/v{version - 1}.json",
                )

        for name in sorted(name_set):
            match = _MANIFEST_RE.match(name)
            if match is None:
                continue
            try:
                entry_version = int(match.group(1))
            except ValueError:
                report.add(VerifyCategory.INVALID, name, "manifest entry name has an invalid version")
                continue
            if entry_version not in records:
                report.add(
                    VerifyCategory.TAMPERED,
                    name,
                    "manifest entry is not recorded in export.json",
                )

        report.manifest_count = len(records)

        artifact_specs: dict[tuple[str, str], dict[str, Any]] = {}

        def add_artifact_spec(raw: object, *, location: str) -> None:
            if not isinstance(raw, dict):
                report.add(VerifyCategory.INVALID, location, "an artifact record is not an object")
                return
            kind = raw.get("kind")
            sha = raw.get("sha256")
            if not isinstance(kind, str) or not _KIND_RE.match(kind):
                report.add(VerifyCategory.INVALID, location, "an artifact record has no valid kind")
                return
            if not _is_sha256(sha):
                report.add(VerifyCategory.INVALID, location, "an artifact record has no valid SHA-256")
                return
            assert isinstance(sha, str)
            key = (kind, sha)
            spec = artifact_specs.setdefault(key, {})
            size = raw.get("size")
            if isinstance(size, int) and not isinstance(size, bool):
                spec["size"] = size
            entry = raw.get("entry")
            if isinstance(entry, str):
                spec["entry"] = entry

        latest_version = max(parsed_manifests) if parsed_manifests else None
        if latest_version is not None:
            latest_artifacts = parsed_manifests[latest_version].get("artifacts")
            if isinstance(latest_artifacts, list):
                for raw in latest_artifacts:
                    add_artifact_spec(raw, location=f"manifests/v{latest_version}.json")
            elif latest_artifacts is not None:
                report.add(
                    VerifyCategory.INVALID,
                    f"manifests/v{latest_version}.json",
                    "manifest artifacts are not a list",
                )
        raw_artifacts = export_data.get("artifacts")
        if isinstance(raw_artifacts, list):
            for raw in raw_artifacts:
                add_artifact_spec(raw, location="export.json")
        elif raw_artifacts is not None:
            report.add(VerifyCategory.INVALID, "export.json", "export.json artifacts are not a list")

        report.artifact_count = len(artifact_specs)
        for (kind, sha), spec in sorted(artifact_specs.items()):
            expected_entry = f"artifacts/{kind}/{sha}"
            recorded_entry = spec.get("entry")
            resolved: str | None = None
            if isinstance(recorded_entry, str):
                suffix = recorded_entry.removeprefix(expected_entry)
                if recorded_entry == expected_entry or (suffix.startswith(".") and _ARTIFACT_EXT_RE.match(suffix[1:])):
                    resolved = recorded_entry
                else:
                    report.add(
                        VerifyCategory.INVALID,
                        expected_entry,
                        "export.json records an unexpected entry name for this artifact",
                    )
                    continue
            else:
                candidates = sorted(
                    name for name in name_set if name == expected_entry or name.startswith(f"{expected_entry}.")
                )
                if len(candidates) > 1:
                    report.add(
                        VerifyCategory.TAMPERED,
                        expected_entry,
                        "archive contains duplicate entries for this artifact",
                    )
                    continue
                resolved = candidates[0] if candidates else None
            if resolved is None:
                report.add(
                    VerifyCategory.MISSING,
                    expected_entry,
                    "artifact entry is missing from the archive",
                )
                continue
            hashed = hash_entry(resolved)
            if hashed is None:
                continue
            actual_sha, actual_size = hashed
            if actual_sha != sha:
                report.add(
                    VerifyCategory.TAMPERED,
                    resolved,
                    f"artifact hash mismatch: manifest records {sha}, archive contains {actual_sha}",
                )
            expected_size = spec.get("size")
            if isinstance(expected_size, int) and actual_size != expected_size:
                report.add(
                    VerifyCategory.TAMPERED,
                    resolved,
                    f"artifact size mismatch: manifest records {expected_size} bytes, archive has {actual_size}",
                )

    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis.evidence.verify", description="Verify an exported evidence ZIP")
    parser.add_argument("zip_path", help="path to the export ZIP to verify")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = verify_export(args.zip_path)
    print(report.render())
    if report.ok:
        return 0
    if any(failure.category is VerifyCategory.INVALID for failure in report.failures):
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
