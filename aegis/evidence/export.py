"""Evidence export ZIP construction.

The builder writes to a caller-supplied path (the API service spools to a
temporary file and streams it). Entry names are derived only from artifact
kind and SHA-256 and from manifest version numbers, never from user input.
Text placed into the PDF summary is escaped for reportlab paragraph markup;
the caller applies scope redaction and masking before handing text over.
"""

from __future__ import annotations

import re
import tempfile
import time
import zipfile
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime
from io import BytesIO
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from aegis.common.models.enums import EvidenceKind
from aegis.evidence.manifest import format_rfc3339

_KIND_EXTENSIONS: dict[str, str] = {
    EvidenceKind.RAW.value: "json",
    EvidenceKind.ACCOUNT_SNAPSHOT.value: "json",
    EvidenceKind.SCREENSHOT.value: "png",
    EvidenceKind.HTML.value: "html",
    EvidenceKind.MEDIA.value: "bin",
    EvidenceKind.AVATAR.value: "bin",
}

_KIND_CONTENT_TYPES: dict[str, str] = {
    EvidenceKind.RAW.value: "application/json",
    EvidenceKind.ACCOUNT_SNAPSHOT.value: "application/json",
    EvidenceKind.SCREENSHOT.value: "image/png",
    EvidenceKind.HTML.value: "text/html; charset=utf-8",
    EvidenceKind.MEDIA.value: "application/octet-stream",
    EvidenceKind.AVATAR.value: "application/octet-stream",
}

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)
EXPORT_TEMP_PREFIX = "aegis-evidence-"
EXPORT_TEMP_SUFFIX = ".zip"
EXPORT_TEMP_MAX_AGE_SECONDS = 60 * 60


def sweep_stale_export_files(
    directory: str | Path | None = None, *, max_age_seconds: int = EXPORT_TEMP_MAX_AGE_SECONDS
) -> int:
    """Remove spooled export ZIPs older than the retention window and return the count removed."""

    spool = Path(directory) if directory is not None else Path(tempfile.gettempdir())
    cutoff = time.time() - max_age_seconds
    removed = 0
    for candidate in spool.glob(f"{EXPORT_TEMP_PREFIX}*{EXPORT_TEMP_SUFFIX}"):
        try:
            if candidate.is_file() and candidate.stat().st_mtime < cutoff:
                candidate.unlink(missing_ok=True)
                removed += 1
        except OSError:
            continue
    return removed


def extension_for_kind(kind: EvidenceKind | str) -> str:
    value = kind.value if isinstance(kind, EvidenceKind) else str(kind)
    return _KIND_EXTENSIONS.get(value, "bin")


def content_type_for_kind(kind: EvidenceKind | str) -> str:
    value = kind.value if isinstance(kind, EvidenceKind) else str(kind)
    return _KIND_CONTENT_TYPES.get(value, "application/octet-stream")


def artifact_entry_name(kind: EvidenceKind | str, sha256: str) -> str:
    value = kind.value if isinstance(kind, EvidenceKind) else str(kind)
    return f"artifacts/{value}/{sha256}.{extension_for_kind(value)}"


def manifest_entry_name(version: int) -> str:
    return f"manifests/v{version}.json"


@dataclass(frozen=True, slots=True)
class ArtifactExportEntry:
    kind: str
    sha256: str
    size: int
    captured_at: str
    entry: str


@dataclass(frozen=True, slots=True)
class ManifestExportEntry:
    version: int
    manifest_sha256: str
    prev_manifest_sha256: str | None
    created_at: str
    entry: str


def build_export_metadata(
    *,
    incident_id: str,
    exporter_id: str | None,
    exporter_email: str | None,
    exported_at: datetime,
    artifacts: Iterable[ArtifactExportEntry],
    manifests: Iterable[ManifestExportEntry],
) -> dict[str, Any]:
    return {
        "schema": 1,
        "incident_id": incident_id,
        "exported_at": format_rfc3339(exported_at),
        "exporter_id": exporter_id,
        "exporter_email": exporter_email,
        "manifests": [
            {
                "version": entry.version,
                "manifest_sha256": entry.manifest_sha256,
                "prev_manifest_sha256": entry.prev_manifest_sha256,
                "created_at": entry.created_at,
                "entry": entry.entry,
            }
            for entry in manifests
        ],
        "artifacts": [
            {
                "kind": entry.kind,
                "sha256": entry.sha256,
                "size": entry.size,
                "captured_at": entry.captured_at,
                "entry": entry.entry,
            }
            for entry in artifacts
        ],
    }


def verify_md_text(incident_id: str, latest_manifest_sha256: str | None) -> str:
    latest = latest_manifest_sha256 or "(none)"
    return (
        "# Verify this evidence export\n\n"
        f"Incident: `{incident_id}`\n\n"
        f"Latest manifest SHA-256 (as recorded in `export.json`): `{latest}`\n\n"
        "## Automated check\n\n"
        "From a checkout of the Aegis codebase (or any environment with its "
        "dependencies installed), run:\n\n"
        "    python -m aegis.evidence.verify path/to/export.zip\n\n"
        "Exit code 0 means every artifact and manifest hash matched and the "
        "manifest chain walked cleanly. A non-zero exit prints one line per "
        "failure naming the entry and the reason: `tampered` for a content or "
        "hash mismatch, `missing` for an absent entry (which reads as absence, "
        "for example after retention pruning, not as forgery), `chain_broken` "
        "when a manifest does not point at its predecessor, and `invalid` when "
        "the archive is structurally unreadable, exceeds a size or entry cap, "
        "or records an out-of-range manifest version.\n\n"
        "## What verification proves\n\n"
        "Verification proves the internal consistency of this archive: the "
        "manifest chain links correctly and every hash recorded in "
        "`export.json` and in the latest manifest matches the contents of "
        "this ZIP. It does not by itself prove authenticity. `export.json` "
        "is unsigned and can be rewritten consistently together with the "
        "entries it describes, so compare the latest manifest SHA-256 "
        "out-of-band against the value held by the API/DB before trusting "
        "this export; the value inside `export.json` is only the archive's "
        "own claim.\n\n"
        "`summary.pdf` and `VERIFY.md` are derived/process files: the "
        "verifier presence-checks them but does not hash-cover their "
        "contents, so their text is a convenience rendering of the hashed "
        "data, not evidence in itself.\n\n"
        "## Manual hash checks\n\n"
        "SHA-256 of a single file:\n\n"
        "    sha256sum artifacts/<kind>/<sha256>.<ext>\n"
        "    sha256sum manifests/v1.json\n\n"
        "PowerShell:\n\n"
        "    Get-FileHash artifacts\\<kind>\\<sha256>.<ext> -Algorithm SHA256\n"
        "    Get-FileHash manifests\\v1.json -Algorithm SHA256\n\n"
        "Compare each manifest's hash with `manifest_sha256` in `export.json`.\n\n"
        "## Walking the manifest chain\n\n"
        "1. Hash `manifests/v1.json`. Its `prev_manifest_sha256` must be null.\n"
        "2. For each later version, hash the previous manifest file and compare "
        "it with this version's `prev_manifest_sha256`.\n"
        "3. The last manifest's own SHA-256 must equal the latest "
        "`manifest_sha256` recorded in `export.json`.\n"
        "4. Every artifact listed in the latest manifest must exist in the ZIP "
        "at `artifacts/<kind>/<sha256>.<ext>` with a matching SHA-256 and size.\n"
    )


def _pdf_text(value: object) -> str:
    text = _CONTROL_CHARS.sub("", str(value))
    return escape(text, {'"': "&quot;"}).replace("\n", "<br/>")


def _register_fonts() -> tuple[str, str]:
    return "Helvetica", "Helvetica-Bold"


def build_summary_pdf(
    *,
    incident_id: str,
    status: str,
    severity: str,
    created_at: str,
    source_url: str | None,
    vip_names: list[str],
    explanation: str | None,
    threat_types: list[str],
    risk_score: float | None,
    snippet: str | None,
    events: list[str],
    artifacts: list[ArtifactExportEntry],
    manifests: list[ManifestExportEntry],
) -> bytes:
    """Build the summary PDF; all text is escaped for paragraph markup."""

    body_font, title_font = _register_fonts()
    styles = getSampleStyleSheet()
    normal = ParagraphStyle("aegis-normal", parent=styles["Normal"], fontName=body_font, fontSize=10, leading=14)
    heading = ParagraphStyle(
        "aegis-heading", parent=normal, fontName=title_font, fontSize=14, leading=18, spaceBefore=14, spaceAfter=6
    )
    title = ParagraphStyle("aegis-title", parent=heading, fontSize=18, leading=22, spaceBefore=0)

    story: list[Any] = [Paragraph("Aegis evidence summary", title)]
    detail_rows = [
        ["Incident ID", incident_id],
        ["Status", status],
        ["Severity", severity],
        ["Created at", created_at],
        ["Source URL", source_url or ""],
        ["Risk score", "" if risk_score is None else str(risk_score)],
        ["Threat types", ", ".join(threat_types)],
        ["VIPs", ", ".join(vip_names)],
    ]
    story.append(Paragraph("Incident", heading))
    story.append(
        Table(
            [[Paragraph(_pdf_text(left), normal), Paragraph(_pdf_text(right), normal)] for left, right in detail_rows],
            colWidths=[38 * mm, 122 * mm],
        )
    )
    story.append(Paragraph("Explanation", heading))
    story.append(Paragraph(_pdf_text(explanation or ""), normal))
    if snippet:
        story.append(Paragraph("Snippet", heading))
        story.append(Paragraph(_pdf_text(snippet), normal))

    story.append(Paragraph("Event timeline", heading))
    if events:
        for line in events:
            story.append(Paragraph(_pdf_text(line), normal))
    else:
        story.append(Paragraph("(no events)", normal))

    story.append(Paragraph("Artifacts", heading))
    artifact_rows: list[list[Any]] = [
        [Paragraph(_pdf_text(cell), normal) for cell in ("Kind", "SHA-256", "Size", "Captured at", "Entry")]
    ]
    for entry in artifacts:
        artifact_rows.append(
            [
                Paragraph(_pdf_text(entry.kind), normal),
                Paragraph(_pdf_text(entry.sha256), normal),
                Paragraph(_pdf_text(entry.size), normal),
                Paragraph(_pdf_text(entry.captured_at), normal),
                Paragraph(_pdf_text(entry.entry), normal),
            ]
        )
    story.append(Table(artifact_rows, colWidths=[24 * mm, 52 * mm, 14 * mm, 34 * mm, 36 * mm], repeatRows=1))

    story.append(Paragraph("Manifest chain", heading))
    manifest_rows: list[list[Any]] = [
        [Paragraph(_pdf_text(cell), normal) for cell in ("Version", "Manifest SHA-256", "Prev SHA-256", "Created at")]
    ]
    for manifest_entry in manifests:
        manifest_rows.append(
            [
                Paragraph(_pdf_text(manifest_entry.version), normal),
                Paragraph(_pdf_text(manifest_entry.manifest_sha256), normal),
                Paragraph(_pdf_text(manifest_entry.prev_manifest_sha256 or ""), normal),
                Paragraph(_pdf_text(manifest_entry.created_at), normal),
            ]
        )
    story.append(Table(manifest_rows, colWidths=[16 * mm, 52 * mm, 52 * mm, 40 * mm], repeatRows=1))
    story.append(Spacer(1, 6 * mm))
    story.append(Paragraph("Verify with VERIFY.md in this archive.", normal))

    table_style = TableStyle(
        [
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#999999")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]
    )
    for element in story:
        if isinstance(element, Table):
            element.setStyle(table_style)

    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm, bottomMargin=16 * mm
    )
    doc.build(story)
    return buffer.getvalue()


def _zip_info(entry: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(entry, date_time=_ZIP_EPOCH)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o600 << 16
    return info


def _entry_chunks(data: bytes | Iterable[bytes]) -> Iterator[bytes]:
    if isinstance(data, (bytes, bytearray, memoryview)):
        yield bytes(data)
        return
    yield from data


def _write_entry(archive: zipfile.ZipFile, entry: str, data: bytes | Iterable[bytes]) -> None:
    with archive.open(_zip_info(entry), "w") as stream:
        for chunk in _entry_chunks(data):
            stream.write(chunk)


def write_export_zip(
    destination: str | Path,
    *,
    summary_pdf: bytes,
    artifact_blobs: Iterable[tuple[str, bytes | Iterable[bytes]]],
    manifest_blobs: Iterable[tuple[str, bytes | Iterable[bytes]]],
    metadata: Mapping[str, Any],
) -> Path:
    """Write the export ZIP to ``destination`` and return the path."""

    import json as _json

    sweep_stale_export_files()
    path = Path(destination)
    manifests_meta = metadata.get("manifests") or []
    latest_sha = None
    if isinstance(manifests_meta, list) and manifests_meta:
        last = manifests_meta[-1]
        if isinstance(last, Mapping):
            latest = last.get("manifest_sha256")
            latest_sha = str(latest) if latest else None
    incident_id = str(metadata.get("incident_id") or "")
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(_zip_info("summary.pdf"), summary_pdf)
        for entry, blob in artifact_blobs:
            _write_entry(archive, entry, blob)
        for entry, blob in manifest_blobs:
            _write_entry(archive, entry, blob)
        metadata_bytes = _json.dumps(metadata, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        archive.writestr(_zip_info("export.json"), metadata_bytes)
        archive.writestr(_zip_info("VERIFY.md"), verify_md_text(incident_id, latest_sha))
    return path


def format_timestamp(value: datetime | str | None) -> str:
    if value is None:
        return ""
    return format_rfc3339(value)
