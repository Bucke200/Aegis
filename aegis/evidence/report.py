"""Impersonation report PDF construction.

The caller applies scope redaction and masking before handing text over, as
with the WP-09 export summary. Avatar thumbnails are decoded under byte and
pixel caps and re-encoded as bounded PNGs; any failure yields a text fallback
instead of failing the report.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from io import BytesIO
from typing import Any

import filetype
from PIL import Image
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Image as ReportImage
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from aegis.common.media_types import ALLOWED_IMAGE_CONTENT_TYPES
from aegis.evidence.export import ArtifactExportEntry, ManifestExportEntry, _pdf_text, _register_fonts

AVATAR_THUMBNAIL_MAX_DIMENSION = 256
AVATAR_MAX_PIXELS = 25_000_000
COMPONENT_NAMES = ("handle", "display_name", "avatar", "bio", "metadata")


@dataclass(frozen=True, slots=True)
class ProfileReport:
    handle: str | None
    display_name: str | None
    bio: str | None
    followers: int | None
    following: int | None
    verified: bool | None
    created_at: str | None
    verified_at: str | None = None
    self_labels: tuple[str, ...] = ()
    profile_url: str | None = None
    avatar_thumbnail: bytes | None = None
    avatar_fallback: str = ""


@dataclass(frozen=True, slots=True)
class AttachedItemReport:
    url: str | None
    posted_at: str | None
    item_risk: float | None
    snippet: str | None


@dataclass(frozen=True, slots=True)
class DetectionReport:
    detector: str
    model_version: str
    score: float | None
    label: str | None
    spans: tuple[Any, ...] = ()
    details: Mapping[str, Any] | None = None


def avatar_fallback_label(display_name: str | None, handle: str | None) -> str:
    words = [word for word in (display_name or "").split() if word]
    initials = "".join(word[0].upper() for word in words[:2])
    if initials:
        return initials
    cleaned = (handle or "").strip().lstrip("@")
    if cleaned:
        return cleaned[:2].upper()
    return "?"


def avatar_thumbnail(
    data: bytes | None,
    *,
    max_bytes: int,
    max_pixels: int = AVATAR_MAX_PIXELS,
    max_dimension: int = AVATAR_THUMBNAIL_MAX_DIMENSION,
) -> bytes | None:
    if not data or len(data) > max_bytes:
        return None
    kind = filetype.guess(data)
    if kind is None or str(kind.mime) not in ALLOWED_IMAGE_CONTENT_TYPES:
        return None
    try:
        with Image.open(BytesIO(data)) as image:
            width, height = image.size
            if width * height > max_pixels:
                return None
            image.load()
            converted = image.convert("RGBA") if image.mode in {"P", "PA", "RGBA", "LA"} else image.convert("RGB")
            converted.thumbnail((max_dimension, max_dimension), Image.Resampling.LANCZOS)
            buffer = BytesIO()
            converted.save(buffer, format="PNG")
            return buffer.getvalue()
    except Exception:
        return None


def _value(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _span_lines(spans: Iterable[Any]) -> list[str]:
    lines: list[str] = []
    for span in spans:
        text: object = None
        if isinstance(span, Mapping):
            text = span.get("text") or span.get("value")
        elif isinstance(span, str):
            text = span
        if text:
            lines.append(f'"{text}"')
    return lines


def _avatar_cell(profile: ProfileReport, normal: ParagraphStyle) -> Any:
    thumb = profile.avatar_thumbnail
    if thumb:
        try:
            with Image.open(BytesIO(thumb)) as image:
                width, height = image.size
            max_side = 16 * mm
            scale = min(max_side / max(width, 1), max_side / max(height, 1), 1.0)
            return ReportImage(BytesIO(thumb), width=width * scale, height=height * scale)
        except Exception:
            pass
    fallback = profile.avatar_fallback or avatar_fallback_label(profile.display_name, profile.handle)
    return Paragraph(_pdf_text(f"Avatar unavailable ({fallback})"), normal)


def build_report_pdf(
    *,
    incident_id: str,
    subject_vip: str | None,
    suspect_handle: str | None,
    severity: str,
    risk_score: float | None,
    status: str,
    created_at: str,
    confirmed_by: str | None,
    confirmed_at: str | None,
    generated_at: str,
    suspect: ProfileReport,
    officials: Sequence[ProfileReport],
    detection: DetectionReport | None,
    attached_items: Sequence[AttachedItemReport],
    artifacts: Sequence[ArtifactExportEntry],
    manifests: Sequence[ManifestExportEntry],
) -> bytes:
    body_font, title_font = _register_fonts()
    styles = getSampleStyleSheet()
    normal = ParagraphStyle("aegis-normal", parent=styles["Normal"], fontName=body_font, fontSize=10, leading=14)
    heading = ParagraphStyle(
        "aegis-heading", parent=normal, fontName=title_font, fontSize=14, leading=18, spaceBefore=14, spaceAfter=6
    )
    title = ParagraphStyle("aegis-title", parent=heading, fontSize=18, leading=22, spaceBefore=0)

    def para(value: object) -> Paragraph:
        return Paragraph(_pdf_text(_value(value)), normal)

    story: list[Any] = [Paragraph("Aegis impersonation report", title)]
    detail_rows = [
        ["Incident ID", incident_id],
        ["Subject VIP", subject_vip or ""],
        ["Suspect handle", suspect_handle or ""],
        ["Severity", severity],
        ["Risk score", "" if risk_score is None else str(risk_score)],
        ["Status", status],
        ["Created at", created_at],
    ]
    if confirmed_by:
        detail_rows.append(["Confirmed by", confirmed_by])
    if confirmed_at:
        detail_rows.append(["Confirmed at", confirmed_at])
    detail_rows.append(["Generated at", generated_at])
    story.append(Paragraph("Incident", heading))
    story.append(Table([[para(left), para(right)] for left, right in detail_rows], colWidths=[38 * mm, 122 * mm]))

    story.append(Paragraph("Suspect and official profiles", heading))
    for official in officials:
        story.append(Paragraph(_pdf_text(f"Official profile: {official.handle or ''}"), heading))
        rows: list[list[Any]] = [
            [para("Field"), para("Suspect"), para("Official")],
            [para("Avatar"), _avatar_cell(suspect, normal), _avatar_cell(official, normal)],
            [para("Handle"), para(suspect.handle), para(official.handle)],
            [para("Display name"), para(suspect.display_name), para(official.display_name)],
            [para("Bio"), para(suspect.bio), para(official.bio)],
            [para("Followers"), para(suspect.followers), para(official.followers)],
            [para("Following"), para(suspect.following), para(official.following)],
            [para("Verified"), para(suspect.verified), para(official.verified)],
            [para("Account created"), para(suspect.created_at), para("")],
            [para("Record added"), para(""), para(official.created_at)],
            [para("Verified at"), para(suspect.verified_at), para(official.verified_at)],
            [para("Self-labels"), para(", ".join(suspect.self_labels)), para(", ".join(official.self_labels))],
            [para("Profile URL"), para(suspect.profile_url), para(official.profile_url)],
        ]
        story.append(Table(rows, colWidths=[35 * mm, 62 * mm, 63 * mm], repeatRows=1))
    if not officials:
        story.append(Paragraph(_pdf_text("(no official accounts recorded for the subject VIP)"), normal))
        rows_no_official: list[list[Any]] = [
            [para("Field"), para("Suspect")],
            [para("Avatar"), _avatar_cell(suspect, normal)],
            [para("Handle"), para(suspect.handle)],
            [para("Display name"), para(suspect.display_name)],
            [para("Bio"), para(suspect.bio)],
            [para("Followers"), para(suspect.followers)],
            [para("Following"), para(suspect.following)],
            [para("Verified"), para(suspect.verified)],
            [para("Account created"), para(suspect.created_at)],
            [para("Self-labels"), para(", ".join(suspect.self_labels))],
            [para("Profile URL"), para(suspect.profile_url)],
        ]
        story.append(Table(rows_no_official, colWidths=[35 * mm, 125 * mm], repeatRows=1))

    story.append(Paragraph("Component scores", heading))
    details: Mapping[str, Any] = detection.details if detection is not None and detection.details else {}
    components_raw = details.get("components")
    components: Mapping[str, Any] = components_raw if isinstance(components_raw, Mapping) else {}
    weights_raw = details.get("weights")
    weights_text = ""
    if isinstance(weights_raw, Mapping):
        weights_text = ", ".join(f"{name}={_value(weights_raw[name])}" for name in sorted(weights_raw, key=str))
    component_rows = [[para(name), para(components.get(name))] for name in COMPONENT_NAMES]
    component_rows.extend(
        [
            [para("prescreen_score"), para(details.get("prescreen_score"))],
            [para("discount"), para(details.get("discount"))],
            [para("threshold"), para(details.get("threshold"))],
            [para("weights"), para(weights_text)],
            [para("state"), para(details.get("state"))],
            [para("vip_config_version"), para(details.get("vip_config_version"))],
        ]
    )
    story.append(
        Table([[para("Component"), para("Value")], *component_rows], colWidths=[38 * mm, 122 * mm], repeatRows=1)
    )

    story.append(Paragraph("Detection summary", heading))
    if detection is None:
        story.append(Paragraph(_pdf_text("(no impersonation detection recorded)"), normal))
    else:
        detection_rows = [
            ["Detector", detection.detector],
            ["Model version", detection.model_version],
            ["Score", "" if detection.score is None else str(detection.score)],
            ["Label", detection.label or ""],
        ]
        story.append(
            Table([[para(left), para(right)] for left, right in detection_rows], colWidths=[38 * mm, 122 * mm])
        )
        span_lines = _span_lines(detection.spans)
        if span_lines:
            story.append(Paragraph("Matched spans", heading))
            for line in span_lines:
                story.append(Paragraph(_pdf_text(line), normal))

    story.append(Paragraph("Attached items", heading))
    if attached_items:
        attached_rows: list[list[Any]] = [[para(cell) for cell in ("URL", "Posted at", "Item risk", "Snippet")]]
        for attached in attached_items:
            attached_rows.append(
                [
                    para(attached.url),
                    para(attached.posted_at),
                    para(attached.item_risk),
                    para(attached.snippet),
                ]
            )
        story.append(Table(attached_rows, colWidths=[52 * mm, 32 * mm, 18 * mm, 58 * mm], repeatRows=1))
    else:
        story.append(Paragraph(_pdf_text("(no attached items)"), normal))

    story.append(Paragraph("Evidence inventory", heading))
    counts = Counter(entry.kind for entry in artifacts)
    inventory_rows: list[list[Any]] = [[para("Kind"), para("Count")]]
    for kind in sorted(counts):
        inventory_rows.append([para(kind), para(counts[kind])])
    inventory_rows.append([para("Total artifacts"), para(len(artifacts))])
    inventory_rows.append([para("Manifests"), para(len(manifests))])
    latest_sha = manifests[-1].manifest_sha256 if manifests else ""
    inventory_rows.append([para("Latest manifest SHA-256"), para(latest_sha)])
    story.append(Table(inventory_rows, colWidths=[52 * mm, 108 * mm], repeatRows=1))
    story.append(Spacer(1, 6 * mm))
    story.append(Paragraph("Verify this package with VERIFY.md in this archive.", normal))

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
