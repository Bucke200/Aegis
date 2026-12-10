"""Shared helpers for reading stored alert renders."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def alert_entries(rendered: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Return the per-alert renders inside a single or bundled render."""

    entries = rendered.get("alerts")
    if isinstance(entries, list) and entries and all(isinstance(entry, Mapping) for entry in entries):
        return list(entries)
    return [rendered]


def is_digest(rendered: Mapping[str, Any]) -> bool:
    """Whether a stored render bundles more than one alert entry point."""

    return rendered.get("kind") == "digest" or isinstance(rendered.get("alerts"), list)


def title_for(rendered: Mapping[str, Any]) -> str:
    """The subject or heading for a stored render."""

    title = rendered.get("title")
    if isinstance(title, str) and title.strip():
        return title
    entries = alert_entries(rendered)
    first_title = entries[0].get("title") if entries else None
    if isinstance(first_title, str) and first_title.strip():
        return first_title
    return "Aegis alert"


def entry_lines(entry: Mapping[str, Any]) -> list[str]:
    """Plain-text lines describing one alert entry."""

    lines: list[str] = []
    title = entry.get("title")
    if isinstance(title, str) and title.strip():
        lines.append(title)
    severity = entry.get("severity")
    vip_names = entry.get("vip_names")
    threat_types = entry.get("threat_types")
    details: list[str] = []
    if isinstance(severity, str) and severity:
        details.append(f"Severity: {severity}")
    if isinstance(vip_names, list) and vip_names:
        details.append(f"VIP: {', '.join(str(name) for name in vip_names)}")
    if isinstance(threat_types, list) and threat_types:
        details.append(f"Threat types: {', '.join(str(item) for item in threat_types)}")
    if details:
        lines.append(" · ".join(details))
    for key in ("summary", "explanation"):
        value = entry.get(key)
        if isinstance(value, str) and value.strip() and value not in lines:
            lines.append(value)
            break
    snippet = entry.get("snippet")
    if isinstance(snippet, str) and snippet.strip():
        lines.append(f"Snippet: {snippet}")
    platform = entry.get("platform")
    detected_at = entry.get("detected_at")
    meta: list[str] = []
    if isinstance(platform, str) and platform:
        meta.append(f"Platform: {platform}")
    if isinstance(detected_at, str) and detected_at:
        meta.append(f"Detected: {detected_at}")
    if meta:
        lines.append(" · ".join(meta))
    dashboard_url = entry.get("dashboard_url")
    if isinstance(dashboard_url, str) and dashboard_url:
        lines.append(f"Open in Aegis: {dashboard_url}")
    return lines
