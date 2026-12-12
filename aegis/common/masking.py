"""Conservative masking of sensitive values in alert text (D-07)."""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.common.models.reference import VIP
from aegis.common.patterns import (
    AADHAAR_GROUPED_PATTERN,
    AADHAAR_PLAIN_PATTERN,
    EMAIL_PATTERN,
    INDIAN_MOBILE_PATTERN,
    PAN_PATTERN,
)

MASK = "[masked]"
REDACTED_VIP = "[other VIP]"

_EMAIL = re.compile(EMAIL_PATTERN)
_AADHAAR_GROUPED = re.compile(AADHAAR_GROUPED_PATTERN)
_AADHAAR_PLAIN = re.compile(AADHAAR_PLAIN_PATTERN)
_PAN = re.compile(rf"(?<![A-Za-z0-9]){PAN_PATTERN}(?![A-Za-z0-9])", re.IGNORECASE)
_PHONE_GENERIC = re.compile(r"(?<![\d+])\+?\(?\d[\d\s.\-()/]*\d(?!\d)")
_DIGIT_RUN = re.compile(r"(?<!\d)\d{6,}(?!\d)")
_INDIAN_MOBILE = re.compile(rf"(?<![0-9A-Za-z]){INDIAN_MOBILE_PATTERN}(?![0-9A-Za-z])")
_NON_DIGITS = re.compile(r"\D+")

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,255}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,255}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,48}\b"),
    re.compile(r"-{5}BEGIN [A-Z0-9 ]{0,30}PRIVATE KEY-{5}"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{10,99}\b"),
    re.compile(r"\bSG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{16,64}\b"),
    re.compile(r"\bSK[0-9a-fA-F]{32}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,512}\.[A-Za-z0-9_-]{10,512}\.[A-Za-z0-9_-]{10,512}\b"),
)

MIN_PHONE_DIGITS = 7
MAX_CONTIGUOUS_PHONE_DIGITS = 15


def _mask_phone_match(match: re.Match[str]) -> str:
    text = match.group(0)
    digits = sum(character.isdigit() for character in text)
    separated = any(not character.isdigit() and character != "+" for character in text)
    if separated:
        return MASK if digits >= MIN_PHONE_DIGITS else text
    return MASK if MIN_PHONE_DIGITS <= digits <= MAX_CONTIGUOUS_PHONE_DIGITS else text


def mask_text(text: str) -> str:
    """Mask secrets, emails, phones, Aadhaar/PAN-format strings, and long digit runs."""

    masked = text
    for pattern in _SECRET_PATTERNS:
        masked = pattern.sub(MASK, masked)
    masked = _EMAIL.sub(MASK, masked)
    masked = _AADHAAR_GROUPED.sub(MASK, masked)
    masked = _AADHAAR_PLAIN.sub(MASK, masked)
    masked = _PAN.sub(MASK, masked)
    masked = _PHONE_GENERIC.sub(_mask_phone_match, masked)
    return _DIGIT_RUN.sub(MASK, masked)


def _preview_chars(value: str) -> str:
    if len(value) <= 4:
        return "XX"
    if len(value) <= 8:
        return f"{value[:1]}{'X' * max(2, len(value) - 2)}{value[-1:]}"
    return f"{value[:2]}{'X' * (len(value) - 4)}{value[-2:]}"


def _preview_email_match(match: re.Match[str]) -> str:
    local, separator, domain = match.group(0).partition("@")
    if separator and domain:
        return f"{local[:1]}***@{domain}"
    return MASK


def _preview_aadhaar_match(match: re.Match[str]) -> str:
    return _preview_chars(_NON_DIGITS.sub("", match.group(0)))


def _preview_mobile_match(match: re.Match[str]) -> str:
    return _preview_chars(_NON_DIGITS.sub("", match.group(0))[-10:])


def _mask_overlong_phone_match(match: re.Match[str]) -> str:
    digits = sum(character.isdigit() for character in match.group(0))
    return MASK if digits > 12 else match.group(0)


def mask_text_preview(text: str) -> str:
    """Preview-grade masking for alert snippets.

    Secrets are fully masked; emails, Aadhaar/PAN-format strings, and Indian
    mobiles keep a partial preview (for example ``98XXXXXX21``); every other
    phone-shaped or long digit run is fully masked.
    """

    masked = text
    for pattern in _SECRET_PATTERNS:
        masked = pattern.sub(MASK, masked)
    masked = _EMAIL.sub(_preview_email_match, masked)
    masked = _PHONE_GENERIC.sub(_mask_overlong_phone_match, masked)
    masked = _AADHAAR_GROUPED.sub(_preview_aadhaar_match, masked)
    masked = _AADHAAR_PLAIN.sub(_preview_aadhaar_match, masked)
    masked = _PAN.sub(lambda match: _preview_chars(match.group(0)), masked)
    masked = _INDIAN_MOBILE.sub(_preview_mobile_match, masked)
    masked = _PHONE_GENERIC.sub(_mask_phone_match, masked)
    return _DIGIT_RUN.sub(MASK, masked)


def _name_occurrences(text: str, name: str) -> list[tuple[int, int]]:
    """Every occurrence of the name in the text, the overlapping ones included.

    The name is wrapped in a lookahead so the search advances one character
    at a time and an occurrence that starts inside another one is found too.
    The captured group gives the exact span of the match.

    The match follows the case rules of the regex engine, which equate more
    characters than a case fold does, so the search cannot be narrowed down
    by a case folded containment check.
    """

    pattern = re.compile(rf"(?<!\w)(?=({re.escape(name)})(?!\w))", re.IGNORECASE)
    return [(match.start(1), match.end(1)) for match in pattern.finditer(text)]


def _cluster_is_hidden(cluster: list[tuple[int, int, bool]]) -> bool:
    """Whether a cluster of overlapping names carries a name that is hidden.

    A hidden name that a visible name covers keeps the visible name, while a
    hidden name that reaches outside every visible name of the cluster hides
    the whole cluster.
    """

    hidden_spans = [(start, end) for start, end, is_hidden in cluster if is_hidden]
    visible_spans = [(start, end) for start, end, is_hidden in cluster if not is_hidden]
    for start, end in hidden_spans:
        if not any(visible_start <= start and end <= visible_end for visible_start, visible_end in visible_spans):
            return True
    return False


def redact_vip_names(
    text: str | None,
    hidden_names: Iterable[str],
    visible_names: Iterable[str] = (),
) -> str | None:
    """Replace the names of VIPs the reader may not see with a neutral label.

    The longest names are replaced first so a name that contains another one
    leaves no fragment behind, matches respect word boundaries so a name
    inside a longer word survives, and matching ignores case so a rendered
    name in another case is redacted too.

    The names the reader may see are matched in the same pass and kept. The
    occurrences are collected first, the overlapping ones included, and the
    names that overlap are read as one cluster: a hidden name that a visible
    name covers keeps the visible name, while a hidden name that reaches
    outside every visible name of its cluster hides the whole cluster. A
    single substitution would miss a hidden name that starts inside a
    visible one, because the visible match consumes it.
    """

    if not text:
        return text
    hidden = {name.strip() for name in hidden_names if name and name.strip()}
    visible = {name.strip() for name in visible_names if name and name.strip()}
    if not hidden:
        return text
    intervals: list[tuple[int, int, bool]] = []
    for name in hidden:
        intervals.extend((start, end, True) for start, end in _name_occurrences(text, name))
    for name in visible:
        intervals.extend((start, end, False) for start, end in _name_occurrences(text, name))
    if not intervals:
        return text

    intervals.sort()
    clusters: list[tuple[int, int, list[tuple[int, int, bool]]]] = []
    for interval in intervals:
        if clusters and interval[0] < clusters[-1][1]:
            start, end, members = clusters[-1]
            members.append(interval)
            clusters[-1] = (start, max(end, interval[1]), members)
        else:
            clusters.append((interval[0], interval[1], [interval]))

    parts: list[str] = []
    cursor = 0
    for start, end, members in clusters:
        parts.append(text[cursor:start])
        parts.append(REDACTED_VIP if _cluster_is_hidden(members) else text[start:end])
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


def scoped_vip_names(session: Session, allowed_vip_ids: set[uuid.UUID] | None) -> tuple[list[str], list[str]]:
    """Return the names of the VIPs a reader may not see and may see.

    The names come from the whole VIP table, not from the links of one
    incident: an explanation names every VIP an item links, while an
    incident links only the VIPs that scored at or above the incident
    threshold, so the explanation of an incident can name a VIP the incident
    does not link. Every VIP outside the allowed set is therefore hidden,
    and the allowed ones are kept.

    ``None`` means the reader may see every VIP: nothing is hidden and
    nothing has to be kept.
    """

    if allowed_vip_ids is None:
        return [], []
    rows = list(session.execute(select(VIP.id, VIP.name)))
    hidden = [name for vip_id, name in rows if vip_id not in allowed_vip_ids]
    visible = [name for vip_id, name in rows if vip_id in allowed_vip_ids]
    return hidden, visible
