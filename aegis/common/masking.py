"""Conservative masking of sensitive values in alert text (D-07)."""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.common.models.reference import VIP

MASK = "[masked]"
REDACTED_VIP = "[other VIP]"

_EMAIL = re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]{2,}")
_AADHAAR_GROUPED = re.compile(r"(?<!\d)\d{4}[\s\-]\d{4}[\s\-]\d{4}(?!\d)")
_AADHAAR_PLAIN = re.compile(r"(?<!\d)\d{12}(?!\d)")
_PAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Za-z0-9])", re.IGNORECASE)
_PHONE_GENERIC = re.compile(r"(?<![\d+])\+?\(?\d[\d\s.\-()/]*\d(?!\d)")
_DIGIT_RUN = re.compile(r"(?<!\d)\d{6,}(?!\d)")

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
    """Mask emails, phones, Aadhaar/PAN-format strings, and long digit runs."""

    masked = _EMAIL.sub(MASK, text)
    masked = _AADHAAR_GROUPED.sub(MASK, masked)
    masked = _AADHAAR_PLAIN.sub(MASK, masked)
    masked = _PAN.sub(MASK, masked)
    masked = _PHONE_GENERIC.sub(_mask_phone_match, masked)
    return _DIGIT_RUN.sub(MASK, masked)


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
    longest name wins at every position, so a hidden name that starts with a
    visible one cannot eat the name of a VIP the reader may see, and a
    hidden name that extends a visible one is redacted instead.
    """

    if not text:
        return text
    hidden = {name.strip() for name in hidden_names if name and name.strip()}
    visible = {name.strip() for name in visible_names if name and name.strip()}
    names = sorted(hidden | visible, key=len, reverse=True)
    if not names:
        return text
    pattern = re.compile(rf"(?<!\w)({'|'.join(re.escape(name) for name in names)})(?!\w)", re.IGNORECASE)
    hidden_keys = {name.lower() for name in hidden}

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        return REDACTED_VIP if name.lower() in hidden_keys else name

    return pattern.sub(replace, text)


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
