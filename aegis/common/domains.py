"""Canonical domain form shared by the API and the detectors."""

from __future__ import annotations

import idna


def _canonical_label(label: str) -> str:
    """Return the one stored form of one domain label.

    A unicode label is IDNA-encoded with UTS-46, so ``faß`` becomes
    ``xn--fa-hia``. An ASCII ``xn--`` label is decoded and re-encoded,
    so only the canonical punycode of a label survives and a malformed
    A-label is rejected. Any other ASCII label is returned unchanged.
    """

    if not label.isascii():
        try:
            return idna.encode(label, uts46=True).decode("ascii")
        except (UnicodeError, ValueError) as error:
            raise ValueError(f"invalid domain label {label!r}") from error
    if not label.startswith("xn--"):
        return label
    try:
        decoded = idna.decode(label)
        encoded = idna.encode(decoded, uts46=True).decode("ascii")
    except (UnicodeError, ValueError) as error:
        raise ValueError(f"invalid domain label {label!r}") from error
    if encoded.lower() != label.lower():
        raise ValueError(f"invalid domain label {label!r}")
    return encoded


def canonical_domain(value: str) -> str:
    """Return the one stored form of a VIP domain, or raise ``ValueError``.

    Canonicalisation is strip, lowercase, drop one trailing dot, then
    IDNA-encode each label with UTS-46 (``idna`` package), so a domain
    and its unicode or punycode spelling share one stored form. Empty
    input, schemes, ports, paths, queries, fragments, userinfo,
    whitespace anywhere, underscores, empty or over-long labels,
    leading/trailing hyphens, malformed ``xn--`` labels, and totals
    over 253 characters are rejected. Create, list-compare, and delete
    all go through this helper so a stored punycode domain can be
    addressed by its unicode, upper-case, or trailing-dot form.
    """

    candidate = value.strip().lower()
    if not candidate:
        raise ValueError("domain must not be empty")
    if any(char.isspace() for char in candidate):
        raise ValueError("domain must not contain whitespace")
    if any(char in candidate for char in ("/", "?", "#", "@", ":", "_")):
        raise ValueError("domain must be a bare host name without scheme, port, path, query, fragment, or userinfo")
    candidate = candidate.removesuffix(".")
    if not candidate:
        raise ValueError("domain must not be empty")
    labels: list[str] = []
    for label in candidate.split("."):
        if not label:
            raise ValueError("domain labels must not be empty")
        encoded = _canonical_label(label)
        if not encoded or len(encoded) > 63:
            raise ValueError("domain labels must be between 1 and 63 characters")
        if encoded.startswith("-") or encoded.endswith("-"):
            raise ValueError("domain labels must not start or end with a hyphen")
        if not all(char.isascii() and (char.isalnum() or char == "-") for char in encoded):
            raise ValueError("domain labels may only contain letters, digits, and hyphens")
        labels.append(encoded)
    canonical = ".".join(labels)
    if len(canonical) > 253:
        raise ValueError("domain must be at most 253 characters")
    return canonical
