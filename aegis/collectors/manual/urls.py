"""URL normalization, kind detection, and static checks for manual submissions.

The canonical ``platform_item_id`` for a manual item is its normalized URL,
and the dedup key is ``compute_dedup_key(Source.MANUAL, platform_item_id)``.
Changing the normalization rules therefore changes dedup keys for already
submitted URLs; the tracking-parameter list below is part of that contract.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import idna

from aegis.common.config import Settings, get_settings
from aegis.common.logging import get_logger
from aegis.common.models.enums import Source, SubmissionKind
from aegis.common.safe_fetch import (
    BLOCKED_NETWORKS,
    _parse_numeric_host,
    _parse_ports,
    _unwrap_ipv4_embedded,
)
from aegis.common.schemas import compute_dedup_key
from aegis.common.text import has_control_chars

TRACKING_QUERY_PARAMS = frozenset({"fbclid", "gclid"})
BLOCKED_HOSTS = frozenset({"x.com", "twitter.com", "instagram.com", "facebook.com", "linkedin.com"})

_TELEGRAM_HOSTS = frozenset({"t.me", "www.t.me", "telegram.me", "www.telegram.me"})
_TELEGRAM_RESERVED_SEGMENTS = frozenset({"joinchat", "login"})
_GITHUB_HOSTS = frozenset({"github.com", "www.github.com"})
_GIST_HOSTS = frozenset({"gist.github.com"})
_GITHUB_RESERVED = frozenset(
    {
        "about",
        "blog",
        "enterprise",
        "events",
        "explore",
        "features",
        "issues",
        "login",
        "marketplace",
        "new",
        "notifications",
        "orgs",
        "pricing",
        "pulls",
        "search",
        "security",
        "settings",
        "signup",
        "topics",
        "trending",
        "users",
    }
)
_DEFAULT_PORTS = {"http": 80, "https": 443}
_INVALID_URL = "invalid URL"
_NOT_ALLOWED = "URL is not allowed"
_UNICODE_DOTS = str.maketrans({0x2024: ".", 0x3002: ".", 0xFE52: ".", 0xFF0E: ".", 0xFF61: "."})
_log = get_logger(__name__)


def _idna_encode(host: str) -> str | None:
    """Return the IDNA form of a host, or None when it cannot be encoded."""

    try:
        return idna.encode(host, uts46=True).decode("ascii")
    except (UnicodeError, ValueError):
        return None


def _translated_host(host: str) -> str:
    """Return the host with its unicode dots replaced, lowercased, and without trailing dots."""

    return host.translate(_UNICODE_DOTS).lower().rstrip(".")


def canonical_host(host: str) -> str:
    """Return the one canonical form of a hostname.

    Unicode dot separators (U+2024, U+3002, U+FE52, U+FF0E, U+FF61) become
    ASCII dots and trailing dots are dropped, so ``x。com`` and ``x.com.``
    name the same host as ``x.com``. The host is then encoded with
    UTS 46, so the fullwidth and the other mapped spellings of a host
    name collapse to the ASCII or the punycode form: ``ｘ.com`` names the
    same host as ``x.com``. A host that cannot be encoded keeps its
    translated form, so this helper never raises.
    """

    translated = _translated_host(host)
    encoded = _idna_encode(translated)
    return translated if encoded is None else encoded


def normalize_url(url: str) -> str:
    """Return the canonical form of ``url`` for storage and dedup."""

    candidate = url.strip()
    if not candidate or any(char.isspace() for char in candidate):
        raise ValueError(_INVALID_URL)
    try:
        split = urlsplit(candidate)
        host = split.hostname
        port = split.port
    except ValueError as exc:
        raise ValueError(_INVALID_URL) from exc
    if not host:
        raise ValueError(_INVALID_URL)
    scheme = split.scheme.lower()
    host = canonical_host(host)
    if not host:
        raise ValueError(_INVALID_URL)
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != _DEFAULT_PORTS.get(scheme):
        netloc = f"{netloc}:{port}"
    query = urlencode(
        [
            (key, value)
            for key, value in parse_qsl(split.query, keep_blank_values=True)
            if not key.lower().startswith("utm_") and key.lower() not in TRACKING_QUERY_PARAMS
        ]
    )
    return urlunsplit((scheme, netloc, split.path or "/", query, ""))


def host_of(url: str) -> str:
    """Return the canonical host of ``url``, or an empty string."""

    try:
        return canonical_host(urlsplit(url).hostname or "")
    except ValueError:
        return ""


def path_segments(url: str) -> tuple[str, ...]:
    """Return the non-empty path segments of ``url``."""

    try:
        return tuple(segment for segment in urlsplit(url).path.split("/") if segment)
    except ValueError:
        return ()


def is_blocked_host(host: str) -> bool:
    """Return whether ``host`` is a terms-blocked host that is never fetched."""

    lowered = canonical_host(host)
    return any(lowered == blocked or lowered.endswith(f".{blocked}") for blocked in BLOCKED_HOSTS)


def is_reserved_profile_segment(segment: str) -> bool:
    """Return whether a path segment names an invite or a login page.

    Telegram invite links (``t.me/+token``) and the join and login pages
    name no profile, so they must not become a handle or an author.
    """

    return segment.startswith("+") or segment.lower() in _TELEGRAM_RESERVED_SEGMENTS


def is_reserved_profile_url(url: str) -> bool:
    """Return whether the URL points at a Telegram invite or a login page.

    The preview form names the channel in its second segment, so that is
    the segment the reserved check looks at there.
    """

    if host_of(url) not in _TELEGRAM_HOSTS:
        return False
    segments = path_segments(url)
    if not segments:
        return False
    if segments[0] == "s":
        return len(segments) > 1 and is_reserved_profile_segment(segments[1])
    return is_reserved_profile_segment(segments[0])


def platform_item_id(normalized_url: str) -> str:
    """Return the canonical platform item id for a manual submission."""

    return normalized_url


def dedup_key_for(normalized_url: str) -> str:
    """Return the dedup key for a normalized manual submission URL."""

    return compute_dedup_key(Source.MANUAL, platform_item_id(normalized_url))


def detect_kind(normalized_url: str) -> SubmissionKind:
    """Classify a normalized URL as a post, a profile, or unknown."""

    try:
        return _detect_kind(normalized_url)
    except ValueError:
        return SubmissionKind.UNKNOWN


def _detect_kind(normalized_url: str) -> SubmissionKind:
    host = host_of(normalized_url)
    segments = path_segments(normalized_url)
    if host in _TELEGRAM_HOSTS:
        if segments and is_reserved_profile_segment(segments[0]):
            return SubmissionKind.UNKNOWN
        if segments and segments[0] == "s":
            if len(segments) >= 3 and segments[2].isdigit():
                return SubmissionKind.POST
            return SubmissionKind.UNKNOWN
        if len(segments) >= 2 and segments[1].isdigit():
            return SubmissionKind.POST
        if len(segments) == 1:
            return SubmissionKind.PROFILE
        return SubmissionKind.UNKNOWN
    if host in _GIST_HOSTS:
        if len(segments) >= 2:
            return SubmissionKind.POST
        if segments and _looks_like_gist_id(segments[0]):
            return SubmissionKind.POST
        if segments:
            return SubmissionKind.PROFILE
        return SubmissionKind.UNKNOWN
    if host in _GITHUB_HOSTS:
        if len(segments) >= 4 and segments[2] == "blob":
            return SubmissionKind.POST
        if len(segments) == 1 and segments[0].lower() not in _GITHUB_RESERVED:
            return SubmissionKind.PROFILE
        return SubmissionKind.UNKNOWN
    if host in {"x.com", "www.x.com", "twitter.com", "www.twitter.com", "mobile.twitter.com"}:
        if len(segments) >= 3 and segments[1] == "status":
            return SubmissionKind.POST
        if len(segments) == 1:
            return SubmissionKind.PROFILE
        return SubmissionKind.UNKNOWN
    if host == "instagram.com" or host.endswith(".instagram.com"):
        if segments and segments[0] in {"p", "reel", "reels"}:
            return SubmissionKind.POST
        if len(segments) == 1:
            return SubmissionKind.PROFILE
        return SubmissionKind.UNKNOWN
    if host == "facebook.com" or host.endswith(".facebook.com"):
        if segments and segments[0] in {"posts", "watch", "reel", "share"}:
            return SubmissionKind.POST
        if segments and segments[0] == "profile.php":
            return SubmissionKind.PROFILE
        if len(segments) == 1:
            return SubmissionKind.PROFILE
        return SubmissionKind.UNKNOWN
    if host == "linkedin.com" or host.endswith(".linkedin.com"):
        if len(segments) >= 2 and segments[0] == "in":
            return SubmissionKind.PROFILE
        if segments and segments[0] == "posts":
            return SubmissionKind.POST
    return SubmissionKind.UNKNOWN


def profile_handle(normalized_url: str) -> str | None:
    """Return the handle named by a profile or post URL, when the path names one."""

    try:
        return _profile_handle(normalized_url)
    except ValueError:
        return None


def _profile_handle(normalized_url: str) -> str | None:
    host = host_of(normalized_url)
    segments = path_segments(normalized_url)
    if not segments:
        return None
    if host in _TELEGRAM_HOSTS:
        if is_reserved_profile_segment(segments[0]):
            return None
        if segments[0] == "s":
            if len(segments) > 1 and is_reserved_profile_segment(segments[1]):
                return None
            return segments[1] if len(segments) > 1 else None
        return segments[0]
    if host in _GIST_HOSTS:
        return segments[0] if len(segments) > 1 else None
    if host in _GITHUB_HOSTS:
        return segments[0] if segments[0].lower() not in _GITHUB_RESERVED else None
    if host in {"x.com", "www.x.com", "twitter.com", "www.twitter.com", "mobile.twitter.com"}:
        return segments[0]
    if (host == "instagram.com" or host.endswith(".instagram.com")) and segments[0] not in {"p", "reel", "reels"}:
        return segments[0]
    if host == "linkedin.com" or host.endswith(".linkedin.com"):
        return segments[1] if len(segments) > 1 and segments[0] == "in" else None
    if host == "facebook.com" or host.endswith(".facebook.com"):
        if segments[0] == "profile.php":
            return _facebook_profile_id(normalized_url)
        return segments[0] if len(segments) == 1 else None
    return None


def _facebook_profile_id(normalized_url: str) -> str | None:
    """Return the numeric profile id a Facebook profile URL carries.

    A Facebook profile URL names the profile by its numeric id in the
    query string, so that id is the only identity the URL carries.
    """

    try:
        query = urlsplit(normalized_url).query
    except ValueError:
        return None
    for key, value in parse_qsl(query, keep_blank_values=True):
        if key.lower() == "id" and value.isdigit():
            return value
    return None


def validate_static_url(url: str, settings: Settings | None = None) -> None:
    """Reject URLs that must never be fetched, without any network use.

    Covers the static layer only: scheme, userinfo, port, ``localhost``, and
    IP-literal hosts (including numeric forms) in blocked ranges. Resolution,
    rebinding, and redirect checks remain with ``SafeFetcher`` at fetch time.
    """

    resolved = settings if settings is not None else get_settings()
    candidate = url.strip()
    if not candidate or any(char.isspace() for char in candidate):
        raise ValueError(_NOT_ALLOWED)
    if has_control_chars(candidate):
        raise ValueError(_NOT_ALLOWED)
    try:
        split = urlsplit(candidate)
        host = split.hostname
        port = split.port
    except ValueError as exc:
        raise ValueError(_NOT_ALLOWED) from exc
    if split.scheme.lower() not in _DEFAULT_PORTS or not host or "@" in split.netloc:
        raise ValueError(_NOT_ALLOWED)
    if "%" in host:
        raise ValueError(_NOT_ALLOWED)
    effective_port = port if port is not None else _DEFAULT_PORTS[split.scheme.lower()]
    try:
        allowed_ports = _parse_ports(resolved.fetch_allowed_ports)
    except ValueError as exc:
        raise ValueError(_NOT_ALLOWED) from exc
    if effective_port not in allowed_ports:
        raise ValueError(_NOT_ALLOWED)
    lowered = _idna_encode(_translated_host(host))
    if not lowered:
        raise ValueError(_NOT_ALLOWED)
    if lowered == "localhost" or lowered.endswith(".localhost"):
        raise ValueError(_NOT_ALLOWED)
    address = _parse_numeric_host(lowered)
    if address is None:
        try:
            address = ipaddress.ip_address(lowered)
        except ValueError:
            return
    blocked = list(BLOCKED_NETWORKS)
    for item in resolved.fetch_extra_blocked_cidrs.split(","):
        token = item.strip()
        if token:
            try:
                blocked.append(ipaddress.ip_network(token, strict=False))
            except ValueError:
                _log.warning("invalid_fetch_extra_blocked_cidrs", error_type="ValueError")
                raise ValueError(_NOT_ALLOWED) from None
    for candidate_address in _unwrap_ipv4_embedded(address):
        if any(candidate_address in network for network in blocked):
            raise ValueError(_NOT_ALLOWED)


def _looks_like_gist_id(segment: str) -> bool:
    return len(segment) >= 16 and all(char in "0123456789abcdefABCDEF" for char in segment)
