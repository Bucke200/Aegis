"""Shared extraction result types and the generic HTML extractor."""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from html.parser import HTMLParser
from typing import Any, Protocol

from aegis.collectors.manual.urls import host_of, path_segments
from aegis.common.models.enums import ItemType, SubmissionKind
from aegis.common.safe_fetch import FetchResult

MAX_EXTRACTED_TEXT_CHARS = 50_000


class Fetcher(Protocol):
    """The subset of ``SafeFetcher`` the extractors depend on."""

    async def fetch(self, url: str, *, accept: str | None = None) -> FetchResult:
        """Fetch ``url`` and return its capped response."""


@dataclass(slots=True)
class Extraction:
    """Text and author details extracted from a submitted URL."""

    text: str | None = None
    author_platform_account_id: str | None = None
    handle: str | None = None
    display_name: str | None = None
    bio: str | None = None
    avatar_url: str | None = None
    followers: int | None = None
    following: int | None = None
    verified: bool | None = None
    posted_at: datetime | None = None
    item_type: ItemType | None = None
    final_url: str | None = None
    http_status: int | None = None
    fetched_at: datetime | None = None


def decode_body(body: bytes) -> str:
    """Decode a fetched body as UTF-8, replacing invalid sequences."""

    return body.decode("utf-8", errors="replace")


def strip_control_chars(text: str) -> str:
    """Remove C0/C1 control characters except tab, newline, and carriage return."""

    return "".join(char for char in text if unicodedata.category(char) != "Cc" or char in "\t\n\r")


def clean_text(text: str) -> str:
    """Collapse whitespace and cap extracted text length."""

    collapsed = " ".join(strip_control_chars(text).split())
    return collapsed[:MAX_EXTRACTED_TEXT_CHARS]


def parse_datetime(value: str | None) -> datetime | None:
    """Parse an ISO-8601 datetime, returning None when unparsable."""

    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def default_item_type_for_url(normalized_url: str) -> ItemType:
    """Return the item type implied by a submitted URL's host and path."""

    host = host_of(normalized_url)
    segments = path_segments(normalized_url)
    if host in {"t.me", "www.t.me", "telegram.me", "www.telegram.me"}:
        return ItemType.MESSAGE
    if host == "gist.github.com":
        return ItemType.PASTE
    if host in {"github.com", "www.github.com"} and len(segments) >= 4 and segments[2] == "blob":
        return ItemType.CODE_FILE
    return ItemType.POST


class _GenericHTMLParser(HTMLParser):
    _SKIP_TAGS = frozenset(
        {"script", "style", "nav", "header", "footer", "aside", "form", "button", "svg", "noscript", "select"}
    )

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.metas: dict[str, str] = {}
        self.jsonld_texts: list[str] = []
        self.paragraphs: list[str] = []
        self.body_pieces: list[str] = []
        self.title = ""
        self._skip_depth = 0
        self._in_title = False
        self._title_pieces: list[str] = []
        self._paragraph_pieces: list[str] | None = None
        self._jsonld_pieces: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {key.lower(): value or "" for key, value in attrs}
        if tag == "meta":
            key = (attr_map.get("property") or attr_map.get("name") or "").lower()
            if key and attr_map.get("content"):
                self.metas.setdefault(key, attr_map["content"])
            return
        if tag == "script" and attr_map.get("type", "").lower() == "application/ld+json":
            self._jsonld_pieces = []
            return
        if tag in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth:
            return
        if tag == "title":
            self._in_title = True
        elif tag == "p":
            self._paragraph_pieces = []
        elif tag == "br" and self._paragraph_pieces is not None:
            self._paragraph_pieces.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._jsonld_pieces is not None:
            self.jsonld_texts.append("".join(self._jsonld_pieces))
            self._jsonld_pieces = None
            return
        if tag in self._SKIP_TAGS and self._skip_depth:
            self._skip_depth -= 1
            return
        if self._skip_depth:
            return
        if tag == "title":
            self._in_title = False
            self.title = clean_text("".join(self._title_pieces))
        elif tag == "p" and self._paragraph_pieces is not None:
            text = clean_text("".join(self._paragraph_pieces))
            if text:
                self.paragraphs.append(text)
            self._paragraph_pieces = None

    def handle_data(self, data: str) -> None:
        if self._jsonld_pieces is not None:
            self._jsonld_pieces.append(data)
            return
        if self._skip_depth:
            return
        if self._in_title:
            self._title_pieces.append(data)
            return
        if self._paragraph_pieces is not None:
            self._paragraph_pieces.append(data)
        elif data.strip():
            self.body_pieces.append(data)


def _walk_jsonld(value: Any) -> Iterator[dict[str, Any]]:
    if isinstance(value, dict):
        yield value
        graph = value.get("@graph")
        if isinstance(graph, list):
            for item in graph:
                yield from _walk_jsonld(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_jsonld(item)


def _jsonld_author_name(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    if isinstance(value, list):
        for item in value:
            name = _jsonld_author_name(item)
            if name:
                return name
    if isinstance(value, dict):
        name = value.get("name")
        if isinstance(name, str) and name.strip():
            return name.strip()
    return None


def parse_generic_html(html: str) -> Extraction:
    """Extract text and author details from fetched HTML using only the stdlib."""

    parser = _GenericHTMLParser()
    parser.feed(html)
    parser.close()

    jsonld_text: str | None = None
    jsonld_author: str | None = None
    jsonld_posted_at: datetime | None = None
    for raw in parser.jsonld_texts:
        try:
            payload = json.loads(raw)
        except (ValueError, TypeError):
            continue
        for candidate in _walk_jsonld(payload):
            body = candidate.get("articleBody") or candidate.get("text")
            if isinstance(body, str) and body.strip() and jsonld_text is None:
                jsonld_text = clean_text(body)
            if jsonld_author is None:
                jsonld_author = _jsonld_author_name(candidate.get("author"))
            if jsonld_posted_at is None:
                for key in ("datePublished", "dateCreated"):
                    posted = parse_datetime(candidate.get(key) if isinstance(candidate.get(key), str) else None)
                    if posted is not None:
                        jsonld_posted_at = posted
                        break

    meta_description = (
        parser.metas.get("og:description") or parser.metas.get("twitter:description") or parser.metas.get("description")
    )
    paragraphs_text = clean_text("\n\n".join(parser.paragraphs)) if parser.paragraphs else ""
    body_text = clean_text(" ".join(parser.body_pieces)) if parser.body_pieces else ""
    text = jsonld_text or paragraphs_text or clean_text(meta_description or "") or body_text or parser.title or None
    author_name = (
        jsonld_author
        or parser.metas.get("author")
        or parser.metas.get("article:author")
        or parser.metas.get("twitter:creator")
    )
    posted_at = (
        jsonld_posted_at
        or parse_datetime(parser.metas.get("article:published_time"))
        or parse_datetime(parser.metas.get("publish_date"))
        or parse_datetime(parser.metas.get("date"))
    )
    return Extraction(
        text=text or None,
        display_name=author_name.strip() if author_name else None,
        posted_at=posted_at,
        item_type=ItemType.POST,
    )


class Extractor(Protocol):
    """An extractor selected by host for one submitted URL."""

    name: str

    async def extract(self, normalized_url: str, kind: SubmissionKind, fetcher: Fetcher) -> Extraction:
        """Fetch through ``fetcher`` and extract text and author details."""


def get_extractor_for_url(normalized_url: str) -> Extractor:
    """Return the extractor registered for a URL's host."""

    from aegis.collectors.manual.github import GithubExtractor
    from aegis.collectors.manual.telegram import TelegramExtractor

    host = host_of(normalized_url)
    if host in {"t.me", "www.t.me", "telegram.me", "www.telegram.me"}:
        return TelegramExtractor()
    if host in {"github.com", "www.github.com", "gist.github.com"}:
        return GithubExtractor()
    return GenericExtractor()


class GenericExtractor:
    """Fallback extractor for hosts without a platform extractor."""

    name = "generic"

    async def extract(self, normalized_url: str, kind: SubmissionKind, fetcher: Fetcher) -> Extraction:
        result = await fetcher.fetch(normalized_url, accept="text/html,application/xhtml+xml")
        extraction = Extraction(
            final_url=result.final_url,
            http_status=result.status,
            fetched_at=datetime.now(UTC),
        )
        if result.status >= 400:
            return extraction
        parsed = parse_generic_html(decode_body(result.body))
        parsed.final_url = result.final_url
        parsed.http_status = result.status
        parsed.fetched_at = extraction.fetched_at
        return parsed
