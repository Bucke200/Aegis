"""Telegram post and profile extraction for manual submissions."""

from __future__ import annotations

from datetime import UTC, datetime
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from aegis.collectors.manual.extract import (
    Extraction,
    Fetcher,
    clean_text,
    decode_body,
    parse_datetime,
    parse_generic_html,
)
from aegis.collectors.manual.urls import is_reserved_profile_segment, path_segments
from aegis.common.models.enums import ItemType, SubmissionKind


class _TelegramHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.metas: dict[str, str] = {}
        self.widget_text = ""
        self.author_name = ""
        self.posted_at: datetime | None = None
        self._capture_kind: str | None = None
        self._capture_tag = ""
        self._capture_depth = 0
        self._pieces: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {key.lower(): value or "" for key, value in attrs}
        if tag == "meta":
            key = (attr_map.get("property") or attr_map.get("name") or "").lower()
            if key and attr_map.get("content"):
                self.metas.setdefault(key, attr_map["content"])
            return
        if tag == "time" and self.posted_at is None:
            self.posted_at = parse_datetime(attr_map.get("datetime"))
        if self._capture_kind is not None:
            if tag == "br":
                self._pieces.append("\n")
            if tag == self._capture_tag:
                self._capture_depth += 1
            return
        classes = set(attr_map.get("class", "").split())
        if "tgme_widget_message_text" in classes:
            self._capture_kind = "text"
            self._capture_tag = tag
            self._capture_depth = 1
            self._pieces = []
        elif "tgme_widget_message_author" in classes:
            self._capture_kind = "author"
            self._capture_tag = tag
            self._capture_depth = 1
            self._pieces = []

    def handle_endtag(self, tag: str) -> None:
        if self._capture_kind is None or tag != self._capture_tag:
            return
        self._capture_depth -= 1
        if self._capture_depth:
            return
        text = clean_text("".join(self._pieces))
        if self._capture_kind == "text":
            self.widget_text = text
        elif self._capture_kind == "author":
            self.author_name = text
        self._capture_kind = None
        self._capture_tag = ""
        self._pieces = []

    def handle_data(self, data: str) -> None:
        if self._capture_kind is not None:
            self._pieces.append(data)


def _parse(html: str) -> _TelegramHTMLParser:
    parser = _TelegramHTMLParser()
    parser.feed(html)
    parser.close()
    return parser


def parse_telegram_post_html(html: str, *, channel: str) -> Extraction:
    """Parse a Telegram embed page for one post."""

    parser = _parse(html)
    text = parser.widget_text or clean_text(parser.metas.get("og:description", ""))
    display_name = parser.author_name or None
    return Extraction(
        text=text or None,
        author_platform_account_id=channel or None,
        handle=f"@{channel}" if channel else None,
        display_name=display_name,
        posted_at=parser.posted_at,
        item_type=ItemType.MESSAGE,
    )


def parse_telegram_profile_html(html: str, *, channel: str) -> Extraction:
    """Parse a Telegram channel page for one profile."""

    parser = _parse(html)
    description = clean_text(parser.metas.get("og:description", ""))
    display_name = clean_text(parser.metas.get("og:title", "")) or None
    return Extraction(
        text=description or None,
        author_platform_account_id=channel or None,
        handle=f"@{channel}" if channel else None,
        display_name=display_name,
        bio=description or None,
    )


def _embed_url(normalized_url: str) -> str:
    split = urlsplit(normalized_url)
    params = [(key, value) for key, value in parse_qsl(split.query, keep_blank_values=True) if key != "embed"]
    params.append(("embed", "1"))
    return urlunsplit((split.scheme, split.netloc, split.path, urlencode(params), ""))


def _channel_and_message(normalized_url: str) -> tuple[str, str]:
    segments = path_segments(normalized_url)
    if not segments:
        return "", ""
    if is_reserved_profile_segment(segments[0]):
        return "", ""
    if segments[0] == "s":
        if len(segments) < 2 or is_reserved_profile_segment(segments[1]):
            return "", ""
        if len(segments) >= 3:
            return segments[1], segments[2]
        return segments[1], ""
    if len(segments) >= 2:
        return segments[0], segments[1]
    return segments[0], ""


class TelegramExtractor:
    """Extract Telegram posts via the embed page and profiles via the channel page."""

    name = "telegram"

    async def extract(self, normalized_url: str, kind: SubmissionKind, fetcher: Fetcher) -> Extraction:
        channel, _message_id = _channel_and_message(normalized_url)
        fetch_url = normalized_url if kind is SubmissionKind.PROFILE else _embed_url(normalized_url)
        result = await fetcher.fetch(fetch_url, accept="text/html,application/xhtml+xml")
        fetched_at = datetime.now(UTC)
        if result.status >= 400:
            return Extraction(final_url=result.final_url, http_status=result.status, fetched_at=fetched_at)
        html = decode_body(result.body)
        if kind is SubmissionKind.PROFILE:
            parsed = parse_telegram_profile_html(html, channel=channel)
        else:
            parsed = parse_telegram_post_html(html, channel=channel)
            if not parsed.text:
                generic = parse_generic_html(html)
                if generic.text:
                    generic.author_platform_account_id = channel or generic.author_platform_account_id
                    generic.handle = f"@{channel}" if channel else generic.handle
                    generic.item_type = ItemType.MESSAGE
                    parsed = generic
        parsed.final_url = result.final_url
        parsed.http_status = result.status
        parsed.fetched_at = fetched_at
        if kind is not SubmissionKind.PROFILE and parsed.item_type is None:
            parsed.item_type = ItemType.MESSAGE
        return parsed
