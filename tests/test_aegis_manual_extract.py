"""Pure unit tests for manual URL handling and extractors (no network, no DB)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from aegis.collectors.manual.extract import GenericExtractor, parse_generic_html
from aegis.collectors.manual.github import GithubExtractor, parse_github_gist_payload, parse_github_user_payload
from aegis.collectors.manual.telegram import TelegramExtractor, parse_telegram_post_html, parse_telegram_profile_html
from aegis.collectors.manual.urls import (
    canonical_host,
    dedup_key_for,
    detect_kind,
    host_of,
    is_blocked_host,
    normalize_url,
    platform_item_id,
    profile_handle,
    validate_static_url,
)
from aegis.common.config import Settings
from aegis.common.models.enums import ItemType, SubmissionKind
from aegis.common.safe_fetch import FetchResult

FIXTURES = Path(__file__).parent / "fixtures" / "manual"


class FakeFetcher:
    def __init__(self, responses: dict[str, FetchResult]) -> None:
        self.responses = responses
        self.calls: list[str] = []

    async def fetch(self, url: str, *, accept: str | None = None) -> FetchResult:
        self.calls.append(url)
        if url in self.responses:
            return self.responses[url]
        return FetchResult(
            final_url=url,
            status=404,
            headers=httpx.Headers(),
            body=b"missing",
            content_type="text/plain",
            redirects=0,
            peer_ip="127.0.0.1",
        )


def _result(url: str, body: bytes, *, status: int = 200, content_type: str = "text/html") -> FetchResult:
    return FetchResult(
        final_url=url,
        status=status,
        headers=httpx.Headers({"content-type": content_type}),
        body=body,
        content_type=content_type,
        redirects=0,
        peer_ip="93.184.216.34",
    )


def test_normalization_drops_tracking_fragment_and_case() -> None:
    first = normalize_url("HTTPS://Example.TEST/Path?utm_source=x&fbclid=abc&gclid=def&keep=2#section")
    second = normalize_url("https://example.test/Path?keep=2")
    assert first == second == "https://example.test/Path?keep=2"
    assert dedup_key_for(first) == dedup_key_for(second)
    assert platform_item_id(first) == first


def test_normalization_drops_default_port() -> None:
    assert normalize_url("https://example.test:443/a") == "https://example.test/a"
    assert normalize_url("http://example.test:80/a") == "http://example.test/a"
    assert normalize_url("http://example.test:8080/a") == "http://example.test:8080/a"


@pytest.mark.parametrize(
    ("url", "kind"),
    [
        ("https://t.me/fictionalchannel/42", SubmissionKind.POST),
        ("https://t.me/s/fictionalchannel/42", SubmissionKind.POST),
        ("https://t.me/fictionalchannel", SubmissionKind.PROFILE),
        ("https://github.com/fictional-dev/sample-repo/blob/main/sample.txt", SubmissionKind.POST),
        ("https://github.com/fictional-dev", SubmissionKind.PROFILE),
        ("https://gist.github.com/fictional-dev/0123456789abcdef0123456789abcdef", SubmissionKind.POST),
        ("https://x.com/someuser/status/123", SubmissionKind.POST),
        ("https://x.com/someuser", SubmissionKind.PROFILE),
        ("https://www.linkedin.com/in/some-user", SubmissionKind.PROFILE),
        ("https://example.test/articles/one", SubmissionKind.UNKNOWN),
        ("https://github.com/fictional-dev/sample-repo", SubmissionKind.UNKNOWN),
        ("https://github.com/login", SubmissionKind.UNKNOWN),
    ],
)
def test_detect_kind(url: str, kind: SubmissionKind) -> None:
    assert detect_kind(normalize_url(url)) is kind


def test_profile_handle_extraction() -> None:
    assert profile_handle("https://t.me/fictionalchannel/42") == "fictionalchannel"
    assert profile_handle("https://github.com/Fictional-Dev/sample") == "Fictional-Dev"
    assert profile_handle("https://www.linkedin.com/in/some-user") == "some-user"
    assert profile_handle("https://example.test/articles/one") is None


@pytest.mark.parametrize(
    "url",
    [
        "https://t.me/+AbCd123",
        "https://t.me/joinchat/fictionaltoken",
        "https://t.me/joinchat/12345",
        "https://t.me/login",
        "https://telegram.me/+AbCd123",
        "https://t.me/s/+AbCd123",
    ],
)
def test_telegram_invite_and_reserved_paths_name_no_profile(url: str) -> None:
    normalized = normalize_url(url)
    assert detect_kind(normalized) is SubmissionKind.UNKNOWN
    assert profile_handle(normalized) is None


@pytest.mark.parametrize(
    "url",
    [
        "https://t.me/s/joinchat/123",
        "https://t.me/s/login/123",
    ],
)
def test_telegram_preview_reserved_channel_names_no_profile(url: str) -> None:
    normalized = normalize_url(url)
    assert detect_kind(normalized) is SubmissionKind.POST
    assert profile_handle(normalized) is None


def test_telegram_public_posts_still_resolve() -> None:
    preview = normalize_url("https://t.me/s/fictionalchannel/42")
    assert detect_kind(preview) is SubmissionKind.POST
    assert profile_handle(preview) == "fictionalchannel"
    direct = normalize_url("https://t.me/fictionalchannel/42")
    assert detect_kind(direct) is SubmissionKind.POST
    assert profile_handle(direct) == "fictionalchannel"
    assert profile_handle(normalize_url("https://t.me/fictionalchannel")) == "fictionalchannel"


async def test_telegram_preview_reserved_channel_extracts_no_author() -> None:
    url = "https://t.me/s/joinchat/123"
    embed_url = "https://t.me/s/joinchat/123?embed=1"
    body = (FIXTURES / "telegram-post.html").read_bytes()
    fetcher = FakeFetcher({embed_url: _result(embed_url, body)})
    extraction = await TelegramExtractor().extract(url, SubmissionKind.POST, fetcher)
    assert fetcher.calls == [embed_url]
    assert extraction.author_platform_account_id is None
    assert extraction.handle is None


def test_facebook_profile_url_names_the_numeric_profile_id() -> None:
    assert detect_kind(normalize_url("https://facebook.com/profile.php?id=123456")) is SubmissionKind.PROFILE
    assert profile_handle(normalize_url("https://facebook.com/profile.php?id=123456")) == "123456"
    assert profile_handle(normalize_url("https://facebook.com/profile.php")) is None
    assert profile_handle(normalize_url("https://facebook.com/profile.php?id=notanumber")) is None


def test_facebook_profile_url_with_a_trailing_path_names_the_profile() -> None:
    normalized = normalize_url("https://facebook.com/profile.php/about?id=123456")
    assert detect_kind(normalized) is SubmissionKind.PROFILE
    assert profile_handle(normalized) == "123456"
    without_id = normalize_url("https://facebook.com/profile.php/about")
    assert detect_kind(without_id) is SubmissionKind.PROFILE
    assert profile_handle(without_id) is None


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://10.0.0.5/path",
        "http://172.16.3.4/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://[fd00:ec2::254]/",
        "http://127.0.0.1./path",
        "http://127。0。0。1/path",
        "http://127．0．0．1/path",
        "http://127｡0｡0｡1/path",
        "http://2130706433/",
        "http://0x7f.1/",
        "http://017700000001/",
        "http://localhost/admin",
        "http://user:pass@example.test/",
        "ftp://example.test/file",
        "file:///etc/passwd",
        "http://example.test:8080/",
        "https://93.184.216.34:8443/",
    ],
)
def test_validate_static_rejects_blocked_urls(url: str) -> None:
    with pytest.raises(ValueError, match="URL is not allowed"):
        validate_static_url(url, Settings())


@pytest.mark.parametrize(
    "url",
    [
        "https://example.test/articles/one",
        "http://93.184.216.34/path",
        "https://t.me/fictionalchannel/42?embed=1",
    ],
)
def test_validate_static_allows_public_urls(url: str) -> None:
    validate_static_url(url, Settings())


def test_detect_kind_malformed_bracketed_ipv6_is_unknown() -> None:
    assert detect_kind("http://[::1") is SubmissionKind.UNKNOWN
    assert profile_handle("http://[::1") is None


def test_validate_static_bad_extra_cidr_fails_closed() -> None:
    with pytest.raises(ValueError, match="URL is not allowed"):
        validate_static_url("http://93.184.216.34/path", Settings(fetch_extra_blocked_cidrs="not-a-cidr"))


def test_blocked_hosts_include_subdomains() -> None:
    assert is_blocked_host("x.com")
    assert is_blocked_host("www.instagram.com")
    assert is_blocked_host("m.facebook.com")
    assert not is_blocked_host("example.test")
    assert not is_blocked_host("notx.com")


@pytest.mark.parametrize(
    ("url", "canonical"),
    [
        ("https://x。com/articles/one", "https://x.com/articles/one"),
        ("https://x.com。/articles/one", "https://x.com/articles/one"),
        ("https://X。COM/articles/one", "https://x.com/articles/one"),
        ("https://t．me/fictionalchannel/42", "https://t.me/fictionalchannel/42"),
        ("https://github｡com/fictional-dev", "https://github.com/fictional-dev"),
        ("https://t․me/fictionalchannel/42", "https://t.me/fictionalchannel/42"),
    ],
)
def test_unicode_dot_hosts_canonicalise(url: str, canonical: str) -> None:
    assert normalize_url(url) == canonical
    assert host_of(url) == host_of(canonical)
    assert canonical_host(host_of(url)) == host_of(canonical)


def test_unicode_dot_hosts_share_blocked_and_platform_semantics() -> None:
    assert is_blocked_host(host_of("https://x。com/articles/one"))
    assert is_blocked_host(host_of("https://x.com。/articles/one"))
    assert detect_kind(normalize_url("https://t。me/fictionalchannel/42")) is SubmissionKind.POST
    assert profile_handle(normalize_url("https://t。me/fictionalchannel")) == "fictionalchannel"
    assert detect_kind(normalize_url("https://github。com/fictional-dev")) is SubmissionKind.PROFILE


@pytest.mark.parametrize(
    ("url", "canonical"),
    [
        ("https://ｘ.com/articles/one", "https://x.com/articles/one"),
        ("https://ｘ。com/articles/one", "https://x.com/articles/one"),
        ("https://x﹒com/articles/one", "https://x.com/articles/one"),
        ("https://münchen.de/articles/one", "https://xn--mnchen-3ya.de/articles/one"),
        ("https://ｍünchen.de/articles/one", "https://xn--mnchen-3ya.de/articles/one"),
    ],
)
def test_uts46_hosts_canonicalise(url: str, canonical: str) -> None:
    assert normalize_url(url) == canonical
    assert host_of(url) == host_of(canonical)
    assert canonical_host(host_of(url)) == host_of(canonical)


def test_uts46_fullwidth_blocked_host_is_blocked() -> None:
    assert is_blocked_host(host_of("https://ｘ.com/articles/one"))
    assert is_blocked_host(host_of("https://ｘ。com/articles/one"))


@pytest.mark.parametrize(
    "url",
    [
        "http://。/path",
        "http://./path",
        "https://example_test.test/articles/one",
    ],
)
def test_validate_static_rejects_hosts_that_cannot_be_encoded(url: str) -> None:
    with pytest.raises(ValueError, match="URL is not allowed"):
        validate_static_url(url, Settings())


def test_validate_static_rejects_control_characters_in_the_url() -> None:
    with pytest.raises(ValueError, match="URL is not allowed"):
        validate_static_url("https://example.test/articles/controls\x00url", Settings())


@pytest.mark.parametrize(
    "url",
    [
        "http://。/path",
        "http://./path",
    ],
)
def test_normalize_url_refuses_an_empty_canonical_host(url: str) -> None:
    with pytest.raises(ValueError, match="invalid URL"):
        normalize_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://x%2ecom/someuser/status/123",
        "https://example%2etest/articles/one",
        "https://example.test%00/articles/one",
    ],
)
def test_validate_static_rejects_percent_encoded_hosts(url: str) -> None:
    with pytest.raises(ValueError, match="URL is not allowed"):
        validate_static_url(url, Settings())


def test_generic_extractor_fixture() -> None:
    extraction = parse_generic_html((FIXTURES / "generic.html").read_text(encoding="utf-8"))
    assert extraction.text is not None
    assert "Mira Sen opened the new sample library" in extraction.text
    assert "Home Sample Sections" not in extraction.text
    assert extraction.display_name == "Sample Gazette"
    assert extraction.item_type is ItemType.POST


async def test_generic_extractor_fetches_through_injected_fetcher() -> None:
    url = "https://example.test/articles/sample"
    body = (FIXTURES / "generic.html").read_bytes()
    fetcher = FakeFetcher({url: _result(url, body)})
    extraction = await GenericExtractor().extract(url, SubmissionKind.UNKNOWN, fetcher)
    assert fetcher.calls == [url]
    assert extraction.http_status == 200
    assert extraction.final_url == url
    assert extraction.fetched_at is not None
    assert extraction.text is not None
    assert "Mira Sen" in extraction.text


def test_telegram_post_fixture() -> None:
    extraction = parse_telegram_post_html(
        (FIXTURES / "telegram-post.html").read_text(encoding="utf-8"), channel="fictionalchannel"
    )
    assert extraction.text == "Sample fictional post mentioning Mira Sen. The sample library opens on Tuesday."
    assert extraction.author_platform_account_id == "fictionalchannel"
    assert extraction.handle == "@fictionalchannel"
    assert extraction.posted_at is not None
    assert extraction.posted_at.hour == 3


def test_telegram_profile_fixture() -> None:
    extraction = parse_telegram_profile_html(
        (FIXTURES / "telegram-profile.html").read_text(encoding="utf-8"), channel="fictionalchannel"
    )
    assert extraction.bio == "Fictional sample channel about the sample town library."
    assert extraction.display_name == "Fictional Sample Channel"


async def test_telegram_extractor_fetches_embed_page() -> None:
    url = "https://t.me/fictionalchannel/42"
    embed_url = "https://t.me/fictionalchannel/42?embed=1"
    body = (FIXTURES / "telegram-post.html").read_bytes()
    fetcher = FakeFetcher({embed_url: _result(embed_url, body)})
    extraction = await TelegramExtractor().extract(url, SubmissionKind.POST, fetcher)
    assert fetcher.calls == [embed_url]
    assert extraction.item_type is ItemType.MESSAGE
    assert extraction.text is not None
    assert "Mira Sen" in extraction.text
    assert extraction.author_platform_account_id == "fictionalchannel"


async def test_telegram_invite_url_extracts_no_channel() -> None:
    url = "https://t.me/+AbCd123"
    embed_url = "https://t.me/+AbCd123?embed=1"
    body = (FIXTURES / "telegram-post.html").read_bytes()
    fetcher = FakeFetcher({embed_url: _result(embed_url, body)})
    extraction = await TelegramExtractor().extract(url, SubmissionKind.UNKNOWN, fetcher)
    assert fetcher.calls == [embed_url]
    assert extraction.author_platform_account_id is None
    assert extraction.handle is None


def test_github_user_and_gist_payload_fixtures() -> None:
    user: dict[str, Any] = json.loads((FIXTURES / "github-user.json").read_text(encoding="utf-8"))
    user_extraction = parse_github_user_payload(user)
    assert user_extraction.author_platform_account_id == "fictional-dev"
    assert user_extraction.handle == "fictional-dev"
    assert user_extraction.followers == 12

    gist: dict[str, Any] = json.loads((FIXTURES / "github-gist.json").read_text(encoding="utf-8"))
    gist_extraction = parse_github_gist_payload(gist)
    assert gist_extraction.item_type is ItemType.PASTE
    assert gist_extraction.text is not None
    assert "Sample fictional gist content" in gist_extraction.text


async def test_github_blob_extractor_fetches_raw_url() -> None:
    url = "https://github.com/fictional-dev/sample-repo/blob/main/sample.txt"
    raw_url = "https://raw.githubusercontent.com/fictional-dev/sample-repo/main/sample.txt"
    body = (FIXTURES / "github-code.txt").read_bytes()
    fetcher = FakeFetcher({raw_url: _result(raw_url, body, content_type="text/plain")})
    extraction = await GithubExtractor().extract(url, SubmissionKind.POST, fetcher)
    assert fetcher.calls == [raw_url]
    assert extraction.item_type is ItemType.CODE_FILE
    assert extraction.author_platform_account_id == "fictional-dev"
    assert extraction.text is not None
    assert "Fictional sample code" in extraction.text


async def test_github_blob_slash_ref_uses_first_segment_as_ref() -> None:
    url = "https://github.com/fictional-dev/sample-repo/blob/feature/foo/file.py"
    raw_url = "https://raw.githubusercontent.com/fictional-dev/sample-repo/feature/foo/file.py"
    fetcher = FakeFetcher({raw_url: _result(raw_url, b"fictional slash-ref code", content_type="text/plain")})
    extraction = await GithubExtractor().extract(url, SubmissionKind.POST, fetcher)
    assert fetcher.calls == [raw_url]
    assert extraction.http_status == 200
    assert extraction.text == "fictional slash-ref code"
    assert extraction.author_platform_account_id == "fictional-dev"


async def test_github_profile_extractor_uses_public_api() -> None:
    url = "https://github.com/fictional-dev"
    api_url = "https://api.github.com/users/fictional-dev"
    body = (FIXTURES / "github-user.json").read_bytes()
    fetcher = FakeFetcher({api_url: _result(api_url, body, content_type="application/json")})
    extraction = await GithubExtractor().extract(url, SubmissionKind.PROFILE, fetcher)
    assert fetcher.calls == [api_url]
    assert extraction.bio == "Fictional developer building sample tools."
