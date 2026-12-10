"""GitHub blob, gist, repository, and profile extraction for manual submissions.

Blob URLs carry an ambiguous ref/path boundary when the branch name itself
contains a slash (for example ``.../blob/feature/foo/file.py``): the ref is
taken as the first segment after ``blob/`` and the remainder as the file
path, so such a URL may convert to a ``raw.githubusercontent.com`` URL that
returns 404. That outcome surfaces as a failed submission under the manual
submission fetch-error contract; resolving the true ref would require a
GitHub API lookup this extractor deliberately does not perform.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from aegis.collectors.manual.extract import (
    Extraction,
    Fetcher,
    decode_body,
    parse_datetime,
    parse_generic_html,
)
from aegis.collectors.manual.urls import host_of, path_segments
from aegis.common.models.enums import ItemType, SubmissionKind
from aegis.common.text import MAX_EXTRACTED_TEXT_CHARS

_GITHUB_RESERVED = frozenset({"login", "settings", "explore", "trending", "search", "new", "orgs", "users"})


def _string(payload: dict[str, Any], key: str) -> str | None:
    value = payload.get(key)
    return value.strip() if isinstance(value, str) and value.strip() else None


def _int(payload: dict[str, Any], key: str) -> int | None:
    value = payload.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def parse_github_user_payload(payload: dict[str, Any]) -> Extraction:
    """Parse a GitHub user or organization API payload as a profile."""

    login = _string(payload, "login")
    bio = _string(payload, "bio")
    return Extraction(
        text=bio,
        author_platform_account_id=login.lower() if login else None,
        handle=login,
        display_name=_string(payload, "name"),
        bio=bio,
        avatar_url=_string(payload, "avatar_url"),
        followers=_int(payload, "followers"),
        following=_int(payload, "following"),
        posted_at=parse_datetime(_string(payload, "created_at")),
    )


def parse_github_gist_payload(payload: dict[str, Any]) -> Extraction:
    """Parse a GitHub gist API payload as a paste item."""

    description = _string(payload, "description")
    contents: list[str] = []
    files = payload.get("files")
    if isinstance(files, dict):
        for file_value in files.values():
            if isinstance(file_value, dict):
                content = file_value.get("content")
                if isinstance(content, str) and content.strip():
                    contents.append(content.strip())
    body = "\n\n".join(contents)[:MAX_EXTRACTED_TEXT_CHARS].strip()
    text = body or description
    if description and body and description not in body:
        text = f"{description}\n\n{body}"[:MAX_EXTRACTED_TEXT_CHARS]
    owner = payload.get("owner")
    login = _string(owner, "login") if isinstance(owner, dict) else None
    return Extraction(
        text=text or None,
        author_platform_account_id=login.lower() if login else None,
        handle=login,
        display_name=_string(owner, "login") if isinstance(owner, dict) else None,
        avatar_url=_string(owner, "avatar_url") if isinstance(owner, dict) else None,
        posted_at=parse_datetime(_string(payload, "created_at")),
        item_type=ItemType.PASTE,
    )


def parse_github_repo_payload(payload: dict[str, Any]) -> Extraction:
    """Parse a GitHub repository API payload as a post."""

    description = _string(payload, "description")
    full_name = _string(payload, "full_name")
    owner = payload.get("owner")
    login = _string(owner, "login") if isinstance(owner, dict) else None
    return Extraction(
        text=description or full_name,
        author_platform_account_id=login.lower() if login else None,
        handle=login,
        display_name=login,
        posted_at=parse_datetime(_string(payload, "created_at")),
        item_type=ItemType.POST,
    )


def _metadata(final_url: str, status: int, fetched_at: datetime) -> Extraction:
    return Extraction(final_url=final_url, http_status=status, fetched_at=fetched_at)


def _json_payload(body: bytes) -> dict[str, Any] | None:
    try:
        payload = json.loads(decode_body(body))
    except (ValueError, TypeError):
        return None
    return payload if isinstance(payload, dict) else None


class GithubExtractor:
    """Extract GitHub code, gists, repositories, and profiles.

    Profile and gist payloads come from the public GitHub API without
    credentials, so the unauthenticated rate limit applies and a throttled
    response surfaces as an extraction failure handled by the caller.
    """

    name = "github"

    async def extract(self, normalized_url: str, kind: SubmissionKind, fetcher: Fetcher) -> Extraction:
        host = host_of(normalized_url)
        segments = path_segments(normalized_url)
        if host == "gist.github.com":
            return await self._extract_gist(segments, fetcher)
        if len(segments) >= 4 and segments[2] == "blob":
            return await self._extract_blob(segments, fetcher)
        if kind is SubmissionKind.PROFILE and len(segments) == 1:
            return await self._extract_profile(segments[0], fetcher)
        if len(segments) == 2:
            return await self._extract_repo(segments[0], segments[1], fetcher)
        result = await fetcher.fetch(normalized_url, accept="text/html,application/xhtml+xml")
        fetched_at = datetime.now(UTC)
        if result.status >= 400:
            return _metadata(result.final_url, result.status, fetched_at)
        parsed = parse_generic_html(decode_body(result.body))
        parsed.final_url = result.final_url
        parsed.http_status = result.status
        parsed.fetched_at = fetched_at
        if segments and segments[0].lower() not in _GITHUB_RESERVED and not parsed.author_platform_account_id:
            parsed.author_platform_account_id = segments[0].lower()
            parsed.handle = segments[0]
        return parsed

    async def _extract_blob(self, segments: tuple[str, ...], fetcher: Fetcher) -> Extraction:
        owner, repo, ref = segments[0], segments[1], segments[3]
        file_path = "/".join(segments[4:])
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{file_path}"
        result = await fetcher.fetch(raw_url, accept="text/plain,*/*")
        fetched_at = datetime.now(UTC)
        if result.status >= 400:
            return _metadata(result.final_url, result.status, fetched_at)
        return Extraction(
            text=decode_body(result.body).strip()[:MAX_EXTRACTED_TEXT_CHARS] or None,
            author_platform_account_id=owner.lower(),
            handle=owner,
            item_type=ItemType.CODE_FILE,
            final_url=result.final_url,
            http_status=result.status,
            fetched_at=fetched_at,
        )

    async def _extract_gist(self, segments: tuple[str, ...], fetcher: Fetcher) -> Extraction:
        gist_id = segments[-1] if segments else ""
        result = await fetcher.fetch(f"https://api.github.com/gists/{gist_id}", accept="application/json")
        fetched_at = datetime.now(UTC)
        if result.status >= 400:
            return _metadata(result.final_url, result.status, fetched_at)
        payload = _json_payload(result.body)
        if payload is None:
            return _metadata(result.final_url, result.status, fetched_at)
        parsed = parse_github_gist_payload(payload)
        parsed.final_url = result.final_url
        parsed.http_status = result.status
        parsed.fetched_at = fetched_at
        return parsed

    async def _extract_profile(self, owner: str, fetcher: Fetcher) -> Extraction:
        result = await fetcher.fetch(f"https://api.github.com/users/{owner}", accept="application/json")
        fetched_at = datetime.now(UTC)
        if result.status >= 400:
            return _metadata(result.final_url, result.status, fetched_at)
        payload = _json_payload(result.body)
        if payload is None:
            return _metadata(result.final_url, result.status, fetched_at)
        parsed = parse_github_user_payload(payload)
        parsed.final_url = result.final_url
        parsed.http_status = result.status
        parsed.fetched_at = fetched_at
        return parsed

    async def _extract_repo(self, owner: str, repo: str, fetcher: Fetcher) -> Extraction:
        result = await fetcher.fetch(f"https://api.github.com/repos/{owner}/{repo}", accept="application/json")
        fetched_at = datetime.now(UTC)
        if result.status >= 400:
            return _metadata(result.final_url, result.status, fetched_at)
        payload = _json_payload(result.body)
        if payload is None:
            return _metadata(result.final_url, result.status, fetched_at)
        parsed = parse_github_repo_payload(payload)
        parsed.final_url = result.final_url
        parsed.http_status = result.status
        parsed.fetched_at = fetched_at
        return parsed
