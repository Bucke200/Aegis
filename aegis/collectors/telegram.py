"""Telegram MTProto collector over configured public channels.

Items are published through ``CollectorContext.publish_and_save`` so a
cursor only moves after the broker confirms the item. Flood waits are
slept through exactly once and then re-raised as
``CollectorRateLimitError`` with ``retry_after=0.0`` — the wait has
already elapsed, so adding it again in ``run_once`` would record a reset
time one whole wait too late — and auth failures as ``CollectorAuthError``,
inside the dependency call where applicable, so raw Telethon errors are
never counted as circuit-breaker failures. A private or missing channel
is recorded as disabled in the per-target cursor state and skipped for
the life of this collector instance; a restart retries it with one
resolution call, which keeps the admin-owned ``collector_targets`` table
untouched. When no target succeeds and at least one is disabled, the poll
fails without advancing ``last_success_at`` so health degrades instead of
reporting a healthy no-op; that failure is raised inside ``call_dependency``
so the circuit breaker counts it per poll and opens after the configured
failures, after which no resolution is attempted and the all-disabled
message (carrying the disabled reason) is still what health records. Media
are recorded as references only, with the message
permalink as the URL: Telegram media cannot be downloaded by URL and
must be fetched through MTProto by the media worker (WP-20). The
normalizer records text edits as versions but has no deletion recording,
so deletions are not handled here.
"""

from __future__ import annotations

import asyncio
import struct
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any, Protocol, cast

import pybreaker
from telethon import TelegramClient
from telethon.errors import (
    ApiIdInvalidError,
    AuthKeyError,
    ChannelInvalidError,
    ChannelPrivateError,
    ChatIdInvalidError,
    FloodWaitError,
    InviteHashEmptyError,
    InviteHashExpiredError,
    InviteHashInvalidError,
    PeerIdInvalidError,
    SessionPasswordNeededError,
    UnauthorizedError,
    UsernameInvalidError,
    UsernameNotOccupiedError,
)
from telethon.sessions import StringSession
from telethon.utils import add_surrogate, del_surrogate

from aegis.collectors.base import (
    Collector,
    CollectorAuthError,
    CollectorContext,
    CollectorRateLimitError,
    sanitize_health_error,
)
from aegis.collectors.runner import register_collector
from aegis.common.config import Settings
from aegis.common.logging import get_logger
from aegis.common.models.enums import ItemType, MediaType, Source
from aegis.common.schemas import Author, Collection, Content, Engagement, ItemV1, MediaAttachment, Relations

CONNECTOR_NAME = "telegram"
CONNECTOR_VERSION = "1"


class EntityLike(Protocol):
    """The channel entity fields the collector uses."""

    id: int
    username: str | None
    title: str | None


class RepliesLike(Protocol):
    """The reply-count fields the collector uses."""

    replies: int | None


class EntitySpanLike(Protocol):
    """A message entity span over the raw message text."""

    offset: int
    length: int


class MessageLike(Protocol):
    """The Telethon message fields the collector maps."""

    id: int
    date: datetime | None
    edit_date: datetime | None
    message: str | None
    action: object
    post_author: str | None
    fwd_from: object
    views: int | None
    forwards: int | None
    replies: RepliesLike | None
    entities: Sequence[EntitySpanLike] | None
    media: object
    reply_to_msg_id: int | None


class TelegramClientLike(Protocol):
    """The Telethon client subset the collector uses."""

    async def connect(self) -> None:
        """Connect the client."""

    async def get_entity(self, entity: str) -> EntityLike:
        """Resolve a channel target to its entity."""

    def iter_messages(
        self,
        entity: EntityLike,
        *,
        min_id: int,
        reverse: bool,
        limit: int,
    ) -> AsyncIterator[MessageLike]:
        """Iterate messages for one entity."""


ClientFactory = Callable[[Settings], TelegramClientLike]
Sleep = Callable[[float], Awaitable[None]]
Clock = Callable[[], datetime]


def _session_or_auth_error(session_string: str) -> StringSession:
    try:
        return StringSession(session_string)
    except (ValueError, struct.error) as error:
        raise CollectorAuthError(str(error)) from error


def _default_client_factory(settings: Settings) -> TelegramClientLike:
    TelegramCollector.require_configured(settings)
    if settings.telegram_api_id is None or settings.telegram_api_hash is None:
        raise CollectorAuthError("telegram credentials are not configured")
    session = _session_or_auth_error(settings.telegram_session)
    client = TelegramClient(
        session,
        settings.telegram_api_id,
        settings.telegram_api_hash.get_secret_value(),
    )
    return cast(TelegramClientLike, client)


def _as_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    return None


def _non_negative_int(value: object) -> int | None:
    number = _as_int(value)
    if number is None or number < 0:
        return None
    return number


def _as_str(value: object) -> str | None:
    if isinstance(value, str) and value:
        return value
    return None


def _entity_username(entity: EntityLike) -> str | None:
    username = _as_str(getattr(entity, "username", None))
    if username is not None:
        return username.lstrip("@")
    usernames = getattr(entity, "usernames", None)
    if isinstance(usernames, Sequence) and not isinstance(usernames, (str, bytes)):
        for entry in usernames:
            name = _as_str(getattr(entry, "username", None))
            if name is not None:
                return name.lstrip("@")
    return None


def _entity_title(entity: EntityLike) -> str | None:
    return _as_str(getattr(entity, "title", None))


def _message_url(channel_id: str, username: str | None, message_id: int) -> str:
    if username:
        return f"https://t.me/{username}/{message_id}"
    internal = channel_id[4:] if channel_id.startswith("-100") else channel_id.lstrip("-")
    return f"https://t.me/c/{internal}/{message_id}"


def _plain_value(value: object) -> object:
    if value is None or isinstance(value, (str, int, bool, float)):
        return value
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        plain_dict: dict[str, object] = {}
        for key, item in value.items():
            plain_dict[str(key)] = _plain_value(item)
        return plain_dict
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_plain_value(item) for item in value]
    namespace = getattr(value, "__dict__", None)
    if isinstance(namespace, dict) and namespace:
        plain_obj: dict[str, object] = {}
        for key, item in namespace.items():
            if not str(key).startswith("_"):
                plain_obj[str(key)] = _plain_value(item)
        return plain_obj
    return str(value)


def _media_type(media: object) -> MediaType | None:
    typename = type(media).__name__.casefold()
    if typename in {"messagemediawebpage", "messagemediaempty"}:
        return None
    if getattr(media, "photo", None) is not None:
        return MediaType.IMAGE
    document = getattr(media, "document", None)
    if document is not None:
        mime_type = _as_str(getattr(document, "mime_type", None))
        if getattr(media, "video", None):
            return MediaType.VIDEO
        if mime_type is not None and mime_type.startswith("video/"):
            return MediaType.VIDEO
        return MediaType.FILE
    if "photo" in typename:
        return MediaType.IMAGE
    if "video" in typename:
        return MediaType.VIDEO
    return MediaType.FILE


def _media_attachments(
    media: object,
    *,
    channel_id: str,
    message_id: int,
    url: str,
) -> list[MediaAttachment]:
    if media is None:
        return []
    items: Sequence[object] = media if isinstance(media, (list, tuple)) else [media]
    attachments: list[MediaAttachment] = []
    for item in items:
        if item is None:
            continue
        media_type = _media_type(item)
        if media_type is None:
            continue
        attachments.append(
            MediaAttachment(
                url=url,
                type=media_type,
                platform_media_id=f"{channel_id}:{message_id}:{len(attachments)}",
            )
        )
    return attachments


def _entity_relations(
    entities: Sequence[EntitySpanLike] | None,
    text: str,
) -> tuple[list[str], list[str]]:
    mentions: list[str] = []
    hashtags: list[str] = []
    if not entities:
        return mentions, hashtags
    surrogate_text = add_surrogate(text)
    for entity in entities:
        typename = type(entity).__name__.casefold()
        kind_attr = _as_str(getattr(entity, "kind", None))
        if "hashtag" in typename:
            kind = "hashtag"
        elif "mention" in typename:
            kind = "mention"
        elif kind_attr is not None and kind_attr.casefold() in {"hashtag", "mention"}:
            kind = kind_attr.casefold()
        else:
            continue
        offset = _as_int(getattr(entity, "offset", None))
        length = _as_int(getattr(entity, "length", None))
        if offset is None or length is None or offset < 0 or length <= 0 or offset + length > len(surrogate_text):
            continue
        sliced = del_surrogate(surrogate_text[offset : offset + length])
        if not sliced:
            continue
        target = hashtags if kind == "hashtag" else mentions
        if sliced not in target:
            target.append(sliced)
    return mentions, hashtags


def _is_not_found_value_error(error: ValueError) -> bool:
    message = str(error)
    return (
        isinstance(error.__cause__, UsernameNotOccupiedError)
        or message.startswith("Cannot find any entity corresponding to")
        or message.startswith("Cannot get entity from a channel (or group) that you are not part of")
    )


def _state_int(state: dict[str, object], key: str) -> int:
    value = _as_int(state.get(key))
    return value if value is not None else 0


@register_collector("telegram")
class TelegramCollector(Collector):
    """Collect new and edited messages from configured Telegram channels."""

    source = Source.TELEGRAM
    requires_targets = True

    def __init__(
        self,
        *,
        client_factory: ClientFactory | None = None,
        sleep: Sleep = asyncio.sleep,
        clock: Clock = lambda: datetime.now(UTC),
    ) -> None:
        self._client_factory: ClientFactory = client_factory if client_factory is not None else _default_client_factory
        self._sleep = sleep
        self._clock = clock
        self._client: TelegramClientLike | None = None
        self._disabled_targets: set[str] = set()
        self._disabled_reasons: dict[str, str] = {}
        self.log = get_logger(__name__)

    @staticmethod
    def require_configured(settings: Settings) -> None:
        """Raise ``CollectorAuthError`` unless usable Telegram credentials exist."""

        api_hash = settings.telegram_api_hash.get_secret_value() if settings.telegram_api_hash is not None else ""
        if settings.telegram_api_id is None or not api_hash or not settings.telegram_session.strip():
            raise CollectorAuthError(
                "telegram credentials are not configured (telegram_api_id, telegram_api_hash, telegram_session)"
            )

    async def poll(self, context: CollectorContext) -> int:
        """Poll every enabled target once, returning the items published."""

        client = await self._ensure_client(context.settings)
        published = 0
        succeeded = 0
        disabled = 0
        first_disabled: tuple[str, str] | None = None
        for target in context.targets:
            if target.target in self._disabled_targets:
                disabled += 1
                if first_disabled is None:
                    first_disabled = (
                        target.target,
                        self._disabled_reasons.get(target.target, "telegram target is unavailable"),
                    )
                continue
            target_published, target_succeeded, disabled_reason = await self._poll_target(
                client, context, target.target
            )
            published += target_published
            if target_succeeded:
                succeeded += 1
            else:
                disabled += 1
                if first_disabled is None:
                    first_disabled = (target.target, disabled_reason or "telegram target is unavailable")
        if succeeded == 0 and disabled > 0:
            example_target, example_reason = (
                first_disabled if first_disabled is not None else ("telegram", "telegram target is unavailable")
            )
            message = f"all telegram targets disabled (e.g. {example_target}: {example_reason})"
            invoked = False

            async def _raise_all_disabled() -> None:
                nonlocal invoked
                invoked = True
                raise RuntimeError(message)

            try:
                await context.call_dependency("telegram", _raise_all_disabled)
            except pybreaker.CircuitBreakerError as error:
                if invoked:
                    raise RuntimeError(message) from error
                raise RuntimeError(message) from error
            raise RuntimeError(message)
        return published

    async def _poll_target(
        self,
        client: TelegramClientLike,
        context: CollectorContext,
        target_name: str,
    ) -> tuple[int, bool, str | None]:
        loaded = context.load_cursor(target_name)
        state: dict[str, object] = dict(loaded)
        resolved = await context.call_dependency("telegram", lambda: self._resolve(client, target_name))
        entity, gone_error = resolved
        if entity is None:
            error = gone_error if gone_error is not None else RuntimeError("telegram target is unavailable")
            reason = sanitize_health_error(error)
            state["disabled"] = True
            state["disabled_reason"] = reason
            state["disabled_at"] = self._clock().isoformat()
            context.save_cursor(state, target=target_name, touch_success=False)
            self._disabled_targets.add(target_name)
            self._disabled_reasons[target_name] = reason
            self.log.warning("telegram_target_disabled", target=target_name, reason=reason)
            return 0, False, reason

        state.pop("disabled", None)
        state.pop("disabled_reason", None)
        state.pop("disabled_at", None)
        state["entity_id"] = entity.id
        state["username"] = _entity_username(entity)
        state["title"] = _entity_title(entity)
        min_id = _state_int(state, "min_id")
        recheck_polls = _state_int(state, "recheck_polls") + 1
        state["recheck_polls"] = recheck_polls
        settings = context.settings
        every = settings.telegram_recheck_every
        do_recheck = every > 0 and recheck_polls % every == 0

        published = 0
        saved = False
        async with self._translated_errors():
            async for message in client.iter_messages(
                entity,
                min_id=min_id,
                reverse=True,
                limit=settings.telegram_batch_limit,
            ):
                item = self._to_item(message, entity=entity, target_name=target_name)
                state["min_id"] = message.id
                if item is None:
                    context.save_cursor(state, target=target_name)
                    saved = True
                    continue
                await context.publish_and_save(item, state, target=target_name)
                published += 1
                saved = True

        if do_recheck:
            current_min_id = _state_int(state, "min_id")
            async with self._translated_errors():
                async for message in client.iter_messages(
                    entity,
                    min_id=0,
                    reverse=False,
                    limit=settings.telegram_recheck_window,
                ):
                    if message.edit_date is None or message.id > current_min_id:
                        continue
                    item = self._to_item(message, entity=entity, target_name=target_name)
                    if item is None:
                        continue
                    await context.publish_and_save(item, state, target=target_name)
                    published += 1
                    saved = True

        if not saved:
            context.save_cursor(state, target=target_name)
        return published, True, None

    async def _ensure_client(self, settings: Settings) -> TelegramClientLike:
        if self._client is not None:
            return self._client
        self.require_configured(settings)
        async with self._translated_errors():
            try:
                client = self._client_factory(settings)
            except ValueError as error:
                raise CollectorAuthError(str(error)) from error
            await client.connect()
            self._client = client
            return client

    async def _resolve(
        self,
        client: TelegramClientLike,
        target_name: str,
    ) -> tuple[EntityLike | None, Exception | None]:
        try:
            async with self._translated_errors():
                entity = await client.get_entity(target_name)
            return entity, None
        except (
            ChannelInvalidError,
            ChannelPrivateError,
            ChatIdInvalidError,
            InviteHashEmptyError,
            InviteHashExpiredError,
            InviteHashInvalidError,
            PeerIdInvalidError,
            UsernameNotOccupiedError,
            UsernameInvalidError,
        ) as error:
            return None, error
        except ValueError as error:
            if _is_not_found_value_error(error):
                return None, error
            raise

    @asynccontextmanager
    async def _translated_errors(self) -> AsyncIterator[None]:
        try:
            yield
        except FloodWaitError as error:
            seconds = _as_int(getattr(error, "seconds", None)) or 0
            wait = float(seconds + 1)
            await self._sleep(wait)
            raise CollectorRateLimitError(
                f"telegram flood wait of {seconds} seconds",
                retry_after=0.0,
            ) from error
        except (ApiIdInvalidError, AuthKeyError, UnauthorizedError, SessionPasswordNeededError) as error:
            raise CollectorAuthError(str(error)) from error

    def _to_item(self, message: MessageLike, *, entity: EntityLike, target_name: str) -> ItemV1 | None:
        if getattr(message, "action", None) is not None:
            return None
        channel_id = str(entity.id)
        username = _entity_username(entity)
        url = _message_url(channel_id, username, message.id)
        media = _media_attachments(
            getattr(message, "media", None),
            channel_id=channel_id,
            message_id=message.id,
            url=url,
        )
        text = _as_str(getattr(message, "message", None))
        if text is None:
            text = _as_str(getattr(message, "raw_text", None))
        if text is None:
            text = _as_str(getattr(message, "text", None))
        text = text or ""
        if not text and not media:
            return None

        mentions, hashtags = _entity_relations(getattr(message, "entities", None), text)
        reply_to_msg_id = _as_int(getattr(message, "reply_to_msg_id", None))
        replies_obj = getattr(message, "replies", None)
        reply_count = _non_negative_int(getattr(replies_obj, "replies", None)) if replies_obj is not None else None
        fwd_from = getattr(message, "fwd_from", None)
        raw: dict[str, Any] = {
            "id": message.id,
            "edit_date": message.edit_date.isoformat() if isinstance(message.edit_date, datetime) else None,
            "post_author": _as_str(getattr(message, "post_author", None)),
            "fwd_from": _plain_value(fwd_from) if fwd_from is not None else None,
        }
        handle = f"@{username}" if username else channel_id
        return ItemV1(
            source=Source.TELEGRAM,
            platform_item_id=f"{channel_id}:{message.id}",
            item_type=ItemType.MESSAGE,
            url=url,
            posted_at=message.date if isinstance(message.date, datetime) else None,
            collected_at=self._clock(),
            author=Author(
                platform_account_id=channel_id,
                handle=handle,
                display_name=_entity_title(entity),
            ),
            content=Content(text=text),
            media=media,
            relations=Relations(
                reply_to=f"{channel_id}:{reply_to_msg_id}" if reply_to_msg_id is not None else None,
                mentions=mentions,
                hashtags=hashtags,
            ),
            engagement=Engagement(
                likes=None,
                shares=_non_negative_int(getattr(message, "forwards", None)),
                replies=reply_count,
                views=_non_negative_int(getattr(message, "views", None)),
            ),
            collection=Collection(connector=CONNECTOR_NAME, connector_version=CONNECTOR_VERSION, query=target_name),
            raw=raw,
        )
