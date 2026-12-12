"""Structured logging configuration built on structlog."""

from __future__ import annotations

import logging
import re
import sys
from collections.abc import MutableMapping
from typing import Any

import structlog

from aegis.common.config import check_insecure_defaults, get_settings
from aegis.common.masking import mask_text

_SCRUB_EXEMPT_KEYS = frozenset({"timestamp", "level"})
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _scrub_exempt(key: str) -> bool:
    return key in _SCRUB_EXEMPT_KEYS or key == "id" or key.endswith("_id")


def _scrub_value(value: Any) -> Any:
    if isinstance(value, str):
        if _UUID.fullmatch(value):
            return value
        return mask_text(value)
    if isinstance(value, dict):
        return {
            key: nested if isinstance(key, str) and _scrub_exempt(key) else _scrub_value(nested)
            for key, nested in value.items()
        }
    if isinstance(value, tuple):
        return tuple(_scrub_value(item) for item in value)
    if isinstance(value, list):
        return [_scrub_value(item) for item in value]
    return value


def scrub_sensitive_values(logger: Any, method_name: str, event_dict: MutableMapping[str, Any]) -> dict[str, Any]:
    """Mask sensitive values in every string field before JSON rendering.

    Identifier fields (``id`` / ``*_id``), UUID-shaped values, the timestamp,
    and the level are left intact so logs stay correlatable; everything else,
    including the event message and nested structures, goes through the full
    masker.
    """

    return {key: value if _scrub_exempt(key) else _scrub_value(value) for key, value in event_dict.items()}


def configure_logging(level: str | None = None) -> None:
    """Configure structlog to emit JSON and set the root log level."""

    settings = get_settings()
    log_level = (level or settings.log_level).upper()
    numeric_level = getattr(logging, log_level, logging.INFO)

    logging.basicConfig(format="%(message)s", level=numeric_level, stream=sys.stdout)
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            scrub_sensitive_values,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(numeric_level),
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )

    insecure = check_insecure_defaults(settings)
    if insecure:
        structlog.get_logger("aegis.config").warning(
            "insecure_default_secrets",
            fields=insecure,
            environment=settings.environment,
        )


def get_logger(name: str | None = None) -> Any:
    """Return a structlog logger, optionally bound to a name."""

    if name:
        return structlog.get_logger(name)
    return structlog.get_logger()
