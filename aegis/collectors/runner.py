"""Collector registry and the ``aegis-collector`` polling loop."""

from __future__ import annotations

import argparse
import asyncio
import importlib
import sys
from collections.abc import Callable, Sequence

from aegis.collectors.base import (
    Collector,
    CollectorAuthError,
    CollectorContext,
    poll_interval_for,
    sanitize_health_error,
)
from aegis.common.config import Settings, get_settings
from aegis.common.logging import configure_logging, get_logger
from aegis.common.messaging import Producer, broker_channel
from aegis.common.models.enums import Source

COLLECTORS: dict[str, type[Collector]] = {}


def register_collector(name: str) -> Callable[[type[Collector]], type[Collector]]:
    """Register a collector class under a source name."""

    def decorator(collector_cls: type[Collector]) -> type[Collector]:
        COLLECTORS[name] = collector_cls
        return collector_cls

    return decorator


def get_collector(name: str) -> Collector:
    """Return the registered collector for ``name`` or raise a clear error."""

    collector_cls = COLLECTORS.get(name)
    if collector_cls is None:
        registered = ", ".join(sorted(COLLECTORS)) or "none"
        raise LookupError(f"no collector registered for source {name!r} (registered: {registered})")
    return collector_cls()


async def run_collector(
    collector: Collector,
    context: CollectorContext,
    *,
    interval_seconds: float,
    max_polls: int | None = None,
) -> int:
    """Poll on the source interval until stopped, ``max_polls``, or auth failure.

    A collector that needs targets is skipped, with a warning, while no
    target is enabled; the warning is logged once per source for the life
    of this loop. A collector that does not need targets polls with an
    empty target list.
    """

    log = get_logger("collectors.runner")
    polls = 0
    warned_no_targets: set[str] = set()
    while max_polls is None or polls < max_polls:
        polls += 1
        try:
            context.targets = context.enabled_targets()
            if not context.targets and collector.requires_targets:
                if collector.source.value not in warned_no_targets:
                    warned_no_targets.add(collector.source.value)
                    log.warning("collector_no_enabled_targets", source=collector.source.value)
            else:
                await collector.run_once(context)
        except CollectorAuthError:
            log.error("collector_auth_failed", source=collector.source.value)
            return 1
        except Exception:
            log.exception("collector_poll_failed", source=collector.source.value)
        if max_polls is not None and polls >= max_polls:
            break
        await asyncio.sleep(interval_seconds)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis-collector",
        description="Run a source collector",
    )
    parser.add_argument("--source", required=True, choices=[source.value for source in Source])
    return parser


async def _run(source_name: str, settings: Settings) -> int:
    try:
        importlib.import_module(f"aegis.collectors.{source_name}")
    except ImportError as error:
        raise LookupError(
            f"no collector registered for source {source_name!r}: collector module could not be imported ({error})"
        ) from error
    collector = get_collector(source_name)
    interval = poll_interval_for(settings, collector.source)
    async with broker_channel() as channel:
        context = CollectorContext(collector.source, producer=Producer(channel), settings=settings)
        return await run_collector(collector, context, interval_seconds=interval)


def main(argv: Sequence[str] | None = None) -> int:
    configure_logging()
    args = build_parser().parse_args(argv)
    try:
        return asyncio.run(_run(args.source, get_settings()))
    except LookupError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"error: {sanitize_health_error(error)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
