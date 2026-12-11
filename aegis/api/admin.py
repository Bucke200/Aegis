"""``aegis-admin``: bootstrap and manage users from the command line."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import inspect
import sys
import uuid
from collections.abc import Callable, Sequence
from typing import Protocol, cast

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from aegis.api.services.users import UserService
from aegis.common.config import Settings, get_settings
from aegis.common.db import session_scope
from aegis.common.logging import configure_logging
from aegis.common.models.collected import CollectorTarget
from aegis.common.models.enums import Source, UserRole


class TelegramLoginSession(Protocol):
    """The session behaviour the login command uses."""

    def save(self) -> str:
        """Return the saved session string."""


class TelegramLoginClient(Protocol):
    """The client behaviour the login command uses."""

    session: TelegramLoginSession

    def start(
        self,
        *,
        phone: Callable[[], str],
        password: Callable[[], str],
        code_callback: Callable[[], str],
    ) -> object:
        """Start the client and complete the interactive login."""


TelegramLoginClientFactory = Callable[[Settings], TelegramLoginClient]

_TELETHON_NOT_AVAILABLE = (
    "telethon is not available in this image; run telegram-login from the "
    "analysis/collector image (uv sync --group collectors)"
)


def _default_telegram_login_client_factory(settings: Settings) -> TelegramLoginClient:
    if settings.telegram_api_id is None or settings.telegram_api_hash is None:
        raise LookupError("telegram_api_id and telegram_api_hash must be configured to run telegram-login")
    if not settings.telegram_api_hash.get_secret_value():
        raise LookupError("telegram_api_id and telegram_api_hash must be configured to run telegram-login")
    try:
        from telethon import TelegramClient
        from telethon.sessions import StringSession
    except ImportError as error:
        raise LookupError(_TELETHON_NOT_AVAILABLE) from error

    client = TelegramClient(
        StringSession(),
        settings.telegram_api_id,
        settings.telegram_api_hash.get_secret_value(),
    )
    return cast(TelegramLoginClient, client)


def run_telegram_login(
    *,
    settings: Settings | None = None,
    client_factory: TelegramLoginClientFactory | None = None,
) -> int:
    """Run the one-time interactive Telegram login and print the session string."""

    resolved = settings if settings is not None else get_settings()
    if resolved.telegram_api_id is None or resolved.telegram_api_hash is None:
        raise LookupError("telegram_api_id and telegram_api_hash must be configured to run telegram-login")
    if not resolved.telegram_api_hash.get_secret_value():
        raise LookupError("telegram_api_id and telegram_api_hash must be configured to run telegram-login")
    factory = client_factory if client_factory is not None else _default_telegram_login_client_factory
    client = factory(resolved)
    result = client.start(
        phone=lambda: input("Phone number: "),
        password=lambda: getpass.getpass("Two-factor password: "),
        code_callback=lambda: input("Login code: "),
    )
    if inspect.iscoroutine(result):
        asyncio.run(result)
    saved = client.session.save()
    print(saved)
    print(f"AEGIS_TELEGRAM_SESSION={saved}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis-admin", description="Aegis user and access administration")
    subparsers = parser.add_subparsers(dest="command", required=True)

    create = subparsers.add_parser("create-user", help="create a user")
    create.add_argument("--email", required=True)
    create.add_argument("--password", required=True)
    create.add_argument("--role", choices=[role.value for role in UserRole], default=UserRole.VIEWER.value)
    create.add_argument("--display-name", default=None)

    bootstrap = subparsers.add_parser("create-admin", help="create the first admin")
    bootstrap.add_argument("--email", required=True)
    bootstrap.add_argument("--password", required=True)

    subparsers.add_parser("list-users", help="list users and roles")

    reset = subparsers.add_parser("reset-password", help="reset a user's password")
    reset.add_argument("--email", required=True)
    reset.add_argument("--password", required=True)

    scope = subparsers.add_parser("set-scope", help="assign a VIP to a user")
    scope.add_argument("--email", required=True)
    scope.add_argument("--vip-id", required=True)
    scope.add_argument("--reveal", action="store_true")

    reveal = subparsers.add_parser("grant-reveal", help="grant reveal permission for a VIP")
    reveal.add_argument("--email", required=True)
    reveal.add_argument("--vip-id", required=True)

    targets = subparsers.add_parser("targets", help="manage collector targets")
    target_subparsers = targets.add_subparsers(dest="target_command", required=True)

    target_add = target_subparsers.add_parser("add", help="add a collector target")
    target_add.add_argument("--source", required=True, choices=[source.value for source in Source])
    target_add.add_argument("--target", required=True)
    target_add.add_argument("--kind", required=True)
    target_add.add_argument("--added-by", required=True, help="email of the user adding the target")

    target_list = target_subparsers.add_parser("list", help="list collector targets")
    target_list.add_argument("--source", choices=[source.value for source in Source], default=None)

    target_disable = target_subparsers.add_parser("disable", help="disable a collector target")
    target_disable.add_argument("--source", required=True, choices=[source.value for source in Source])
    target_disable.add_argument("--target", required=True)

    subparsers.add_parser("telegram-login", help="log in to Telegram and print the session string")

    return parser


def _run(
    args: argparse.Namespace,
    *,
    telegram_client_factory: TelegramLoginClientFactory | None = None,
) -> int:
    if args.command == "telegram-login":
        return run_telegram_login(client_factory=telegram_client_factory)
    with session_scope() as session:
        service = UserService(session)
        if args.command == "create-user":
            user = service.create_user(
                email=args.email,
                password=args.password,
                role=UserRole(args.role),
                display_name=args.display_name,
            )
            print(f"created {user.role.value} {user.email} ({user.id})")
        elif args.command == "create-admin":
            user = service.bootstrap_admin(email=args.email, password=args.password)
            print(f"created admin {user.email} ({user.id})")
        elif args.command == "list-users":
            for user in service.list_users():
                state = "active" if user.is_active else "inactive"
                print(f"{user.email}\t{user.role.value}\t{state}\t{user.id}")
        elif args.command == "reset-password":
            user = service.get_user_by_email(args.email)
            service.reset_password(user.id, args.password)
            print(f"password reset for {user.email}")
        elif args.command == "set-scope":
            user = service.get_user_by_email(args.email)
            scope = service.set_scope(
                user.id,
                uuid.UUID(args.vip_id),
                can_reveal_sensitive=bool(args.reveal),
            )
            print(f"scoped {user.email} to VIP {scope.vip_id} (reveal={scope.can_reveal_sensitive})")
        elif args.command == "grant-reveal":
            user = service.get_user_by_email(args.email)
            scope = service.grant_reveal(user.id, uuid.UUID(args.vip_id))
            print(f"reveal granted to {user.email} for VIP {scope.vip_id}")
        elif args.command == "targets":
            if args.target_command == "add":
                user = service.get_user_by_email(args.added_by)
                target = CollectorTarget(
                    source=Source(args.source),
                    target=args.target,
                    kind=args.kind,
                    enabled=True,
                    added_by=user.id,
                )
                session.add(target)
                session.flush()
                print(f"added {target.source.value} target {target.target} ({target.kind}) {target.id}")
            elif args.target_command == "list":
                statement = select(CollectorTarget).order_by(CollectorTarget.source, CollectorTarget.target)
                if args.source is not None:
                    statement = statement.where(CollectorTarget.source == Source(args.source))
                for target in session.execute(statement).scalars():
                    state = "enabled" if target.enabled else "disabled"
                    print(f"{target.source.value}\t{target.target}\t{target.kind}\t{state}\t{target.id}")
            elif args.target_command == "disable":
                existing = session.execute(
                    select(CollectorTarget)
                    .where(CollectorTarget.source == Source(args.source))
                    .where(CollectorTarget.target == args.target)
                ).scalar_one_or_none()
                if existing is None:
                    raise LookupError(f"collector target {args.target!r} not found for source {args.source!r}")
                existing.enabled = False
                session.flush()
                print(f"disabled {existing.source.value} target {existing.target}")
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    telegram_client_factory: TelegramLoginClientFactory | None = None,
) -> int:
    configure_logging()
    args = build_parser().parse_args(argv)
    try:
        return _run(args, telegram_client_factory=telegram_client_factory)
    except LookupError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except ImportError:
        print(f"error: {_TELETHON_NOT_AVAILABLE}", file=sys.stderr)
        return 2
    except IntegrityError:
        print("error: operation conflicts with existing data (duplicate target or user)", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
