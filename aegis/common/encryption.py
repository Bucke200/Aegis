"""Application-level encryption for detected sensitive values.

Keys come from the ``app_encryption_keys`` setting as JSON of the form
``{"active": "<kid>", "keys": {"<kid>": "<base64 32-byte key>"}}``. Every
configured key can decrypt; only the active key encrypts, so rotation is
adding a new active key and keeping the old ones until their values expire.
Values are stored as AES-GCM envelopes ``{"v", "kid", "n", "c"}`` with a
12-byte nonce. Plaintext and key material are never logged.

In production a missing or invalid setting fails closed at startup. Outside
production an empty setting falls back to a per-process ephemeral key (with a
warning), so encrypted values from one process cannot be decrypted by
another; valid configured keys are used whenever they are set.
"""

from __future__ import annotations

import base64
import binascii
import json
import secrets
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aegis.common.config import Settings, get_settings
from aegis.common.logging import get_logger

_KEY_BYTES = 32
_NONCE_BYTES = 12
_EPHEMERAL_KID = "ephemeral"
_log = get_logger("aegis.encryption")


class EncryptionError(ValueError):
    """Raised when encryption keys are invalid or a value cannot be decrypted."""


def entry_aad(item_id: object, detector: str, variant: object, index: int, kind: object) -> bytes:
    variant_value = getattr(variant, "value", variant)
    return f"{item_id}:{detector}:{variant_value}:{index}:{kind}".encode()


def parse_encryption_keys(raw: str) -> tuple[str, dict[str, bytes]]:
    """Parse and validate the ``app_encryption_keys`` JSON setting."""

    if not raw or not raw.strip():
        raise EncryptionError("app encryption keys are not configured")
    try:
        parsed: Any = json.loads(raw)
    except json.JSONDecodeError as error:
        raise EncryptionError("app encryption keys are not valid JSON") from error
    if not isinstance(parsed, dict):
        raise EncryptionError("app encryption keys must be a JSON object")
    active = parsed.get("active")
    keys = parsed.get("keys")
    if not isinstance(active, str) or not active.strip():
        raise EncryptionError("app encryption keys must name an active key")
    if not isinstance(keys, dict) or not keys:
        raise EncryptionError("app encryption keys must contain at least one key")
    decoded: dict[str, bytes] = {}
    for kid, value in keys.items():
        if not isinstance(kid, str) or not kid.strip() or not isinstance(value, str):
            raise EncryptionError("app encryption keys must map key ids to base64 keys")
        try:
            key_bytes = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as error:
            raise EncryptionError("app encryption key is not valid base64") from error
        if len(key_bytes) != _KEY_BYTES:
            raise EncryptionError("app encryption keys must be 32 bytes")
        decoded[kid] = key_bytes
    if active not in decoded:
        raise EncryptionError("active app encryption key is not configured")
    return active, decoded


@dataclass(frozen=True)
class EncryptionKeyService:
    """AES-GCM encryption under the versioned application keys."""

    active_kid: str
    keys: dict[str, bytes] = field(repr=False)

    @classmethod
    def from_setting(cls, raw: str) -> EncryptionKeyService:
        active, keys = parse_encryption_keys(raw)
        return cls(active_kid=active, keys=keys)

    def encrypt(self, plaintext: str, aad: bytes | None = None) -> dict[str, Any]:
        """Encrypt one value into its ``{"v", "kid", "n", "c"}`` envelope."""

        key = self.keys.get(self.active_kid)
        if key is None:
            raise EncryptionError("active app encryption key is not configured")
        nonce = secrets.token_bytes(_NONCE_BYTES)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode(), aad)
        envelope: dict[str, Any] = {
            "v": 1,
            "kid": self.active_kid,
            "n": base64.b64encode(nonce).decode(),
            "c": base64.b64encode(ciphertext).decode(),
        }
        if aad is not None:
            envelope["aad"] = 1
        return envelope

    def decrypt(self, envelope: Mapping[str, Any], aad: bytes | None = None) -> str:
        """Decrypt one envelope, raising ``EncryptionError`` on any failure."""

        version = envelope.get("v")
        kid = envelope.get("kid")
        nonce_raw = envelope.get("n")
        ciphertext_raw = envelope.get("c")
        if (
            version != 1
            or not isinstance(kid, str)
            or not isinstance(nonce_raw, str)
            or not isinstance(ciphertext_raw, str)
        ):
            raise EncryptionError("encrypted value is malformed")
        key = self.keys.get(kid)
        if key is None:
            raise EncryptionError("encrypted value uses an unknown key")
        try:
            nonce = base64.b64decode(nonce_raw, validate=True)
            ciphertext = base64.b64decode(ciphertext_raw, validate=True)
        except (binascii.Error, ValueError) as error:
            raise EncryptionError("encrypted value is malformed") from error
        if len(nonce) != _NONCE_BYTES or not ciphertext:
            raise EncryptionError("encrypted value is malformed")
        try:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
        except InvalidTag as error:
            raise EncryptionError("encrypted value cannot be decrypted") from error
        try:
            return plaintext.decode()
        except UnicodeDecodeError as error:
            raise EncryptionError("encrypted value cannot be decrypted") from error


_services: dict[str, EncryptionKeyService] = {}
_ephemeral: EncryptionKeyService | None = None
_ephemeral_lock = threading.Lock()


def get_encryption_service(settings: Settings | None = None) -> EncryptionKeyService:
    """Return the service for the settings, generating an ephemeral one in dev."""

    global _ephemeral
    resolved = settings if settings is not None else get_settings()
    raw = resolved.app_encryption_keys.get_secret_value()
    if not raw.strip():
        if resolved.is_production:
            raise EncryptionError("app encryption keys are required in production")
        if _ephemeral is None:
            with _ephemeral_lock:
                if _ephemeral is None:
                    _ephemeral = EncryptionKeyService(
                        active_kid=_EPHEMERAL_KID,
                        keys={_EPHEMERAL_KID: secrets.token_bytes(_KEY_BYTES)},
                    )
                    _log.warning("app_encryption_keys_ephemeral", environment=resolved.environment)
        return _ephemeral
    cached = _services.get(raw)
    if cached is None:
        cached = EncryptionKeyService.from_setting(raw)
        _services[raw] = cached
    return cached


def reset_encryption_cache() -> None:
    """Forget cached services; the next call re-reads the settings."""

    global _ephemeral
    _services.clear()
    _ephemeral = None


def encrypt_value(
    plaintext: str, service: EncryptionKeyService | None = None, aad: bytes | None = None
) -> dict[str, Any]:
    """Encrypt one value with the given service or the configured default."""

    return (service if service is not None else get_encryption_service()).encrypt(plaintext, aad=aad)


def decrypt_value(
    envelope: Mapping[str, Any], service: EncryptionKeyService | None = None, aad: bytes | None = None
) -> str:
    """Decrypt one envelope with the given service or the configured default."""

    return (service if service is not None else get_encryption_service()).decrypt(envelope, aad=aad)


def validate_encryption_startup(settings: Settings | None = None, logger: Any = None) -> None:
    """Refuse startup when the configured encryption keys are unusable.

    Mirrors the capture egress/sandbox guards: this runs before any broker
    connection or work is consumed, and raises ``ValueError`` so the process
    exits instead of serving with missing or invalid keys. Outside production
    an empty setting proceeds on the ephemeral key (with its warning), while
    a set-but-invalid setting still refuses.
    """

    resolved = settings if settings is not None else get_settings()
    active_log = logger if logger is not None else _log
    try:
        get_encryption_service(resolved)
    except EncryptionError as error:
        active_log.error(
            "app_encryption_keys_invalid",
            environment=resolved.environment,
            reason=str(error),
        )
        raise ValueError(
            "app encryption keys are missing or invalid: set AEGIS_APP_ENCRYPTION_KEYS "
            'to JSON like {"active":"k1","keys":{"k1":"<base64 32-byte key>"}}'
        ) from error
