"""Tests for the AES-GCM application encryption key service."""

from __future__ import annotations

import base64
import copy
import json
import threading

import pytest

from aegis.common.config import Settings
from aegis.common.encryption import (
    EncryptionError,
    EncryptionKeyService,
    decrypt_value,
    encrypt_value,
    entry_aad,
    get_encryption_service,
    parse_encryption_keys,
    reset_encryption_cache,
    validate_encryption_startup,
)


def _key(seed: int) -> str:
    return base64.b64encode(bytes([seed]) * 32).decode()


def _setting(active: str, keys: dict[str, str]) -> str:
    return json.dumps({"active": active, "keys": keys})


def _service() -> EncryptionKeyService:
    return EncryptionKeyService.from_setting(_setting("k2", {"k1": _key(1), "k2": _key(2)}))


@pytest.fixture(autouse=True)
def _clean_cache():
    reset_encryption_cache()
    yield
    reset_encryption_cache()


def test_round_trip_envelope_shape() -> None:
    service = _service()
    envelope = service.encrypt("+919876543210")

    assert set(envelope) == {"v", "kid", "n", "c"}
    assert envelope["v"] == 1
    assert envelope["kid"] == "k2"
    assert len(base64.b64decode(envelope["n"])) == 12
    assert "+919876543210" not in json.dumps(envelope)
    assert decrypt_value(envelope, service) == "+919876543210"
    assert encrypt_value("victim@example.test", service)["kid"] == "k2"


def test_rotation_old_key_still_decrypts() -> None:
    old_service = EncryptionKeyService.from_setting(_setting("k1", {"k1": _key(1)}))
    envelope = old_service.encrypt("9876543210")
    rotated = _service()

    assert envelope["kid"] == "k1"
    assert rotated.decrypt(envelope) == "9876543210"
    assert rotated.encrypt("9876543210")["kid"] == "k2"


def test_each_encryption_uses_a_fresh_nonce() -> None:
    service = _service()

    first = service.encrypt("same value")
    second = service.encrypt("same value")

    assert first["n"] != second["n"]
    assert first["c"] != second["c"]


def test_tampered_envelopes_fail_closed() -> None:
    service = _service()
    envelope = service.encrypt("9876543210")

    tampered_ciphertext = copy.deepcopy(envelope)
    raw = bytearray(base64.b64decode(tampered_ciphertext["c"]))
    raw[0] ^= 1
    tampered_ciphertext["c"] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(EncryptionError):
        service.decrypt(tampered_ciphertext)

    tampered_nonce = copy.deepcopy(envelope)
    raw_nonce = bytearray(base64.b64decode(tampered_nonce["n"]))
    raw_nonce[0] ^= 1
    tampered_nonce["n"] = base64.b64encode(bytes(raw_nonce)).decode()
    with pytest.raises(EncryptionError):
        service.decrypt(tampered_nonce)

    unknown_kid = copy.deepcopy(envelope)
    unknown_kid["kid"] = "k9"
    with pytest.raises(EncryptionError):
        service.decrypt(unknown_kid)

    wrong_version = copy.deepcopy(envelope)
    wrong_version["v"] = 2
    with pytest.raises(EncryptionError):
        service.decrypt(wrong_version)

    malformed = copy.deepcopy(envelope)
    malformed["c"] = "not base64!"
    with pytest.raises(EncryptionError):
        service.decrypt(malformed)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "not json",
        "[]",
        "{}",
        '{"active":"k1"}',
        '{"keys":{"k1":"AAAA"}}',
        '{"active":"","keys":{"k1":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}',
        '{"active":"k9","keys":{"k1":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}',
        '{"active":"k1","keys":{"k1":"not base64!"}}',
        '{"active":"k1","keys":{"k1":"AAAA"}}',
        '{"active":"k1","keys":{}}',
    ],
)
def test_invalid_key_settings_raise(raw: str) -> None:
    with pytest.raises(EncryptionError):
        parse_encryption_keys(raw)


def test_production_missing_or_invalid_keys_refuse_startup() -> None:
    missing = Settings(_env_file=None, environment="production", app_encryption_keys="")
    with pytest.raises(ValueError, match="app encryption keys are missing or invalid"):
        validate_encryption_startup(missing)
    with pytest.raises(EncryptionError):
        get_encryption_service(missing)

    invalid = Settings(_env_file=None, environment="production", app_encryption_keys="{}")
    with pytest.raises(ValueError, match="app encryption keys are missing or invalid"):
        validate_encryption_startup(invalid)

    short_key = Settings(
        _env_file=None,
        environment="production",
        app_encryption_keys=_setting("k1", {"k1": base64.b64encode(b"short").decode()}),
    )
    with pytest.raises(ValueError, match="app encryption keys are missing or invalid"):
        validate_encryption_startup(short_key)


def test_production_with_valid_keys_starts() -> None:
    settings = Settings(
        _env_file=None,
        environment="production",
        app_encryption_keys=_setting("k1", {"k1": _key(7)}),
    )

    validate_encryption_startup(settings)
    service = get_encryption_service(settings)
    assert service.decrypt(service.encrypt("ok")) == "ok"


def test_dev_empty_keys_use_ephemeral_service() -> None:
    settings = Settings(_env_file=None, environment="development", app_encryption_keys="")

    validate_encryption_startup(settings)
    first = get_encryption_service(settings)
    second = get_encryption_service(settings)

    assert first is second
    envelope = first.encrypt("9876543210")
    assert envelope["kid"] == "ephemeral"
    assert second.decrypt(envelope) == "9876543210"


def test_dev_invalid_keys_still_refuse() -> None:
    settings = Settings(_env_file=None, environment="development", app_encryption_keys="{}")

    with pytest.raises(ValueError, match="app encryption keys are missing or invalid"):
        validate_encryption_startup(settings)


def test_aad_bound_envelope_requires_matching_aad() -> None:
    service = _service()
    aad = entry_aad("item-1", "leak_pattern", "text", 0, "mobile")
    envelope = service.encrypt("9876543210", aad=aad)

    assert envelope["aad"] == 1
    assert service.decrypt(envelope, aad=aad) == "9876543210"
    with pytest.raises(EncryptionError):
        service.decrypt(envelope)
    with pytest.raises(EncryptionError):
        service.decrypt(envelope, aad=entry_aad("item-1", "leak_pattern", "text", 1, "mobile"))
    with pytest.raises(EncryptionError):
        service.decrypt(envelope, aad=entry_aad("item-2", "leak_pattern", "text", 0, "mobile"))


def test_service_repr_hides_key_material() -> None:
    service = _service()

    rendered = repr(service)

    assert _key(1) not in rendered
    assert _key(2) not in rendered
    assert str(bytes([2]) * 32) not in rendered


def test_dev_ephemeral_concurrent_first_calls_return_same_service() -> None:
    reset_encryption_cache()
    settings = Settings(_env_file=None, environment="development", app_encryption_keys="")
    barrier = threading.Barrier(8)
    results: list[EncryptionKeyService] = []

    def call() -> None:
        barrier.wait()
        results.append(get_encryption_service(settings))

    threads = [threading.Thread(target=call) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(results) == 8
    assert all(service is results[0] for service in results)


def test_dev_ephemeral_warning_is_logged(capsys) -> None:
    reset_encryption_cache()
    settings = Settings(_env_file=None, environment="development", app_encryption_keys="")

    get_encryption_service(settings)

    captured = capsys.readouterr()
    assert "app_encryption_keys_ephemeral" in captured.out + captured.err
