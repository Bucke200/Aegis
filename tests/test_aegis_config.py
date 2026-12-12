"""Smoke tests for application settings."""

from __future__ import annotations

from aegis.common.config import Settings, check_insecure_defaults, get_settings


def test_defaults_load() -> None:
    settings = Settings(_env_file=None, environment="development")
    assert settings.database_url.startswith("postgresql+psycopg://")
    assert settings.api_port == 8000
    assert settings.minio_media_bucket == "aegis-media"
    assert settings.dashboard_base_url == "http://localhost:5173"


def test_environment_override(monkeypatch) -> None:
    monkeypatch.setenv("AEGIS_API_PORT", "9100")
    settings = Settings(_env_file=None)
    assert settings.api_port == 9100


def test_empty_telegram_api_id_becomes_none(monkeypatch) -> None:
    monkeypatch.setenv("AEGIS_TELEGRAM_API_ID", "")
    settings = Settings(_env_file=None)
    assert settings.telegram_api_id is None


def test_telegram_collector_defaults_load() -> None:
    settings = Settings(_env_file=None)
    assert settings.telegram_recheck_every == 5
    assert settings.telegram_recheck_window == 50
    assert settings.telegram_batch_limit == 50


def test_telegram_collector_environment_override(monkeypatch) -> None:
    monkeypatch.setenv("AEGIS_TELEGRAM_RECHECK_EVERY", "2")
    monkeypatch.setenv("AEGIS_TELEGRAM_RECHECK_WINDOW", "10")
    monkeypatch.setenv("AEGIS_TELEGRAM_BATCH_LIMIT", "7")
    settings = Settings(_env_file=None)
    assert settings.telegram_recheck_every == 2
    assert settings.telegram_recheck_window == 10
    assert settings.telegram_batch_limit == 7


def test_insecure_defaults_detected(monkeypatch) -> None:
    for variable in ("AEGIS_JWT_SECRET", "AEGIS_APP_ENCRYPTION_KEYS", "AEGIS_MINIO_SECRET_KEY"):
        monkeypatch.delenv(variable, raising=False)
    settings = Settings(_env_file=None)
    insecure = check_insecure_defaults(settings)
    assert "jwt_secret" in insecure
    assert "app_encryption_keys" in insecure
    assert "minio_secret_key" in insecure


def test_insecure_defaults_cleared(monkeypatch) -> None:
    monkeypatch.setenv("AEGIS_JWT_SECRET", "a-strong-secret")
    monkeypatch.setenv(
        "AEGIS_APP_ENCRYPTION_KEYS",
        '{"active":"k1","keys":{"k1":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}',
    )
    monkeypatch.setenv("AEGIS_FINGERPRINT_SALT", "a-different-salt")
    monkeypatch.setenv("AEGIS_MINIO_SECRET_KEY", "not-the-default")
    settings = Settings(_env_file=None)
    assert check_insecure_defaults(settings) == []


def test_get_settings_is_cached() -> None:
    get_settings.cache_clear()
    assert get_settings() is get_settings()
    get_settings.cache_clear()


def test_repurposed_min_gap_hours_default_and_override(monkeypatch) -> None:
    assert Settings(_env_file=None).repurposed_min_gap_hours == 72
    monkeypatch.setenv("AEGIS_REPURPOSED_MIN_GAP_HOURS", "24")
    assert Settings(_env_file=None).repurposed_min_gap_hours == 24


def test_alert_delivery_defaults_load() -> None:
    settings = Settings(_env_file=None)
    assert settings.smtp_starttls is False
    assert settings.slack_api_base_url == "https://slack.com"
    assert settings.alert_default_escalation_minutes == 10
    assert settings.alert_delivery_max_attempts == 6


def test_capture_chromium_sandbox_defaults_to_enabled() -> None:
    settings = Settings(_env_file=None)
    assert settings.capture_chromium_sandbox is True


def test_capture_chromium_sandbox_environment_override(monkeypatch) -> None:
    monkeypatch.setenv("AEGIS_CAPTURE_CHROMIUM_SANDBOX", "false")
    settings = Settings(_env_file=None)
    assert settings.capture_chromium_sandbox is False


def test_alert_delivery_environment_override(monkeypatch) -> None:
    monkeypatch.setenv("AEGIS_SMTP_STARTTLS", "true")
    monkeypatch.setenv("AEGIS_SLACK_API_BASE_URL", "http://slack-mock.test")
    monkeypatch.setenv("AEGIS_ALERT_DEFAULT_ESCALATION_MINUTES", "1")
    monkeypatch.setenv("AEGIS_ALERT_DELIVERY_MAX_ATTEMPTS", "3")
    settings = Settings(_env_file=None)
    assert settings.smtp_starttls is True
    assert settings.slack_api_base_url == "http://slack-mock.test"
    assert settings.alert_default_escalation_minutes == 1
    assert settings.alert_delivery_max_attempts == 3
