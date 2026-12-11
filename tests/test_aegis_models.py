"""Smoke tests for the ORM data model."""

from __future__ import annotations

from sqlalchemy import UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, TSVECTOR

import aegis.common.models  # noqa: F401
from aegis.common.db import Base
from aegis.common.models.enums import (
    AlertDeliveryKind,
    AlertDeliveryStatus,
    AlertKind,
    DetectionScope,
    DigestInterval,
    IncidentStatus,
    IncidentSubject,
    InputVariant,
)

EXPECTED_TABLES = {
    "accounts",
    "account_edges",
    "account_vip_scores",
    "alert_deliveries",
    "alert_rules",
    "alerts",
    "audit_log",
    "campaign_members",
    "campaigns",
    "collector_targets",
    "connector_cursors",
    "custody_log",
    "detections",
    "evidence_artifacts",
    "evidence_captures",
    "evidence_manifests",
    "incident_events",
    "incident_items",
    "incident_notes",
    "incident_vips",
    "incidents",
    "item_engagement_snapshots",
    "item_versions",
    "item_vips",
    "items",
    "job_runs",
    "labels",
    "llm_budget_usage",
    "media",
    "official_accounts",
    "outbox",
    "processed_events",
    "reference_media",
    "refresh_tokens",
    "saved_searches",
    "scoring_configs",
    "sensitive_fingerprints",
    "source_health",
    "submissions",
    "source_removal_checks",
    "suppression_rules",
    "user_vip_scopes",
    "users",
    "vip_aliases",
    "vip_context_keywords",
    "vip_domains",
    "vips",
}


def test_all_tables_registered() -> None:
    assert set(Base.metadata.tables) == EXPECTED_TABLES


def test_enum_columns_store_values() -> None:
    assert IncidentStatus.RESOLVED.value == "resolved"
    assert IncidentSubject.ACCOUNT.value == "account"
    assert DetectionScope.ITEM.value == "item"
    assert InputVariant.OCR_TEXT.value == "ocr_text"
    assert {kind.value for kind in AlertKind} == {"immediate", "digest", "escalation", "assignment"}
    assert {kind.value for kind in AlertDeliveryKind} == {"initial", "update", "escalation", "digest", "assignment"}
    assert {status.value for status in AlertDeliveryStatus} == {"pending", "sending", "sent", "failed", "acknowledged"}
    assert {interval.value for interval in DigestInterval} == {"hourly", "daily"}


def test_alerting_columns_and_processed_events() -> None:
    alert_rules = Base.metadata.tables["alert_rules"]
    assert {
        "name",
        "enabled",
        "recipients",
        "digest_severities",
        "digest_interval",
        "timezone",
        "created_by",
    } <= set(alert_rules.c.keys())
    assert alert_rules.c.timezone.nullable is False
    assert alert_rules.c.enabled.nullable is False

    alerts = Base.metadata.tables["alerts"]
    assert {
        "group_key",
        "vip_id",
        "user_id",
        "severity",
        "threat_type",
        "kind",
        "window_ends_at",
        "last_update_sent_at",
        "acknowledged_at",
        "acknowledged_by",
        "escalated_at",
        "digest_sent_at",
    } <= set(alerts.c.keys())
    assert alerts.c.group_key.nullable is False
    index_columns = {(idx.name, tuple(col.name for col in idx.columns)) for idx in alerts.indexes}
    assert ("ix_alerts_group_key_window_ends_at", ("group_key", "window_ends_at")) in index_columns

    deliveries = Base.metadata.tables["alert_deliveries"]
    assert {"kind", "next_attempt_at", "updated_at", "external_ref", "rendered"} <= set(deliveries.c.keys())
    delivery_indexes = {(idx.name, tuple(col.name for col in idx.columns)) for idx in deliveries.indexes}
    assert ("ix_alert_deliveries_status_next_attempt_at", ("status", "next_attempt_at")) in delivery_indexes

    users_table = Base.metadata.tables["users"]
    assert "slack_user_id" in users_table.c
    user_indexes = {idx.name: idx for idx in users_table.indexes}
    assert "uq_users_slack_user_id" in user_indexes
    assert user_indexes["uq_users_slack_user_id"].unique is True

    processed = Base.metadata.tables["processed_events"]
    assert [column.name for column in processed.primary_key.columns] == ["consumer", "event_id"]
    assert processed.c.processed_at.nullable is False


def test_items_use_jsonb_and_tsvector() -> None:
    items = Base.metadata.tables["items"]
    assert isinstance(items.c.engagement.type, JSONB)
    assert isinstance(items.c.raw.type, JSONB)
    assert isinstance(items.c.tsv.type, TSVECTOR)
    assert items.c.dedup_key.unique is True


def test_detections_uniqueness() -> None:
    detections = Base.metadata.tables["detections"]
    unique_columns = [
        {column.name for column in constraint.columns}
        for constraint in detections.constraints
        if isinstance(constraint, UniqueConstraint)
    ]
    assert {"item_id", "detector", "model_version", "input_variant"} in unique_columns


def test_incidents_partial_unique_indexes() -> None:
    incidents = Base.metadata.tables["incidents"]
    index_names = {index.name for index in incidents.indexes}
    assert "uq_incidents_item" in index_names
    assert "uq_incidents_open_account" in index_names


def test_composite_primary_keys() -> None:
    expected = {
        "vip_aliases": ["vip_id", "alias", "kind"],
        "vip_context_keywords": ["vip_id", "keyword"],
        "item_vips": ["item_id", "vip_id"],
        "incident_vips": ["incident_id", "vip_id"],
        "incident_items": ["incident_id", "item_id"],
        "item_engagement_snapshots": ["item_id", "observed_at"],
        "evidence_manifests": ["incident_id", "version"],
        "source_removal_checks": ["incident_id", "stage"],
        "account_vip_scores": ["account_id", "vip_id"],
        "user_vip_scopes": ["user_id", "vip_id"],
        "vip_domains": ["vip_id", "domain"],
        "account_edges": ["src_account_id", "dst_account_id", "edge_type"],
    }
    for table_name, columns in expected.items():
        table = Base.metadata.tables[table_name]
        assert [column.name for column in table.primary_key.columns] == columns, table_name
