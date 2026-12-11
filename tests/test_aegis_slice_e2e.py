"""WP-17 slice acceptance test: replay to incident, capture, alert, export.

The end-to-end test is gated like the capture-integration and durability
suites: it needs ``AEGIS_INTEGRATION=1``, ``AEGIS_TEST_DATABASE_URL`` and
``AEGIS_TEST_RABBITMQ_URL``, plus the capture stack from
``docker-compose.yml`` overlaid with ``docker-compose.test.yml``
(``aegis_capture``, ``aegis_egress_proxy`` and ``aegis_fixture_web``
containers running). Without those it skips with the reason named,
unless ``AEGIS_SLICE_REQUIRE_STACK=1`` (the nightly slice job), in
which case an unreachable stack fails instead of skipping.

Workers run as host subprocesses (the durability pattern) against the
compose Postgres/RabbitMQ/MinIO and the containerized capture service.
The LLM, Slack API and SMTP targets are in-process fakes on ephemeral
localhost ports, so the test needs no Ollama, no network and no
credentials. When ``AEGIS_LLM_PROVIDER`` is already set in the
environment the fake-LLM injection is skipped and the configured
provider is used instead.

The fake-LLM dialect tests at the bottom run without Docker.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
import zipfile
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import urlsplit

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from aegis.api.services.users import UserService
from aegis.collectors.replay import load_items
from aegis.common.config import Settings
from aegis.common.models.enums import (
    AlertDeliveryKind,
    AlertDeliveryStatus,
    AliasKind,
    CaptureStatus,
    EvidenceKind,
    Sensitivity,
    Severity,
    UserRole,
)
from aegis.common.models.incidents import Incident
from aegis.common.models.ops import (
    Alert,
    AlertDelivery,
    EvidenceArtifact,
    EvidenceCapture,
    EvidenceManifest,
    JobRun,
    User,
)
from aegis.common.models.reference import VIP, VipAlias
from aegis.common.storage import ObjectStorage
from aegis.detectors.intent import IntentClassification, IntentClassifier, OpenAICompatibleClient
from aegis.detectors.lexicons import score_lexicon
from aegis.detectors.text import lexicon_detection
from aegis.pipeline.scoring import DetectorScore, ScoringConfig, VipLink, score_item

REPO_ROOT = Path(__file__).resolve().parents[1]
SLICE_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "slice" / "items.jsonl"
EXPECTED_KINDS = {
    EvidenceKind.RAW.value,
    EvidenceKind.SCREENSHOT.value,
    EvidenceKind.HTML.value,
    EvidenceKind.MEDIA.value,
    EvidenceKind.ACCOUNT_SNAPSHOT.value,
}
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
VIP_NAME = "Slice VIP"
ADMIN_EMAIL = "slice-admin@example.test"
ADMIN_PASSWORD = "slice-admin-password-1"
ANALYST_EMAIL = "analyst-slice@example.test"
SLACK_CHANNEL = "C0SLICE01"
SLACK_SECONDARY = "C0SLICE02"
CRITICAL_PLATFORM_ID = "slice-critical-001"
MEDIUM_PLATFORM_ID = "slice-medium-001"
BENIGN_PLATFORM_ID = "slice-benign-001"

STACK_REQUIRED = pytest.mark.skipif(
    os.environ.get("AEGIS_INTEGRATION") != "1"
    or not os.environ.get("AEGIS_TEST_DATABASE_URL")
    or not os.environ.get("AEGIS_TEST_RABBITMQ_URL"),
    reason=(
        "the slice acceptance test needs AEGIS_INTEGRATION=1, AEGIS_TEST_DATABASE_URL and "
        "AEGIS_TEST_RABBITMQ_URL (plus the capture/test compose containers)"
    ),
)


def _require_slice_stack(reason: str) -> NoReturn:
    if os.environ.get("AEGIS_SLICE_REQUIRE_STACK") == "1":
        pytest.fail(f"slice stack unavailable but AEGIS_SLICE_REQUIRE_STACK=1: {reason}")
    pytest.skip(reason)


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _fake_intent_payload(text: str) -> dict[str, Any]:
    lowered = text.lower()
    probs = dict.fromkeys(("none", "criticism", "harassment", "violent_threat", "incitement", "doxxing"), 0.0)
    if "shoot" in lowered and "gun" in lowered:
        probs["violent_threat"] = 1.0
        return {
            "intent": "violent_threat",
            "intent_probs": probs,
            "solicitation": "none",
            "target_vip": VIP_NAME,
            "specificity": {"location": "his house", "time": "tomorrow", "method": "gun"},
            "rationale": "Specific violent threat against the monitored VIP.",
            "spans": [{"text": text}],
        }
    if "harassing" in lowered:
        probs["harassment"] = 0.7
        probs["none"] = 0.3
        return {
            "intent": "harassment",
            "intent_probs": probs,
            "solicitation": "none",
            "target_vip": VIP_NAME,
            "specificity": {"location": "at the rally", "time": None, "method": None},
            "rationale": "Harassment aimed at the monitored VIP.",
            "spans": [{"text": text}],
        }
    probs["none"] = 1.0
    return {
        "intent": "none",
        "intent_probs": probs,
        "solicitation": "none",
        "target_vip": None,
        "specificity": {"location": None, "time": None, "method": None},
        "rationale": "No threat intent detected.",
        "spans": [],
    }


class _FakeLLMHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        if self.path != "/v1/chat/completions":
            self._send_json({"error": "not found"}, status=404)
            return
        length = int(self.headers.get("Content-Length") or 0)
        try:
            request = json.loads(self.rfile.read(length) or b"{}")
        except (TypeError, ValueError):
            request = {}
        self.server.requests.append(request)  # type: ignore[attr-defined]
        messages = request.get("messages") if isinstance(request.get("messages"), list) else []
        user_text = "\n".join(str(message.get("content", "")) for message in messages if isinstance(message, dict))
        payload = _fake_intent_payload(user_text)
        model = request.get("model") if isinstance(request.get("model"), str) else "fake-slice-model"
        self._send_json(
            {
                "id": "chatcmpl-slice-fake",
                "object": "chat.completion",
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": json.dumps(payload)},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
            }
        )

    def do_GET(self) -> None:
        self._send_json({"ok": True})

    def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        return None


class _SlackMockHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except (TypeError, ValueError):
            payload = {}
        posts: list[tuple[str, Any]] = self.server.posts  # type: ignore[attr-defined]
        posts.append((self.path, payload))
        if self.path.endswith("/chat.postMessage"):
            number = sum(1 for path, _ in posts if path.endswith("/chat.postMessage"))
            self._send_json(
                {
                    "ok": True,
                    "channel": payload.get("channel", SLACK_CHANNEL),
                    "ts": f"1700000000.{number:06d}",
                }
            )
        elif self.path.endswith("/conversations.open"):
            self._send_json({"ok": True, "channel": {"id": "D0SLICE01"}})
        elif self.path.endswith("/chat.update"):
            self._send_json({"ok": True})
        else:
            self._send_json({"ok": True})

    def do_GET(self) -> None:
        self._send_json({"ok": True})

    def _send_json(self, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        return None


class _SmtpSink:
    def __init__(self) -> None:
        self.envelopes: list[Any] = []

    async def handle_DATA(self, server: Any, session: Any, envelope: Any) -> str:
        self.envelopes.append(envelope)
        return "250 OK"


def _start_server(handler: type[BaseHTTPRequestHandler]) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.requests = []  # type: ignore[attr-defined]
    server.posts = []  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _stop_server(server: ThreadingHTTPServer | None) -> None:
    if server is None:
        return
    with contextlib.suppress(Exception):
        server.shutdown()
        server.server_close()


def _wait_until(description: str, predicate: Any, timeout: float) -> Any:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            result = predicate()
        except Exception as error:
            last_error = error
            result = None
        if result:
            return result
        time.sleep(0.25)
    raise AssertionError(f"timed out after {timeout:.0f}s waiting for {description} ({last_error})")


def _spawn(
    module: str,
    env: dict[str, str],
    log_path: Path,
    processes: list[subprocess.Popen[bytes]],
    handles: list[Any],
) -> subprocess.Popen[bytes]:
    handle = log_path.open("wb")  # noqa: SIM115
    handles.append(handle)
    process = subprocess.Popen(
        [sys.executable, "-m", module],
        env=env,
        cwd=str(REPO_ROOT),
        stdout=handle,
        stderr=subprocess.STDOUT,
    )
    processes.append(process)
    return process


def _dump_logs(tmp_path: Path) -> None:
    for path in sorted(tmp_path.glob("*.log")):
        print(f"--- {path.name} ---")
        print(path.read_text(encoding="utf-8", errors="replace")[-4000:])


def _log_contains(log_path: Path, marker: str) -> bool:
    return log_path.exists() and marker in log_path.read_text(encoding="utf-8", errors="replace")


def _docker_container_running(container: str) -> bool:
    if shutil.which("docker") is None:
        return False
    result = subprocess.run(
        ["docker", "inspect", "--format", "{{.State.Running}}", container],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result.returncode == 0 and result.stdout.strip() == "true"


def _slice_rows(engine: Engine) -> dict[str, dict[str, Any]]:
    from aegis.common.models.collected import Item

    rows: dict[str, dict[str, Any]] = {}
    with Session(engine) as session:
        items = session.execute(
            select(Item).where(
                Item.platform_item_id.in_([CRITICAL_PLATFORM_ID, MEDIUM_PLATFORM_ID, BENIGN_PLATFORM_ID])
            )
        ).scalars()
        for item in items:
            incident = session.execute(select(Incident).where(Incident.item_id == item.id)).scalar_one_or_none()
            rows[item.platform_item_id] = {
                "item_id": item.id,
                "collected_at": item.collected_at,
                "incident_id": incident.id if incident else None,
                "severity": incident.severity.value if incident else None,
            }
    return rows


def _alert_for_incident(engine: Engine, incident_id: uuid.UUID) -> dict[str, Any] | None:
    with Session(engine) as session:
        alerts = list(session.execute(select(Alert).order_by(Alert.created_at, Alert.id)).scalars())
        for alert in alerts:
            if incident_id in (alert.incident_ids or []):
                deliveries = list(
                    session.execute(select(AlertDelivery).where(AlertDelivery.alert_id == alert.id)).scalars()
                )
                return {
                    "id": alert.id,
                    "created_at": alert.created_at,
                    "acknowledged_at": alert.acknowledged_at,
                    "escalated_at": alert.escalated_at,
                    "severity": alert.severity.value if alert.severity else None,
                    "deliveries": [
                        {
                            "channel": row.channel.value,
                            "kind": row.kind.value if row.kind else None,
                            "status": row.status.value if row.status else None,
                            "recipient": row.recipient,
                            "sent_at": row.sent_at,
                        }
                        for row in deliveries
                    ],
                }
    return None


@STACK_REQUIRED
@pytest.mark.timeout(600)
def test_slice_replay_capture_alert_export_end_to_end(pg_engine: Engine, tmp_path: Path) -> None:
    for container in ("aegis_capture", "aegis_egress_proxy", "aegis_fixture_web"):
        if not _docker_container_running(container):
            _require_slice_stack(
                f"slice container {container} is not running; start the capture/test stack with "
                "docker compose -f docker-compose.yml -f docker-compose.test.yml "
                "--profile capture --profile test up -d --wait postgres rabbitmq minio minio-init "
                "egress-proxy fixture-web private-target capture"
            )

    minio_settings = Settings(
        _env_file=None,
        minio_endpoint=os.environ.get("AEGIS_MINIO_ENDPOINT", "localhost:9000"),
        minio_access_key=os.environ.get("AEGIS_MINIO_ACCESS_KEY", "aegis-app"),
        minio_secret_key=SecretStr(os.environ.get("AEGIS_MINIO_SECRET_KEY", "aegis-app-secret")),
        minio_retention_access_key=os.environ.get("AEGIS_MINIO_RETENTION_ACCESS_KEY", "aegis-retention"),
        minio_retention_secret_key=SecretStr(
            os.environ.get("AEGIS_MINIO_RETENTION_SECRET_KEY", "aegis-retention-secret")
        ),
    )
    storage = ObjectStorage.from_settings(minio_settings)
    try:
        minio_ready = bool(storage.client.bucket_exists(storage.evidence_bucket))
    except Exception as exc:
        _require_slice_stack(f"MinIO evidence bucket is not reachable for the slice test: {exc}")
    if not minio_ready:
        _require_slice_stack("MinIO evidence bucket aegis-evidence does not exist; the compose stack is not up")

    smtp_controller_module = pytest.importorskip("aiosmtpd.controller", reason="aiosmtpd is not installed")
    controller_class = smtp_controller_module.Controller

    llm_server: ThreadingHTTPServer | None = None
    slack_server: ThreadingHTTPServer | None = None
    smtp_controller: Any = None
    processes: list[subprocess.Popen[bytes]] = []
    handles: list[Any] = []
    sink = _SmtpSink()
    try:
        llm_server = _start_server(_FakeLLMHandler)
        slack_server = _start_server(_SlackMockHandler)
        llm_port = int(llm_server.server_address[1])
        slack_port = int(slack_server.server_address[1])
        smtp_port = _free_port()
        smtp_controller = controller_class(sink, hostname="127.0.0.1", port=smtp_port)
        smtp_controller.start()
        api_port = _free_port()

        base_env = {
            **os.environ,
            "AEGIS_DATABASE_URL": os.environ["AEGIS_TEST_DATABASE_URL"],
            "AEGIS_RABBITMQ_URL": os.environ["AEGIS_TEST_RABBITMQ_URL"],
            "AEGIS_MINIO_ENDPOINT": minio_settings.minio_endpoint,
            "AEGIS_MINIO_ACCESS_KEY": minio_settings.minio_access_key,
            "AEGIS_MINIO_SECRET_KEY": minio_settings.minio_secret_key.get_secret_value(),
            "AEGIS_MINIO_RETENTION_ACCESS_KEY": minio_settings.minio_retention_access_key,
            "AEGIS_MINIO_RETENTION_SECRET_KEY": minio_settings.minio_retention_secret_key.get_secret_value(),
            "AEGIS_MINIO_SECURE": "false",
            "AEGIS_TOXICITY_ENABLED": "false",
            "AEGIS_EVENT_CONSUMER_ENABLED": "false",
            "AEGIS_SMTP_HOST": "127.0.0.1",
            "AEGIS_SMTP_PORT": str(smtp_port),
            "AEGIS_SMTP_FROM": "aegis-slice@example.test",
            "AEGIS_SMTP_STARTTLS": "false",
            "AEGIS_SLACK_BOT_TOKEN": "xoxb-slice-fake-token",
            "AEGIS_SLACK_API_BASE_URL": f"http://127.0.0.1:{slack_port}",
            "AEGIS_SLACK_WEBHOOK_URL": "",
        }
        analysis_env = dict(base_env)
        if "AEGIS_LLM_PROVIDER" not in os.environ:
            analysis_env.update(
                {
                    "AEGIS_LLM_PROVIDER": "openai",
                    "AEGIS_LLM_MODEL": "fake-slice-model",
                    "AEGIS_LLM_API_KEY": "fake-slice-key",
                    "AEGIS_LLM_BASE_URL": f"http://127.0.0.1:{llm_port}/v1",
                }
            )
        api_env = {
            **base_env,
            "AEGIS_API_HOST": "127.0.0.1",
            "AEGIS_API_PORT": str(api_port),
        }

        with Session(pg_engine) as session:
            service = UserService(session)
            known_user = session.execute(select(User).where(User.email == ADMIN_EMAIL)).scalar_one_or_none()
            if known_user is None:
                service.create_user(
                    email=ADMIN_EMAIL,
                    password=ADMIN_PASSWORD,
                    role=UserRole.ADMIN,
                    display_name="Slice Admin",
                )
            vip = session.execute(select(VIP).where(VIP.name == VIP_NAME)).scalar_one_or_none()
            if vip is None:
                vip = VIP(name=VIP_NAME, sensitivity=Sensitivity.NORMAL)
                session.add(vip)
                session.flush()
            known_alias = session.execute(
                select(VipAlias).where(VipAlias.vip_id == vip.id, VipAlias.alias == VIP_NAME)
            ).scalar_one_or_none()
            if known_alias is None:
                session.add(VipAlias(vip_id=vip.id, alias=VIP_NAME, kind=AliasKind.NAME))
            session.commit()
            vip_id = vip.id

        _spawn("aegis.pipeline.normalizer", base_env, tmp_path / "normalizer.log", processes, handles)
        _spawn("aegis.pipeline.analysis", analysis_env, tmp_path / "analysis.log", processes, handles)
        _spawn("aegis.pipeline.outbox_publisher", base_env, tmp_path / "outbox.log", processes, handles)
        _spawn("aegis.alerting.service", base_env, tmp_path / "alerting.log", processes, handles)
        _spawn("aegis.common.scheduler", base_env, tmp_path / "scheduler.log", processes, handles)
        _spawn("aegis.api.main", api_env, tmp_path / "api.log", processes, handles)

        _wait_until(
            "normalizer ready",
            lambda: _log_contains(tmp_path / "normalizer.log", "normalizer_started"),
            timeout=60,
        )
        _wait_until(
            "analysis worker ready",
            lambda: _log_contains(tmp_path / "analysis.log", "analysis_worker_started"),
            timeout=60,
        )
        _wait_until(
            "alerting ready",
            lambda: _log_contains(tmp_path / "alerting.log", "alerting_consumer_started"),
            timeout=60,
        )
        _wait_until(
            "scheduler ready",
            lambda: _log_contains(tmp_path / "scheduler.log", "scheduler_started"),
            timeout=60,
        )

        rabbit = urlsplit(os.environ["AEGIS_TEST_RABBITMQ_URL"])

        def _broker_reachable() -> bool:
            with socket.create_connection((rabbit.hostname or "127.0.0.1", rabbit.port or 5672), timeout=2):
                return True

        _wait_until("broker reachable for outbox publisher", _broker_reachable, timeout=60)

        api_base = f"http://127.0.0.1:{api_port}"

        def _api_ready() -> bool:
            response = httpx.get(f"{api_base}/health", timeout=2)
            return response.status_code == 200

        _wait_until("api ready", _api_ready, timeout=60)
        for process in processes:
            assert process.poll() is None, f"worker exited during startup with code {process.returncode}"

        with httpx.Client(base_url=api_base, timeout=30) as client:
            login = client.post("/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})
            assert login.status_code == 200, login.text
            headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

            rule = client.post(
                "/alerts/rules",
                headers=headers,
                json={
                    "name": "Slice VIP alerts",
                    "scope": "vip",
                    "scope_id": str(vip_id),
                    "min_severity": "medium",
                    "channels": ["email", "slack"],
                    "recipients": [
                        {"channel": "email", "address": ANALYST_EMAIL},
                        {"channel": "slack", "address": SLACK_CHANNEL},
                    ],
                    "escalation_after": 1,
                    "secondary_recipient": f"slack:{SLACK_SECONDARY}",
                    "timezone": "Asia/Kolkata",
                },
            )
            assert rule.status_code == 201, rule.text

            moment = datetime.now(UTC)
            stamped = []
            for line in SLICE_FIXTURE.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                payload = json.loads(line)
                payload["collected_at"] = moment.isoformat().replace("+00:00", "Z")
                payload["posted_at"] = (moment - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
                stamped.append(payload)
            items_path = tmp_path / "items.jsonl"
            items_path.write_text("\n".join(json.dumps(payload) for payload in stamped) + "\n", encoding="utf-8")

            replay_env = {
                **base_env,
                "AEGIS_RABBITMQ_URL": os.environ["AEGIS_TEST_RABBITMQ_URL"],
            }
            replay = subprocess.run(
                [sys.executable, "-m", "aegis.collectors.replay", "--file", str(items_path), "--speed", "100"],
                env=replay_env,
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=120,
            )
            assert replay.returncode == 0, f"replay failed: {replay.stdout}\n{replay.stderr}"

            def _incidents_ready() -> Any:
                rows = _slice_rows(pg_engine)
                critical = rows.get(CRITICAL_PLATFORM_ID, {})
                medium = rows.get(MEDIUM_PLATFORM_ID, {})
                return rows if critical.get("incident_id") and medium.get("incident_id") else None

            rows = _wait_until("critical and medium incidents", _incidents_ready, timeout=180)
            assert rows[CRITICAL_PLATFORM_ID]["severity"] == Severity.CRITICAL.value
            assert rows[MEDIUM_PLATFORM_ID]["severity"] == Severity.MEDIUM.value
            critical_incident_id = rows[CRITICAL_PLATFORM_ID]["incident_id"]
            medium_incident_id = rows[MEDIUM_PLATFORM_ID]["incident_id"]
            critical_collected_at = rows[CRITICAL_PLATFORM_ID]["collected_at"]
            benign_item_id = _wait_until(
                "benign item stored",
                lambda: _slice_rows(pg_engine).get(BENIGN_PLATFORM_ID, {}).get("item_id"),
                timeout=120,
            )
            _wait_until(
                "benign item analyzed without incident",
                lambda: _log_contains(tmp_path / "analysis.log", str(benign_item_id)),
                timeout=120,
            )
            assert _slice_rows(pg_engine)[BENIGN_PLATFORM_ID]["incident_id"] is None

            alert = _wait_until(
                "critical alert row",
                lambda: _alert_for_incident(pg_engine, critical_incident_id),
                timeout=120,
            )
            alert_id = alert["id"]
            alert_created_at = alert["created_at"]

            def _deliveries_sent() -> Any:
                current = _alert_for_incident(pg_engine, critical_incident_id)
                if current is None:
                    return None
                by_channel = {
                    item["channel"]: item
                    for item in current["deliveries"]
                    if item["kind"] == AlertDeliveryKind.INITIAL.value
                }
                if (
                    by_channel.get("email", {}).get("status") == AlertDeliveryStatus.SENT.value
                    and by_channel.get("slack", {}).get("status") == AlertDeliveryStatus.SENT.value
                ):
                    return current
                return None

            sent_alert = _wait_until("critical alert deliveries sent", _deliveries_sent, timeout=180)
            sent_times = [
                item["sent_at"]
                for item in sent_alert["deliveries"]
                if item["kind"] == AlertDeliveryKind.INITIAL.value and item["sent_at"] is not None
            ]
            assert sent_times
            delta_seconds = (min(sent_times) - critical_collected_at).total_seconds()
            print(
                f"SLICE collected->sent delta seconds: {delta_seconds:.1f} "
                f"(collected_at={critical_collected_at.isoformat()}, sent_at={min(sent_times).isoformat()})"
            )
            assert 0 <= delta_seconds < 120, f"critical alert took {delta_seconds:.1f}s from collection to first send"

            def _sink_has_email() -> bool:
                return any(ANALYST_EMAIL in (envelope.rcpt_tos or []) for envelope in sink.envelopes)

            assert _wait_until("email in smtp sink", _sink_has_email, timeout=60)
            slack_posts: list[tuple[str, Any]] = slack_server.posts  # type: ignore[attr-defined]
            assert any(
                path.endswith("/chat.postMessage") and payload.get("channel") == SLACK_CHANNEL
                for path, payload in slack_posts
            ), f"no chat.postMessage to {SLACK_CHANNEL} recorded by the Slack mock: {slack_posts!r}"

            ack = client.post(f"/alerts/{alert_id}/acknowledge", headers=headers)
            assert ack.status_code == 200, ack.text
            assert ack.json()["acknowledged_at"] is not None

            for incident_id, label in ((critical_incident_id, "critical"), (medium_incident_id, "medium")):

                def _manifest_ready(target: uuid.UUID = incident_id) -> Any:
                    with Session(pg_engine) as session:
                        manifest = (
                            session.execute(
                                select(EvidenceManifest)
                                .where(EvidenceManifest.incident_id == target)
                                .order_by(EvidenceManifest.version.desc())
                            )
                            .scalars()
                            .first()
                        )
                        capture = (
                            session.execute(
                                select(EvidenceCapture)
                                .where(EvidenceCapture.incident_id == target)
                                .order_by(EvidenceCapture.requested_at.desc())
                            )
                            .scalars()
                            .first()
                        )
                        if manifest is None or manifest.version != 1 or capture is None:
                            return None
                        return manifest, capture

                manifest, capture = _wait_until(f"{label} capture manifest v1", _manifest_ready, timeout=360)
                print(
                    f"SLICE {label} capture: status={capture.status.value} manifest_version={manifest.version} "
                    f"manifest_sha256={manifest.manifest_sha256}"
                )
                assert capture.status == CaptureStatus.SUCCEEDED, capture.last_error
                assert manifest.version == 1
                assert manifest.prev_manifest_sha256 is None
                with Session(pg_engine) as session:
                    artifacts = list(
                        session.execute(
                            select(EvidenceArtifact).where(EvidenceArtifact.incident_id == incident_id)
                        ).scalars()
                    )
                db_kinds = {artifact.kind.value for artifact in artifacts}
                print(f"SLICE {label} artifact kinds (DB): {sorted(db_kinds)}")
                assert db_kinds == EXPECTED_KINDS
                manifest_doc = json.loads(storage.get_bytes(storage.evidence_bucket, manifest.manifest_object_key))
                manifest_kinds = {entry["kind"] for entry in manifest_doc["artifacts"]}
                print(f"SLICE {label} artifact kinds (manifest v1): {sorted(manifest_kinds)}")
                assert manifest_doc["version"] == 1
                assert manifest_kinds == EXPECTED_KINDS
                screenshot = next(artifact for artifact in artifacts if artifact.kind == EvidenceKind.SCREENSHOT)
                screenshot_bytes = storage.get_bytes(storage.evidence_bucket, screenshot.object_key)
                assert screenshot_bytes[:8] == PNG_SIGNATURE

            export = client.post(f"/incidents/{critical_incident_id}/evidence/export", headers=headers)
            assert export.status_code == 200, export.text
            export_path = tmp_path / "slice-evidence.zip"
            export_path.write_bytes(export.content)
            assert zipfile.is_zipfile(export_path)

            verify_env = {**base_env}
            verified = subprocess.run(
                [sys.executable, "-m", "aegis.evidence.verify", str(export_path)],
                env=verify_env,
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=120,
            )
            assert verified.returncode == 0, f"verify failed: {verified.stdout}\n{verified.stderr}"
            assert "OK" in verified.stdout

            tampered_path = tmp_path / "slice-evidence-tampered.zip"
            with zipfile.ZipFile(export_path) as source, zipfile.ZipFile(tampered_path, "w") as target_zip:
                for name in source.namelist():
                    content = bytearray(source.read(name))
                    if name.startswith("artifacts/") and content:
                        content[0] ^= 0xFF
                    target_zip.writestr(name, bytes(content))
            tampered = subprocess.run(
                [sys.executable, "-m", "aegis.evidence.verify", str(tampered_path)],
                env=verify_env,
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=120,
            )
            assert tampered.returncode != 0
            assert "tampered" in (tampered.stdout + tampered.stderr).lower(), tampered.stdout + tampered.stderr

            with Session(pg_engine) as session:
                current_alert = session.get(Alert, alert_id)
                assert current_alert is not None
                acknowledged_at = current_alert.acknowledged_at
                assert acknowledged_at is not None
            due_after = max(alert_created_at + timedelta(seconds=60), acknowledged_at)

            def _escalation_tick_observed() -> Any:
                with Session(pg_engine) as session:
                    run = session.get(JobRun, "alerting.escalate")
                    if run is None or run.last_started_at is None or run.last_started_at <= due_after:
                        return None
                    return run

            observed_run = _wait_until(
                "alerting.escalate job run after the ack and the 60s due time",
                _escalation_tick_observed,
                timeout=300,
            )
            print(
                f"SLICE escalation tick observed: job=alerting.escalate last_started_at="
                f"{observed_run.last_started_at.isoformat()} last_status={observed_run.last_status} "
                f"alert_created_at={alert_created_at.isoformat()} acknowledged_at={acknowledged_at.isoformat()}"
            )
            assert observed_run.last_status == "ok"
            with Session(pg_engine) as session:
                current_alert = session.get(Alert, alert_id)
                assert current_alert is not None
                assert current_alert.escalated_at is None
                escalations = list(
                    session.execute(
                        select(AlertDelivery).where(
                            AlertDelivery.alert_id == alert_id,
                            AlertDelivery.kind == AlertDeliveryKind.ESCALATION,
                        )
                    ).scalars()
                )
                assert escalations == []
    except BaseException:
        _dump_logs(tmp_path)
        raise
    finally:
        for process in processes:
            if process.poll() is None:
                with contextlib.suppress(Exception):
                    process.kill()
            with contextlib.suppress(Exception):
                process.wait(timeout=30)
        for handle in handles:
            with contextlib.suppress(Exception):
                handle.close()
        if smtp_controller is not None:
            with contextlib.suppress(Exception):
                smtp_controller.stop()
        _stop_server(llm_server)
        _stop_server(slack_server)


def _fixture_item(platform_item_id: str) -> Any:
    for item in load_items(SLICE_FIXTURE):
        if item.platform_item_id == platform_item_id:
            return item
    raise AssertionError(f"fixture item {platform_item_id} not found")


def _lexicon_only_result(text: str, followers: int, engagement_total: int) -> Any:
    lexicon = lexicon_detection(score_lexicon(text, "en"))
    detections = []
    if lexicon is not None:
        detections.append(
            DetectorScore(
                detector=lexicon.detector, score=lexicon.score, label=lexicon.label, details=dict(lexicon.details)
            )
        )
    return score_item(
        ScoringConfig(),
        detections,
        [VipLink(vip_id=uuid.uuid4(), sensitivity="normal", match_confidence=1.0, name=VIP_NAME)],
        followers=followers,
        engagement_total=engagement_total,
    )


def test_fake_llm_lexicon_only_cap_keeps_critical_text_below_critical() -> None:
    item = _fixture_item(CRITICAL_PLATFORM_ID)
    engagement_total = sum(value for value in (item.engagement.model_dump().values()) if isinstance(value, int))
    lexicon_only = _lexicon_only_result(item.content.text, item.author.followers or 0, engagement_total)
    assert lexicon_only.severity != "critical"
    assert lexicon_only.item_risk < 0.55
    assert lexicon_only.override is None


async def test_fake_llm_openai_dialect_and_override_scoring() -> None:
    server = _start_server(_FakeLLMHandler)
    try:
        port = int(server.server_address[1])
        client = OpenAICompatibleClient(
            base_url=f"http://127.0.0.1:{port}/v1",
            api_key="fake-slice-key",
            model="fake-slice-model",
        )
        classifier = IntentClassifier(client)

        critical_item = _fixture_item(CRITICAL_PLATFORM_ID)
        classification = await classifier.classify(critical_item.content.text, [VIP_NAME])
        assert classification.intent == "violent_threat"
        assert classification.threat_prob == 1.0
        assert any(classification.specificity.get(key) for key in ("location", "time", "method"))
        detection = classifier.to_detection(classification)
        assert detection.detector == "text_intent_llm"
        assert detection.label == "violent_threat"
        assert detection.score == 1.0

        engagement_total = sum(
            value for value in critical_item.engagement.model_dump().values() if isinstance(value, int)
        )
        lexicon = lexicon_detection(score_lexicon(critical_item.content.text, "en"))
        assert lexicon is not None
        detections = [
            DetectorScore(
                detector=lexicon.detector, score=lexicon.score, label=lexicon.label, details=dict(lexicon.details)
            ),
            DetectorScore(
                detector=detection.detector,
                score=detection.score,
                label=detection.label,
                details=dict(detection.details),
            ),
        ]
        scored = score_item(
            ScoringConfig(),
            detections,
            [VipLink(vip_id=uuid.uuid4(), sensitivity="normal", match_confidence=1.0, name=VIP_NAME)],
            followers=critical_item.author.followers or 0,
            engagement_total=engagement_total,
        )
        assert scored.severity == "critical"
        assert scored.item_risk == 1.0
        assert scored.override == "violent_threat_specificity"

        medium_item = _fixture_item(MEDIUM_PLATFORM_ID)
        medium_classification = await classifier.classify(medium_item.content.text, [VIP_NAME])
        assert medium_classification.intent == "harassment"
        assert medium_classification.threat_prob == 0.7
        medium_detection = classifier.to_detection(medium_classification)
        medium_engagement = sum(
            value for value in medium_item.engagement.model_dump().values() if isinstance(value, int)
        )
        medium_lexicon = lexicon_detection(score_lexicon(medium_item.content.text, "en"))
        assert medium_lexicon is not None
        medium_scored = score_item(
            ScoringConfig(),
            [
                DetectorScore(
                    detector=medium_lexicon.detector,
                    score=medium_lexicon.score,
                    label=medium_lexicon.label,
                    details=dict(medium_lexicon.details),
                ),
                DetectorScore(
                    detector=medium_detection.detector,
                    score=medium_detection.score,
                    label=medium_detection.label,
                    details=dict(medium_detection.details),
                ),
            ],
            [VipLink(vip_id=uuid.uuid4(), sensitivity="normal", match_confidence=1.0, name=VIP_NAME)],
            followers=medium_item.author.followers or 0,
            engagement_total=medium_engagement,
        )
        assert medium_scored.severity == "medium"
        assert medium_scored.override is None

        benign_item = _fixture_item(BENIGN_PLATFORM_ID)
        benign_classification = await classifier.classify(benign_item.content.text, [VIP_NAME])
        assert benign_classification.intent == "none"
        assert benign_classification.threat_prob == 0.0
        assert IntentClassification.model_validate(_fake_intent_payload(benign_item.content.text)).intent == "none"
    finally:
        _stop_server(server)
