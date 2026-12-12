"""The registry of periodic jobs run by ``aegis-scheduler``.

Later work packages append their jobs here. Each job names its target as a
dotted path, so the scheduler imports the module only when the job runs.
"""

from __future__ import annotations

from aegis.common.logging import get_logger
from aegis.common.scheduler import Every, HourlyAt, Job

HEARTBEAT_INTERVAL_SECONDS = 60.0


def heartbeat() -> None:
    """Log one heartbeat; the runner records the run in ``job_runs``."""

    get_logger("scheduler").info("scheduler_heartbeat")


JOBS: tuple[Job, ...] = (
    Job(
        name="scheduler.heartbeat",
        schedule=Every(HEARTBEAT_INTERVAL_SECONDS),
        target="aegis.common.jobs.heartbeat",
    ),
    Job(
        name="collectors.staleness",
        schedule=Every(300),
        target="aegis.collectors.staleness.mark_stale_sources",
    ),
    Job(
        name="submissions.expire_stuck",
        schedule=Every(60),
        target="aegis.collectors.manual.jobs.expire_stuck",
    ),
    Job(
        name="alerting.escalate",
        schedule=Every(60),
        target="aegis.alerting.jobs.escalate_alerts",
    ),
    Job(
        name="alerting.digest_hourly",
        schedule=Every(60),
        target="aegis.alerting.jobs.send_hourly_digests",
    ),
    Job(
        name="alerting.digest_daily",
        schedule=Every(60),
        target="aegis.alerting.jobs.send_daily_digests",
    ),
    Job(
        name="evidence.source_removed",
        schedule=Every(300),
        target="aegis.evidence.removal.run_checks",
    ),
    Job(
        name="impersonation.pending_timeout",
        schedule=Every(60),
        target="aegis.pipeline.impersonation_jobs.finalize_timed_out_pending",
    ),
    Job(
        name="impersonation.config_sweep",
        schedule=HourlyAt(7),
        target="aegis.pipeline.impersonation_jobs.sweep_lagging_vips",
    ),
)
