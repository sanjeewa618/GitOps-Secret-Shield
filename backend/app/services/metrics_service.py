"""
Prometheus Metrics Service – Phase 4
Implements low-cardinality application, security, webhook, rotation,
and infrastructure metrics without ever exposing sensitive data.
"""

import time
import logging
from typing import Dict, Any
from prometheus_client import Counter, Gauge, Histogram, generate_latest, CONTENT_TYPE_LATEST
from sqlalchemy import text, func, select
from sqlalchemy.orm import Session

from app.models.incident import Incident, IncidentStatus
from app.models.git_history_finding import GitHistoryFinding
from app.models.false_positive import FalsePositiveRule
from app.database.session import engine

logger = logging.getLogger(__name__)

APP_START_TIME = time.monotonic()

# ── Application Metrics ───────────────────────────────────────────────────────
HTTP_REQUESTS_TOTAL = Counter(
    "secret_shield_http_requests_total",
    "Total HTTP requests processed",
    ["method", "route", "status_code"],
)
HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "secret_shield_http_request_duration_seconds",
    "HTTP request latency in seconds",
    ["method", "route"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
)
HTTP_REQUESTS_IN_PROGRESS = Gauge(
    "secret_shield_http_requests_in_progress",
    "Active HTTP requests currently being processed",
)
APP_UPTIME_SECONDS = Gauge(
    "secret_shield_app_uptime_seconds",
    "Application uptime in seconds",
)
APP_PROCESS_HEALTHY = Gauge(
    "secret_shield_app_process_healthy",
    "1 if FastAPI process is alive",
)
APP_PROCESS_HEALTHY.set(1)

# ── Security Metrics ──────────────────────────────────────────────────────────
SECRETS_DETECTED_TOTAL = Counter(
    "secret_shield_secrets_detected_total",
    "Total secrets detected across scans",
    ["severity"],
)
INCIDENTS_CREATED_TOTAL = Counter(
    "secret_shield_incidents_created_total",
    "Total new security incidents created",
    ["severity"],
)
INCIDENTS_BY_SEVERITY = Gauge(
    "secret_shield_incidents_by_severity",
    "Current stored incidents grouped by severity",
    ["severity"],
)
CRITICAL_INCIDENTS_GAUGE = Gauge(
    "secret_shield_critical_incidents",
    "Current count of CRITICAL incidents",
)
HISTORICAL_FINDINGS_GAUGE = Gauge(
    "secret_shield_historical_findings",
    "Current count of Git history secret findings",
)
FALSE_POSITIVE_EVENTS_TOTAL = Counter(
    "secret_shield_false_positive_events_total",
    "Total false-positive management events",
)
WEBHOOK_SIGNATURE_FAILURES_TOTAL = Counter(
    "secret_shield_webhook_signature_failures_total",
    "Total invalid or missing webhook signature rejections",
)
UNAUTHORIZED_ACCESS_ATTEMPTS_TOTAL = Counter(
    "secret_shield_unauthorized_access_attempts_total",
    "Total HTTP 401/403 unauthorized access responses",
)

# ── Webhook Metrics ───────────────────────────────────────────────────────────
WEBHOOK_REQUESTS_TOTAL = Counter(
    "secret_shield_webhook_requests_total",
    "Total GitHub webhook requests by outcome",
    ["outcome"],  # success | failed | invalid_signature
)
WEBHOOK_PROCESSING_DURATION_SECONDS = Histogram(
    "secret_shield_webhook_processing_duration_seconds",
    "GitHub webhook processing duration in seconds",
    buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)

# ── Credential Rotation Metrics ───────────────────────────────────────────────
ROTATION_ATTEMPTS_TOTAL = Counter(
    "secret_shield_rotation_attempts_total",
    "Total credential rotation attempts by provider and outcome",
    ["provider", "outcome"],  # success | failed | manual_required
)
ROTATION_DURATION_SECONDS = Histogram(
    "secret_shield_rotation_duration_seconds",
    "Credential rotation duration in seconds",
    ["provider"],
    buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)
PENDING_REMEDIATION_GAUGE = Gauge(
    "secret_shield_pending_remediation_count",
    "Incidents currently requiring remediation",
)
ACTIVE_REMEDIATION_GAUGE = Gauge(
    "secret_shield_active_remediation_operations",
    "Currently in-progress rotation operations",
)

# ── Infrastructure Metrics ────────────────────────────────────────────────────
DEPENDENCY_UP = Gauge(
    "secret_shield_dependency_up",
    "Dependency availability (1=up, 0=down)",
    ["dependency"],  # postgres | vault
)
DB_POOL_SIZE = Gauge(
    "secret_shield_db_pool_size",
    "Configured SQLAlchemy connection pool size",
)
DB_POOL_CHECKED_OUT = Gauge(
    "secret_shield_db_pool_checked_out",
    "Active checked-out database connections",
)
VAULT_OPERATIONS_TOTAL = Counter(
    "secret_shield_vault_operations_total",
    "Vault KV v2 operations by type and outcome",
    ["operation", "outcome"],  # write/read/revoke/health | success/failed
)


def refresh_gauges(db: Session | None = None, check_vault: bool = True) -> Dict[str, Any]:
    """Safely update uptime, pool, DB counts, and dependency availability gauges."""
    APP_UPTIME_SECONDS.set(round(time.monotonic() - APP_START_TIME, 2))
    APP_PROCESS_HEALTHY.set(1)

    # DB pool metrics
    try:
        pool = engine.pool
        if hasattr(pool, "size"):
            DB_POOL_SIZE.set(pool.size())
        if hasattr(pool, "checkedout"):
            DB_POOL_CHECKED_OUT.set(pool.checkedout())
    except Exception:
        pass

    pg_up = False
    vault_up = False

    if db is not None:
        try:
            db.execute(text("SELECT 1"))
            pg_up = True
            DEPENDENCY_UP.labels(dependency="postgres").set(1)

            # Update incident & remediation gauges safely
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                INCIDENTS_BY_SEVERITY.labels(severity=sev).set(0)

            sev_rows = db.execute(
                select(Incident.severity, func.count(Incident.id)).group_by(Incident.severity)
            ).all()
            crit_count = 0
            for sev, cnt in sev_rows:
                sev_norm = (sev or "CRITICAL").upper()
                INCIDENTS_BY_SEVERITY.labels(severity=sev_norm).set(cnt)
                if sev_norm == "CRITICAL":
                    crit_count = cnt
            CRITICAL_INCIDENTS_GAUGE.set(crit_count)

            pending_cnt = db.scalar(
                select(func.count(Incident.id)).where(
                    Incident.status == IncidentStatus.ROTATION_REQUIRED.value
                )
            ) or 0
            active_cnt = db.scalar(
                select(func.count(Incident.id)).where(
                    Incident.status == IncidentStatus.ROTATION_IN_PROGRESS.value
                )
            ) or 0
            hist_cnt = db.scalar(select(func.count(GitHistoryFinding.id))) or 0

            PENDING_REMEDIATION_GAUGE.set(pending_cnt)
            ACTIVE_REMEDIATION_GAUGE.set(active_cnt)
            HISTORICAL_FINDINGS_GAUGE.set(hist_cnt)
        except Exception:
            DEPENDENCY_UP.labels(dependency="postgres").set(0)

    if check_vault:
        try:
            from app.services.vault_service import vault_service
            vh = vault_service.check_health()
            vault_up = vh.get("status") == "healthy"
            DEPENDENCY_UP.labels(dependency="vault").set(1 if vault_up else 0)
        except Exception:
            DEPENDENCY_UP.labels(dependency="vault").set(0)

    return {
        "uptime_seconds": round(time.monotonic() - APP_START_TIME, 2),
        "postgres_up": pg_up,
        "vault_up": vault_up,
    }


def export_metrics() -> tuple[bytes, str]:
    """Return Prometheus exposition payload and content-type."""
    return generate_latest(), CONTENT_TYPE_LATEST
