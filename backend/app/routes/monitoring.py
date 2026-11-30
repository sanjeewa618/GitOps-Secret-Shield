"""
Phase 4 Monitoring, Health Probes & Observability Routes
Endpoints:
  - GET /metrics                 (Prometheus exposition format)
  - GET /health/live             (Liveness probe – process only)
  - GET /health/ready            (Readiness probe – PostgreSQL + Vault)
  - GET /api/v1/monitoring/summary (RBAC-protected JSON summary for Dashboard)
"""

import time
from fastapi import APIRouter, Depends, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import text, func, select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.incident import Incident, IncidentStatus
from app.models.remediation_audit import RemediationAuditLog
from app.services.auth_service import require_developer, UserInDB
from app.services.vault_service import vault_service
from app.services.logging_service import get_recent_reliability_events
from app.services.metrics_service import (
    APP_START_TIME,
    HTTP_REQUESTS_TOTAL,
    WEBHOOK_REQUESTS_TOTAL,
    ROTATION_ATTEMPTS_TOTAL,
    refresh_gauges,
    export_metrics,
)

router = APIRouter(tags=["Phase 4 – Monitoring & Health"])


@router.get("/metrics", include_in_schema=True)
def prometheus_metrics(db: Session = Depends(get_db)):
    """Expose Prometheus metrics in OpenMetrics/text exposition format."""
    refresh_gauges(db=db, check_vault=True)
    payload, content_type = export_metrics()
    return Response(content=payload, media_type=content_type)


@router.get("/health/live")
def health_live():
    """Liveness probe: confirms FastAPI process is alive (independent of external services)."""
    return {
        "status": "alive",
        "uptime_seconds": round(time.monotonic() - APP_START_TIME, 2),
    }


@router.get("/health/ready")
def health_ready(db: Session = Depends(get_db)):
    """
    Readiness probe: checks PostgreSQL and HashiCorp Vault availability.
    Returns HTTP 200 when ready, HTTP 503 when any required dependency is down.
    Never exposes connection strings, tokens, or internal credentials.
    """
    pg_status = "unavailable"
    vault_status = "unavailable"

    try:
        db.execute(text("SELECT 1"))
        pg_status = "healthy"
    except Exception:
        pg_status = "unavailable"

    try:
        vh = vault_service.check_health()
        if vh.get("status") == "healthy":
            vault_status = "healthy"
    except Exception:
        vault_status = "unavailable"

    ready = pg_status == "healthy" and vault_status == "healthy"
    body = {
        "status": "ready" if ready else "not_ready",
        "dependencies": {
            "postgres": pg_status,
            "vault": vault_status,
        },
    }
    return JSONResponse(
        status_code=status.HTTP_200_OK if ready else status.HTTP_503_SERVICE_UNAVAILABLE,
        content=body,
    )


def _sum_counter(counter, filter_labels: dict | None = None) -> int:
    total = 0.0
    for metric in counter.collect():
        for sample in metric.samples:
            if not sample.name.endswith("_total"):
                continue
            if filter_labels and not all(sample.labels.get(k) == v for k, v in filter_labels.items()):
                continue
            total += sample.value
    return int(total)


@router.get("/api/v1/monitoring/summary")
def get_monitoring_summary(
    db: Session = Depends(get_db),
    current_user: UserInDB = Depends(require_developer),
):
    """
    Authenticated monitoring summary for the React Cyber SOC Dashboard.
    Requires Developer or Admin JWT token.
    """
    infra = refresh_gauges(db=db, check_vault=True)

    http_total = _sum_counter(HTTP_REQUESTS_TOTAL)
    http_5xx = sum(
        int(s.value)
        for m in HTTP_REQUESTS_TOTAL.collect()
        for s in m.samples
        if s.name.endswith("_total") and str(s.labels.get("status_code", "")).startswith("5")
    )
    error_rate_pct = round((http_5xx / http_total) * 100, 2) if http_total > 0 else 0.0

    wh_success = _sum_counter(WEBHOOK_REQUESTS_TOTAL, {"outcome": "success"})
    wh_failed = _sum_counter(WEBHOOK_REQUESTS_TOTAL, {"outcome": "failed"})
    wh_invalid = _sum_counter(WEBHOOK_REQUESTS_TOTAL, {"outcome": "invalid_signature"})

    rot_success = _sum_counter(ROTATION_ATTEMPTS_TOTAL, {"outcome": "success"})
    rot_failed = _sum_counter(ROTATION_ATTEMPTS_TOTAL, {"outcome": "failed"})
    rot_manual = _sum_counter(ROTATION_ATTEMPTS_TOTAL, {"outcome": "manual_required"})

    # Also read DB counts for persistent totals across restarts
    total_incidents = db.scalar(select(func.count(Incident.id))) or 0
    rotated_incidents = db.scalar(
        select(func.count(Incident.id)).where(Incident.status == IncidentStatus.ROTATED.value)
    ) or 0
    failed_incidents = db.scalar(
        select(func.count(Incident.id)).where(Incident.status == IncidentStatus.FAILED.value)
    ) or 0
    audit_count = db.scalar(select(func.count(RemediationAuditLog.id))) or 0

    return {
        "backend_status": "healthy",
        "uptime_seconds": infra["uptime_seconds"],
        "dependencies": {
            "postgres": "healthy" if infra["postgres_up"] else "unavailable",
            "vault": "healthy" if infra["vault_up"] else "unavailable",
        },
        "http": {
            "total_requests": http_total,
            "server_errors_5xx": http_5xx,
            "error_rate_percent": error_rate_pct,
        },
        "webhooks": {
            "total": wh_success + wh_failed + wh_invalid,
            "success": wh_success,
            "failed": wh_failed,
            "invalid_signature": wh_invalid,
        },
        "rotations": {
            "live_success": rot_success,
            "live_failed": rot_failed,
            "live_manual_required": rot_manual,
            "db_total_incidents": total_incidents,
            "db_rotated": rotated_incidents,
            "db_failed": failed_incidents,
            "audit_entries": audit_count,
        },
        "recent_events": get_recent_reliability_events(20),
    }
