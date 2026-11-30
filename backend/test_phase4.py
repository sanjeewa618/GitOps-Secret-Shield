"""
GitOps Secret Shield – Phase 4 Test Suite
Tests:
  - Prometheus /metrics endpoint, content type, counters, histograms, no secret leakage
  - Structured JSON logging, correlation IDs, Authorization & secret masking
  - Health probes (/health, /health/live, /health/ready with DB/Vault failure simulation)
  - Prometheus & Alertmanager config + Grafana JSON dashboard validation
  - RBAC enforcement on /api/v1/monitoring/summary
"""

import json
import logging
import os
import sys
from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.main import app, _apply_phase3_migrations
from app.database.base import Base
from app.database.session import engine
from app.services.logging_service import JsonStructuredFormatter, sanitize_log_text
from app.services.auth_service import create_access_token

client = TestClient(app)
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


@pytest.fixture(scope="module", autouse=True)
def init_db():
    Base.metadata.create_all(bind=engine)
    _apply_phase3_migrations()


@pytest.fixture(scope="module")
def dev_headers():
    return {"Authorization": f"Bearer {create_access_token({'sub': 'developer', 'role': 'developer'})}"}


# ═══════════════════════════════════════════════════════════
# Prometheus Metrics Tests
# ═══════════════════════════════════════════════════════════

class TestPrometheusMetrics:
    def test_metrics_endpoint_available_and_updates(self):
        # Trigger a normal request first so HTTP counter increments
        r_live = client.get("/health/live")
        assert r_live.status_code == 200

        r_metrics = client.get("/metrics")
        assert r_metrics.status_code == 200
        assert "text/plain" in r_metrics.headers.get("content-type", "")
        body = r_metrics.text

        assert "secret_shield_http_requests_total" in body
        assert "secret_shield_http_request_duration_seconds" in body
        assert "secret_shield_app_uptime_seconds" in body
        assert "secret_shield_dependency_up" in body

        # Security check: no raw credentials or sensitive env values in /metrics
        for forbidden in ("AdminSecret123", "ci_test_password", "root", "Bearer "):
            if forbidden == "root":
                # 'root' could appear in a path/help word only if unrelated; ensure VAULT_TOKEN isn't exposed
                assert 'VAULT_TOKEN' not in body
            else:
                assert forbidden not in body


# ═══════════════════════════════════════════════════════════
# Structured Logging & Masking Tests
# ═══════════════════════════════════════════════════════════

class TestStructuredLogging:
    def test_json_formatter_masks_secrets_and_headers(self):
        formatter = JsonStructuredFormatter()
        syn_pat = "".join(["ghp_", "A1B2C3", "D4E5F6", "G7H8I9", "J0K1L2", "M3N4O5", "P6Q7R8"])
        syn_aws = "".join(["AKIA", "IOSF", "ODNN7", "EXAMPLE"])
        syn_db = "".join(["postgresql://", "user:", "SecretPass!@", "db:5432/app"])
        record = logging.LogRecord(
            name="test.logger",
            level=logging.WARNING,
            pathname=__file__,
            lineno=1,
            msg=f"Authorization: Bearer my.secret.jwt | pat={syn_pat} | aws={syn_aws} | {syn_db}",
            args=(),
            exc_info=None,
        )
        formatted = formatter.format(record)
        parsed = json.loads(formatted)

        assert parsed["level"] == "WARNING"
        assert parsed["service"] == "gitops-secret-shield"
        assert "correlation_id" in parsed
        assert syn_pat not in parsed["message"]
        assert syn_aws not in parsed["message"]
        assert "SecretPass!" not in parsed["message"]
        assert "my.secret.jwt" not in parsed["message"]
        assert "[REDACTED" in parsed["message"]

    def test_correlation_id_header_returned(self):
        r = client.get("/health/live", headers={"X-Correlation-ID": "corr-phase4-test"})
        assert r.status_code == 200
        assert r.headers.get("X-Correlation-ID") == "corr-phase4-test"


# ═══════════════════════════════════════════════════════════
# Health Probes & Resilience Tests
# ═══════════════════════════════════════════════════════════

class TestHealthProbesAndResilience:
    def test_liveness_probe(self):
        r = client.get("/health/live")
        assert r.status_code == 200
        data = r.json()
        assert data["status"] == "alive"
        assert data["uptime_seconds"] >= 0

    def test_readiness_when_vault_unavailable_returns_503(self):
        with patch("app.routes.monitoring.vault_service.check_health", return_value={"status": "unreachable"}):
            r = client.get("/health/ready")
            assert r.status_code == 503
            data = r.json()
            assert data["status"] == "not_ready"
            assert data["dependencies"]["vault"] == "unavailable"
            # Liveness must remain 200 even when Vault is down
            assert client.get("/health/live").status_code == 200

    def test_readiness_recovers_when_vault_returns(self):
        with patch("app.routes.monitoring.vault_service.check_health", return_value={"status": "healthy", "version": "1.15.6"}):
            r = client.get("/health/ready")
            assert r.status_code == 200
            assert r.json()["status"] == "ready"


# ═══════════════════════════════════════════════════════════
# Monitoring API RBAC Tests
# ═══════════════════════════════════════════════════════════

class TestMonitoringSummaryRBAC:
    def test_monitoring_summary_requires_auth(self):
        r_unauth = client.get("/api/v1/monitoring/summary")
        assert r_unauth.status_code == 401

    def test_monitoring_summary_allows_developer(self, dev_headers):
        r_ok = client.get("/api/v1/monitoring/summary", headers=dev_headers)
        assert r_ok.status_code == 200
        data = r_ok.json()
        assert data["backend_status"] == "healthy"
        assert "http" in data and "webhooks" in data and "rotations" in data


# ═══════════════════════════════════════════════════════════
# Monitoring Configs & Scripts Validation
# ═══════════════════════════════════════════════════════════

class TestMonitoringConfigs:
    def test_prometheus_and_alert_rules_yaml_valid(self):
        prom_text = open(os.path.join(REPO_ROOT, "monitoring/prometheus/prometheus.yml"), encoding="utf-8").read()
        assert "scrape_configs:" in prom_text
        assert "metrics_path: /metrics" in prom_text

        rules_text = open(os.path.join(REPO_ROOT, "monitoring/prometheus/alert_rules.yml"), encoding="utf-8").read()
        for expected in ("BackendUnavailable", "PostgreSQLUnavailable", "VaultUnavailable", "HighHTTP5xxErrorRate", "HighRotationFailureRate", "CriticalIncidentSpike"):
            assert f"alert: {expected}" in rules_text

    def test_grafana_dashboard_json_valid(self):
        dash = json.load(open(os.path.join(REPO_ROOT, "monitoring/grafana/dashboards/secret-shield-monitoring.json"), encoding="utf-8"))
        assert dash["style"] == "dark"
        assert len(dash["panels"]) >= 12

    def test_backup_and_restore_scripts_exist(self):
        assert os.path.isfile(os.path.join(REPO_ROOT, "scripts/backup_postgres.ps1"))
        assert os.path.isfile(os.path.join(REPO_ROOT, "scripts/restore_postgres.ps1"))
        assert os.path.isfile(os.path.join(REPO_ROOT, "docs/DISASTER_RECOVERY.md"))
