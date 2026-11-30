"""
Centralized Structured JSON Logging Service – Phase 4
Features:
  - JSON-formatted structured logs with timestamp, level, service, event_type, correlation_id
  - Rotating file handler (survives restarts, bounded disk usage)
  - Strict secret masking & redaction (never logs tokens, Authorization headers, DB URIs, or raw secrets)
  - Ring buffer of recent sanitized reliability events for dashboard inspection
"""

import json
import logging
import os
import re
from collections import deque
from contextvars import ContextVar
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from typing import Any, Dict, List

correlation_id_ctx: ContextVar[str] = ContextVar("correlation_id", default="-")

# Patterns to redact in log messages / exception traces
_REDACT_PATTERNS = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9\-_\.]+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(sha256=)[0-9a-fA-F]{16,}", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"((?:postgres|postgresql|mysql|mongodb|mongodb\+srv|redis)://[^:\s]+:)[^@\s]+(@)", re.IGNORECASE), r"\1[REDACTED]\2"),
    (re.compile(r"(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"ghp_[0-9a-zA-Z]{20,}"), "[REDACTED_GITHUB_PAT]"),
    (re.compile(r"github_pat_[0-9a-zA-Z_]{20,}"), "[REDACTED_GITHUB_FINE_PAT]"),
    (re.compile(r"(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}"), "[REDACTED_STRIPE_KEY]"),
    (re.compile(r"xox[baprs]-[0-9a-zA-Z\-]{10,}"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"ey[A-Za-z0-9_-]{10,}\.ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)(password|passwd|token|secret|api_key|vault_token)\s*[:=]\s*['\"]?([^\s,'\";]+)"), r"\1=[REDACTED]"),
]

_RECENT_EVENTS: deque = deque(maxlen=100)


def sanitize_log_text(text: str) -> str:
    """Redact any credential-like strings from log text."""
    if not text:
        return ""
    cleaned = str(text)
    for pattern, repl in _REDACT_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    return cleaned


def record_reliability_event(
    event_type: str,
    level: str,
    message: str,
    details: Dict[str, Any] | None = None,
) -> None:
    """Store sanitized operational/reliability event for monitoring UI."""
    safe_details = {}
    if details:
        for k, v in details.items():
            if any(s in k.lower() for s in ("password", "token", "secret", "auth", "signature")):
                safe_details[k] = "[REDACTED]"
            else:
                safe_details[k] = sanitize_log_text(str(v))
    _RECENT_EVENTS.appendleft({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "level": level.upper(),
        "event_type": event_type,
        "correlation_id": correlation_id_ctx.get("-"),
        "message": sanitize_log_text(message),
        "details": safe_details,
    })


def get_recent_reliability_events(limit: int = 25) -> List[Dict[str, Any]]:
    return list(_RECENT_EVENTS)[:limit]


class JsonStructuredFormatter(logging.Formatter):
    """Formats log records as single-line JSON with automatic secret sanitization."""

    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "service": "gitops-secret-shield",
            "logger": record.name,
            "event_type": getattr(record, "event_type", "application_log"),
            "correlation_id": getattr(record, "correlation_id", correlation_id_ctx.get("-")),
            "message": sanitize_log_text(record.getMessage()),
        }
        for field in ("http_method", "route", "status_code", "duration_ms"):
            val = getattr(record, field, None)
            if val is not None:
                payload[field] = val
        if record.exc_info:
            payload["error"] = sanitize_log_text(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False)


def configure_structured_logging() -> None:
    """Configure root logger with JSON stdout + rotating file handler (idempotent)."""
    root = logging.getLogger()
    if getattr(root, "_secret_shield_configured", False):
        return

    log_level = os.getenv("LOG_LEVEL", "INFO").upper()
    root.setLevel(getattr(logging, log_level, logging.INFO))

    formatter = JsonStructuredFormatter()

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    root.addHandler(stream_handler)

    # Rotating file log (falls back gracefully on read-only containers)
    log_dir = os.getenv("LOG_DIR", os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "logs")))
    try:
        os.makedirs(log_dir, exist_ok=True)
        file_handler = RotatingFileHandler(
            os.path.join(log_dir, "secret_shield.log"),
            maxBytes=5 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)
    except Exception:
        pass

    root._secret_shield_configured = True
