"""
Observability Middleware – Phase 4
Tracks Prometheus HTTP metrics, correlation IDs, and structured request logs
without ever logging Authorization headers, signatures, or request bodies.
"""

import time
import uuid
import logging
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from app.services.logging_service import correlation_id_ctx, record_reliability_event
from app.services.metrics_service import (
    HTTP_REQUESTS_TOTAL,
    HTTP_REQUEST_DURATION_SECONDS,
    HTTP_REQUESTS_IN_PROGRESS,
    UNAUTHORIZED_ACCESS_ATTEMPTS_TOTAL,
)

logger = logging.getLogger("app.http")


def _get_route_template(request: Request) -> str:
    """Return low-cardinality route template (never raw URL with IDs or query params)."""
    route = request.scope.get("route")
    if route and getattr(route, "path", None):
        return route.path
    # Fallback for static/unmatched paths
    path = request.url.path
    if path.startswith("/dashboard"):
        return "/dashboard/*"
    if path.startswith("/assets"):
        return "/assets/*"
    return path[:64]


class ObservabilityMiddleware(BaseHTTPMiddleware):
    """Records correlation IDs, structured HTTP logs, and Prometheus HTTP metrics."""

    async def dispatch(self, request: Request, call_next) -> Response:
        corr_id = request.headers.get("X-Correlation-ID") or uuid.uuid4().hex[:16]
        token = correlation_id_ctx.set(corr_id)
        start = time.monotonic()

        HTTP_REQUESTS_IN_PROGRESS.inc()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
        except Exception as exc:
            duration = time.monotonic() - start
            route = _get_route_template(request)
            HTTP_REQUESTS_TOTAL.labels(method=request.method, route=route, status_code="500").inc()
            HTTP_REQUEST_DURATION_SECONDS.labels(method=request.method, route=route).observe(duration)
            record_reliability_event(
                "http_unhandled_error",
                "ERROR",
                f"{request.method} {route} raised unhandled exception",
                {"error_type": type(exc).__name__},
            )
            logger.exception(
                "Unhandled HTTP exception",
                extra={
                    "event_type": "http_error",
                    "http_method": request.method,
                    "route": route,
                    "status_code": 500,
                    "duration_ms": round(duration * 1000, 2),
                },
            )
            raise
        finally:
            HTTP_REQUESTS_IN_PROGRESS.dec()
            correlation_id_ctx.reset(token)

        duration = time.monotonic() - start
        route = _get_route_template(request)

        # Skip self-scraping noise on /metrics for HTTP counters, or record cleanly
        if route != "/metrics":
            HTTP_REQUESTS_TOTAL.labels(
                method=request.method,
                route=route,
                status_code=str(status_code),
            ).inc()
            HTTP_REQUEST_DURATION_SECONDS.labels(method=request.method, route=route).observe(duration)

        if status_code in (401, 403):
            UNAUTHORIZED_ACCESS_ATTEMPTS_TOTAL.inc()
            record_reliability_event(
                "unauthorized_access",
                "WARNING",
                f"Unauthorized/forbidden request to {request.method} {route}",
                {"status_code": status_code},
            )

        logger.info(
            f"{request.method} {route} -> {status_code}",
            extra={
                "event_type": "http_request",
                "http_method": request.method,
                "route": route,
                "status_code": status_code,
                "duration_ms": round(duration * 1000, 2),
            },
        )
        response.headers["X-Correlation-ID"] = corr_id
        return response
