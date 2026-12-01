import os
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Response, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, RedirectResponse
from sqlalchemy import text
from app.database.base import Base
from app.database.session import engine
import app.models.incident  # noqa: F401 – ensures models are registered with Base
import app.models.git_history_finding  # noqa: F401
import app.models.remediation_audit  # noqa: F401
import app.models.false_positive  # noqa: F401
import app.models.user  # noqa: F401
import app.models.repository  # noqa: F401
from app.routes.webhook import router as webhook_router
from app.routes.incidents import router as incidents_router
from app.routes.auth import router as auth_router
from app.routes.phase3 import router as phase3_router
from app.routes.monitoring import router as monitoring_router
from app.routes.repositories import router as repositories_router
from app.middleware.rate_limit import RateLimitMiddleware
from app.middleware.observability import ObservabilityMiddleware
from app.services.logging_service import configure_structured_logging

configure_structured_logging()
logger = logging.getLogger(__name__)


def _apply_phase3_migrations():
    """Safely add Phase 3 columns to existing incidents table if missing."""
    alter_statements = [
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS secret_fingerprint VARCHAR(64);",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS secret_category VARCHAR(64) DEFAULT 'generic_secret';",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS risk_score DOUBLE PRECISION DEFAULT 75.0;",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS risk_factors TEXT;",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS correlation_group_id VARCHAR(64);",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS occurrence_count INTEGER DEFAULT 1;",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS first_seen_at TIMESTAMPTZ;",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ;",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS is_false_positive BOOLEAN DEFAULT FALSE;",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS false_positive_reason TEXT;",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS owner_user_id INTEGER;",
        "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS repository_id INTEGER;",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified BOOLEAN DEFAULT FALSE;",
    ]
    with engine.begin() as conn:
        for stmt in alter_statements:
            conn.execute(text(stmt))


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Ensure database tables exist on startup
    Base.metadata.create_all(bind=engine)
    _apply_phase3_migrations()
    logger.info("[Startup] Database tables and Phase 3 migrations verified.")
    yield
    logger.info("[Shutdown] Application shutting down.")


app = FastAPI(
    title="GitOps Secret Shield",
    description="Automated Secret Detection, Audit Logging and Credential Protection",
    version="2.0.0",
    lifespan=lifespan,
)

# ── Observability & Rate Limiting Middleware (Phase 2 & 4) ──────────────────
app.add_middleware(ObservabilityMiddleware)
app.add_middleware(RateLimitMiddleware)

# ── CORS (Phase 2: restricted origins in production) ─────────────────────────
_allowed_origins = os.getenv(
    "CORS_ALLOWED_ORIGINS",
    "http://localhost:5173,http://localhost:3000,http://localhost:8000"
).split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Hub-Signature-256",
                   "X-GitHub-Event", "X-GitHub-Delivery"],
)

# ── Routes ────────────────────────────────────────────────────────────────────
app.include_router(auth_router, prefix="/api/v1")           # Phase 2: auth
app.include_router(webhook_router, prefix="/webhooks", tags=["GitHub Webhooks"])
app.include_router(incidents_router, prefix="/api/v1", tags=["Security Incidents"])
app.include_router(phase3_router, prefix="/api/v1")         # Phase 3: intelligence & remediation
app.include_router(repositories_router, prefix="/api/v1")   # Phase 5: multi-user repos, scans, github app
app.include_router(monitoring_router)                       # Phase 4: metrics, health probes, monitoring API


@app.get("/")
def home(request: Request):
    """
    Root endpoint:
    - Browser (Accept: text/html) → redirect to dashboard.
    - API client → service metadata JSON.
    """
    accept_header = request.headers.get("accept", "")
    if "text/html" in accept_header:
        return RedirectResponse(url="/dashboard/")
    return {
        "project": "GitOps Secret Shield",
        "version": "2.0.0",
        "message": "Backend is running successfully!",
        "endpoints": {
            "dashboard": "/dashboard/",
            "auth":      "/api/v1/auth/token",
            "webhooks":  "/webhooks/github",
            "incidents": "/api/v1/incidents",
            "stats":     "/api/v1/incidents/stats",
            "docs":      "/docs",
        },
    }


@app.get("/health")
def health():
    return {"status": "healthy", "version": "2.0.0"}


# ── Static Frontend Dashboard ─────────────────────────────────────────────────
frontend_dist = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "frontend", "dist")
)
if os.path.exists(frontend_dist):
    @app.get("/dashboard")
    def dashboard_redirect():
        return RedirectResponse(url="/dashboard/")

    @app.get("/dashboard/")
    def dashboard_index():
        return FileResponse(
            os.path.join(frontend_dist, "index.html"),
            headers={"Cache-Control": "no-store, no-cache, must-revalidate", "Pragma": "no-cache"},
        )

    app.mount("/dashboard", StaticFiles(directory=frontend_dist, html=True), name="dashboard")

    assets_dir = os.path.join(frontend_dist, "assets")
    if os.path.exists(assets_dir):
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    return Response(status_code=204)
