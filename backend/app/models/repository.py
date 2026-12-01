import uuid
from datetime import datetime, timezone
from sqlalchemy import String, Integer, DateTime, Text, ForeignKey, Float
from sqlalchemy.orm import Mapped, mapped_column
from app.database.base import Base


def generate_scan_id() -> str:
    date_str = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"SCN-{date_str}-{uuid.uuid4().hex[:6].upper()}"


class GitHubInstallation(Base):
    """Tracks GitHub App installations (no plaintext installation tokens stored)."""
    __tablename__ = "github_installations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    installation_id: Mapped[int] = mapped_column(Integer, unique=True, index=True, nullable=False)
    account_login: Mapped[str] = mapped_column(String(128), nullable=False)
    account_type: Mapped[str] = mapped_column(String(32), default="User")  # User | Organization
    owner_user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    permissions_json: Mapped[str] = mapped_column(Text, default='{"contents":"read","checks":"write"}')
    status: Mapped[str] = mapped_column(String(32), default="active")  # active | suspended | uninstalled
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
    )


class Repository(Base):
    """Registered GitHub repository protected by GitOps Secret Shield."""
    __tablename__ = "repositories"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    full_name: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    owner: Mapped[str] = mapped_column(String(128), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    default_branch: Mapped[str] = mapped_column(String(64), default="main")
    provider: Mapped[str] = mapped_column(String(32), default="github")
    owner_user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    installation_id: Mapped[int] = mapped_column(Integer, nullable=True, index=True)
    connection_status: Mapped[str] = mapped_column(String(32), default="connected")  # connected | disconnected
    protection_status: Mapped[str] = mapped_column(String(32), default="protected")  # protected | at_risk | disconnected
    scan_config_json: Mapped[str] = mapped_column(
        Text,
        default='{"enable_entropy":true,"enable_trufflehog":true,"block_on_ci":true,"auto_rotate_supported":false}',
    )
    webhook_secret_hash: Mapped[str] = mapped_column(String(128), nullable=True)
    last_scan_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
    )


class SecurityScan(Base):
    """Stores scan execution history for connected repositories (never raw secrets)."""
    __tablename__ = "security_scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, default=generate_scan_id)
    repository_id: Mapped[int] = mapped_column(Integer, ForeignKey("repositories.id"), nullable=True, index=True)
    repository_name: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    owner_user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    engine: Mapped[str] = mapped_column(String(64), default="python_intelligence")  # python_intelligence | dual_engine | webhook_diff
    status: Mapped[str] = mapped_column(String(32), default="passed")  # passed | failed | error
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0)
    commit_sha: Mapped[str] = mapped_column(String(64), nullable=True)
    branch: Mapped[str] = mapped_column(String(64), default="main")
    summary_json: Mapped[str] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
