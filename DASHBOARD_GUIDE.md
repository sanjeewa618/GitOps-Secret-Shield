# GitOps Secret Shield Dashboard Guide (Phase 5 Redesign)

The React + Vite Cyber SOC Dashboard (`/dashboard`) uses a dark SaaS layout (`#0b0d17` canvas, `#15192b` elevated cards, subtle borders, custom SVG visualizations, and CSS micro-animations) with nine integrated views accessible from the persistent left sidebar.

---

## Navigation Views (`frontend/src/components/Sidebar.jsx`)

1. **Overview** (`Overview.jsx`)
   - Connected Repositories, Secrets Detected, Resolved Incidents, and Auto-Rotated Credentials cards.
   - Custom SVG **DonutChart** (severity breakdown), **PillBarChart** (scan cadence), **AreaLineChart** (emerald/cyan detection & rotation trends), 5-layer defense architecture diagram, and recent security findings table.
2. **Repositories** (`RepositoriesPage.jsx`)
   - Connect external GitHub repositories (`owner/repo`), toggle per-repo scan policies (`enable_entropy`, `enable_trufflehog`, `block_on_ci`, `auto_rotate_supported`), inspect protection badges, and disconnect repositories.
3. **Security Scans** (`SecurityScansPage.jsx`)
   - Trigger on-demand scans against registered repositories (`POST /api/v1/scans/run`) and inspect scan run status, duration (`ms`), findings count, and masked summaries.
4. **Incident Management** (`IncidentList.jsx` + `IncidentDetailModal.jsx`)
   - Filterable tenant-scoped audit log of detected exposures with risk score, masked secret, file location, remediation status, and detail modal.
5. **Auto-Rotation** (`RotationConsole.jsx`)
   - Execute dry-run or live automated credential rotation for supported database providers and manage pending remediation items.
6. **Vault Inspector** (`VaultViewer.jsx`)
   - Inspect HashiCorp Vault KV v2 health and stored versioned credential paths (RBAC-protected).
7. **Monitoring** (`MonitoringPanel.jsx`)
   - Live `/health/live`, `/health/ready`, Prometheus/HTTP traffic metrics summary, webhook pipeline counters, rotation reliability, and sanitized reliability events.
8. **Reports & Intel** (`IntelligencePanel.jsx`)
   - Git history commit scanner, correlated leak clusters, false-positive management, and RBAC remediation controls.
9. **Settings** (`SettingsPage.jsx`)
   - Sign in (`POST /api/v1/auth/token`), register new multi-user developer accounts (`POST /api/v1/auth/register`), inspect active JWT role/session state, and check GitHub App readiness (`GET /api/v1/github-app/status`).

---

## Global Top Bar (`TopBar.jsx`)

- Live search box filtering incidents/repositories.
- Repository selector dropdown (`ALL` or individual connected repository).
- Live infrastructure badges (`API`, `PostgreSQL`, `Vault`), manual Refresh trigger, and active user pill.
