import React from 'react';

function DonutChart({ segments }) {
  const total = segments.reduce((sum, s) => sum + s.value, 0);
  const radius = 36;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;

  if (total === 0) {
    return (
      <svg viewBox="0 0 100 100" className="w-24 h-24 shrink-0">
        <circle cx="50" cy="50" r={radius} fill="none" stroke="rgba(255,255,255,0.08)" strokeWidth="10" />
        <text x="50" y="53" textAnchor="middle" className="fill-slate-400 text-[10px] font-mono">0</text>
      </svg>
    );
  }

  return (
    <svg viewBox="0 0 100 100" className="w-24 h-24 shrink-0 -rotate-90">
      <circle cx="50" cy="50" r={radius} fill="none" stroke="rgba(255,255,255,0.06)" strokeWidth="10" />
      {segments.map((seg, i) => {
        const dash = (seg.value / total) * circumference;
        const el = (
          <circle
            key={i}
            cx="50"
            cy="50"
            r={radius}
            fill="none"
            stroke={seg.color}
            strokeWidth="10"
            strokeDasharray={`${dash} ${circumference - dash}`}
            strokeDashoffset={-offset}
            strokeLinecap="round"
            className="transition-all duration-700"
          />
        );
        offset += dash;
        return el;
      })}
    </svg>
  );
}

function PillBarChart({ values, color = '#a855f7' }) {
  const safeValues = values.length > 0 ? values : [0, 0, 0, 0, 0, 0, 0];
  const maxVal = Math.max(1, ...safeValues);

  return (
    <div className="flex items-end justify-between gap-2 h-24 pt-3 px-1">
      {safeValues.slice(-8).map((v, i) => {
        const pct = Math.max(10, Math.round((v / maxVal) * 100));
        return (
          <div key={i} className="flex-1 flex flex-col items-center gap-1 h-full justify-end">
            <div className="w-full max-w-[14px] h-full flex items-end bg-white/[0.04] rounded-full p-[1px]">
              <div
                className="w-full rounded-full animate-bar-grow"
                style={{
                  height: `${pct}%`,
                  background: `linear-gradient(180deg, ${color} 0%, #6d4aff 100%)`,
                  boxShadow: v > 0 ? `0 0 10px ${color}66` : 'none',
                  animationDelay: `${i * 55}ms`,
                }}
                title={`${v}`}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

function AreaLineChart({ points, stroke = '#10b981', gradId = 'emeraldArea' }) {
  const data = points.length >= 2 ? points : [0, ...points, 0];
  const maxVal = Math.max(1, ...data);
  const w = 320;
  const h = 110;
  const stepX = w / Math.max(1, data.length - 1);

  const coords = data.map((val, idx) => {
    const x = Math.round(idx * stepX);
    const y = Math.round(h - 12 - (val / maxVal) * (h - 24));
    return `${x},${y}`;
  });
  const linePath = `M ${coords.join(' L ')}`;
  const areaPath = `${linePath} L ${w},${h} L 0,${h} Z`;

  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-28 overflow-visible">
      <defs>
        <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={stroke} stopOpacity="0.38" />
          <stop offset="100%" stopColor={stroke} stopOpacity="0.0" />
        </linearGradient>
      </defs>
      <line x1="0" y1={h - 12} x2={w} y2={h - 12} stroke="rgba(255,255,255,0.06)" strokeDasharray="3 3" />
      <line x1="0" y1={h / 2} x2={w} y2={h / 2} stroke="rgba(255,255,255,0.05)" strokeDasharray="3 3" />
      <path d={areaPath} fill={`url(#${gradId})`} />
      <path d={linePath} fill="none" stroke={stroke} strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
      {data.map((val, idx) => {
        const [cx, cy] = coords[idx].split(',');
        return <circle key={idx} cx={cx} cy={cy} r="3" fill={stroke} />;
      })}
    </svg>
  );
}

export default function Overview({
  stats,
  analytics,
  incidents,
  repositories,
  scans,
  onSelectTab,
  onSelectIncident,
}) {
  const cards = analytics?.cards;
  const totalIncidents = cards ? cards.secrets_detected : stats?.total_incidents || incidents.length || 0;
  const criticalCount = stats?.critical_incidents || incidents.filter((i) => i.severity === 'CRITICAL').length;
  const openCount = cards ? cards.open_incidents : incidents.filter((i) => i.status !== 'resolved' && i.status !== 'rotated').length;
  const resolvedCount = cards ? cards.resolved_incidents : incidents.filter((i) => i.status === 'resolved' || i.status === 'rotated').length;
  const rotatedCount = cards ? cards.successful_rotations : incidents.filter((i) => i.status === 'rotated').length;
  const connectedRepos = cards ? cards.connected_repositories : repositories.filter((r) => r.connection_status === 'connected').length;
  const totalScans = cards ? cards.total_scans : scans.length;

  const bySeverity = analytics?.severity_distribution || stats?.by_severity || {};
  const sevSegments = [
    { label: 'Critical', value: bySeverity.CRITICAL || 0, color: '#f43f5e' },
    { label: 'High', value: bySeverity.HIGH || 0, color: '#f59e0b' },
    { label: 'Medium', value: bySeverity.MEDIUM || 0, color: '#38bdf8' },
    { label: 'Low', value: bySeverity.LOW || 0, color: '#10b981' },
  ];

  const trend = analytics?.activity_trend || [];
  const detectedTrend = trend.map((t) => t.detected);
  const rotatedTrend = trend.map((t) => t.rotated);
  const scanCounts = scans.length > 0 ? scans.slice(0, 8).reverse().map((s) => s.findings_count + 1) : detectedTrend;

  const resolutionPct = totalIncidents > 0 ? Math.round((resolvedCount / totalIncidents) * 100) : 100;

  return (
    <div className="space-y-6 animate-fade-up">
      {/* Page Title + Cyber SOC Posture Strip */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="inline-flex items-center gap-2 px-2.5 py-0.5 rounded-full bg-violet-500/15 border border-violet-400/30 text-[11px] font-mono font-semibold text-violet-200">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
            <span>SOC THREAT MONITOR &middot; ZERO-TRUST GUARD ACTIVE</span>
          </div>
          <h1 className="text-2xl font-extrabold tracking-tight text-white">Security Command Overview</h1>
          <p className="text-[13px] text-slate-200">Home &middot; Universal Repository Protection &amp; Auto-Rotation Telemetry</p>
        </div>
        <button
          onClick={() => onSelectTab('repositories')}
          className="btn-violet px-4 py-2.5 rounded-xl text-white font-semibold text-[13px] self-start sm:self-auto"
        >
          + Connect Repository
        </button>
      </div>

      {/* Top Row – Inspired by Reference SaaS Cards (Donut + Pill Bar + Area Trend) */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-12 gap-5">
        {/* Card 1: Severity Donut */}
        <div className="saas-card p-5 xl:col-span-4 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <span className="w-8 h-8 rounded-lg bg-rose-500/15 border border-rose-400/30 flex items-center justify-center text-rose-300">
                  <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01M5.07 19h13.86c1.54 0 2.5-1.67 1.73-3L13.73 4c-.77-1.33-2.69-1.33-3.46 0L3.34 16c-.77 1.33.19 3 1.73 3z" />
                  </svg>
                </span>
                <div className="text-3xl font-extrabold text-white tabular-nums tracking-tight">{totalIncidents}</div>
              </div>
              <span className="px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-rose-500/20 text-rose-200 border border-rose-400/35">
                {criticalCount} Critical
              </span>
            </div>
            <div className="text-[13px] font-medium text-slate-200 mt-2">Secrets Detected &amp; Severity Split</div>
          </div>

          <div className="flex items-center gap-5 mt-4">
            <DonutChart segments={sevSegments} />
            <div className="flex-1 space-y-2 text-[13px]">
              {sevSegments.map((s) => (
                <div key={s.label} className="flex items-center justify-between">
                  <span className="flex items-center gap-2 text-slate-100 font-medium">
                    <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: s.color }} />
                    {s.label}
                  </span>
                  <span className="font-bold text-white tabular-nums">{s.value}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Card 2: Scan Activity Pill Bar Chart */}
        <div className="saas-card p-5 xl:col-span-3 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <span className="w-8 h-8 rounded-lg bg-violet-500/20 border border-violet-400/35 flex items-center justify-center text-violet-300">
                  <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
                  </svg>
                </span>
                <div className="text-3xl font-extrabold text-white tabular-nums tracking-tight">{totalScans}</div>
              </div>
              <span className="px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-indigo-500/20 text-indigo-200 border border-indigo-400/35">
                {connectedRepos} Repos
              </span>
            </div>
            <div className="text-[13px] font-medium text-slate-200 mt-2">Security Scans Executed</div>
          </div>
          <PillBarChart values={scanCounts} color="#a855f7" />
        </div>

        {/* Card 3: Security Activity Trend (Violet Area Chart) */}
        <div className="saas-card p-5 xl:col-span-5 flex flex-col justify-between">
          <div className="flex items-start justify-between">
            <div>
              <div className="flex items-center gap-2.5">
                <span className="w-8 h-8 rounded-lg bg-emerald-500/15 border border-emerald-400/30 flex items-center justify-center text-emerald-300">
                  <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
                  </svg>
                </span>
                <span className="text-3xl font-extrabold text-white tabular-nums tracking-tight">{rotatedCount}</span>
                <span className="px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-emerald-500/20 text-emerald-200 border border-emerald-400/35">
                  Vault Secured
                </span>
              </div>
              <div className="text-[13px] font-medium text-slate-200 mt-2">Credential Detections &amp; Auto-Rotation Trend</div>
            </div>
            <button
              onClick={() => onSelectTab('rotation')}
              className="text-xs font-mono font-semibold text-violet-300 hover:text-white transition-colors"
            >
              Console →
            </button>
          </div>
          <AreaLineChart points={detectedTrend} stroke="#8b5cf6" gradId="overviewViolet" />
        </div>
      </div>

      {/* Second Row – KPI Progress + 5-Layer Guard Status */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <div className="saas-card p-5 space-y-3">
          <div className="flex justify-between items-center">
            <span className="text-[13px] font-semibold text-slate-200">Open Threats</span>
            <span className="text-xs font-mono text-amber-300 font-bold">{openCount} active</span>
          </div>
          <div className="text-3xl font-extrabold text-white tabular-nums">{openCount}</div>
          <div className="space-y-1.5">
            <div className="flex justify-between text-xs font-medium text-slate-200">
              <span>Remediation Progress</span>
              <span className="font-mono font-bold text-emerald-300">{resolutionPct}%</span>
            </div>
            <div className="w-full h-2.5 bg-white/[0.08] rounded-full overflow-hidden">
              <div
                className="h-full bg-gradient-to-r from-violet-500 to-fuchsia-400 rounded-full transition-all duration-700"
                style={{ width: `${resolutionPct}%` }}
              />
            </div>
          </div>
        </div>

        <div className="saas-card p-5 space-y-3">
          <div className="flex justify-between items-center">
            <span className="text-[13px] font-semibold text-slate-200">Resolved &amp; Rotated</span>
            <span className="text-xs font-mono text-emerald-300 font-bold">KV v2 Encrypted</span>
          </div>
          <div className="text-3xl font-extrabold text-emerald-300 tabular-nums">{resolvedCount}</div>
          <p className="text-[13px] text-slate-200 leading-relaxed">
            Verified rotations stored in HashiCorp Vault with zero plaintext exposure.
          </p>
        </div>

        <div className="saas-card p-5 space-y-3">
          <div className="text-[13px] font-bold text-white flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 animate-pulse" />
            <span>5-Layer Defense Architecture</span>
          </div>
          <div className="grid grid-cols-2 gap-2.5 text-xs font-mono font-semibold">
            <div className="p-2.5 rounded-xl bg-[#080711] border border-emerald-500/30 text-emerald-200">1. gss Pre-Commit</div>
            <div className="p-2.5 rounded-xl bg-[#080711] border border-violet-500/30 text-violet-200">2. Reusable CI/CD</div>
            <div className="p-2.5 rounded-xl bg-[#080711] border border-indigo-500/30 text-indigo-200">3. HMAC Webhook</div>
            <div className="p-2.5 rounded-xl bg-[#080711] border border-amber-500/30 text-amber-200">4. Vault + Rotate</div>
          </div>
        </div>
      </div>

      {/* Bottom Row – Recent Security Incidents Table + Rotation Velocity Chart */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="saas-card p-5 lg:col-span-7 space-y-4">
          <div className="flex items-center justify-between">
            <h4 className="text-base font-bold text-white">Recent Security Incidents</h4>
            <button
              onClick={() => onSelectTab('incidents')}
              className="text-xs font-mono font-semibold text-violet-300 hover:text-white"
            >
              View All ({incidents.length}) →
            </button>
          </div>

          {incidents.length === 0 ? (
            <div className="p-8 text-center border border-dashed border-violet-400/25 rounded-xl text-[13px] text-slate-200">
              No incidents recorded for this tenant scope yet.
            </div>
          ) : (
            <div className="space-y-2.5">
              {incidents.slice(0, 5).map((inc) => (
                <div
                  key={inc.incident_id}
                  onClick={() => onSelectIncident(inc)}
                  className="p-3.5 rounded-xl bg-[#080711]/95 hover:bg-white/[0.06] border border-white/[0.1] hover:border-violet-400/40 cursor-pointer transition-all flex items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[13px] font-bold text-white">{inc.incident_id}</span>
                      <span className="text-xs font-mono px-2.5 py-0.5 rounded-full bg-violet-500/15 border border-violet-400/25 text-violet-200">
                        {inc.detector_name}
                      </span>
                    </div>
                    <div className="text-xs font-mono text-slate-200 truncate mt-1">
                      {inc.repository} · {inc.file_path}:{inc.line_number}
                    </div>
                  </div>
                  <div className="text-right shrink-0">
                    <span className={`inline-block text-xs font-mono uppercase px-2.5 py-0.5 rounded-full font-bold ${
                      inc.status === 'rotated'
                        ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-400/35'
                        : 'bg-amber-500/20 text-amber-200 border border-amber-400/35'
                    }`}>
                      {inc.status}
                    </span>
                    <div className="text-xs font-mono text-slate-300 mt-1">
                      Risk {inc.risk_score ?? 75}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="saas-card p-5 lg:col-span-5 flex flex-col justify-between space-y-4">
          <div className="flex items-start justify-between">
            <div>
              <div className="text-base font-bold text-white">Rotation &amp; Scan Velocity</div>
              <div className="text-[13px] text-slate-200 mt-0.5">Verified rotations across recent timeline</div>
            </div>
            <button
              onClick={() => onSelectTab('scans')}
              className="text-xs font-mono font-semibold text-cyan-300 hover:text-white"
            >
              Scans →
            </button>
          </div>
          <AreaLineChart points={rotatedTrend} stroke="#38bdf8" gradId="overviewBlue" />
          <div className="grid grid-cols-2 gap-3 pt-3 border-t border-white/[0.08] text-xs">
            <div>
              <div className="text-xs font-semibold text-slate-300 uppercase tracking-wide">Connected Repos</div>
              <div className="text-lg font-extrabold text-white tabular-nums mt-0.5">{connectedRepos}</div>
            </div>
            <div>
              <div className="text-xs font-semibold text-slate-300 uppercase tracking-wide">Recent Scans</div>
              <div className="text-lg font-extrabold text-cyan-300 tabular-nums mt-0.5">{totalScans}</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
