import React, { useState } from 'react';

export default function TopBar({
  health,
  searchQuery,
  onSearchChange,
  repositories,
  selectedRepo,
  onSelectRepo,
  user,
  onOpenAuth,
  onLogout,
  onRefresh,
  isRefreshing,
  onOpenMobileMenu,
  incidents,
}) {
  const [notifOpen, setNotifOpen] = useState(false);

  const openAlerts = incidents.filter((i) => i.status !== 'resolved' && i.status !== 'rotated').slice(0, 5);

  const statusPill = (label, ok) => (
    <span
      className={`hidden md:inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-mono font-semibold border ${
        ok
          ? 'bg-emerald-500/15 text-emerald-200 border-emerald-400/35'
          : 'bg-rose-500/15 text-rose-200 border-rose-400/35'
      }`}
    >
      <span className={`w-2 h-2 rounded-full ${ok ? 'bg-emerald-400 animate-pulse' : 'bg-rose-400'}`} />
      {label}
    </span>
  );

  return (
    <header className="sticky top-0 z-30 bg-[#0e0c1b]/95 backdrop-blur-md border-b border-violet-500/20 px-4 lg:px-6 py-3">
      <div className="flex items-center justify-between gap-3">
        {/* Left: Mobile toggle + Search + Repo filter */}
        <div className="flex items-center gap-3 flex-1 min-w-0">
          <button
            onClick={onOpenMobileMenu}
            className="lg:hidden p-2 rounded-xl bg-white/[0.06] text-slate-200 hover:text-white"
            aria-label="Open menu"
          >
            ☰
          </button>

          <div className="relative flex-1 max-w-md">
            <span className="absolute left-3 top-2.5 text-violet-300 text-xs">🔍</span>
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Search repository, incident ID, detector..."
              className="w-full bg-[#080711] border border-white/[0.14] rounded-xl pl-8 pr-3 py-2 text-[13px] text-white placeholder-slate-400 focus:outline-none focus:border-violet-400 transition-colors"
            />
          </div>

          <select
            value={selectedRepo}
            onChange={(e) => onSelectRepo(e.target.value)}
            className="hidden md:block bg-[#080711] border border-white/[0.14] rounded-xl px-3 py-2 text-xs font-mono font-medium text-slate-100 focus:outline-none focus:border-violet-400"
          >
            <option value="ALL">All Repositories</option>
            {repositories.map((r) => (
              <option key={r.id || r.full_name} value={r.full_name}>
                {r.full_name}
              </option>
            ))}
          </select>
        </div>

        {/* Right: Health Pills, Refresh, Notifications, User Profile */}
        <div className="flex items-center gap-2.5">
          {statusPill('API', health.backend === 'healthy')}
          {statusPill('PG:5434', health.postgres === 'healthy')}
          {statusPill('Vault', health.vault === 'healthy')}

          <button
            onClick={onRefresh}
            disabled={isRefreshing}
            className="p-2 rounded-xl bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.08] text-slate-300 hover:text-white transition-all text-xs"
            title="Refresh telemetry"
          >
            <span className={isRefreshing ? 'inline-block animate-spin text-emerald-400' : ''}>↻</span>
          </button>

          {/* Notification Bell */}
          <div className="relative">
            <button
              onClick={() => setNotifOpen(!notifOpen)}
              className="relative p-2 rounded-xl bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.08] text-slate-300 hover:text-white transition-all text-xs"
              title="Security alerts"
            >
              <span>🔔</span>
              {openAlerts.length > 0 && (
                <span className="absolute -top-1 -right-1 w-4 h-4 rounded-full bg-rose-500 text-white text-[9px] font-bold flex items-center justify-center">
                  {openAlerts.length}
                </span>
              )}
            </button>

            {notifOpen && (
              <div className="absolute right-0 mt-2 w-80 bg-[#131126] border border-violet-500/25 rounded-2xl shadow-2xl p-3 space-y-2 z-50">
                <div className="flex items-center justify-between px-1 pb-1 border-b border-white/[0.06]">
                  <span className="text-xs font-bold text-white">Security Notifications</span>
                  <span className="text-[10px] font-mono text-slate-400">{openAlerts.length} open</span>
                </div>
                {openAlerts.length === 0 ? (
                  <div className="text-xs text-slate-500 py-4 text-center">All clear — no open alerts.</div>
                ) : (
                  openAlerts.map((a) => (
                    <div key={a.incident_id} className="p-2 rounded-xl bg-[#080711] border border-white/[0.06] text-xs font-mono">
                      <div className="flex justify-between text-rose-400 font-bold">
                        <span>{a.incident_id}</span>
                        <span>{a.severity}</span>
                      </div>
                      <div className="text-[11px] text-slate-300 truncate">{a.repository} · {a.detector_name}</div>
                    </div>
                  ))
                )}
              </div>
            )}
          </div>

          {/* User Profile / Auth Pill */}
          {user ? (
            <div className="flex items-center gap-2 pl-2 pr-2.5 py-1 rounded-xl bg-white/[0.04] border border-violet-500/20">
              <div className="w-6 h-6 rounded-full btn-violet flex items-center justify-center text-[11px] font-bold text-white uppercase">
                {user.username?.slice(0, 1) || 'U'}
              </div>
              <div className="hidden sm:block text-left leading-tight">
                <div className="text-[11px] font-bold text-white">{user.username}</div>
                <div className="text-[9px] font-mono text-violet-300 uppercase">{user.role}</div>
              </div>
              <button
                onClick={onLogout}
                className="ml-1 text-[10px] font-mono text-slate-400 hover:text-rose-400"
                title="Sign out"
              >
                Exit
              </button>
            </div>
          ) : (
            <button
              onClick={onOpenAuth}
              className="btn-violet px-3 py-1.5 rounded-xl text-white font-semibold text-xs transition-all"
            >
              Sign In
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
