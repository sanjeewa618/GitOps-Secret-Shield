import React, { useState, useEffect } from 'react';
import { api, getStoredToken } from '../services/api';

export default function MonitoringPanel() {
  const [summary, setSummary] = useState(null);
  const [liveProbe, setLiveProbe] = useState(null);
  const [readyProbe, setReadyProbe] = useState(null);
  const [loading, setLoading] = useState(true);
  const [authRequired, setAuthRequired] = useState(false);
  const [error, setError] = useState(null);

  // Quick login state if unauthenticated
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');

  const loadMonitoring = async () => {
    setLoading(true);
    setError(null);
    try {
      const [liveRes, readyRes] = await Promise.all([
        api.getHealthLive().catch(() => null),
        api.getHealthReady().catch((e) => ({ status: 'not_ready', error: e.message })),
      ]);
      setLiveProbe(liveRes);
      setReadyProbe(readyRes);

      if (!getStoredToken()) {
        setAuthRequired(true);
        setSummary(null);
        return;
      }

      const data = await api.getMonitoringSummary();
      setSummary(data);
      setAuthRequired(false);
    } catch (err) {
      if (err.message.includes('401') || err.message.includes('token') || err.message.includes('Not authenticated')) {
        setAuthRequired(true);
      } else {
        setError(err.message);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadMonitoring();
    const timer = setInterval(loadMonitoring, 15000);
    return () => clearInterval(timer);
  }, []);

  const handleLogin = async (e) => {
    e.preventDefault();
    setError(null);
    try {
      await api.login(username, password);
      setPassword('');
      await loadMonitoring();
    } catch (err) {
      setError(err.message);
    }
  };

  const badge = (ok, labelOk = 'HEALTHY', labelBad = 'UNAVAILABLE') => (
    <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
      ok
        ? 'bg-emerald-950/70 text-emerald-400 border-emerald-500/40'
        : 'bg-rose-950/70 text-rose-400 border-rose-500/40'
    }`}>
      {ok ? labelOk : labelBad}
    </span>
  );

  return (
    <div className="space-y-6">
      {/* Top Probe Status Bar */}
      <div className="glass-panel p-4 border border-slate-800 rounded-xl bg-slate-900/60 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="text-sm font-bold text-white flex items-center gap-2">
            <span>📊</span> Monitoring &amp; Reliability (Phase 4)
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Live liveness/readiness probes, Prometheus metrics summary, and sanitized reliability events.
          </p>
        </div>
        <div className="flex items-center gap-3 font-mono text-xs">
          <span>Liveness: {badge(liveProbe?.status === 'alive', 'ALIVE', 'DOWN')}</span>
          <span>Readiness: {badge(readyProbe?.status === 'ready', 'READY', 'NOT READY')}</span>
          <button
            onClick={loadMonitoring}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs"
          >
            Refresh
          </button>
        </div>
      </div>

      {/* RBAC Sign-In Prompt when unauthenticated */}
      {authRequired && (
        <div className="glass-panel p-5 border border-amber-500/30 rounded-xl bg-amber-950/20 space-y-3">
          <div className="text-xs font-bold text-amber-300 font-mono">
            🔐 Sign in (Developer or Admin) to access authenticated monitoring metrics
          </div>
          <form onSubmit={handleLogin} className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Username"
              className="bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-xs font-mono text-slate-200 w-32"
            />
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Password"
              className="bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-xs font-mono text-slate-200 w-40"
            />
            <button
              type="submit"
              className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-bold text-xs rounded-lg"
            >
              Sign In
            </button>
          </form>
        </div>
      )}

      {error && (
        <div className="p-3 rounded-lg bg-rose-950/60 border border-rose-500/40 text-rose-300 text-xs font-mono">
          Monitoring error: {error}
        </div>
      )}

      {loading && !summary && !authRequired && (
        <div className="p-8 text-center text-xs font-mono text-slate-400">
          Loading monitoring telemetry...
        </div>
      )}

      {summary && (
        <>
          {/* KPI Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="glass-panel p-4 border border-slate-800 rounded-xl bg-slate-900/60 space-y-1">
              <div className="text-[11px] font-mono text-slate-400 uppercase">Dependencies</div>
              <div className="flex items-center gap-2 pt-1">
                <span className="text-xs font-mono text-slate-300">PG:</span>
                {badge(summary.dependencies?.postgres === 'healthy')}
                <span className="text-xs font-mono text-slate-300">Vault:</span>
                {badge(summary.dependencies?.vault === 'healthy')}
              </div>
              <div className="text-[11px] font-mono text-slate-500 pt-1">
                Uptime: {summary.uptime_seconds}s
              </div>
            </div>

            <div className="glass-panel p-4 border border-slate-800 rounded-xl bg-slate-900/60 space-y-1">
              <div className="text-[11px] font-mono text-slate-400 uppercase">HTTP Traffic</div>
              <div className="text-2xl font-extrabold text-white font-mono">
                {summary.http?.total_requests ?? 0}
              </div>
              <div className="text-[11px] font-mono text-slate-400">
                5xx Errors: {summary.http?.server_errors_5xx ?? 0} ({summary.http?.error_rate_percent ?? 0}%)
              </div>
            </div>

            <div className="glass-panel p-4 border border-slate-800 rounded-xl bg-slate-900/60 space-y-1">
              <div className="text-[11px] font-mono text-slate-400 uppercase">Webhook Pipeline</div>
              <div className="text-2xl font-extrabold text-cyan-400 font-mono">
                {summary.webhooks?.total ?? 0}
              </div>
              <div className="text-[11px] font-mono text-slate-400">
                OK: {summary.webhooks?.success ?? 0} · Sig Fail: {summary.webhooks?.invalid_signature ?? 0}
              </div>
            </div>

            <div className="glass-panel p-4 border border-slate-800 rounded-xl bg-slate-900/60 space-y-1">
              <div className="text-[11px] font-mono text-slate-400 uppercase">Rotation Reliability</div>
              <div className="text-2xl font-extrabold text-emerald-400 font-mono">
                {summary.rotations?.db_rotated ?? 0}
              </div>
              <div className="text-[11px] font-mono text-slate-400">
                Failed: {summary.rotations?.db_failed ?? 0} · Audits: {summary.rotations?.audit_entries ?? 0}
              </div>
            </div>
          </div>

          {/* Recent Reliability Events */}
          <div className="glass-panel p-5 border border-slate-800 rounded-xl bg-slate-900/50 space-y-3">
            <h4 className="text-xs font-bold text-white uppercase tracking-wider font-mono">
              Recent Sanitized Reliability Events
            </h4>
            {summary.recent_events && summary.recent_events.length > 0 ? (
              <div className="space-y-2 max-h-72 overflow-y-auto">
                {summary.recent_events.map((ev, idx) => (
                  <div key={idx} className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800 font-mono text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div>
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold mr-2 ${
                        ev.level === 'ERROR' ? 'bg-rose-950 text-rose-400' :
                        ev.level === 'WARNING' ? 'bg-amber-950 text-amber-400' :
                        'bg-emerald-950 text-emerald-400'
                      }`}>
                        {ev.level}
                      </span>
                      <span className="text-cyan-400">{ev.event_type}</span>
                      <span className="text-slate-300 ml-2">{ev.message}</span>
                    </div>
                    <span className="text-[10px] text-slate-500 whitespace-nowrap">
                      cid:{ev.correlation_id} · {new Date(ev.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-xs text-slate-500 font-mono">No reliability events recorded yet in this process.</div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
