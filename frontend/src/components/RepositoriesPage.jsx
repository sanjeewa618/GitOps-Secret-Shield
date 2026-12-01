import React, { useState } from 'react';
import { api } from '../services/api';
import RepoExplorerModal from './RepoExplorerModal';

export default function RepositoriesPage({ repositories, user, onRefresh, onOpenAuth }) {
  const [fullName, setFullName] = useState('');
  const [branch, setBranch] = useState('main');
  const [enableEntropy, setEnableEntropy] = useState(true);
  const [enableTrufflehog, setEnableTrufflehog] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [regResult, setRegResult] = useState(null);
  const [scanningRepoId, setScanningRepoId] = useState(null);
  const [exploringRepo, setExploringRepo] = useState(null);
  const [liveScanResult, setLiveScanResult] = useState(null);
  const [error, setError] = useState(null);
  const [confirmDisconnectId, setConfirmDisconnectId] = useState(null);

  if (!user) {
    return (
      <div className="saas-card p-10 text-center space-y-4 animate-fade-up">
        <div className="w-12 h-12 mx-auto rounded-2xl bg-violet-500/15 border border-violet-400/30 flex items-center justify-center text-violet-300">
          <svg className="w-6 h-6" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8} d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z" />
          </svg>
        </div>
        <h3 className="text-lg font-bold text-white">Multi-Tenant Repository Protection</h3>
        <p className="text-sm text-slate-300 max-w-md mx-auto">
          Sign in or register an account to connect your GitHub repositories, run live secret scans, and manage remediation policies.
        </p>
        <button
          onClick={onOpenAuth}
          className="btn-violet px-5 py-2.5 rounded-xl text-white font-semibold text-xs"
        >
          Sign In / Create Account
        </button>
      </div>
    );
  }

  const handleRegister = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    setRegResult(null);
    try {
      const res = await api.registerRepository({
        full_name: fullName.trim(),
        default_branch: branch.trim() || 'main',
        enable_entropy: enableEntropy,
        enable_trufflehog: enableTrufflehog,
        block_on_ci: true,
      });
      setRegResult(res);
      setFullName('');
      onRefresh();
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleToggleConfig = async (repo, key) => {
    try {
      const current = repo.scan_config || {};
      await api.updateRepositoryConfig(repo.id, { [key]: !current[key] });
      onRefresh();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleDisconnect = async (repoId) => {
    try {
      await api.disconnectRepository(repoId);
      setConfirmDisconnectId(null);
      onRefresh();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleScanGithubRepo = async (repo) => {
    setScanningRepoId(repo.id);
    setError(null);
    setLiveScanResult(null);
    try {
      const res = await api.scanGithubRepository(repo.id, { scan_history: true });
      setLiveScanResult(res);
      onRefresh();
    } catch (err) {
      setError(err.message);
    } finally {
      setScanningRepoId(null);
    }
  };

  return (
    <div className="space-y-6 animate-fade-up">
      {/* Page Header */}
      <div className="rounded-2xl bg-gradient-to-r from-[#16122c] via-[#120f24] to-[#16122c] border border-violet-500/20 px-6 py-5 shadow-lg shadow-black/30 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-start sm:items-center gap-3.5">
          <div className="w-11 h-11 rounded-xl bg-violet-500/15 border border-violet-400/30 flex items-center justify-center text-violet-300 shrink-0 shadow-inner shadow-violet-500/10">
            <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
            </svg>
          </div>
          <div>
            <div className="flex items-center gap-2.5 flex-wrap">
              <h1 className="text-2xl font-extrabold text-white tracking-tight">Repository Security Registry</h1>
              <span className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-400/30">
                Live GitHub Sync
              </span>
            </div>
            <p className="text-[13.5px] text-slate-200 mt-1 leading-relaxed">
              Connect GitHub repositories, configure detection policies, and scan source code &amp; commits for exposed credentials.
            </p>
          </div>
        </div>
      </div>

      {/* Top Grid: Connect Form + Connected Registry */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Left: Connect GitHub Repository */}
        <div className="saas-card p-6 xl:col-span-4 space-y-4 self-start">
          <div className="flex items-center gap-2.5">
            <span className="w-8 h-8 rounded-lg bg-violet-500/15 border border-violet-400/30 flex items-center justify-center text-violet-300">
              <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13.828 10.172a4 4 0 00-5.656 0l-4 4a4 4 0 105.656 5.656l1.102-1.101m-.758-4.899a4 4 0 005.656 0l4-4a4 4 0 00-5.656-5.656l-1.1 1.1" />
              </svg>
            </span>
            <h3 className="text-base font-bold text-white">Connect GitHub Repository</h3>
          </div>

          <form onSubmit={handleRegister} className="space-y-3.5">
            <div>
              <label className="block text-xs font-medium text-slate-200 mb-1.5">
                GitHub Repository (URL or owner/name)
              </label>
              <input
                type="text"
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="https://github.com/owner/repo or owner/repo"
                className="w-full bg-[#080711] border border-white/[0.12] rounded-xl px-3.5 py-2.5 text-[13px] text-white placeholder-slate-400 focus:outline-none focus:border-violet-500 transition-colors"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-200 mb-1.5">Default Branch</label>
              <input
                type="text"
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
                className="w-full bg-[#080711] border border-white/[0.12] rounded-xl px-3.5 py-2.5 text-[13px] text-white focus:outline-none focus:border-violet-500 transition-colors"
              />
            </div>

            <div className="space-y-2 text-[13px] text-slate-200 pt-1">
              <label className="flex items-center gap-2.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enableEntropy}
                  onChange={(e) => setEnableEntropy(e.target.checked)}
                  className="accent-violet-500 w-4 h-4 rounded"
                />
                <span>Shannon Entropy &amp; Context Scanning</span>
              </label>
              <label className="flex items-center gap-2.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enableTrufflehog}
                  onChange={(e) => setEnableTrufflehog(e.target.checked)}
                  className="accent-violet-500 w-4 h-4 rounded"
                />
                <span>TruffleHog Dual-Engine CI</span>
              </label>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="btn-violet w-full py-2.5 rounded-xl text-white font-semibold text-[13px] transition-all disabled:opacity-50"
            >
              {submitting ? 'Connecting Repository...' : 'Register Repository'}
            </button>
          </form>

          {error && (
            <div className="p-3.5 rounded-xl bg-rose-500/15 border border-rose-400/40 text-rose-200 text-xs leading-relaxed">
              {error}
            </div>
          )}

          {regResult && (
            <div className="p-3.5 rounded-xl bg-emerald-500/12 border border-emerald-400/35 text-emerald-200 text-xs space-y-1.5">
              <div className="font-semibold flex items-center gap-1.5 text-emerald-300">
                <span>✓</span>
                <span>Repository Protected &amp; Registered</span>
              </div>
              <div className="text-slate-200">
                Webhook Secret: <code className="font-mono text-emerald-300">{regResult.webhook_secret_masked}</code>
              </div>
              <div className="text-slate-300">
                CLI Setup: <code className="font-mono text-violet-200">{regResult.integration_snippet?.cli_install}</code>
              </div>
            </div>
          )}
        </div>

        {/* Right: Connected Repositories Table */}
        <div className="saas-card p-6 xl:col-span-8 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-base font-bold text-white">Connected Repositories ({repositories.length})</h3>
              <p className="text-xs text-slate-300">Click Scan Secrets to inspect live repository files and recent commits</p>
            </div>
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-violet-500/15 border border-violet-400/30 text-[11px] font-medium text-violet-200">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
              Tenant-Isolated Registry
            </span>
          </div>

          {liveScanResult && (
            <div className={`p-4 rounded-xl border space-y-3 ${
              liveScanResult.status === 'passed'
                ? 'bg-emerald-500/10 border-emerald-400/35'
                : 'bg-rose-500/10 border-rose-400/35'
            }`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold uppercase whitespace-nowrap ${
                    liveScanResult.status === 'passed'
                      ? 'bg-emerald-500/20 text-emerald-300'
                      : 'bg-rose-500/20 text-rose-200'
                  }`}>
                    {liveScanResult.status === 'passed' ? 'CLEAN' : 'EXPOSURE DETECTED'}
                  </span>
                  <span className="text-sm font-bold text-white">{liveScanResult.repository}</span>
                  <span className="font-mono text-xs text-slate-300">
                    ({liveScanResult.branch} · {liveScanResult.commit_sha})
                  </span>
                </div>
                <button
                  onClick={() => setLiveScanResult(null)}
                  className="text-slate-300 hover:text-white text-xs px-2 py-1 rounded-lg hover:bg-white/[0.06]"
                >
                  ✕
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-4 text-xs text-slate-200">
                <span>Scan ID: <code className="font-mono text-violet-200">{liveScanResult.scan_id}</code></span>
                <span>Files Scanned: <strong className="text-white tabular-nums">{liveScanResult.files_scanned ?? 0}</strong></span>
                <span>Commits Checked: <strong className="text-white tabular-nums">{liveScanResult.commits_scanned ?? 0}</strong></span>
                <span>Findings: <strong className="text-amber-300 tabular-nums">{liveScanResult.findings_count}</strong></span>
                <span>Duration: <strong className="text-slate-100 tabular-nums">{liveScanResult.duration_ms}ms</strong></span>
              </div>

              {liveScanResult.summary?.findings?.length > 0 && (
                <div className="pt-2 border-t border-white/[0.08] space-y-1.5 max-h-48 overflow-y-auto pr-1">
                  {liveScanResult.summary.findings.slice(0, 12).map((f, idx) => (
                    <div
                      key={idx}
                      className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-lg bg-[#080711]/85 border border-white/[0.07] text-xs"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-semibold uppercase shrink-0 ${
                          f.severity === 'CRITICAL'
                            ? 'bg-rose-500/20 text-rose-200 border border-rose-400/35'
                            : 'bg-amber-500/20 text-amber-200 border border-amber-400/35'
                        }`}>
                          {f.severity}
                        </span>
                        <span className="font-medium text-white shrink-0">{f.detector_name}</span>
                        <span className="font-mono text-slate-300 truncate">
                          {f.file_path}:{f.line_number}
                        </span>
                      </div>
                      <code className="font-mono text-[11px] px-2 py-0.5 rounded bg-rose-500/15 text-rose-200 shrink-0">
                        {f.secret_masked}
                      </code>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {repositories.length === 0 ? (
            <div className="p-10 text-center border border-dashed border-violet-400/25 rounded-xl text-sm text-slate-300">
              No repositories registered under your account yet. Connect one on the left to start scanning.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-white/[0.08] text-[11px] font-semibold text-slate-300 uppercase tracking-wider">
                    <th className="py-3 px-3">Repository</th>
                    <th className="py-3 px-3 whitespace-nowrap">Branch</th>
                    <th className="py-3 px-3 whitespace-nowrap">Status</th>
                    <th className="py-3 px-3 whitespace-nowrap text-center">Leaks</th>
                    <th className="py-3 px-3 whitespace-nowrap">Scan Policy</th>
                    <th className="py-3 px-3 whitespace-nowrap text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06] text-[13px]">
                  {repositories.map((r) => (
                    <tr key={r.id} className="hover:bg-white/[0.025] transition-colors">
                      <td className="py-3.5 px-3 min-w-[200px]">
                        <div className="font-semibold text-white">{r.full_name}</div>
                        <div className="text-xs text-slate-300 mt-0.5">
                          Last scan: {r.last_scan_at ? new Date(r.last_scan_at).toLocaleString() : 'Not scanned yet'}
                        </div>
                      </td>

                      <td className="py-3.5 px-3 whitespace-nowrap">
                        <span className="inline-flex items-center px-2.5 py-0.5 rounded-md bg-white/[0.05] border border-white/[0.08] font-mono text-xs text-cyan-300">
                          {r.default_branch}
                        </span>
                      </td>

                      <td className="py-3.5 px-3 whitespace-nowrap">
                        {r.connection_status === 'disconnected' ? (
                          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-slate-800 text-slate-300 border border-white/10 whitespace-nowrap">
                            DISCONNECTED
                          </span>
                        ) : r.open_incidents > 0 ? (
                          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-rose-500/15 text-rose-200 border border-rose-400/40 whitespace-nowrap">
                            <span className="w-1.5 h-1.5 rounded-full bg-rose-400 animate-pulse" />
                            AT RISK
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-200 border border-emerald-400/40 whitespace-nowrap">
                            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                            PROTECTED
                          </span>
                        )}
                      </td>

                      <td className="py-3.5 px-3 whitespace-nowrap text-center">
                        <span className={`font-bold tabular-nums ${r.open_incidents > 0 ? 'text-amber-300' : 'text-emerald-300'}`}>
                          {r.open_incidents}
                        </span>
                      </td>

                      <td className="py-3.5 px-3 whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            onClick={() => handleToggleConfig(r, 'enable_entropy')}
                            className={`px-2.5 py-1 rounded-lg text-[11px] font-medium border transition-colors whitespace-nowrap ${
                              r.scan_config?.enable_entropy
                                ? 'bg-violet-500/20 text-violet-200 border-violet-400/40'
                                : 'bg-white/[0.03] text-slate-400 border-white/[0.08]'
                            }`}
                          >
                            Entropy
                          </button>
                          <button
                            onClick={() => handleToggleConfig(r, 'enable_trufflehog')}
                            className={`px-2.5 py-1 rounded-lg text-[11px] font-medium border transition-colors whitespace-nowrap ${
                              r.scan_config?.enable_trufflehog
                                ? 'bg-emerald-500/15 text-emerald-200 border-emerald-400/35'
                                : 'bg-white/[0.03] text-slate-400 border-white/[0.08]'
                            }`}
                          >
                            TruffleHog
                          </button>
                        </div>
                      </td>

                      <td className="py-3.5 px-3 whitespace-nowrap text-right">
                        {r.connection_status === 'connected' && (
                          <div className="inline-flex items-center justify-end gap-2">
                            <button
                              onClick={() => setExploringRepo(r)}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-slate-100 border border-white/[0.12] font-medium text-xs whitespace-nowrap transition-colors"
                            >
                              <svg className="w-3.5 h-3.5 text-violet-300 shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z" />
                              </svg>
                              <span>Explore</span>
                            </button>

                            <button
                              onClick={() => handleScanGithubRepo(r)}
                              disabled={scanningRepoId === r.id}
                              className="btn-violet inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-white font-semibold text-xs whitespace-nowrap disabled:opacity-50"
                            >
                              <svg className={`w-3.5 h-3.5 shrink-0 ${scanningRepoId === r.id ? 'animate-spin' : ''}`} fill="none" viewBox="0 0 24 24" stroke="currentColor">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2.2} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
                              </svg>
                              <span>{scanningRepoId === r.id ? 'Scanning...' : 'Scan Secrets'}</span>
                            </button>

                            {confirmDisconnectId === r.id ? (
                              <div className="inline-flex items-center gap-1.5">
                                <button
                                  onClick={() => handleDisconnect(r.id)}
                                  className="px-2.5 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-semibold text-xs whitespace-nowrap"
                                >
                                  Confirm
                                </button>
                                <button
                                  onClick={() => setConfirmDisconnectId(null)}
                                  className="px-2.5 py-1.5 rounded-lg bg-white/[0.08] hover:bg-white/[0.12] text-slate-200 text-xs whitespace-nowrap"
                                >
                                  Cancel
                                </button>
                              </div>
                            ) : (
                              <button
                                onClick={() => setConfirmDisconnectId(r.id)}
                                className="px-3 py-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 border border-rose-400/30 font-medium text-xs transition-colors whitespace-nowrap"
                              >
                                Disconnect
                              </button>
                            )}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* Universal Developer Integration Guide */}
      <div className="saas-card p-6 space-y-4">
        <div className="flex items-center gap-2.5">
          <span className="w-7 h-7 rounded-lg bg-violet-500/15 border border-violet-400/30 flex items-center justify-center text-violet-300 text-xs">⚡</span>
          <h3 className="text-base font-bold text-white">Universal Integration (Add to Any External Repository)</h3>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="p-4 rounded-xl bg-[#080711] border border-white/[0.08] space-y-2">
            <div className="text-emerald-300 font-semibold text-[13px]">1. Local Pre-Commit Protection (gss CLI)</div>
            <pre className="font-mono text-xs text-slate-200 overflow-x-auto whitespace-pre-wrap leading-relaxed">
{`pip install -e path/to/GitOps-Secret-Shield
cd your-target-repo
gss init
gss status`}
            </pre>
          </div>
          <div className="p-4 rounded-xl bg-[#080711] border border-white/[0.08] space-y-2">
            <div className="text-violet-300 font-semibold text-[13px]">2. Reusable GitHub Actions Workflow</div>
            <pre className="font-mono text-xs text-slate-200 overflow-x-auto whitespace-pre-wrap leading-relaxed">
{`jobs:
  secret-shield:
    uses: sanjeewa618/GitOps-Secret-Shield/.github/workflows/reusable-secret-shield.yml@main
    with:
      enable_entropy: true
      fail_on_findings: true`}
            </pre>
          </div>
        </div>
      </div>

      {exploringRepo && (
        <RepoExplorerModal
          repo={exploringRepo}
          onClose={() => setExploringRepo(null)}
          onRefresh={onRefresh}
        />
      )}
    </div>
  );
}
