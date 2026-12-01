import React, { useState } from 'react';
import { api } from '../services/api';

export default function SecurityScansPage({ repositories, scans, user, onRefresh, onOpenAuth }) {
  const [scanMode, setScanMode] = useState('github'); // 'github' | 'snippet'
  const [repoId, setRepoId] = useState('');
  const [filePath, setFilePath] = useState('config/app.env');
  const [branch, setBranch] = useState('');
  const [scanHistory, setScanHistory] = useState(true);
  const [githubToken, setGithubToken] = useState('');
  const [content, setContent] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanOutput, setScanOutput] = useState(null);
  const [selectedScan, setSelectedScan] = useState(null);
  const [error, setError] = useState(null);

  if (!user) {
    return (
      <div className="saas-card p-10 text-center space-y-4 animate-fade-up">
        <div className="text-3xl">🔍</div>
        <h3 className="text-lg font-bold text-white">Security Scans &amp; Execution History</h3>
        <p className="text-xs text-slate-400 max-w-md mx-auto">
          Sign in to run on-demand intelligent secret scans on your registered repositories and review masked scan summaries.
        </p>
        <button
          onClick={onOpenAuth}
          className="btn-violet px-5 py-2.5 rounded-xl text-white font-semibold text-xs"
        >
          Sign In to Scan
        </button>
      </div>
    );
  }

  const connectedRepos = repositories.filter((r) => r.connection_status === 'connected');

  const handleRunScan = async (e) => {
    e.preventDefault();
    if (!repoId) return;
    setScanning(true);
    setError(null);
    setScanOutput(null);
    try {
      let res;
      if (scanMode === 'github') {
        res = await api.scanGithubRepository(Number(repoId), {
          branch: branch.trim() || null,
          scan_history: scanHistory,
          github_token: githubToken.trim() || null,
        });
        setGithubToken('');
      } else {
        res = await api.runScan({
          repository_id: Number(repoId),
          content,
          file_path: filePath,
          branch: branch.trim() || 'main',
        });
        setContent('');
      }
      setScanOutput(res);
      onRefresh();
    } catch (err) {
      setError(err.message);
    } finally {
      setScanning(false);
    }
  };

  const handleInspectScan = async (scanId) => {
    try {
      const detail = await api.getScanDetail(scanId);
      setSelectedScan(detail);
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-6 animate-fade-up">
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* On-Demand Scan Form */}
        <div className="saas-card p-6 lg:col-span-1 space-y-4">
          <h3 className="text-sm font-bold text-white flex items-center gap-2">
            <span>⚡</span> Run Repository Scan
          </h3>

          {/* Scan Mode Switcher */}
          <div className="grid grid-cols-2 p-1 rounded-xl bg-[#080711] border border-white/[0.08]">
            <button
              type="button"
              onClick={() => { setScanMode('github'); setError(null); }}
              className={`py-1.5 rounded-lg text-[11px] font-semibold transition-all ${
                scanMode === 'github' ? 'btn-violet text-white' : 'text-slate-300 hover:text-white'
              }`}
            >
              🌐 Live GitHub Repo
            </button>
            <button
              type="button"
              onClick={() => { setScanMode('snippet'); setError(null); }}
              className={`py-1.5 rounded-lg text-[11px] font-semibold transition-all ${
                scanMode === 'snippet' ? 'btn-violet text-white' : 'text-slate-300 hover:text-white'
              }`}
            >
              📝 Code Snippet
            </button>
          </div>

          <form onSubmit={handleRunScan} className="space-y-3">
            <div>
              <label className="block text-[11px] font-mono text-slate-400 mb-1">Target Repository</label>
              <select
                required
                value={repoId}
                onChange={(e) => setRepoId(e.target.value)}
                className="w-full bg-[#080711] border border-white/[0.1] rounded-xl px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-violet-500"
              >
                <option value="">-- Select Connected Repo --</option>
                {connectedRepos.map((r) => (
                  <option key={r.id} value={r.id}>{r.full_name}</option>
                ))}
              </select>
            </div>

            {scanMode === 'github' ? (
              <>
                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    Branch (optional – auto-detects default)
                  </label>
                  <input
                    type="text"
                    value={branch}
                    onChange={(e) => setBranch(e.target.value)}
                    placeholder="main / master (leave blank for default)"
                    className="w-full bg-[#080711] border border-white/[0.1] rounded-xl px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-violet-500"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">
                    GitHub Token (only needed for private repos)
                  </label>
                  <input
                    type="password"
                    value={githubToken}
                    onChange={(e) => setGithubToken(e.target.value)}
                    placeholder="Optional PAT (never stored)"
                    className="w-full bg-[#080711] border border-white/[0.1] rounded-xl px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-violet-500"
                  />
                </div>
                <label className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer pt-1">
                  <input
                    type="checkbox"
                    checked={scanHistory}
                    onChange={(e) => setScanHistory(e.target.checked)}
                  />
                  <span>Also scan recent Git commit diffs (last 15 commits)</span>
                </label>
              </>
            ) : (
              <>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">File Path</label>
                    <input
                      type="text"
                      value={filePath}
                      onChange={(e) => setFilePath(e.target.value)}
                      className="w-full bg-[#080711] border border-white/[0.1] rounded-xl px-2.5 py-1.5 text-xs font-mono text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">Branch</label>
                    <input
                      type="text"
                      value={branch}
                      onChange={(e) => setBranch(e.target.value)}
                      placeholder="main"
                      className="w-full bg-[#080711] border border-white/[0.1] rounded-xl px-2.5 py-1.5 text-xs font-mono text-white"
                    />
                  </div>
                </div>
                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">Snippet / Config to Scan</label>
                  <textarea
                    rows={4}
                    required
                    value={content}
                    onChange={(e) => setContent(e.target.value)}
                    placeholder="Paste config or code snippet (raw secrets are immediately masked and never stored)"
                    className="w-full bg-[#080711] border border-white/[0.1] rounded-xl p-2.5 text-xs font-mono text-white focus:outline-none focus:border-violet-500"
                  />
                </div>
              </>
            )}

            <button
              type="submit"
              disabled={scanning || connectedRepos.length === 0}
              className="btn-violet w-full py-2.5 rounded-xl text-white font-semibold text-xs disabled:opacity-50"
            >
              {scanning
                ? 'Cloning & Scanning Repository...'
                : scanMode === 'github'
                ? '🌐 Scan Live GitHub Repository'
                : 'Execute Snippet Scan'}
            </button>
          </form>

          {error && <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs font-mono">{error}</div>}

          {scanOutput && (
            <div className={`p-3 rounded-xl text-xs font-mono border space-y-1 ${
              scanOutput.status === 'passed'
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
            }`}>
              <div className="font-bold">Scan {scanOutput.scan_id}: {scanOutput.status.toUpperCase()}</div>
              <div>
                {scanOutput.files_scanned != null ? `Files: ${scanOutput.files_scanned} · ` : ''}
                Findings: {scanOutput.findings_count} · {scanOutput.duration_ms}ms
              </div>
              {scanOutput.summary?.findings?.length > 0 && (
                <div className="pt-1 space-y-0.5 text-[11px] max-h-28 overflow-y-auto">
                  {scanOutput.summary.findings.slice(0, 6).map((f, i) => (
                    <div key={i}>[{f.severity}] {f.detector_name} @ {f.file_path}:{f.line_number} ({f.secret_masked})</div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Scan History Table */}
        <div className="saas-card p-6 lg:col-span-2 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-white">Security Scan History ({scans.length})</h3>
            <span className="text-[11px] font-mono text-slate-400">Masked Output Only</span>
          </div>

          {scans.length === 0 ? (
            <div className="p-10 text-center border border-dashed border-white/[0.08] rounded-xl text-xs text-slate-500">
              No scan records yet. Run a scan or trigger a GitHub push webhook.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-white/[0.06] text-[10px] font-mono text-slate-400 uppercase">
                    <th className="py-2.5 px-3">Scan ID</th>
                    <th className="py-2.5 px-3">Repository</th>
                    <th className="py-2.5 px-3">Engine</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3">Findings</th>
                    <th className="py-2.5 px-3">Duration</th>
                    <th className="py-2.5 px-3 text-right">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.04] font-mono">
                  {scans.map((s) => (
                    <tr key={s.scan_id} className="hover:bg-white/[0.02]">
                      <td className="py-3 px-3 text-white font-bold">{s.scan_id}</td>
                      <td className="py-3 px-3 text-cyan-400">{s.repository_name}</td>
                      <td className="py-3 px-3 text-slate-300">{s.engine}</td>
                      <td className="py-3 px-3">
                        <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                          s.status === 'passed'
                            ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
                            : 'bg-rose-500/15 text-rose-400 border border-rose-500/30'
                        }`}>
                          {s.status.toUpperCase()}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-amber-400 font-bold">{s.findings_count}</td>
                      <td className="py-3 px-3 text-slate-400">{s.duration_ms}ms</td>
                      <td className="py-3 px-3 text-right">
                        <button
                          onClick={() => handleInspectScan(s.scan_id)}
                          className="px-2.5 py-1 rounded-lg bg-white/[0.05] hover:bg-white/[0.1] text-slate-200 text-[10px]"
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {selectedScan && (
            <div className="p-4 rounded-xl bg-[#0b0d17] border border-blue-500/30 font-mono text-xs space-y-2">
              <div className="flex justify-between items-center">
                <span className="text-blue-300 font-bold">Scan Detail: {selectedScan.scan_id}</span>
                <button onClick={() => setSelectedScan(null)} className="text-slate-400 hover:text-white">✕</button>
              </div>
              <div className="text-[11px] text-slate-400">
                Repo: {selectedScan.repository_name} · Branch: {selectedScan.branch} · Commit: {selectedScan.commit_sha}
              </div>
              {selectedScan.summary?.findings?.length > 0 ? (
                <div className="space-y-1">
                  {selectedScan.summary.findings.map((f, idx) => (
                    <div key={idx} className="text-[11px] text-rose-300">
                      [{f.severity}] {f.detector_name} in {f.file_path}:{f.line_number} ({f.secret_masked})
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-emerald-400 text-[11px]">Clean scan — zero secrets found.</div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
