import React, { useState, useEffect, useCallback } from 'react';
import { createPortal } from 'react-dom';
import { api } from '../services/api';

export default function RepoExplorerModal({ repo, onClose, onRefresh }) {
  const [tab, setTab] = useState('files'); // 'files' | 'commits' | 'pulls'
  const [githubToken, setGithubToken] = useState('');
  const [currentPath, setCurrentPath] = useState('');
  const [entries, setEntries] = useState([]);
  const [treeCache, setTreeCache] = useState({});
  const [fileCache, setFileCache] = useState({});
  const [commitsLoaded, setCommitsLoaded] = useState(false);
  const [pullsLoaded, setPullsLoaded] = useState(false);
  const [selectedFile, setSelectedFile] = useState(null);
  const [commits, setCommits] = useState([]);
  const [pulls, setPulls] = useState([]);
  const [loading, setLoading] = useState(false);
  const [fileLoading, setFileLoading] = useState(false);
  const [prLoadingLine, setPrLoadingLine] = useState(null);
  const [prResult, setPrResult] = useState(null);
  const [error, setError] = useState('');

  const loadTree = useCallback(
    async (path = '', forceRefresh = false) => {
      if (!forceRefresh && treeCache[path]) {
        setCurrentPath(path);
        setEntries(treeCache[path]);
        return;
      }
      setLoading(true);
      setError('');
      try {
        const res = await api.getRepoTree(repo.id, path, '', githubToken.trim(), forceRefresh);
        setCurrentPath(path);
        const list = res.entries || [];
        setEntries(list);
        if (res.tree_map && typeof res.tree_map === 'object') {
          setTreeCache((prev) => ({ ...prev, ...res.tree_map }));
        } else {
          setTreeCache((prev) => ({ ...prev, [path]: list }));
        }
      } catch (err) {
        setError(err.message || 'Unable to load repository tree');
      } finally {
        setLoading(false);
      }
    },
    [repo.id, githubToken, treeCache]
  );

  const loadCommits = useCallback(async (forceRefresh = false) => {
    if (!forceRefresh && commitsLoaded) return;
    setLoading(true);
    setError('');
    try {
      const res = await api.getRepoCommits(repo.id, '', githubToken.trim());
      setCommits(res.commits || []);
      setCommitsLoaded(true);
    } catch (err) {
      setError(err.message || 'Unable to load commits');
    } finally {
      setLoading(false);
    }
  }, [repo.id, githubToken, commitsLoaded]);

  const loadPulls = useCallback(async (forceRefresh = false) => {
    if (!forceRefresh && pullsLoaded) return;
    setLoading(true);
    setError('');
    try {
      const res = await api.getRepoPulls(repo.id, 'all', githubToken.trim());
      setPulls(res.pulls || []);
      setPullsLoaded(true);
    } catch (err) {
      setError(err.message || 'Unable to load Pull Requests');
    } finally {
      setLoading(false);
    }
  }, [repo.id, githubToken, pullsLoaded]);

  useEffect(() => {
    if (tab === 'files') loadTree(currentPath);
    if (tab === 'commits') loadCommits();
    if (tab === 'pulls') loadPulls();
  }, [tab]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleOpenEntry = async (entry) => {
    if (entry.type === 'dir') {
      setSelectedFile(null);
      await loadTree(entry.path);
    } else {
      setError('');
      setPrResult(null);
      if (fileCache[entry.path]) {
        setSelectedFile(fileCache[entry.path]);
        return;
      }
      setFileLoading(true);
      try {
        const res = await api.getRepoFile(repo.id, entry.path, '', githubToken.trim());
        setFileCache((prev) => ({ ...prev, [entry.path]: res }));
        setSelectedFile(res);
      } catch (err) {
        setError(err.message || 'Unable to open file');
      } finally {
        setFileLoading(false);
      }
    }
  };

  const handleCreateFixPR = async (lineNumber) => {
    if (!githubToken.trim()) {
      setError('Enter a GitHub Token (PAT with repo write scope) in the top bar to open a remediation PR.');
      return;
    }
    setPrLoadingLine(lineNumber);
    setError('');
    setPrResult(null);
    try {
      const res = await api.createRemediationPR(repo.id, {
        file_path: selectedFile.path,
        line_number: lineNumber,
        github_token: githubToken.trim(),
      });
      setPrResult(res);
      onRefresh();
    } catch (err) {
      setError(err.message || 'Failed to create GitHub PR');
    } finally {
      setPrLoadingLine(null);
    }
  };

  const breadcrumbs = currentPath ? currentPath.split('/') : [];

  return createPortal(
    <div
      className="fixed inset-0 z-[100] bg-black/80 backdrop-blur-md flex items-center justify-center p-3 sm:p-6"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-6xl h-[88vh] max-h-[90vh] rounded-2xl bg-[#0e0c1b] border border-violet-500/35 shadow-2xl flex flex-col overflow-hidden animate-fade-up">
        {/* Top Modal Header */}
        <div className="px-5 py-4 border-b border-white/[0.08] bg-[#131026] flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <span className="w-9 h-9 rounded-xl btn-violet flex items-center justify-center text-white">
              <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z" />
              </svg>
            </span>
            <div>
              <div className="text-base font-bold text-white">{repo.full_name}</div>
              <div className="text-xs text-slate-300">
                Repository Explorer &middot; Browse Files, Inspect Secret Lines, Commits &amp; Pull Requests
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2.5 flex-wrap">
            <input
              type="password"
              value={githubToken}
              onChange={(e) => setGithubToken(e.target.value)}
              placeholder="Optional GitHub PAT (private repos / Fix PR)"
              className="w-64 bg-[#080711] border border-white/[0.12] rounded-xl px-3 py-1.5 text-xs text-white placeholder-slate-400 focus:outline-none focus:border-violet-500"
            />
            <button
              onClick={onClose}
              className="px-3 py-1.5 rounded-xl bg-white/[0.07] hover:bg-white/[0.14] text-slate-200 hover:text-white text-xs font-semibold"
            >
              Close ✕
            </button>
          </div>
        </div>

        {/* Explorer Navigation Tabs */}
        <div className="px-5 py-2.5 border-b border-white/[0.07] bg-[#0b0917] flex items-center justify-between gap-3">
          <div className="inline-flex p-1 rounded-xl bg-[#080711] border border-white/[0.08] gap-1">
            {[
              { id: 'files', label: 'Files & Folders' },
              { id: 'commits', label: 'Commit History' },
              { id: 'pulls', label: 'Pull Requests' },
            ].map((t) => (
              <button
                key={t.id}
                onClick={() => setTab(t.id)}
                className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-all whitespace-nowrap ${
                  tab === t.id ? 'btn-violet text-white' : 'text-slate-300 hover:text-white'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          <button
            onClick={() => {
              if (tab === 'files') {
                setFileCache({});
                loadTree(currentPath, true);
              }
              if (tab === 'commits') loadCommits(true);
              if (tab === 'pulls') loadPulls(true);
            }}
            className="px-3 py-1.5 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-xs font-medium text-slate-200"
          >
            ↻ Reload
          </button>
        </div>

        {error && (
          <div className="mx-5 mt-3 p-3 rounded-xl bg-rose-500/15 border border-rose-400/40 text-xs text-rose-200">
            {error}
          </div>
        )}

        {prResult && (
          <div className="mx-5 mt-3 p-3 rounded-xl bg-emerald-500/15 border border-emerald-400/40 text-xs text-emerald-200 flex items-center justify-between">
            <span>
              ✅ Remediation Pull Request <strong>#{prResult.pr_number}</strong> created on branch{' '}
              <code className="font-mono">{prResult.branch}</code>!
            </span>
            {prResult.pr_url && (
              <a
                href={prResult.pr_url}
                target="_blank"
                rel="noreferrer"
                className="underline font-semibold text-white hover:text-emerald-200"
              >
                Open PR on GitHub ↗
              </a>
            )}
          </div>
        )}

        {/* Main Content Body */}
        <div className="flex-1 overflow-hidden p-5">
          {tab === 'files' && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 h-full">
              {/* Directory Tree */}
              <div className="lg:col-span-4 rounded-xl bg-[#080711] border border-white/[0.08] flex flex-col overflow-hidden">
                <div className="px-3.5 py-2.5 border-b border-white/[0.07] bg-[#120f24] flex flex-wrap items-center gap-1 text-xs">
                  <button
                    onClick={() => { setSelectedFile(null); loadTree(''); }}
                    className="text-violet-300 hover:text-white font-semibold"
                  >
                    root
                  </button>
                  {breadcrumbs.map((seg, i) => {
                    const target = breadcrumbs.slice(0, i + 1).join('/');
                    return (
                      <React.Fragment key={target}>
                        <span className="text-slate-500">/</span>
                        <button
                          onClick={() => { setSelectedFile(null); loadTree(target); }}
                          className="text-slate-200 hover:text-white truncate max-w-[120px]"
                        >
                          {seg}
                        </button>
                      </React.Fragment>
                    );
                  })}
                </div>

                <div className="flex-1 overflow-y-auto divide-y divide-white/[0.04]">
                  {loading ? (
                    <div className="p-6 text-center text-xs text-slate-300">Loading repository tree...</div>
                  ) : entries.length === 0 ? (
                    <div className="p-6 text-center text-xs text-slate-400">Empty directory</div>
                  ) : (
                    entries.map((entry) => (
                      <button
                        key={entry.path}
                        onClick={() => handleOpenEntry(entry)}
                        className={`w-full px-3.5 py-2.5 text-left flex items-center justify-between gap-2 text-[13px] hover:bg-white/[0.05] transition-colors ${
                          selectedFile?.path === entry.path ? 'bg-violet-500/15 text-white' : 'text-slate-200'
                        }`}
                      >
                        <span className="flex items-center gap-2 min-w-0">
                          <span className="shrink-0 text-xs">
                            {entry.type === 'dir' ? '📁' : '📄'}
                          </span>
                          <span className="truncate font-medium">{entry.name}</span>
                        </span>
                        {entry.type === 'file' && (
                          <span className="text-[11px] font-mono text-slate-400 shrink-0">
                            {entry.size > 1024 ? `${(entry.size / 1024).toFixed(1)}KB` : `${entry.size}B`}
                          </span>
                        )}
                      </button>
                    ))
                  )}
                </div>
              </div>

              {/* File Content Viewer */}
              <div className="lg:col-span-8 rounded-xl bg-[#080711] border border-white/[0.08] flex flex-col overflow-hidden">
                {fileLoading ? (
                  <div className="flex-1 flex items-center justify-center text-xs text-slate-300">
                    Opening &amp; scanning file...
                  </div>
                ) : !selectedFile ? (
                  <div className="flex-1 flex flex-col items-center justify-center text-center p-8 text-slate-300 space-y-2">
                    <div className="text-sm font-semibold text-white">Select any file on the left to inspect</div>
                    <div className="text-xs text-slate-400 max-w-md">
                      Secret Shield highlights lines with exposed credentials automatically and lets you create an automated remediation Pull Request.
                    </div>
                  </div>
                ) : selectedFile.binary ? (
                  <div className="flex-1 flex items-center justify-center text-xs text-slate-400">
                    Binary file ({selectedFile.path}) — preview skipped.
                  </div>
                ) : (
                  <>
                    <div className="px-4 py-2.5 border-b border-white/[0.07] bg-[#120f24] flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="font-mono font-semibold text-white">{selectedFile.path}</span>
                      <div className="flex items-center gap-3">
                        <span className="text-slate-300">{selectedFile.total_lines} lines</span>
                        <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold ${
                          selectedFile.findings.length > 0
                            ? 'bg-rose-500/20 text-rose-200 border border-rose-400/40'
                            : 'bg-emerald-500/15 text-emerald-200 border border-emerald-400/35'
                        }`}>
                          {selectedFile.findings.length > 0
                            ? `${selectedFile.findings.length} Secret(s) Flagged`
                            : 'Clean File'}
                        </span>
                      </div>
                    </div>

                    <div className="flex-1 overflow-auto p-3 font-mono text-xs space-y-0.5">
                      {selectedFile.lines.map((ln) => (
                        <div
                          key={ln.line_number}
                          className={`flex items-start justify-between gap-3 px-2 py-1 rounded ${
                            ln.flagged ? 'bg-rose-500/15 border border-rose-500/35' : 'hover:bg-white/[0.025]'
                          }`}
                        >
                          <div className="flex items-start gap-3 min-w-0">
                            <span className="w-9 text-right text-slate-500 select-none shrink-0">
                              {ln.line_number}
                            </span>
                            <span className={`whitespace-pre-wrap break-all ${ln.flagged ? 'text-rose-200 font-semibold' : 'text-slate-200'}`}>
                              {ln.text}
                            </span>
                          </div>
                          {ln.flagged && (
                            <button
                              onClick={() => handleCreateFixPR(ln.line_number)}
                              disabled={prLoadingLine === ln.line_number}
                              className="shrink-0 btn-violet px-2.5 py-1 rounded text-[10px] font-sans font-semibold text-white whitespace-nowrap disabled:opacity-50"
                            >
                              {prLoadingLine === ln.line_number ? 'Creating PR...' : 'Fix via GitHub PR'}
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  </>
                )}
              </div>
            </div>
          )}

          {tab === 'commits' && (
            <div className="h-full overflow-y-auto space-y-2.5 pr-1">
              {loading ? (
                <div className="p-10 text-center text-xs text-slate-300">Loading GitHub commit history...</div>
              ) : commits.length === 0 ? (
                <div className="p-10 text-center text-xs text-slate-400">No commits found.</div>
              ) : (
                commits.map((c) => (
                  <div
                    key={c.sha}
                    className="p-4 rounded-xl bg-[#080711] border border-white/[0.08] flex flex-wrap items-center justify-between gap-3"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="text-sm font-semibold text-white">{c.message}</div>
                      <div className="text-xs text-slate-300">
                        Author: <strong className="text-slate-100">{c.author}</strong> &middot;{' '}
                        {c.date ? new Date(c.date).toLocaleString() : ''}
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <code className="px-2.5 py-1 rounded-lg bg-violet-500/15 border border-violet-400/30 font-mono text-xs text-violet-200">
                        {c.short_sha}
                      </code>
                      {c.html_url && (
                        <a
                          href={c.html_url}
                          target="_blank"
                          rel="noreferrer"
                          className="px-3 py-1.5 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-xs font-medium text-white"
                        >
                          GitHub ↗
                        </a>
                      )}
                    </div>
                  </div>
                ))
              )}
            </div>
          )}

          {tab === 'pulls' && (
            <div className="h-full overflow-y-auto space-y-2.5 pr-1">
              {loading ? (
                <div className="p-10 text-center text-xs text-slate-300">Loading Pull Requests from GitHub...</div>
              ) : pulls.length === 0 ? (
                <div className="p-10 text-center text-xs text-slate-400">
                  No Pull Requests found for this repository.
                </div>
              ) : (
                pulls.map((pr) => (
                  <div
                    key={pr.number}
                    className="p-4 rounded-xl bg-[#080711] border border-white/[0.08] flex flex-wrap items-center justify-between gap-3"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex items-center gap-2">
                        <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold uppercase ${
                          pr.state === 'open'
                            ? 'bg-emerald-500/20 text-emerald-200 border border-emerald-400/35'
                            : pr.state === 'merged'
                            ? 'bg-violet-500/20 text-violet-200 border border-violet-400/35'
                            : 'bg-slate-800 text-slate-300 border border-white/10'
                        }`}>
                          {pr.state}
                        </span>
                        <span className="font-mono text-xs text-slate-400">#{pr.number}</span>
                        <span className="text-sm font-semibold text-white truncate">{pr.title}</span>
                      </div>
                      <div className="text-xs text-slate-300">
                        {pr.author} &middot;{' '}
                        <code className="font-mono text-violet-200">{pr.head_ref}</code> →{' '}
                        <code className="font-mono text-cyan-200">{pr.base_ref}</code>
                      </div>
                    </div>
                    {pr.html_url && (
                      <a
                        href={pr.html_url}
                        target="_blank"
                        rel="noreferrer"
                        className="px-3 py-1.5 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-xs font-medium text-white shrink-0"
                      >
                        View PR ↗
                      </a>
                    )}
                  </div>
                ))
              )}
            </div>
          )}
        </div>
      </div>
    </div>,
    document.body
  );
}
