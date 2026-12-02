import React, { useState, useEffect, useCallback } from 'react';
import { createPortal } from 'react-dom';
import { api } from '../services/api';
import { highlightCodeLine } from '../utils/syntaxHighlight';

const SEV_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

function severityBadgeStyle(sev = 'MEDIUM') {
  const s = (sev || 'MEDIUM').toUpperCase();
  if (s === 'CRITICAL') return 'bg-rose-500/25 text-rose-200 border-rose-400/50';
  if (s === 'HIGH') return 'bg-orange-500/25 text-orange-200 border-orange-400/50';
  if (s === 'MEDIUM') return 'bg-amber-500/20 text-amber-200 border-amber-400/45';
  return 'bg-sky-500/20 text-sky-200 border-sky-400/45';
}

function mergeFileFindingsIntoRiskMap(prevMap, filePath, findings) {
  if (!findings || findings.length === 0) return prevMap;
  const nextFiles = { ...(prevMap?.files || {}) };
  const nextFolders = { ...(prevMap?.folders || {}) };

  let maxSev = 'LOW';
  let maxScore = 0;
  const riskTypes = [];
  const lines = [];
  for (const f of findings) {
    const sev = (f.severity || 'MEDIUM').toUpperCase();
    if ((SEV_RANK[sev] || 0) > (SEV_RANK[maxSev] || 0)) maxSev = sev;
    if ((f.risk_score || 0) > maxScore) maxScore = f.risk_score || 0;
    if (f.detector_name && !riskTypes.includes(f.detector_name)) riskTypes.push(f.detector_name);
    if (typeof f.line_number === 'number' && !lines.includes(f.line_number)) lines.push(f.line_number);
  }
  lines.sort((a, b) => a - b);

  nextFiles[filePath] = {
    max_severity: maxSev,
    max_risk_score: maxScore,
    count: findings.length,
    risk_types: riskTypes,
    lines,
  };

  const parts = filePath.split('/');
  for (let i = 1; i < parts.length; i += 1) {
    const dpath = parts.slice(0, i).join('/');
    const existing = nextFolders[dpath] || {
      max_severity: maxSev,
      max_risk_score: maxScore,
      count: 0,
      affected_files: [],
      affected_file_count: 0,
      risk_types: [],
    };
    const mergedTypes = [...new Set([...(existing.risk_types || []), ...riskTypes])];
    const mergedFiles = existing.affected_files?.includes(filePath)
      ? existing.affected_files
      : [...(existing.affected_files || []), filePath];
    const bestSev =
      (SEV_RANK[maxSev] || 0) > (SEV_RANK[existing.max_severity] || 0)
        ? maxSev
        : existing.max_severity || maxSev;
    nextFolders[dpath] = {
      max_severity: bestSev,
      max_risk_score: Math.max(existing.max_risk_score || 0, maxScore),
      count: existing.affected_files?.includes(filePath) ? existing.count : (existing.count || 0) + findings.length,
      affected_files: mergedFiles.slice(0, 8),
      affected_file_count: mergedFiles.length,
      risk_types: mergedTypes,
    };
  }
  return { files: nextFiles, folders: nextFolders };
}

export default function RepoExplorerModal({ repo, onClose, onRefresh }) {
  const [tab, setTab] = useState('files'); // 'files' | 'commits' | 'pulls'
  const [githubToken, setGithubToken] = useState('');
  const [currentPath, setCurrentPath] = useState('');
  const [entries, setEntries] = useState([]);
  const [treeCache, setTreeCache] = useState({});
  const [fileCache, setFileCache] = useState({});
  const [riskMap, setRiskMap] = useState({ files: {}, folders: {} });
  const [hoveredRisk, setHoveredRisk] = useState(null);
  const [commitsLoaded, setCommitsLoaded] = useState(false);
  const [pullsLoaded, setPullsLoaded] = useState(false);
  const [selectedFile, setSelectedFile] = useState(null);
  const [commits, setCommits] = useState([]);
  const [pulls, setPulls] = useState([]);
  const [loading, setLoading] = useState(false);
  const [fileLoading, setFileLoading] = useState(false);
  const [prLoadingLine, setPrLoadingLine] = useState(null);
  const [prResult, setPrResult] = useState(null);
  const [editMode, setEditMode] = useState(false);
  const [editLoading, setEditLoading] = useState(false);
  const [editSha, setEditSha] = useState('');
  const [editBranch, setEditBranch] = useState(repo.default_branch || 'main');
  const [editContent, setEditContent] = useState('');
  const [sanitizedSuggestion, setSanitizedSuggestion] = useState('');
  const [editorScan, setEditorScan] = useState(null);
  const [scanningBuffer, setScanningBuffer] = useState(false);
  const [commitMessage, setCommitMessage] = useState('');
  const [createPrOnCommit, setCreatePrOnCommit] = useState(false);
  const [committing, setCommitting] = useState(false);
  const [commitResult, setCommitResult] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    const onKeyDown = (e) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose]);

  // Debounced live secret scan while user edits file buffer
  useEffect(() => {
    if (!editMode || !selectedFile?.path) return undefined;
    const timer = setTimeout(async () => {
      setScanningBuffer(true);
      try {
        const res = await api.scanRepoFilePreview(repo.id, {
          file_path: selectedFile.path,
          content: editContent,
        });
        setEditorScan(res);
      } catch {
        // ignore transient preview error
      } finally {
        setScanningBuffer(false);
      }
    }, 300);
    return () => clearTimeout(timer);
  }, [editMode, editContent, repo.id, selectedFile?.path]);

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
        if (res.risk_map && (res.risk_map.files || res.risk_map.folders)) {
          setRiskMap(res.risk_map);
        }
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
      setEditMode(false);
      await loadTree(entry.path);
    } else {
      setError('');
      setPrResult(null);
      setCommitResult(null);
      setEditMode(false);
      if (fileCache[entry.path]) {
        setSelectedFile(fileCache[entry.path]);
        return;
      }
      setFileLoading(true);
      try {
        const res = await api.getRepoFile(repo.id, entry.path, '', githubToken.trim());
        setFileCache((prev) => ({ ...prev, [entry.path]: res }));
        if (res.findings?.length > 0) {
          setRiskMap((prev) => mergeFileFindingsIntoRiskMap(prev, entry.path, res.findings));
        }
        setSelectedFile(res);
      } catch (err) {
        setError(err.message || 'Unable to open file');
      } finally {
        setFileLoading(false);
      }
    }
  };

  const handleEnterEditMode = async () => {
    if (!selectedFile?.path) return;
    setError('');
    setCommitResult(null);
    setEditLoading(true);
    try {
      const res = await api.getEditableRepoFile(repo.id, selectedFile.path, '', githubToken.trim());
      setEditContent(res.content || '');
      setSanitizedSuggestion(res.sanitized_content || res.content || '');
      setEditSha(res.sha || '');
      setEditBranch(res.branch || repo.default_branch || 'main');
      setEditorScan({
        clean: (res.findings || []).length === 0,
        findings_count: (res.findings || []).length,
        findings: res.findings || [],
      });
      setCommitMessage(`chore(security): remediate exposed credential in ${selectedFile.path}`);
      setEditMode(true);
    } catch (err) {
      setError(err.message || 'Unable to open file in edit mode');
    } finally {
      setEditLoading(false);
    }
  };

  const handleAutoSanitize = () => {
    if (!sanitizedSuggestion) return;
    setEditContent(sanitizedSuggestion);
  };

  const handleCommitAndPush = async (allowWithSecrets = false) => {
    if (!selectedFile?.path) return;
    setError('');
    setCommitResult(null);
    setCommitting(true);
    try {
      const res = await api.commitRepoFile(
        repo.id,
        {
          file_path: selectedFile.path,
          content: editContent,
          commit_message: commitMessage.trim() || `chore(security): update ${selectedFile.path}`,
          branch: editBranch.trim() || repo.default_branch || 'main',
          sha: editSha || null,
          create_pr: createPrOnCommit,
          allow_with_secrets: allowWithSecrets,
          github_token: githubToken.trim() || null,
        },
        githubToken.trim()
      );
      setCommitResult(res);
      setEditMode(false);
      if (res.risk_map) {
        setRiskMap(res.risk_map);
      }
      // Refresh preview for this file cleanly so syntax viewer reflects pushed changes
      const refreshed = await api.getRepoFile(repo.id, selectedFile.path, '', githubToken.trim(), true);
      setFileCache((prev) => ({ ...prev, [selectedFile.path]: refreshed }));
      setSelectedFile(refreshed);
      setCommitsLoaded(false);
      setPullsLoaded(false);
      onRefresh();
    } catch (err) {
      setError(err.message || 'Failed to commit & push changes to GitHub');
    } finally {
      setCommitting(false);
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
    <div className="fixed inset-0 z-[100] bg-[#0b0a14] flex flex-col">
      <div className="w-full h-full bg-[#0e0c1b] flex flex-col overflow-hidden">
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

        {commitResult && (
          <div className="mx-5 mt-3 p-3 rounded-xl bg-emerald-500/15 border border-emerald-400/40 text-xs text-emerald-200 flex flex-wrap items-center justify-between gap-2">
            <span>
              {commitResult.status === 'pr_created' ? (
                <>
                  ✅ Committed &amp; opened Pull Request <strong>#{commitResult.pr_number}</strong> on branch{' '}
                  <code className="font-mono">{commitResult.branch}</code>!
                </>
              ) : (
                <>
                  ✅ Committed &amp; pushed{' '}
                  <code className="font-mono text-white">{commitResult.short_sha}</code> to branch{' '}
                  <code className="font-mono">{commitResult.branch}</code>!
                  {commitResult.resolved_incidents_count > 0 && (
                    <span className="ml-2 text-emerald-100">
                      ({commitResult.resolved_incidents_count} open leak incident(s) auto-resolved)
                    </span>
                  )}
                </>
              )}
            </span>
            <div className="flex items-center gap-3">
              {commitResult.commit_url && (
                <a
                  href={commitResult.commit_url}
                  target="_blank"
                  rel="noreferrer"
                  className="underline font-semibold text-white hover:text-emerald-200"
                >
                  View Commit ↗
                </a>
              )}
              {commitResult.pr_url && (
                <a
                  href={commitResult.pr_url}
                  target="_blank"
                  rel="noreferrer"
                  className="underline font-semibold text-white hover:text-emerald-200"
                >
                  Open PR ↗
                </a>
              )}
            </div>
          </div>
        )}

        {/* Main Content Body */}
        <div className="flex-1 overflow-hidden p-3 sm:p-4">
          {tab === 'files' && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 h-full">
              {/* Directory Tree Sidebar */}
              <div className="lg:col-span-3 rounded-xl bg-[#080711] border border-white/[0.08] flex flex-col overflow-hidden">
                <div className="px-3.5 py-2.5 border-b border-white/[0.07] bg-[#120f24] flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex flex-wrap items-center gap-1 min-w-0">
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
                  {Object.keys(riskMap?.files || {}).length > 0 && (
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-rose-500/20 text-rose-300 border border-rose-500/35 shrink-0">
                      {Object.keys(riskMap.files).length} Risky File(s)
                    </span>
                  )}
                </div>

                <div className="flex-1 overflow-y-auto divide-y divide-white/[0.04]">
                  {loading ? (
                    <div className="p-6 text-center text-xs text-slate-300">Loading repository tree...</div>
                  ) : entries.length === 0 ? (
                    <div className="p-6 text-center text-xs text-slate-400">Empty directory</div>
                  ) : (
                    entries.map((entry) => {
                      const riskInfo =
                        entry.type === 'dir'
                          ? riskMap?.folders?.[entry.path]
                          : riskMap?.files?.[entry.path];
                      const hasRisk = Boolean(riskInfo && riskInfo.count > 0);
                      const isSelected = selectedFile?.path === entry.path;

                      return (
                        <button
                          key={entry.path}
                          onClick={() => handleOpenEntry(entry)}
                          onMouseEnter={(e) => {
                            if (!hasRisk) {
                              setHoveredRisk(null);
                              return;
                            }
                            const rect = e.currentTarget.getBoundingClientRect();
                            setHoveredRisk({
                              entry,
                              riskInfo,
                              top: Math.max(16, Math.min(rect.top, window.innerHeight - 230)),
                              left: Math.min(rect.right + 12, window.innerWidth - 340),
                            });
                          }}
                          onMouseLeave={() => setHoveredRisk(null)}
                          className={`w-full px-3 py-2 text-left flex items-center justify-between gap-2 text-[13px] transition-colors ${
                            hasRisk
                              ? isSelected
                                ? 'bg-rose-500/25 border-l-2 border-rose-400 text-rose-300'
                                : 'bg-rose-500/[0.09] hover:bg-rose-500/[0.18] border-l-2 border-rose-500 text-rose-400'
                              : isSelected
                              ? 'bg-violet-500/20 text-white border-l-2 border-violet-400'
                              : 'text-slate-200 hover:bg-white/[0.05]'
                          }`}
                        >
                          <span className="flex items-center gap-2 min-w-0">
                            {entry.type === 'dir' ? (
                              <svg
                                className={`w-4 h-4 shrink-0 ${hasRisk ? 'text-rose-400' : 'text-amber-300/80'}`}
                                fill="currentColor"
                                viewBox="0 0 20 20"
                              >
                                <path d="M2 6a2 2 0 012-2h5l2 2h5a2 2 0 012 2v6a2 2 0 01-2 2H4a2 2 0 01-2-2V6z" />
                              </svg>
                            ) : (
                              <svg
                                className={`w-4 h-4 shrink-0 ${hasRisk ? 'text-rose-400' : 'text-sky-400/80'}`}
                                fill="none"
                                viewBox="0 0 24 24"
                                stroke="currentColor"
                              >
                                <path
                                  strokeLinecap="round"
                                  strokeLinejoin="round"
                                  strokeWidth={2}
                                  d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"
                                />
                              </svg>
                            )}
                            <span className={`truncate ${hasRisk ? 'font-semibold text-rose-400' : 'font-medium'}`}>
                              {entry.name}
                            </span>
                          </span>
                          <span className="flex items-center gap-1.5 shrink-0">
                            {hasRisk && (
                              <span
                                className={`px-1.5 py-0.5 rounded text-[10px] font-bold border ${severityBadgeStyle(
                                  riskInfo.max_severity
                                )}`}
                              >
                                {riskInfo.max_severity?.slice(0, 4)} &middot; {riskInfo.count}
                              </span>
                            )}
                            {entry.type === 'file' && !hasRisk && (
                              <span className="text-[11px] font-mono text-slate-400">
                                {entry.size > 1024 ? `${(entry.size / 1024).toFixed(1)}KB` : `${entry.size}B`}
                              </span>
                            )}
                          </span>
                        </button>
                      );
                    })
                  )}
                </div>
              </div>

              {/* File Content Viewer (VS Code Style Syntax Highlighted) */}
              <div className="lg:col-span-9 rounded-xl bg-[#0d0f18] border border-white/[0.08] flex flex-col overflow-hidden">
                {fileLoading ? (
                  <div className="flex-1 flex items-center justify-center text-xs text-slate-300">
                    Opening &amp; scanning file...
                  </div>
                ) : !selectedFile ? (
                  <div className="flex-1 flex flex-col items-center justify-center text-center p-8 text-slate-300 space-y-2">
                    <div className="text-sm font-semibold text-white">Select any file on the left to inspect</div>
                    <div className="text-xs text-slate-400 max-w-md">
                      Files and folders highlighted in <span className="text-rose-400 font-semibold">red</span> contain detected secrets. Hover over any red item to view risk severity and credential type, or click to inspect and create a remediation PR.
                    </div>
                  </div>
                ) : selectedFile.binary ? (
                  <div className="flex-1 flex items-center justify-center text-xs text-slate-400">
                    Binary file ({selectedFile.path}) — preview skipped.
                  </div>
                ) : (
                  <>
                    <div className="px-4 py-2.5 border-b border-white/[0.07] bg-[#141724] flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="font-mono font-semibold text-[#9cdcfe]">{selectedFile.path}</span>
                      <div className="flex items-center gap-2.5 flex-wrap">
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
                        {!editMode ? (
                          <button
                            onClick={handleEnterEditMode}
                            disabled={editLoading}
                            className="btn-violet px-3 py-1 rounded-lg text-[11px] font-semibold text-white whitespace-nowrap disabled:opacity-50"
                          >
                            {editLoading ? 'Loading Editor...' : '✏️ Edit & Commit'}
                          </button>
                        ) : (
                          <button
                            onClick={() => setEditMode(false)}
                            className="px-3 py-1 rounded-lg bg-white/[0.08] hover:bg-white/[0.14] text-[11px] font-semibold text-slate-200"
                          >
                            Cancel Edit
                          </button>
                        )}
                      </div>
                    </div>

                    {editMode ? (
                      <div className="flex-1 flex flex-col overflow-hidden bg-[#0d0f18]">
                        {/* Live Editor Secret Check Bar */}
                        <div className="px-4 py-2 border-b border-white/[0.07] bg-[#101322] flex flex-wrap items-center justify-between gap-2 text-xs">
                          <div className="flex items-center gap-2 flex-wrap">
                            {scanningBuffer ? (
                              <span className="px-2.5 py-0.5 rounded-full bg-slate-700/60 text-slate-200 text-[11px]">
                                Scanning edits...
                              </span>
                            ) : editorScan?.clean ? (
                              <span className="px-2.5 py-0.5 rounded-full bg-emerald-500/20 border border-emerald-400/40 text-emerald-200 text-[11px] font-semibold">
                                ✅ 0 Secrets Detected &mdash; Safe to Commit &amp; Push
                              </span>
                            ) : (
                              <span className="px-2.5 py-0.5 rounded-full bg-rose-500/20 border border-rose-400/45 text-rose-200 text-[11px] font-semibold">
                                ⚠️ {editorScan?.findings_count || 0} Secret(s) Active (Lines:{' '}
                                {(editorScan?.findings || []).map((f) => f.line_number).join(', ')})
                              </span>
                            )}
                          </div>

                          <div className="flex items-center gap-2">
                            {editorScan && !editorScan.clean && (
                              <button
                                onClick={handleAutoSanitize}
                                className="px-2.5 py-1 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 border border-amber-400/40 text-amber-200 text-[11px] font-semibold"
                              >
                                🪄 Auto-Sanitize Secret Line(s)
                              </button>
                            )}
                          </div>
                        </div>

                        {/* Flagged Line Badges in Editor */}
                        {editorScan && !editorScan.clean && (
                          <div className="px-4 py-1.5 border-b border-rose-500/20 bg-rose-500/[0.07] flex flex-wrap gap-2 text-[11px] text-rose-200">
                            {(editorScan.findings || []).map((f, idx) => (
                              <span
                                key={`${f.line_number}-${idx}`}
                                className="px-2 py-0.5 rounded bg-rose-500/20 border border-rose-400/30 font-mono"
                              >
                                L{f.line_number}: {f.severity} &middot; {f.detector_name} ({f.secret_masked})
                              </span>
                            ))}
                          </div>
                        )}

                        {/* Raw Code Editor Textarea */}
                        <textarea
                          value={editContent}
                          onChange={(e) => setEditContent(e.target.value)}
                          spellCheck={false}
                          className="flex-1 w-full bg-[#0d0f18] text-[#d4d4d4] font-mono text-[12.5px] leading-[1.6] p-4 focus:outline-none resize-none overflow-auto whitespace-pre"
                        />

                        {/* Commit & Push Footer Controls */}
                        <div className="p-3.5 border-t border-white/[0.08] bg-[#131026] space-y-2.5">
                          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
                            <div className="sm:col-span-3">
                              <label className="block text-[10px] uppercase tracking-wider text-slate-400 mb-1">
                                Target Branch
                              </label>
                              <input
                                type="text"
                                value={editBranch}
                                onChange={(e) => setEditBranch(e.target.value)}
                                className="w-full bg-[#080711] border border-white/[0.12] rounded-lg px-2.5 py-1.5 text-xs font-mono text-white focus:outline-none focus:border-violet-500"
                              />
                            </div>
                            <div className="sm:col-span-9">
                              <label className="block text-[10px] uppercase tracking-wider text-slate-400 mb-1">
                                Commit Message
                              </label>
                              <input
                                type="text"
                                value={commitMessage}
                                onChange={(e) => setCommitMessage(e.target.value)}
                                placeholder="chore(security): remove exposed credentials"
                                className="w-full bg-[#080711] border border-white/[0.12] rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-violet-500"
                              />
                            </div>
                          </div>

                          <div className="flex flex-wrap items-center justify-between gap-3">
                            <div className="flex items-center gap-4 flex-wrap text-xs">
                              <label className="inline-flex items-center gap-2 text-slate-300 cursor-pointer select-none">
                                <input
                                  type="checkbox"
                                  checked={createPrOnCommit}
                                  onChange={(e) => setCreatePrOnCommit(e.target.checked)}
                                  className="rounded border-white/20 bg-[#080711] text-violet-500"
                                />
                                <span>Create new branch &amp; open Pull Request (if main is protected)</span>
                              </label>
                              {!githubToken.trim() && (
                                <span className="text-[11px] text-amber-300">
                                  Enter GitHub PAT (repo write scope) in top bar to push
                                </span>
                              )}
                            </div>

                            <div className="flex items-center gap-2">
                              {editorScan && !editorScan.clean && (
                                <button
                                  onClick={() => handleCommitAndPush(true)}
                                  disabled={committing}
                                  className="px-3 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-400/40 text-rose-200 text-xs font-semibold disabled:opacity-50"
                                >
                                  Force Push Anyway
                                </button>
                              )}
                              <button
                                onClick={() => handleCommitAndPush(false)}
                                disabled={committing || (editorScan && !editorScan.clean)}
                                className="btn-violet px-4 py-1.5 rounded-lg text-xs font-semibold text-white disabled:opacity-45"
                              >
                                {committing
                                  ? 'Pushing to GitHub...'
                                  : createPrOnCommit
                                  ? '🚀 Commit & Open PR'
                                  : `🚀 Commit & Push to ${editBranch}`}
                              </button>
                            </div>
                          </div>
                        </div>
                      </div>
                    ) : (
                      <div className="flex-1 overflow-auto py-2 bg-[#0d0f18] font-mono text-[12.5px] leading-[1.55]">
                        <div className="min-w-max">
                          {selectedFile.lines.map((ln) => (
                            <div
                              key={ln.line_number}
                              className={`flex items-center justify-between gap-4 px-3 py-0.5 ${
                                ln.flagged
                                  ? 'bg-rose-500/20 border-l-2 border-rose-500'
                                  : 'hover:bg-white/[0.03]'
                              }`}
                            >
                              <div className="flex items-center gap-3 min-w-0">
                                <span className="w-10 text-right pr-2 text-[#6e7681] select-none shrink-0 border-r border-white/[0.06]">
                                  {ln.line_number}
                                </span>
                                <span
                                  className={`whitespace-pre ${
                                    ln.flagged ? 'text-rose-200 font-semibold' : ''
                                  }`}
                                >
                                  {ln.flagged ? ln.text : highlightCodeLine(ln.text, selectedFile.path)}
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
                      </div>
                    )}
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

      {/* Floating Risk Tooltip on Sidebar Hover */}
      {hoveredRisk && (
        <div
          style={{ top: hoveredRisk.top, left: hoveredRisk.left }}
          className="pointer-events-none fixed z-[130] w-80 rounded-xl bg-[#16122b]/95 border border-rose-500/50 shadow-2xl shadow-black/80 p-3.5 backdrop-blur-md space-y-2"
        >
          <div className="flex items-center justify-between gap-2">
            <span
              className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase border ${severityBadgeStyle(
                hoveredRisk.riskInfo.max_severity
              )}`}
            >
              {hoveredRisk.riskInfo.max_severity} RISK
            </span>
            <span className="text-[11px] font-semibold text-rose-300">
              {hoveredRisk.riskInfo.count} Exposed Secret(s)
              {hoveredRisk.riskInfo.max_risk_score ? ` · Score ${hoveredRisk.riskInfo.max_risk_score}` : ''}
            </span>
          </div>

          <div className="text-xs font-mono text-white truncate">{hoveredRisk.entry.path}</div>

          <div>
            <div className="text-[10px] uppercase tracking-wider text-slate-400 font-semibold mb-1">
              Detected Risk Type(s)
            </div>
            <div className="flex flex-wrap gap-1.5">
              {(hoveredRisk.riskInfo.risk_types || []).map((rt) => (
                <span
                  key={rt}
                  className="px-2 py-0.5 rounded-md bg-rose-500/15 border border-rose-400/35 text-[11px] font-medium text-rose-200"
                >
                  {rt}
                </span>
              ))}
            </div>
          </div>

          {hoveredRisk.entry.type === 'dir' ? (
            <div className="text-[11px] text-slate-300 space-y-1 pt-1 border-t border-white/[0.08]">
              <div className="text-slate-400">
                Affected files ({hoveredRisk.riskInfo.affected_file_count || hoveredRisk.riskInfo.affected_files?.length || 0}):
              </div>
              <div className="font-mono text-[10.5px] text-rose-200/90 space-y-0.5">
                {(hoveredRisk.riskInfo.affected_files || []).slice(0, 4).map((f) => (
                  <div key={f} className="truncate">&bull; {f}</div>
                ))}
              </div>
            </div>
          ) : (
            hoveredRisk.riskInfo.lines?.length > 0 && (
              <div className="text-[11px] text-slate-300 pt-1 border-t border-white/[0.08]">
                Flagged Line(s):{' '}
                <span className="font-mono text-rose-300 font-semibold">
                  {hoveredRisk.riskInfo.lines.join(', ')}
                </span>
              </div>
            )
          )}
        </div>
      )}
    </div>,
    document.body
  );
}
