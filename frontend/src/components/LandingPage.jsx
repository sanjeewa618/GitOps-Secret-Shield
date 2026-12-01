import React, { useState, useEffect } from 'react';

const PIPELINE_STAGES = [
  {
    id: 'precommit',
    badge: 'STAGE 01 · LOCAL GIT',
    title: 'git commit --staged',
    subtitle: 'gss CLI pre-commit hook intercepts secrets locally',
    command: '$ gss scan --staged --entropy',
    logs: [
      { type: 'info', text: '[gss] Scanning 4 staged files in acme/payments-api...' },
      { type: 'warn', text: '[ALERT] High-entropy credential detected in config/db.env:12' },
      { type: 'mask', text: 'Masked preview: pgsq...8b4e  (fp: sha256:4a91c0e7)' },
      { type: 'ok', text: '[BLOCKED] Commit halted before entering Git history.' },
    ],
    metricLabel: 'Commit Guard',
    metricVal: '18 ms',
    statusText: 'Blocked Pre-Push',
  },
  {
    id: 'github-ci',
    badge: 'STAGE 02 · GITHUB OPS',
    title: 'GitHub Actions & PR Check',
    subtitle: 'Reusable workflow_call runs Python + TruffleHog dual engine',
    command: 'uses: sanjeewa618/GitOps-Secret-Shield/.github/workflows/reusable-secret-shield.yml@main',
    logs: [
      { type: 'info', text: '[CI] Runner ubuntu-latest checked out target-repo (fetch-depth: 0)' },
      { type: 'info', text: '[ENGINE] Python Intelligence + TruffleHog v3.88.23 running...' },
      { type: 'mask', text: '[STEP SUMMARY] 0 unredacted tokens printed in runner logs' },
      { type: 'ok', text: '[CHECK PASS] PR #142 verified clean across 128 commits.' },
    ],
    metricLabel: 'CI Verification',
    metricVal: 'Dual Engine',
    statusText: 'Check Passed',
  },
  {
    id: 'webhook',
    badge: 'STAGE 03 · ZERO-TRUST API',
    title: 'HMAC-SHA256 Webhook',
    subtitle: 'Signed push & installation events routed by tenant',
    command: 'POST /api/v1/github-app/webhook  X-Hub-Signature-256: sha256=8f1e...c4d2',
    logs: [
      { type: 'info', text: '[WEBHOOK] Signature verified against installation_id #40892' },
      { type: 'info', text: '[TENANT] Mapped acme/payments-api -> owner_user_id: 2' },
      { type: 'mask', text: '[AUDIT] Incident INC-20261130-7F4A logged (Risk: 88 CRITICAL)' },
      { type: 'ok', text: '[ISOLATED] Visible strictly inside tenant SOC workspace.' },
    ],
    metricLabel: 'HMAC Auth',
    metricVal: 'SHA-256',
    statusText: 'Tenant Scoped',
  },
  {
    id: 'vault',
    badge: 'STAGE 04 · AUTO-ROTATION',
    title: 'HashiCorp Vault KV v2',
    subtitle: 'Zero-touch credential rotation & encrypted versioning',
    command: 'POST /api/v1/incidents/INC-20261130-7F4A/rotate  [DRY-RUN / LIVE]',
    logs: [
      { type: 'info', text: '[PROVIDER] PostgreSQL provider connected -> rotating target role' },
      { type: 'info', text: '[VAULT] Writing new 32-char high-entropy secret to KV v2...' },
      { type: 'mask', text: 'Path: secret/data/gitops-secret-shield/payments-api/INC-...7F4A' },
      { type: 'ok', text: '[ROTATED] Old credential invalidated. Audit trail sealed.' },
    ],
    metricLabel: 'Vault Engine',
    metricVal: 'KV v2 Sealed',
    statusText: 'Auto-Rotated',
  },
];

const FEATURES = [
  {
    icon: '⚡',
    title: 'Universal Pre-Commit CLI (gss)',
    desc: 'Install portable secret scanning into any repository in seconds. Safely preserves and chains existing user hooks.',
    tag: 'Developer First',
  },
  {
    icon: '🐙',
    title: 'GitHub Actions & App Ready',
    desc: 'Drop-in reusable workflow_call security check plus least-privilege GitHub App installation webhook tracking.',
    tag: 'GitHub Ops',
  },
  {
    icon: '🔐',
    title: 'Automated Vault Rotation',
    desc: 'Zero-touch rotation across PostgreSQL, MySQL, Redis, and MongoDB with encrypted versioned HashiCorp Vault KV v2 storage.',
    tag: 'Auto-Remediation',
  },
  {
    icon: '🛡️',
    title: 'Multi-Tenant Isolation',
    desc: 'Dedicated developer registration, JWT RBAC, and strict repository, scan, and incident isolation per workspace owner.',
    tag: 'Multi-User SaaS',
  },
  {
    icon: '🧠',
    title: 'Entropy & Risk Intelligence',
    desc: 'Combines regex detectors, Shannon entropy, context scoring, commit history investigation, and false-positive rules.',
    tag: 'AI-Style Scoring',
  },
  {
    icon: '📊',
    title: 'Prometheus, Grafana & DR',
    desc: 'Live /metrics telemetry, Alertmanager rules, redacted JSON logging, and automated PostgreSQL backup/restore scripts.',
    tag: 'Production Ready',
  },
];

export default function LandingPage({ onOpenAuth, health, user, onEnterDashboard }) {
  const [activeStageIdx, setActiveStageIdx] = useState(0);
  const [autoCycle, setAutoCycle] = useState(true);

  useEffect(() => {
    if (!autoCycle) return;
    const timer = setInterval(() => {
      setActiveStageIdx((prev) => (prev + 1) % PIPELINE_STAGES.length);
    }, 3400);
    return () => clearInterval(timer);
  }, [autoCycle]);

  const stage = PIPELINE_STAGES[activeStageIdx];

  return (
    <div className="min-h-screen bg-[#080711] text-slate-100 relative overflow-hidden">
      {/* Background Radial Glows & Dotted Matrix */}
      <div className="pointer-events-none fixed inset-0 hero-dot-grid opacity-55" />
      <div className="pointer-events-none fixed -top-40 left-1/2 -translate-x-1/2 w-[900px] h-[520px] rounded-full bg-violet-600/20 blur-[140px]" />
      <div className="pointer-events-none fixed top-1/3 -right-40 w-[460px] h-[460px] rounded-full bg-indigo-600/15 blur-[130px]" />

      {/* Top Navigation */}
      <header className="sticky top-0 z-40 border-b border-white/[0.06] bg-[#080711]/80 backdrop-blur-xl">
        <div className="max-w-7xl mx-auto px-5 sm:px-8 h-16 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl btn-violet flex items-center justify-center animate-shield-pulse">
              <svg className="w-5 h-5 text-white" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2.3} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
              </svg>
            </div>
            <span className="text-[15px] font-bold tracking-tight text-white">Secret Shield</span>
          </div>

          <nav className="hidden md:flex items-center gap-7 text-[13px] font-medium text-slate-300">
            <a href="#pipeline" className="hover:text-white transition-colors">Pipeline</a>
            <a href="#features" className="hover:text-white transition-colors">Features</a>
            <a href="#cli-ci" className="hover:text-white transition-colors">CLI &amp; GitHub CI</a>
            <a href="#architecture" className="hover:text-white transition-colors">Architecture</a>
          </nav>

          <div className="flex items-center gap-3">
            {user ? (
              <button
                onClick={onEnterDashboard}
                className="btn-violet px-4 py-2 rounded-lg text-[13px] font-semibold text-white"
              >
                Open Dashboard →
              </button>
            ) : (
              <>
                <button
                  onClick={() => onOpenAuth('login')}
                  className="px-4 py-2 text-[13px] font-medium text-slate-300 hover:text-white transition-colors"
                >
                  Login
                </button>
                <button
                  onClick={() => onOpenAuth('register')}
                  className="btn-violet px-4 py-2 rounded-lg text-[13px] font-semibold text-white"
                >
                  Get started
                </button>
              </>
            )}
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <section className="relative z-10 max-w-6xl mx-auto px-5 sm:px-8 pt-16 sm:pt-24 pb-20 text-center">
        {/* Top Pill Badge */}
        <div className="inline-flex items-center gap-2 px-4 py-1.5 rounded-full bg-white/[0.04] border border-violet-400/25 text-xs font-medium text-violet-200 mb-8 shadow-sm animate-fade-up">
          <span className="text-violet-400">✦</span>
          <span>DevSecOps Secret Detection &amp; Vault Auto-Rotation</span>
        </div>

        {/* Hero Headline */}
        <h1 className="text-4xl sm:text-6xl lg:text-[66px] font-extrabold tracking-tight text-white leading-[1.06] max-w-4xl mx-auto animate-fade-up">
          Your repos should ship fast
          <span className="block bg-gradient-to-r from-white via-violet-200 to-violet-400 bg-clip-text text-transparent">
            never with leaked secrets
          </span>
        </h1>

        <p className="mt-6 text-sm sm:text-base text-slate-400 max-w-xl mx-auto leading-relaxed animate-fade-up">
          GitOps Secret Shield unites local pre-commit hooks, GitHub Actions, HMAC webhooks, and HashiCorp Vault auto-rotation in one multi-tenant security platform.
        </p>

        {/* CTA Buttons */}
        <div className="mt-8 flex flex-wrap items-center justify-center gap-3.5 animate-fade-up">
          <button
            onClick={() => onOpenAuth('register')}
            className="btn-violet px-6 py-3 rounded-xl text-sm font-semibold text-white"
          >
            Start Protecting Now
          </button>
          <button
            onClick={() => onOpenAuth('login')}
            className="px-6 py-3 rounded-xl text-sm font-semibold text-slate-200 bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.1] transition-all"
          >
            Sign In to Dashboard
          </button>
        </div>

        {/* Animated DevSecOps & GitHub Operations Showcase Window */}
        <div id="pipeline" className="mt-16 sm:mt-20 relative">
          {/* Outer violet aura */}
          <div className="pointer-events-none absolute -inset-2 rounded-3xl bg-gradient-to-b from-violet-500/30 via-purple-600/15 to-transparent blur-xl opacity-80" />

          <div className="relative rounded-2xl bg-[#100e1e]/95 hero-frame-glow overflow-hidden text-left">
            {/* Mockup Top Bar */}
            <div className="px-4 sm:px-6 py-3 border-b border-white/[0.08] bg-[#141127] flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-full bg-rose-500/80" />
                  <span className="w-2.5 h-2.5 rounded-full bg-amber-400/80" />
                  <span className="w-2.5 h-2.5 rounded-full bg-emerald-400/80" />
                </div>
                <span className="text-xs font-semibold text-white">GitHub Operations Live Shield</span>
                <span className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md bg-white/[0.05] border border-white/[0.08] text-[11px] font-mono text-violet-300">
                  main · acme/payments-api
                </span>
              </div>

              <div className="flex items-center gap-2.5 text-[11px] font-mono">
                <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-violet-500/15 border border-violet-400/30 text-violet-200">
                  <span className="w-1.5 h-1.5 rounded-full bg-violet-400 animate-ping" />
                  {stage.statusText}
                </span>
                <span className="hidden md:inline-flex px-2.5 py-1 rounded-lg bg-white/[0.04] text-slate-300">
                  API: {health?.backend === 'healthy' ? 'ONLINE' : 'STANDBY'}
                </span>
              </div>
            </div>

            {/* 3-Column DevSecOps Animated Workspace */}
            <div className="grid grid-cols-1 lg:grid-cols-12 min-h-[390px]">
              {/* Left Sidebar: Interactive Pipeline Stages */}
              <div className="lg:col-span-3 border-b lg:border-b-0 lg:border-r border-white/[0.07] bg-[#0d0b1a] p-4 space-y-2">
                <div className="flex items-center justify-between px-1 pb-1">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Defense Stages
                  </span>
                  <button
                    onClick={() => setAutoCycle(!autoCycle)}
                    className="text-[10px] font-mono text-violet-300 hover:text-white px-2 py-0.5 rounded bg-violet-500/10 border border-violet-500/25"
                  >
                    {autoCycle ? 'AUTO ↻' : 'PAUSED'}
                  </button>
                </div>

                {PIPELINE_STAGES.map((st, idx) => {
                  const active = idx === activeStageIdx;
                  return (
                    <button
                      key={st.id}
                      onClick={() => {
                        setAutoCycle(false);
                        setActiveStageIdx(idx);
                      }}
                      className={`w-full text-left p-3 rounded-xl border transition-all duration-200 ${
                        active
                          ? 'bg-gradient-to-r from-violet-600/25 to-indigo-600/15 border-violet-400/50 shadow-lg shadow-violet-900/20'
                          : 'bg-white/[0.02] border-white/[0.05] hover:bg-white/[0.04]'
                      }`}
                    >
                      <div className="text-[10px] font-mono text-violet-300">{st.badge}</div>
                      <div className="text-xs font-semibold text-white mt-0.5">{st.title}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5 line-clamp-1">{st.subtitle}</div>
                    </button>
                  );
                })}
              </div>

              {/* Center Stage: Animated GitOps Pipeline + Scanner Terminal */}
              <div className="lg:col-span-6 p-5 sm:p-6 bg-[#0a0916] relative flex flex-col justify-between gap-5">
                {/* Animated Flow Nodes */}
                <div className="p-4 rounded-xl bg-[#121024]/90 border border-violet-500/20">
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                    {[
                      { label: 'Git Commit', icon: '⎇', idx: 0 },
                      { label: 'GitHub CI', icon: '⚙', idx: 1 },
                      { label: 'HMAC API', icon: '🛡', idx: 2 },
                      { label: 'Vault KV v2', icon: '🔑', idx: 3 },
                    ].map((node, i) => (
                      <React.Fragment key={node.label}>
                        <div
                          className={`flex flex-col items-center gap-1.5 px-2.5 py-2 rounded-xl border transition-all duration-300 ${
                            activeStageIdx === node.idx
                              ? 'bg-violet-600/25 border-violet-400 text-white scale-105 shadow-md shadow-violet-600/30'
                              : activeStageIdx > node.idx
                              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                              : 'bg-white/[0.03] border-white/[0.08] text-slate-400'
                          }`}
                        >
                          <span className="text-sm">{node.icon}</span>
                          <span className="text-[10px] whitespace-nowrap">{node.label}</span>
                        </div>
                        {i < 3 && (
                          <div className="flex-1 h-[2px] bg-white/[0.08] relative overflow-hidden rounded-full min-w-[20px]">
                            <div
                              className="absolute inset-y-0 left-0 w-1/2 bg-gradient-to-r from-transparent via-violet-400 to-fuchsia-400 animate-packet-flow"
                              style={{ animationDelay: `${i * 0.45}s` }}
                            />
                          </div>
                        )}
                      </React.Fragment>
                    ))}
                  </div>
                </div>

                {/* Live Scanner Window with Animated Laser Sweep */}
                <div className="relative rounded-xl bg-[#070610] border border-white/[0.08] p-4 font-mono text-xs overflow-hidden flex-1 flex flex-col justify-between">
                  {/* Animated scanning laser line */}
                  <div className="pointer-events-none absolute left-0 right-0 h-[2px] bg-gradient-to-r from-transparent via-violet-400/80 to-transparent shadow-[0_0_16px_rgba(167,139,250,0.9)] animate-scan-sweep" />

                  <div className="space-y-2.5 relative z-10">
                    <div className="text-[11px] text-violet-300 truncate border-b border-white/[0.06] pb-2">
                      {stage.command}
                    </div>
                    <div key={stage.id} className="space-y-2 pt-1 animate-fade-up">
                      {stage.logs.map((line, i) => (
                        <div
                          key={i}
                          className={`text-[11px] leading-relaxed ${
                            line.type === 'ok'
                              ? 'text-emerald-300 font-semibold'
                              : line.type === 'warn'
                              ? 'text-amber-300'
                              : line.type === 'mask'
                              ? 'text-violet-300 bg-violet-500/10 px-2 py-1 rounded border border-violet-500/20'
                              : 'text-slate-300'
                          }`}
                        >
                          {line.text}
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="mt-4 pt-3 border-t border-white/[0.06] flex items-center justify-between text-[10px] text-slate-400 relative z-10">
                    <span>Zero raw secrets written to disk or CI logs</span>
                    <span className="text-violet-300">SHA-256 Fingerprinted</span>
                  </div>
                </div>
              </div>

              {/* Right Inspector: Animated Security Telemetry */}
              <div className="lg:col-span-3 border-t lg:border-t-0 lg:border-l border-white/[0.07] bg-[#0d0b1a] p-4 flex flex-col justify-between gap-4">
                <div className="space-y-3">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Security Telemetry
                  </div>

                  <div className="p-3.5 rounded-xl bg-[#141129] border border-violet-500/20 space-y-2">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="text-slate-400">{stage.metricLabel}</span>
                      <span className="font-mono font-bold text-violet-300">{stage.metricVal}</span>
                    </div>
                    <div className="h-1.5 rounded-full bg-white/[0.06] overflow-hidden">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-violet-500 to-fuchsia-400 transition-all duration-500"
                        style={{ width: `${(activeStageIdx + 1) * 25}%` }}
                      />
                    </div>
                  </div>

                  <div className="space-y-2 text-[11px]">
                    {[
                      { k: 'Regex + Entropy', v: 'Active' },
                      { k: 'TruffleHog Engine', v: 'v3.88.23' },
                      { k: 'Tenant Isolation', v: 'Enforced' },
                      { k: 'Vault Auto-Rotate', v: 'Ready' },
                    ].map((row) => (
                      <div
                        key={row.k}
                        className="flex items-center justify-between px-3 py-2 rounded-lg bg-white/[0.02] border border-white/[0.05]"
                      >
                        <span className="text-slate-400">{row.k}</span>
                        <span className="font-mono text-emerald-300">{row.v}</span>
                      </div>
                    ))}
                  </div>
                </div>

                <button
                  onClick={() => onOpenAuth('register')}
                  className="btn-violet w-full py-2.5 rounded-xl text-xs font-semibold text-white text-center"
                >
                  Connect Your Repository →
                </button>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Features Grid */}
      <section id="features" className="relative z-10 max-w-6xl mx-auto px-5 sm:px-8 py-16 border-t border-white/[0.06]">
        <div className="text-center max-w-2xl mx-auto mb-12">
          <div className="text-xs font-mono uppercase tracking-widest text-violet-400 mb-2">
            End-to-End Platform
          </div>
          <h2 className="text-2xl sm:text-4xl font-bold tracking-tight text-white">
            Built for modern DevSecOps workflows
          </h2>
          <p className="mt-3 text-sm text-slate-400">
            Every layer works together — from the developer workstation to automated Vault credential rotation.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
          {FEATURES.map((feat) => (
            <div key={feat.title} className="saas-card p-6 space-y-3">
              <div className="flex items-center justify-between">
                <span className="w-10 h-10 rounded-xl bg-violet-500/15 border border-violet-500/25 flex items-center justify-center text-lg">
                  {feat.icon}
                </span>
                <span className="text-[10px] font-mono px-2.5 py-1 rounded-full bg-white/[0.04] text-violet-300 border border-white/[0.06]">
                  {feat.tag}
                </span>
              </div>
              <h3 className="text-base font-bold text-white">{feat.title}</h3>
              <p className="text-xs text-slate-400 leading-relaxed">{feat.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* CLI & GitHub CI Quick Integration */}
      <section id="cli-ci" className="relative z-10 max-w-6xl mx-auto px-5 sm:px-8 py-14">
        <div className="saas-card p-6 sm:p-8 grid grid-cols-1 lg:grid-cols-2 gap-8 items-center">
          <div className="space-y-4">
            <span className="inline-block text-[11px] font-mono uppercase tracking-wider px-3 py-1 rounded-full bg-violet-500/15 text-violet-300 border border-violet-500/25">
              2-Minute Universal Onboarding
            </span>
            <h3 className="text-2xl sm:text-3xl font-bold tracking-tight text-white">
              Protect any GitHub repository without rewriting pipelines
            </h3>
            <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
              Install the portable <code className="text-violet-300">gss</code> CLI pre-commit hook locally and drop our reusable <code className="text-violet-300">workflow_call</code> action into GitHub Actions.
            </p>
            <div className="flex flex-wrap gap-3 pt-2">
              <button
                onClick={() => onOpenAuth('register')}
                className="btn-violet px-5 py-2.5 rounded-xl text-xs font-semibold text-white"
              >
                Create Free Account
              </button>
              <button
                onClick={() => onOpenAuth('login')}
                className="px-5 py-2.5 rounded-xl text-xs font-semibold text-slate-200 bg-white/[0.04] border border-white/[0.08] hover:bg-white/[0.08]"
              >
                Open Existing Workspace
              </button>
            </div>
          </div>

          <div className="rounded-xl bg-[#070610] border border-violet-500/20 p-5 font-mono text-xs space-y-3">
            <div className="text-slate-400"># 1. Install portable pre-commit shield</div>
            <div className="text-violet-300">$ python cli/gss.py init --path /path/to/your-repo</div>
            <div className="text-slate-400 pt-2"># 2. Reusable GitHub Actions workflow</div>
            <pre className="text-[11px] text-slate-200 overflow-x-auto leading-relaxed">
{`jobs:
  secret-shield:
    uses: sanjeewa618/GitOps-Secret-Shield/.github/workflows/reusable-secret-shield.yml@main
    with:
      enable_entropy: true
      enable_trufflehog: true`}
            </pre>
          </div>
        </div>
      </section>

      {/* Bottom CTA & Footer */}
      <footer id="architecture" className="relative z-10 border-t border-white/[0.06] py-10 px-5 text-center space-y-3">
        <div className="text-sm font-semibold text-white">GitOps Secret Shield v5.0</div>
        <div className="text-xs text-slate-500">
          Zero-Trust Secret Detection · HashiCorp Vault KV v2 · Prometheus &amp; Grafana Observability
        </div>
      </footer>
    </div>
  );
}
