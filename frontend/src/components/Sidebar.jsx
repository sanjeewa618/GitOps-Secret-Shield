import React from 'react';

function NavIcon({ id, active }) {
  const cls = `w-[17px] h-[17px] shrink-0 transition-colors ${active ? 'text-violet-300' : 'text-slate-400 group-hover:text-violet-300'}`;
  switch (id) {
    case 'overview':
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.9} d="M4 5a1 1 0 011-1h4a1 1 0 011 1v5a1 1 0 01-1 1H5a1 1 0 01-1-1V5zM14 5a1 1 0 011-1h4a1 1 0 011 1v2a1 1 0 01-1 1h-4a1 1 0 01-1-1V5zM4 15a1 1 0 011-1h4a1 1 0 011 1v4a1 1 0 01-1 1H5a1 1 0 01-1-1v-4zM14 12a1 1 0 011-1h4a1 1 0 011 1v7a1 1 0 01-1 1h-4a1 1 0 01-1-1v-7z" />
        </svg>
      );
    case 'repositories':
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.9} d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z" />
        </svg>
      );
    case 'scans':
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.9} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
        </svg>
      );
    case 'incidents':
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.9} d="M12 9v2m0 4h.01M5.07 19h13.86c1.54 0 2.5-1.67 1.73-3L13.73 4c-.77-1.33-2.69-1.33-3.46 0L3.34 16c-.77 1.33.19 3 1.73 3z" />
        </svg>
      );
    case 'rotation':
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.9} d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
        </svg>
      );
    case 'vault':
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.9} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
        </svg>
      );
    case 'monitoring':
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.9} d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z" />
        </svg>
      );
    case 'intelligence':
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.9} d="M9.75 17L9 20l-1 1h8l-1-1-.75-3M3 13h18M5 17h14a2 2 0 002-2V5a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z" />
        </svg>
      );
    default:
      return (
        <svg className={cls} fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.9} d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z" />
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.9} d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
        </svg>
      );
  }
}

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview' },
  { id: 'repositories', label: 'Repositories' },
  { id: 'scans', label: 'Security Scans' },
  { id: 'incidents', label: 'Incident Management' },
  { id: 'rotation', label: 'Auto-Rotation' },
  { id: 'vault', label: 'Vault Inspector' },
  { id: 'monitoring', label: 'Monitoring' },
  { id: 'intelligence', label: 'Reports & Intel' },
  { id: 'settings', label: 'Settings' },
];

export default function Sidebar({
  activeTab,
  onSelectTab,
  onGoHome,
  incidentCount,
  repoCount,
  mobileOpen,
  onCloseMobile,
}) {
  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 bg-black/60 z-40 lg:hidden backdrop-blur-sm"
          onClick={onCloseMobile}
        />
      )}

      <aside
        className={`fixed lg:sticky top-0 left-0 z-50 h-screen w-[264px] shrink-0 bg-[#0e0c1b] border-r border-white/[0.08] flex flex-col transition-transform duration-300 ${
          mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        }`}
      >
        {/* Brand (click to view Home) */}
        <div className="px-5 py-5 border-b border-white/[0.08] flex items-center justify-between">
          <button
            type="button"
            onClick={onGoHome}
            className="flex items-center gap-3 text-left hover:opacity-90 transition-opacity"
            title="View Home Page"
          >
            <div className="w-9 h-9 rounded-xl btn-violet flex items-center justify-center animate-shield-pulse shrink-0">
              <svg className="w-5 h-5 text-white" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2.4} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
              </svg>
            </div>
            <div>
              <div className="text-[15px] font-bold tracking-tight text-white">Secret Shield</div>
              <div className="text-[10.5px] font-mono font-semibold text-violet-300 uppercase tracking-widest">DevSecOps SOC</div>
            </div>
          </button>
          <button onClick={onCloseMobile} className="lg:hidden text-slate-300 hover:text-white text-sm">
            ✕
          </button>
        </div>

        {/* Navigation Section */}
        <div className="px-3 pt-5 pb-2 flex-1 overflow-y-auto space-y-1">
          <div className="px-3 pb-2 text-[11px] font-semibold uppercase tracking-widest text-violet-300/90">
            Security Platform
          </div>
          {NAV_ITEMS.map((item) => {
            const active = activeTab === item.id;
            const badge =
              item.id === 'incidents' && incidentCount > 0
                ? incidentCount
                : item.id === 'repositories' && repoCount > 0
                ? repoCount
                : null;

            return (
              <button
                key={item.id}
                onClick={() => {
                  onSelectTab(item.id);
                  onCloseMobile();
                }}
                className={`group w-full flex items-center justify-between gap-2 px-3 py-2.5 rounded-xl text-[13px] transition-all duration-150 ${
                  active
                    ? 'bg-gradient-to-r from-violet-600/35 to-indigo-600/20 text-white font-semibold border border-violet-400/50 shadow-sm shadow-violet-600/20'
                    : 'text-slate-200 font-medium hover:text-white hover:bg-white/[0.06] border border-transparent'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <NavIcon id={item.id} active={active} />
                  <span className="whitespace-nowrap truncate">{item.label}</span>
                </span>
                {badge !== null && (
                  <span
                    className={`shrink-0 px-2 py-0.5 rounded-full text-[11px] font-semibold tabular-nums ${
                      active
                        ? 'bg-violet-500/45 text-white border border-violet-300/30'
                        : 'bg-white/[0.08] text-slate-200'
                    }`}
                  >
                    {badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>

        {/* Bottom Protection Pulse Card */}
        <div className="p-4 border-t border-white/[0.08]">
          <div className="p-3.5 rounded-xl bg-gradient-to-br from-violet-500/20 to-indigo-600/15 border border-violet-400/35">
            <div className="flex items-center gap-2 text-xs font-bold text-violet-200">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping shrink-0" />
              <span>Multi-Layer Guard Active</span>
            </div>
            <p className="text-xs text-slate-200 mt-1.5 leading-relaxed">
              Pre-commit, CI/CD, Webhook &amp; Vault Rotation online.
            </p>
          </div>
        </div>
      </aside>
    </>
  );
}
