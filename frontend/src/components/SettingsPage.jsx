import React, { useState, useEffect } from 'react';
import { api } from '../services/api';

export default function SettingsPage({ user, onAuthSuccess, onLogout }) {
  const [mode, setMode] = useState('login'); // login | register
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [authError, setAuthError] = useState(null);
  const [ghAppStatus, setGhAppStatus] = useState(null);

  useEffect(() => {
    if (user) {
      api.getGitHubAppStatus().then(setGhAppStatus).catch(() => {});
    }
  }, [user]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setAuthError(null);
    try {
      if (mode === 'register') {
        await api.register(username.trim(), email.trim(), password);
      } else {
        await api.login(username.trim(), password);
      }
      setPassword('');
      onAuthSuccess();
    } catch (err) {
      setAuthError(err.message);
    }
  };

  return (
    <div className="space-y-6 animate-fade-up">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Account & Multi-User Authentication */}
        <div className="saas-card p-6 space-y-4">
          <h3 className="text-sm font-bold text-white flex items-center gap-2">
            <span>👤</span> Multi-User Account &amp; RBAC Session
          </h3>
          {user ? (
            <div className="space-y-3 font-mono text-xs">
              <div className="p-4 rounded-xl bg-[#0b0d17] border border-emerald-500/25 space-y-1.5">
                <div className="text-slate-400 text-[10px] uppercase">Active Authenticated Session</div>
                <div className="text-white font-bold text-sm">{user.username}</div>
                <div className="text-emerald-400">Role: {user.role.toUpperCase()}</div>
                {user.email && <div className="text-slate-400">Email: {user.email}</div>}
              </div>
              <button
                onClick={onLogout}
                className="px-4 py-2 rounded-xl bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/30 font-bold text-xs"
              >
                Sign Out
              </button>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex gap-2">
                <button
                  onClick={() => setMode('login')}
                  className={`px-3 py-1.5 rounded-lg text-xs font-semibold ${mode === 'login' ? 'btn-violet text-white' : 'bg-white/[0.05] text-slate-400'}`}
                >
                  Sign In
                </button>
                <button
                  onClick={() => setMode('register')}
                  className={`px-3 py-1.5 rounded-lg text-xs font-semibold ${mode === 'register' ? 'btn-violet text-white' : 'bg-white/[0.05] text-slate-400'}`}
                >
                  Create Account
                </button>
              </div>

              <form onSubmit={handleSubmit} className="space-y-3">
                <input
                  type="text"
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="Username"
                  className="w-full bg-[#080711] border border-white/[0.08] rounded-xl px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-violet-500"
                />
                {mode === 'register' && (
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="Email (optional)"
                    className="w-full bg-[#080711] border border-white/[0.08] rounded-xl px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-violet-500"
                  />
                )}
                <input
                  type="password"
                  required
                  minLength={mode === 'register' ? 8 : 1}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Password (min 8 chars for signup)"
                  className="w-full bg-[#080711] border border-white/[0.08] rounded-xl px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-violet-500"
                />
                <button
                  type="submit"
                  className="btn-violet w-full py-2.5 rounded-xl text-white font-semibold text-xs"
                >
                  {mode === 'register' ? 'Register & Sign In' : 'Sign In'}
                </button>
                {authError && <div className="text-xs font-mono text-rose-400">{authError}</div>}
              </form>
            </div>
          )}
        </div>

        {/* GitHub App Integration Status */}
        <div className="saas-card p-6 space-y-4">
          <h3 className="text-sm font-bold text-white flex items-center gap-2">
            <span>🐙</span> GitHub App Integration Status
          </h3>
          {ghAppStatus ? (
            <div className="space-y-3 font-mono text-xs">
              <div className="p-4 rounded-xl bg-[#0b0d17] border border-white/[0.06] space-y-2">
                <div className="flex justify-between">
                  <span className="text-slate-400">App Credentials:</span>
                  <span className={ghAppStatus.configured ? 'text-emerald-400 font-bold' : 'text-amber-400 font-bold'}>
                    {ghAppStatus.configured ? 'CONFIGURED' : 'EXTERNAL CREDS REQUIRED'}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Permissions:</span>
                  <span className="text-cyan-400">contents:read, checks:write</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Installations:</span>
                  <span className="text-white">{ghAppStatus.installations?.length || 0}</span>
                </div>
              </div>
              <p className="text-xs font-sans text-slate-400">
                Set <code className="text-amber-300">GITHUB_APP_ID</code> and <code className="text-amber-300">GITHUB_APP_PRIVATE_KEY_PATH</code> in production env to verify live GitHub App installations. See <code className="text-cyan-300">GITHUB_APP_SETUP.md</code>.
              </p>
            </div>
          ) : (
            <div className="text-xs text-slate-400">
              Sign in to inspect GitHub App installation readiness and least-privilege permissions.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
