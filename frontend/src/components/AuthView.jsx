import React, { useState, useEffect, useCallback } from 'react';
import { api } from '../services/api';
import authHeroImg from '../assets/auth-shield-hero.jpg';

const BLOCKED_DOMAINS = new Set([
  'example.com',
  'example.org',
  'example.net',
  'test.com',
  'invalid.com',
  'fake.com',
  'mailinator.com',
  'tempmail.com',
  'temp-mail.org',
  '10minutemail.com',
  'yopmail.com',
  'guerrillamail.com',
  'sharklasers.com',
  'trashmail.com',
  'fakeinbox.com',
  'getnada.com',
  'maildrop.cc',
  'dispostable.com',
  'localhost',
]);

function validateEmailClient(val) {
  const trimmed = val.trim().toLowerCase();
  if (!trimmed) return 'Email address is required.';
  if (!trimmed.includes('@')) {
    return "Invalid email: '@' symbol is missing (e.g. name@gmail.com).";
  }
  const emailRegex = /^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[A-Za-z]{2,24}$/;
  if (!emailRegex.test(trimmed) || trimmed.includes('..')) {
    return 'Invalid email format. Enter a real deliverable email address.';
  }
  const domain = trimmed.split('@')[1];
  if (BLOCKED_DOMAINS.has(domain) || domain.endsWith('.local') || domain.endsWith('.test')) {
    return `Disposable or fake email domain ('${domain}') is not allowed.`;
  }
  return '';
}

function validatePasswordClient(pw) {
  if (!pw) return 'Password is required.';
  if (pw.length < 8 || pw.length > 16) {
    return 'Password must be between 8 and 16 characters long.';
  }
  const missing = [];
  if (!/[A-Z]/.test(pw)) missing.push('1 uppercase letter');
  if (!/[a-z]/.test(pw)) missing.push('1 lowercase letter');
  if (!/\d/.test(pw)) missing.push('1 number');
  if (!/[^A-Za-z0-9\s]/.test(pw)) missing.push('1 special character');
  if (missing.length > 0) {
    return `Password must include at least ${missing.join(', ')}.`;
  }
  return '';
}

function EyeToggleIcon({ shown }) {
  return shown ? (
    <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13.875 18.825A10.05 10.05 0 0112 19c-4.478 0-8.268-2.943-9.543-7a9.97 9.97 0 011.563-3.029m5.858.908a3 3 0 114.243 4.243M9.878 9.878l4.242 4.242M9.88 9.88l-3.29-3.29m7.532 7.532l3.29 3.29M3 3l3.59 3.59m0 0A9.953 9.953 0 0112 5c4.478 0 8.268 2.943 9.543 7a10.025 10.025 0 01-4.132 5.411m0 0L21 21" />
    </svg>
  ) : (
    <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z" />
    </svg>
  );
}

export default function AuthView({ initialMode = 'login', onBackHome, onAuthSuccess }) {
  const [mode, setMode] = useState(initialMode); // 'login' | 'register'
  const [step, setStep] = useState('credentials'); // 'credentials' | 'otp'

  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [emailTouched, setEmailTouched] = useState(false);
  const [password, setPassword] = useState('');
  const [passwordTouched, setPasswordTouched] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);

  // Server-signed SVG CAPTCHA state
  const [captcha, setCaptcha] = useState(null);
  const [captchaAnswer, setCaptchaAnswer] = useState('');
  const [captchaLoading, setCaptchaLoading] = useState(false);
  const [captchaError, setCaptchaError] = useState('');

  // Sign Up Email OTP state
  const [otpChallengeId, setOtpChallengeId] = useState('');
  const [otpTargetLabel, setOtpTargetLabel] = useState('');
  const [otpCode, setOtpCode] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);
  const [infoMsg, setInfoMsg] = useState(null);

  const loadCaptcha = useCallback(async () => {
    setCaptchaLoading(true);
    setCaptchaError('');
    try {
      const data = await api.getCaptcha();
      setCaptcha(data);
      setCaptchaAnswer('');
    } catch (err) {
      setCaptcha(null);
      setCaptchaError(err?.message || 'Unable to load CAPTCHA');
    } finally {
      setCaptchaLoading(false);
    }
  }, []);

  useEffect(() => {
    loadCaptcha();
  }, [loadCaptcha]);

  const switchMode = (nextMode) => {
    setMode(nextMode);
    setStep('credentials');
    setError(null);
    setInfoMsg(null);
    setEmailTouched(false);
    setPasswordTouched(false);
    setShowPassword(false);
    setShowConfirmPassword(false);
    setOtpCode('');
    setOtpChallengeId('');
    loadCaptcha();
  };

  const liveEmailError =
    mode === 'register' && (emailTouched || email.length > 0)
      ? validateEmailClient(email)
      : '';
  const livePasswordError =
    mode === 'register' && passwordTouched
      ? validatePasswordClient(password)
      : '';
  const mismatchError =
    mode === 'register' && confirmPassword.length > 0 && password !== confirmPassword
      ? 'Passwords do not match.'
      : '';

  const handleSubmitCredentials = async (e) => {
    e.preventDefault();
    setError(null);
    setInfoMsg(null);

    if (!captcha?.captcha_id || !captchaAnswer.trim()) {
      setError('Please complete the security CAPTCHA check.');
      return;
    }

    if (mode === 'register') {
      setEmailTouched(true);
      setPasswordTouched(true);
      const emailErr = validateEmailClient(email);
      if (emailErr) {
        setError(emailErr);
        return;
      }
      const pwErr = validatePasswordClient(password);
      if (pwErr) {
        setError(pwErr);
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }

      setSubmitting(true);
      try {
        const res = await api.signupRequestOtp({
          username: username.trim(),
          email: email.trim().toLowerCase(),
          password,
          confirm_password: confirmPassword,
          captcha_id: captcha.captcha_id,
          captcha_answer: captchaAnswer.trim(),
        });
        setOtpChallengeId(res.challenge_id);
        setOtpTargetLabel(res.email);
        setInfoMsg(res.message);
        setStep('otp');
      } catch (err) {
        setError(err.message || 'Sign Up verification failed.');
        loadCaptcha();
      } finally {
        setSubmitting(false);
      }
    } else {
      // Sign In: verifies CAPTCHA + password directly (no 2FA OTP required)
      setSubmitting(true);
      try {
        await api.loginWithCaptcha({
          identifier: username.trim(),
          password,
          captcha_id: captcha.captcha_id,
          captcha_answer: captchaAnswer.trim(),
        });
        setPassword('');
        onAuthSuccess();
      } catch (err) {
        setError(err.message || 'Sign In failed.');
        loadCaptcha();
      } finally {
        setSubmitting(false);
      }
    }
  };

  const handleVerifyOtp = async (e) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await api.signupVerifyOtp({
        challenge_id: otpChallengeId,
        otp_code: otpCode.trim(),
      });
      setPassword('');
      setConfirmPassword('');
      setOtpCode('');
      onAuthSuccess();
    } catch (err) {
      setError(err.message || 'Invalid or expired OTP code.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen w-full bg-[#080711] text-slate-100 relative overflow-x-hidden">
      {/* Full-Screen Split Container (Left Hero Visual + Right Dark Gradient Form) */}
      <div className="w-full min-h-screen grid grid-cols-1 lg:grid-cols-12 animate-fade-up bg-[#080711]">
        {/* LEFT PANEL: Full-Height Project DevSecOps Visual Showcase */}
        <div className="lg:col-span-6 relative min-h-[300px] lg:min-h-screen flex flex-col justify-between p-6 sm:p-10 lg:p-12 overflow-hidden bg-[#0a0816]">
          <img
            src={authHeroImg}
            alt="GitOps Secret Shield Security Architecture"
            className="absolute inset-0 w-full h-full object-cover object-center opacity-95 scale-[1.01]"
          />
          {/* Rich violet-obsidian studio vignette matching theme */}
          <div className="absolute inset-0 bg-gradient-to-b from-[#080711]/70 via-[#140e2e]/20 to-[#080711]/95" />
          <div className="absolute inset-0 bg-gradient-to-r from-violet-900/20 via-transparent to-[#110d24]/65" />

          {/* Top Bar on Left Artwork */}
          <div className="relative z-10 flex items-center justify-between">
            <button
              type="button"
              onClick={onBackHome}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full bg-[#080711]/75 hover:bg-[#080711]/95 border border-white/15 backdrop-blur-md text-xs font-medium text-slate-200 hover:text-white transition-all"
            >
              <span>←</span>
              <span>Back to Home</span>
            </button>

            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-violet-500/20 border border-violet-400/35 backdrop-blur-md text-[10px] font-mono text-violet-200">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
              SHIELD v5.0
            </span>
          </div>

          {/* Bottom DevSecOps Editorial Showcase (Sleek Glass + Staggered Entrance Animation) */}
          <div className="relative z-10 pt-16 max-w-xl">
            <div className="relative rounded-2xl p-6 sm:p-7 bg-gradient-to-t from-[#080711]/92 via-[#0e0c1e]/72 to-[#161233]/40 border border-white/[0.1] backdrop-blur-2xl shadow-[0_24px_60px_-15px_rgba(0,0,0,0.85)] overflow-hidden space-y-4">
              {/* Animated Shimmering Hairline Accent along top border */}
              <div className="pointer-events-none absolute top-0 left-0 right-0 h-[1px] bg-white/[0.08] overflow-hidden">
                <div className="w-1/2 h-full bg-gradient-to-r from-transparent via-violet-400 to-transparent animate-shimmer-line" />
              </div>

              {/* Eyebrow Badge */}
              <div className="animate-hero-1 inline-flex items-center gap-2 px-3 py-1 rounded-full bg-violet-500/15 border border-violet-400/30 text-[10px] font-mono font-semibold text-violet-200 uppercase tracking-widest">
                <svg className="w-3.5 h-3.5 text-violet-400 shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2.2} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
                </svg>
                <span>Zero-Trust DevSecOps Platform</span>
              </div>

              {/* Headline */}
              <h2 className="animate-hero-2 text-2xl sm:text-[26px] font-bold tracking-tight leading-[1.2] bg-gradient-to-r from-white via-slate-100 to-violet-200 bg-clip-text text-transparent">
                Block leaked secrets before commit &amp; auto-rotate in Vault
              </h2>

              {/* Description */}
              <p className="animate-hero-3 text-xs sm:text-[13px] text-slate-300/85 leading-relaxed">
                Multi-tenant GitHub repository protection powered by Python entropy intelligence, TruffleHog CI, and HashiCorp Vault KV v2.
              </p>

              {/* Hairline Divider & Sleek Animated Capability Pills */}
              <div className="animate-hero-4 pt-3 border-t border-white/[0.08] flex flex-wrap items-center gap-2.5">
                {[
                  { label: 'gss Pre-Commit', dot: 'bg-emerald-400' },
                  { label: 'GitHub Actions', dot: 'bg-violet-400' },
                  { label: 'Vault Rotation', dot: 'bg-cyan-400' },
                ].map((chip) => (
                  <span
                    key={chip.label}
                    className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-white/[0.04] hover:bg-violet-500/15 border border-white/[0.1] hover:border-violet-400/40 text-[11px] font-mono text-slate-200 transition-all duration-200"
                  >
                    <span className={`w-1.5 h-1.5 rounded-full ${chip.dot} animate-pulse`} />
                    <span>{chip.label}</span>
                  </span>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* RIGHT PANEL: Full-Height Dark Obsidian-Violet Gradient Form */}
        <div className="lg:col-span-6 min-h-screen bg-gradient-to-br from-[#191436] via-[#110e24] to-[#080711] border-t lg:border-t-0 lg:border-l border-violet-500/20 px-6 py-10 sm:px-12 lg:px-16 flex flex-col justify-center relative overflow-y-auto">
          {/* Subtle Ambient Dot Grid & Radial Glow inside right panel */}
          <div className="pointer-events-none absolute inset-0 hero-dot-grid opacity-30" />
          <div className="pointer-events-none absolute -top-24 -right-24 w-72 h-72 rounded-full bg-violet-600/20 blur-[100px]" />

          <div className="relative z-10 w-full max-w-md mx-auto space-y-5">
            {/* Centered Emblem + Heading (matching reference right-side layout) */}
            <div className="text-center space-y-2">
              <div className="w-11 h-11 mx-auto rounded-2xl btn-violet flex items-center justify-center animate-shield-pulse">
                <svg className="w-5 h-5 text-white" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2.3} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
                </svg>
              </div>
              <h1 className="text-2xl font-bold tracking-tight text-white">
                {step === 'otp'
                  ? 'Verify your email'
                  : mode === 'register'
                  ? 'Create an account'
                  : 'Sign in to your account'}
              </h1>
              <p className="text-xs text-slate-400">
                {step === 'otp'
                  ? `Enter the 6-digit One-Time Password sent to ${otpTargetLabel}`
                  : mode === 'register'
                  ? 'Valid email + CAPTCHA + One-Time Email OTP'
                  : 'Enter your credentials and CAPTCHA to open your SOC dashboard'}
              </p>
            </div>

            {/* Segmented Mode Switcher */}
            {step === 'credentials' && (
              <div className="grid grid-cols-2 p-1 rounded-xl bg-[#080711]/85 border border-white/[0.08]">
                <button
                  type="button"
                  onClick={() => switchMode('login')}
                  className={`py-2 rounded-lg text-xs font-semibold transition-all ${
                    mode === 'login' ? 'btn-violet text-white' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  onClick={() => switchMode('register')}
                  className={`py-2 rounded-lg text-xs font-semibold transition-all ${
                    mode === 'register' ? 'btn-violet text-white' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Sign Up
                </button>
              </div>
            )}

            {step === 'credentials' ? (
              <form onSubmit={handleSubmitCredentials} className="space-y-3.5" noValidate>
                {mode === 'register' && (
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1">
                      GitHub Account Email
                    </label>
                    <input
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      onBlur={() => setEmailTouched(true)}
                      placeholder="Enter your GitHub account email (name@gmail.com)"
                      className={`w-full bg-[#080711]/85 border rounded-xl px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none transition-colors ${
                        liveEmailError
                          ? 'border-rose-500 focus:border-rose-400'
                          : 'border-white/[0.1] focus:border-violet-500'
                      }`}
                    />
                    {liveEmailError && (
                      <p className="mt-1.5 text-[11px] font-medium text-rose-400 flex items-center gap-1">
                        <span>⚠</span>
                        <span>{liveEmailError}</span>
                      </p>
                    )}
                  </div>
                )}

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    {mode === 'login' ? 'Username or Email' : 'Username'}
                  </label>
                  <input
                    type="text"
                    required
                    minLength={3}
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder={mode === 'login' ? 'Enter username or email' : 'Choose a username (e.g. devops_alex)'}
                    className="w-full bg-[#080711]/85 border border-white/[0.1] rounded-xl px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-violet-500 transition-colors"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Password
                  </label>
                  <div className="relative">
                    <input
                      type={showPassword ? 'text' : 'password'}
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      onBlur={() => setPasswordTouched(true)}
                      placeholder={mode === 'register' ? '8-16 chars (A-Z, a-z, 0-9, symbol)' : 'Enter your password'}
                      className={`w-full bg-[#080711]/85 border rounded-xl pl-3.5 pr-10 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none transition-colors ${
                        livePasswordError
                          ? 'border-rose-500 focus:border-rose-400'
                          : 'border-white/[0.1] focus:border-violet-500'
                      }`}
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                      className="absolute inset-y-0 right-0 px-3 flex items-center text-slate-400 hover:text-violet-300 transition-colors"
                    >
                      <EyeToggleIcon shown={showPassword} />
                    </button>
                  </div>
                  {livePasswordError && (
                    <p className="mt-1.5 text-[11px] font-medium text-rose-400 flex items-center gap-1">
                      <span>⚠</span>
                      <span>{livePasswordError}</span>
                    </p>
                  )}
                </div>

                {mode === 'register' && (
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1">Confirm Password</label>
                    <div className="relative">
                      <input
                        type={showConfirmPassword ? 'text' : 'password'}
                        required
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                        placeholder="Re-enter your password"
                        className={`w-full bg-[#080711]/85 border rounded-xl pl-3.5 pr-10 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none transition-colors ${
                          mismatchError ? 'border-rose-500' : 'border-white/[0.1] focus:border-violet-500'
                        }`}
                      />
                      <button
                        type="button"
                        onClick={() => setShowConfirmPassword((prev) => !prev)}
                        aria-label={showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'}
                        className="absolute inset-y-0 right-0 px-3 flex items-center text-slate-400 hover:text-violet-300 transition-colors"
                      >
                        <EyeToggleIcon shown={showConfirmPassword} />
                      </button>
                    </div>
                    {mismatchError && (
                      <p className="mt-1 text-[11px] font-medium text-rose-400">⚠ {mismatchError}</p>
                    )}
                  </div>
                )}

                {/* Built-In Server-Signed Visual CAPTCHA */}
                <div className="p-3 rounded-xl bg-[#080711]/85 border border-violet-500/25 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-semibold text-violet-300">Security CAPTCHA</span>
                    <button
                      type="button"
                      onClick={loadCaptcha}
                      disabled={captchaLoading}
                      className="text-[11px] font-mono text-slate-400 hover:text-white transition-colors"
                    >
                      {captchaLoading ? 'Loading...' : '↻ Refresh'}
                    </button>
                  </div>
                  <div className="flex items-center gap-2.5">
                    {captcha?.svg_data_uri ? (
                      <img
                        src={captcha.svg_data_uri}
                        alt="Security CAPTCHA"
                        className="h-[44px] rounded-lg border border-white/[0.08] select-none shrink-0"
                      />
                    ) : (
                      <div className="h-[44px] w-[170px] px-2 rounded-lg bg-white/[0.04] flex items-center justify-center text-[11px] text-rose-300 font-mono text-center leading-tight">
                        {captchaLoading ? 'Generating...' : captchaError || 'Unavailable'}
                      </div>
                    )}
                    <input
                      type="text"
                      required
                      maxLength={8}
                      value={captchaAnswer}
                      onChange={(e) => setCaptchaAnswer(e.target.value.toUpperCase())}
                      placeholder="Code"
                      className="flex-1 min-w-0 bg-[#141129] border border-white/[0.12] rounded-xl px-3 py-2.5 text-sm font-mono uppercase tracking-widest text-white placeholder-slate-500 focus:outline-none focus:border-violet-500"
                    />
                  </div>
                </div>

                {error && (
                  <div className="p-3 rounded-xl bg-rose-500/15 border border-rose-500/50 text-xs font-medium text-rose-300 flex items-start gap-2">
                    <span>⛔</span>
                    <span>{error}</span>
                  </div>
                )}

                <button
                  type="submit"
                  disabled={submitting}
                  className="btn-violet w-full py-3 rounded-full text-sm font-semibold text-white disabled:opacity-50"
                >
                  {submitting
                    ? mode === 'register'
                      ? 'Sending Email OTP...'
                      : 'Signing in...'
                    : mode === 'register'
                    ? 'Create an account'
                    : 'Sign in'}
                </button>
              </form>
            ) : (
              <form onSubmit={handleVerifyOtp} className="space-y-4">
                {infoMsg && (
                  <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300">
                    ✓ {infoMsg}
                  </div>
                )}

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    6-Digit One-Time Password (OTP)
                  </label>
                  <input
                    type="text"
                    required
                    inputMode="numeric"
                    maxLength={6}
                    value={otpCode}
                    onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, ''))}
                    placeholder="000000"
                    className="w-full bg-[#080711]/90 border border-violet-500/40 rounded-xl px-4 py-3 text-center text-xl font-mono font-bold tracking-[0.45em] text-white placeholder-slate-600 focus:outline-none focus:border-violet-400"
                  />
                </div>

                {error && (
                  <div className="p-3 rounded-xl bg-rose-500/15 border border-rose-500/50 text-xs font-medium text-rose-300 flex items-start gap-2">
                    <span>⛔</span>
                    <span>{error}</span>
                  </div>
                )}

                <button
                  type="submit"
                  disabled={submitting || otpCode.length < 6}
                  className="btn-violet w-full py-3 rounded-full text-sm font-semibold text-white disabled:opacity-50"
                >
                  {submitting ? 'Verifying OTP...' : 'Confirm OTP & Enter Dashboard →'}
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setStep('credentials');
                    setError(null);
                    loadCaptcha();
                  }}
                  className="w-full py-2 text-xs text-slate-400 hover:text-white transition-colors"
                >
                  ← Back / Request a new code
                </button>
              </form>
            )}

            {/* Bottom Account Toggle Link (matching reference footer) */}
            <div className="pt-2 text-center text-xs text-slate-400">
              {mode === 'register' ? (
                <>
                  Already have an account?{' '}
                  <button
                    type="button"
                    onClick={() => switchMode('login')}
                    className="text-violet-400 hover:text-violet-300 font-semibold transition-colors"
                  >
                    Login
                  </button>
                </>
              ) : (
                <>
                  Don&apos;t have an account?{' '}
                  <button
                    type="button"
                    onClick={() => switchMode('register')}
                    className="text-violet-400 hover:text-violet-300 font-semibold transition-colors"
                  >
                    Sign Up
                  </button>
                </>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
