import React, { useState } from 'react';
import { Check, Circle, Fingerprint, KeyRound, Mail, UserRound } from 'lucide-react';
import { post, TOKEN_STORAGE_KEY } from '../api.js';

const initialForm = { full_name: '', email: '', password: '' };
const passwordRules = [
  { label: '12+ characters', test: value => Array.from(String(value || '')).length >= 12 },
  { label: 'Uppercase (A-Z)', test: value => /[A-Z]/.test(String(value || '')) },
  { label: 'Lowercase (a-z)', test: value => /[a-z]/.test(String(value || '')) },
  { label: 'Number (0-9)', test: value => /[0-9]/.test(String(value || '')) },
  { label: 'Special symbol (!@#$...)', test: value => /[^\p{L}\p{N}\s]/u.test(String(value || '')) },
];

function isValidEmailSyntax(value) {
  const email = String(value || '').trim();
  if (!email || email.length > 254 || email.indexOf('@') !== email.lastIndexOf('@')) return false;
  const parts = email.split('@');
  if (parts.length !== 2) return false;
  const [local, domain] = parts;
  if (!local || !domain || local.length > 64 || local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
  const atom = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+$/;
  if (!local.split('.').every(part => atom.test(part))) return false;
  const labels = String(domain || '').split('.');
  if (domain.length > 253 || labels.length < 2) return false;
  if (!labels.every(label => (
    label.length <= 63
    && /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label)
  ))) return false;
  const tld = labels[labels.length - 1];
  return Boolean(tld) && tld.length >= 2 && (/^[A-Za-z]{2,63}$/.test(tld) || /^xn--[A-Za-z0-9-]{2,}$/i.test(tld));
}

export default function Login({ onAuthenticated }) {
  const [mode, setMode] = useState('signin');
  const [step, setStep] = useState('credentials');
  const [form, setForm] = useState(initialForm);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [verificationEmail, setVerificationEmail] = useState('');
  const [verificationCode, setVerificationCode] = useState('');
  const [verificationMessage, setVerificationMessage] = useState('');
  const [showVerifyOption, setShowVerifyOption] = useState(false);
  const creating = mode === 'register';
  const emailValue = String(form?.email || '');
  const fullNameValue = String(form?.full_name || '');
  const passwordValue = String(form?.password || '');
  const emailValid = isValidEmailSyntax(emailValue);
  const checkedPasswordRules = passwordRules.map(rule => rule.test(passwordValue));
  const passwordValid = checkedPasswordRules.every(Boolean);
  const verificationCodeText = String(verificationCode || '');
  const canSubmit = !busy && emailValid && (
    creating
      ? fullNameValue.trim().length > 0 && passwordValid
      : passwordValue.length > 0
  );
  const updateForm = (field, value) => {
    setForm(current => ({
      ...initialForm,
      ...(current || {}),
      [field]: String(value || ''),
    }));
  };

  const submit = async event => {
    event.preventDefault();
    if (!emailValid) {
      setError('Enter an email address with a valid domain and top-level domain.');
      return;
    }
    if (creating && !passwordValid) {
      setError('Meet every password requirement before creating an account.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      if (creating) {
        const response = await post('/api/auth/register', {
          full_name: fullNameValue,
          email: emailValue.trim(),
          password: passwordValue,
        });
        setVerificationEmail(String(response.email || emailValue.trim()));
        setVerificationCode('');
        setVerificationMessage('');
        setStep('verify');
      } else {
        const response = await post('/api/auth/login', {
          email: emailValue.trim(),
          password: passwordValue,
        });
        localStorage.setItem(TOKEN_STORAGE_KEY, response.access_token);
        onAuthenticated(response.user);
      }
    } catch (requestError) {
      setError(requestError.message);
      if (!creating && requestError.status === 403) {
        setVerificationEmail(emailValue.trim());
        setShowVerifyOption(true);
      }
    } finally {
      setBusy(false);
    }
  };

  const verifyEmail = async event => {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const response = await post('/api/auth/verify-email', {
        email: String(verificationEmail || ''),
        code: verificationCodeText,
      });
      localStorage.setItem(TOKEN_STORAGE_KEY, response.access_token);
      onAuthenticated(response.user);
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setBusy(false);
    }
  };

  const resendCode = async () => {
    setBusy(true);
    setError('');
    try {
      const response = await post('/api/auth/resend-code', {
        email: String(verificationEmail || ''),
      });
      setVerificationMessage('A new code has been requested. Please check your inbox (and spam folder).');
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setBusy(false);
    }
  };

  const changeMode = nextMode => {
    setMode(nextMode);
    setStep('credentials');
    setError('');
    setShowVerifyOption(false);
  };

  return <main className="mx-auto grid min-h-[calc(100vh-5rem)] w-full max-w-6xl items-center gap-10 px-4 py-10 lg:grid-cols-[1fr_440px]">
    <section className="hidden max-w-xl lg:block">
      <div className="mb-5 inline-flex items-center gap-2 rounded-full border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-200">
        <Fingerprint size={15}/> LOCAL FORENSIC WORKSTATION
      </div>
      <h1 className="text-4xl font-semibold leading-tight tracking-tight">Evidence stays on your machine.<br/><span className="text-amber-500">Every finding stays traceable.</span></h1>
      <p className="mt-5 max-w-lg text-sm leading-7 text-slate-400">Sign in to your investigator workspace to review case-scoped evidence, preserve source provenance, and return to saved investigations.</p>
      <div className="mt-8 grid grid-cols-2 gap-3 text-xs">
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4"><div className="font-semibold text-slate-200">Offline by design</div><p className="mt-2 leading-5 text-slate-500">Core search and evidence-only analysis stay local.</p></div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4"><div className="font-semibold text-slate-200">Auditable workflow</div><p className="mt-2 leading-5 text-slate-500">Case access and investigation history are attributed to your account.</p></div>
      </div>
    </section>

    <section className="w-full rounded-2xl border border-slate-800 bg-slate-900/70 p-5 shadow-2xl sm:p-7">
      <div className="mb-6">
        <div className="text-xs font-semibold uppercase tracking-[.2em] text-amber-500">Investigator access</div>
        <h2 className="mt-2 text-2xl font-semibold">
          {step === 'verify' ? 'Verify Email Code' : creating ? 'Create Investigator Account' : 'Sign In'}
        </h2>
        <p className="mt-2 text-sm text-slate-400">
          {step === 'verify'
            ? `A 6-digit verification code has been sent to ${verificationEmail}. Please check your inbox (and spam folder).`
            : 'Local account credentials are stored as salted password hashes.'}
        </p>
      </div>

      {step === 'credentials' && <>
        <div className="mb-5 grid grid-cols-2 rounded-xl border border-slate-800 bg-slate-950 p-1">
          <button type="button" onClick={() => changeMode('signin')} className={`rounded-lg px-3 py-2 text-sm font-medium ${!creating ? 'bg-slate-800 text-slate-100' : 'text-slate-500 hover:text-slate-200'}`}>Sign In</button>
          <button type="button" onClick={() => changeMode('register')} className={`rounded-lg px-3 py-2 text-sm font-medium ${creating ? 'bg-slate-800 text-slate-100' : 'text-slate-500 hover:text-slate-200'}`}>Create Account</button>
        </div>

        <form onSubmit={submit} className="space-y-4">
          {creating && <label className="block text-xs font-medium text-slate-400">Full name
            <span className="relative mt-1 block"><UserRound size={16} className="absolute left-3 top-3 text-slate-500"/><input required autoComplete="name" maxLength={120} value={fullNameValue} onChange={event => updateForm('full_name', event.target.value)} className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2.5 pl-10 pr-3 text-sm text-slate-100 outline-none focus:border-cyan-400"/></span>
          </label>}
          <label className="block text-xs font-medium text-slate-400">Email address
            <span className="relative mt-1 block"><Mail size={16} className="absolute left-3 top-3 text-slate-500"/><input required type="email" autoComplete="email" maxLength={254} value={emailValue} onChange={event => updateForm('email', event.target.value)} className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2.5 pl-10 pr-3 text-sm text-slate-100 outline-none focus:border-amber-500"/></span>
          </label>
          {emailValue && !emailValid && <p className="-mt-2 text-xs text-rose-300">Enter a valid address such as investigator@agency.org.</p>}
          <label className="block text-xs font-medium text-slate-400">Password
            <span className="relative mt-1 block"><KeyRound size={16} className="absolute left-3 top-3 text-slate-500"/><input required type="password" autoComplete={creating ? 'new-password' : 'current-password'} minLength={creating ? 12 : 1} maxLength={128} value={passwordValue} onChange={event => updateForm('password', event.target.value)} className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2.5 pl-10 pr-3 text-sm text-slate-100 outline-none focus:border-amber-500"/></span>
          </label>
          {creating && <div className="-mt-1 rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <p className="mb-2 text-xs font-medium text-slate-400">Password requirements</p>
            <ul className="grid gap-1.5 sm:grid-cols-2">
              {passwordRules.map((rule, index) => {
                const passed = checkedPasswordRules[index];
                const RuleIcon = passed ? Check : Circle;
                return <li key={rule.label} className={`flex items-center gap-2 text-xs ${passed ? 'text-emerald-400' : 'text-slate-500'}`}>
                  <RuleIcon size={14} aria-hidden="true"/>{rule.label}
                </li>;
              })}
            </ul>
          </div>}
          {error && <p role="alert" className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-300">{error}</p>}
          {showVerifyOption && <button
            type="button"
            onClick={() => {
              setVerificationCode('');
              setVerificationMessage(
                'Email verification is required. Check your inbox (and spam folder), or request a new code.'
              );
              setStep('verify');
            }}
            className="text-sm font-medium text-amber-400 underline underline-offset-4"
          >Enter verification code</button>}
          <button disabled={!canSubmit} className="flex w-full items-center justify-center gap-2 rounded-lg bg-amber-500 px-4 py-3 text-sm font-semibold text-slate-950 transition hover:bg-amber-400 disabled:cursor-not-allowed disabled:opacity-50">
            <Fingerprint size={17}/>{busy ? 'Please wait…' : creating ? 'Create local account' : 'Sign in securely'}
          </button>
        </form>
      </>}

      {step === 'verify' && <form onSubmit={verifyEmail} className="space-y-4">
        <label className="block text-xs font-medium text-slate-400">6-digit verification code
          <input
            required
            autoComplete="one-time-code"
            inputMode="numeric"
            pattern="[0-9]{6}"
            maxLength={6}
            value={verificationCodeText}
            onChange={event => setVerificationCode(String(event.target.value || '').replace(/[^0-9]/g, '').slice(0, 6))}
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-3 text-center font-mono text-lg tracking-[.35em] text-slate-100 outline-none focus:border-amber-500"
          />
        </label>
        {verificationMessage && <p role="status" className="text-sm text-slate-400">{verificationMessage}</p>}
        {error && <p role="alert" className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-300">{error}</p>}
        <button disabled={busy || verificationCodeText.length !== 6} className="flex w-full items-center justify-center gap-2 rounded-lg bg-amber-500 px-4 py-3 text-sm font-semibold text-slate-950 transition hover:bg-amber-400 disabled:cursor-not-allowed disabled:opacity-50">
          <Fingerprint size={17}/>{busy ? 'Please wait…' : 'Verify email and continue'}
        </button>
        <div className="flex items-center justify-between gap-4 text-sm">
          <button type="button" disabled={busy} onClick={resendCode} className="font-medium text-amber-400 hover:text-amber-300 disabled:opacity-50">Resend Code</button>
          <button type="button" onClick={() => {
            setStep('credentials');
            setMode('signin');
            setError('');
          }} className="text-slate-400 hover:text-slate-200">Back to Sign In</button>
        </div>
      </form>}
      <p className="mt-5 text-center text-[11px] leading-5 text-slate-500">This local account protects workspace access; it does not encrypt evidence files at rest.</p>
    </section>
  </main>;
}
