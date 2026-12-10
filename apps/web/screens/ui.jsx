// Small shared UI pieces.
import { useEffect, useState } from 'react';
import { estimateEntropy, strengthLabel } from '@vaulturi/shared';

export function Logo({ name = 'Vaulturi' }) {
  return (
    <div className="brand">
      <img src="/favicon.svg" alt="" />
      <span>{name}</span>
    </div>
  );
}

export function Field({ label, children, hint }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint && <small className="muted">{hint}</small>}
    </label>
  );
}

export function Modal({ children, onClose, wide }) {
  useEffect(() => {
    const k = (e) => e.key === 'Escape' && onClose?.();
    window.addEventListener('keydown', k);
    return () => window.removeEventListener('keydown', k);
  }, [onClose]);
  return (
    <div className="modal-bg" onMouseDown={(e) => e.target === e.currentTarget && onClose?.()}>
      <div className={`modal${wide ? ' wide' : ''}`} role="dialog" aria-modal="true">
        {children}
      </div>
    </div>
  );
}

/** Back to the list. Only shown when the list is hidden (narrow screens). */
export function BackButton({ onClick }) {
  return (
    <button type="button" className="btn ghost narrow-only" onClick={onClick} aria-label="Back">←</button>
  );
}

/** A 6-digit code on the clipboard, or null. Desktop: main process returns only such a code. */
async function clipboardOtp() {
  try {
    const t = window.vaulturiDesktop?.readOtp ? await window.vaulturiDesktop.readOtp() : await navigator.clipboard?.readText?.();
    const code = String(t || '').replace(/[\s-]/g, '');
    return /^\d{6}$/.test(code) ? code : null;
  } catch {
    return null; // permission denied or unsupported: type it
  }
}

// Codes already auto-submitted once. A stale code left on the clipboard is still filled in, but
// never submitted again on its own, so it cannot burn failed attempts toward the account lockout.
const autoSubmitted = new Set();

export function OtpInput({ value, onChange, autoFocus = true, onComplete }) {
  // Auto-paste: when the field gets focus and is empty, take a 6-digit code from the clipboard.
  const onFocus = async () => {
    if (value) return;
    const code = await clipboardOtp();
    if (!code) return;
    onChange(code);
    if (onComplete && !autoSubmitted.has(code)) {
      autoSubmitted.add(code);
      onComplete(code);
    }
  };
  return (
    <input
      className="input otp"
      inputMode="numeric"
      autoComplete="one-time-code"
      maxLength={6}
      placeholder="000000"
      autoFocus={autoFocus}
      onFocus={onFocus}
      value={value}
      onChange={(e) => {
        const v = e.target.value.replace(/\D/g, '').slice(0, 6);
        onChange(v);
        if (v.length === 6) onComplete?.(v);
      }}
    />
  );
}

export function PasswordInput({ value, onChange, placeholder, autoFocus, autoComplete = 'off', name }) {
  const [show, setShow] = useState(false);
  return (
    <div className="row">
      <input
        className="input mono"
        type={show ? 'text' : 'password'}
        value={value}
        name={name}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        autoFocus={autoFocus}
        autoComplete={autoComplete}
        spellCheck={false}
      />
      <button type="button" className="btn sm" onClick={() => setShow((s) => !s)} title={show ? 'Hide' : 'Show'}>
        {show ? 'Hide' : 'Show'}
      </button>
    </div>
  );
}

const METER_COLORS = ['#f87171', '#fb923c', '#fbbf24', '#34d399', '#14b8a6'];
export function StrengthMeter({ value }) {
  const bits = estimateEntropy(value);
  const s = strengthLabel(bits);
  if (!value) return null;
  return (
    <div className="stack" style={{ gap: 4 }}>
      <div className="meter">
        <i style={{ width: `${Math.min(100, (bits / 128) * 100)}%`, background: METER_COLORS[s.score] }} />
      </div>
      <small className="muted">
        {s.label} · ~{bits} bits · {[...value].length} characters
      </small>
    </div>
  );
}

export function useCountdown(until) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!until || until < Date.now()) return undefined;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [until]);
  const left = Math.max(0, (until || 0) - now);
  return { left, active: left > 0, label: `${Math.floor(left / 60000)}:${String(Math.floor((left % 60000) / 1000)).padStart(2, '0')}` };
}

export function errMsg(e) {
  if (!e) return '';
  if (e.code === 'locked' && e.body?.retryAfterMs) return `Too many failed attempts. Try again in ${Math.ceil(e.body.retryAfterMs / 60000)} min.`;
  return e.message || String(e);
}

/** Plain-text Emergency Kit. The master password is never written into it. */
export function emergencyKitText({ appName, username, secretKey, origin = location.origin }) {
  return [
    `${appName} EMERGENCY KIT`,
    `Created: ${new Date().toISOString()}`,
    '',
    `Server:      ${origin}`,
    `Username:    ${username}`,
    `Secret Key:  ${secretKey}`,
    'Master password: ______________________ (write it by hand, never digitally)',
    '',
    'You need BOTH the Secret Key and the master password to sign in on a new device.',
    'The server cannot recover either. Print this and keep it somewhere safe (not in this vault).',
  ].join('\n');
}

/** Read a small text file chosen by the user (e.g. a site's backup-codes .txt). Never uploaded as-is. */
export function readTextFile(file, maxBytes = 64 * 1024) {
  if (!file) return Promise.reject(new Error('No file selected.'));
  if (file.size > maxBytes) return Promise.reject(new Error(`File is too large (max ${Math.round(maxBytes / 1024)} KB of text).`));
  return file.text();
}

export function downloadText(filename, text, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const ICONS = { key: '🔑', users: '👥', server: '🖥️', code: '🧩', ticket: '🎫', database: '🗄️', wifi: '📶', lifebuoy: '🛟', remote: '🖧', note: '📝', card: '💳', star: '⭐', all: '🗂️', trash: '🗑️', tag: '#' };
export const Icon = ({ name }) => <span aria-hidden="true">{ICONS[name] || '•'}</span>;
