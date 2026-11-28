// 2FA-only unlock of the same session after a page refresh (see libs/quickUnlock.js).
// A new tab, a lock, an idle timeout or a sign-out always goes back to the full Login screen.
import { useState } from 'react';
import { POST, setSessionId, refreshSession, getAccessToken, logoutSession } from '../libs/api.js';
import { openVaultKey, forgetSession, pendingQuickUnlock } from '../libs/quickUnlock.js';
import { Logo, Field, OtpInput, errMsg } from './ui.jsx';

export default function QuickUnlock({ appName, device, sid, onUnlocked, onFullLogin }) {
  const [otp, setOtp] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  const fullLogin = async (reason, { endSession = true } = {}) => {
    setSessionId(sid);
    if (endSession) await logoutSession();
    setSessionId(null);
    await forgetSession(sid);
    onFullLogin(reason);
  };

  const submit = async (code = otp) => {
    if (busy || code.length !== 6) return;
    setErr('');
    setBusy(true);
    try {
      // The idle limit keeps running while this screen is open.
      const q = await pendingQuickUnlock();
      if (q?.sid !== sid) return await fullLogin('idle');
      setSessionId(sid);
      if (!(await refreshSession())) return await fullLogin('expired', { endSession: false });
      const r = await POST('/api/auth/quick-unlock', { otp: code }, { retry: false });
      let key;
      try {
        key = await openVaultKey(sid, r.share);
      } catch {
        return await fullLogin('expired');
      }
      onUnlocked({ accessToken: getAccessToken(), sid, revealUntil: r.revealUntil, key, wrappedVaultKey: r.vault.wrappedVaultKey, kdf: r.vault.kdf });
    } catch (e) {
      if (e.code === 'quick_unlock_unavailable' || e.code === 'session_revoked' || e.code === 'device_not_approved') return await fullLogin('expired');
      setErr(errMsg(e));
      setOtp('');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="center">
      <form className="card stack" onSubmit={(e) => { e.preventDefault(); submit(); }}>
        <Logo name={appName} />
        <div className="muted small">Still signed in on this tab. Enter your 2FA code to unlock.</div>
        <Field label="2FA code">
          <OtpInput value={otp} onChange={setOtp} onComplete={submit} />
        </Field>
        {err && <div className="error">{err}</div>}
        <button className="btn primary" disabled={busy || otp.length !== 6}>{busy ? 'Unlocking...' : 'Unlock'}</button>
        <div className="row">
          <button type="button" className="btn ghost small" onClick={() => fullLogin(null)} disabled={busy}>Use master password instead</button>
          <span className="spacer" />
          <span className="muted small">Device: {device?.name}</span>
        </div>
      </form>
    </div>
  );
}
