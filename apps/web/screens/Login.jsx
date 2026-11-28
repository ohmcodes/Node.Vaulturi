// Unlock: master password + Secret Key (remembered or typed) + TOTP (or a recovery code),
// signed with this device's key.
import { useEffect, useState } from 'react';
import { deriveMasterKeys, unwrapVaultKey, signLogin } from '@vaulturi/crypto';
import { POST } from '../libs/api.js';
import { getProfile, saveProfile, forgetDevice } from '../libs/deviceStore.js';
import { rememberSession } from '../libs/quickUnlock.js';
import { Logo, Field, OtpInput, PasswordInput, errMsg } from './ui.jsx';

const REASONS = {
  idle: 'Locked after inactivity.',
  expired: 'Your session ended. Sign in again.',
  revoked: 'This session was revoked from another device.',
  os_lock: 'Locked because your computer was locked.',
};

export default function Login({ appName, device, reason, onUnlocked }) {
  const [profile, setProfile] = useState(null);
  const [username, setUsername] = useState('');
  const [pw, setPw] = useState('');
  const [sk, setSk] = useState('');
  const [otp, setOtp] = useState('');
  const [useRecovery, setUseRecovery] = useState(false);
  const [recovery, setRecovery] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [stage, setStage] = useState('');

  useEffect(() => {
    getProfile().then((p) => {
      setProfile(p);
      setUsername(p.username || '');
      setSk(p.secretKey || '');
    });
  }, []);

  const submit = async (e) => {
    e?.preventDefault();
    setErr('');
    setBusy(true);
    try {
      setStage('Fetching parameters...');
      const pre = await POST('/api/auth/prelogin', { username }, { auth: false });
      setStage('Deriving keys (Argon2id)...');
      const { encKey, authKey } = await deriveMasterKeys({ password: pw, secretKey: sk, salt: pre.salt, params: pre.params });
      setStage('Proving device identity...');
      const ch = await POST('/api/auth/challenge', { deviceId: device.deviceId }, { auth: false });
      const signature = await signLogin(device.keyPair.privateKey, ch.nonce, device.deviceId);
      setStage('Signing in...');
      const body = { username, authKey, deviceId: device.deviceId, nonce: ch.nonce, signature, client: 'web' };
      if (useRecovery) body.recoveryCode = recovery.trim();
      else body.otp = otp;
      const r = await POST('/api/auth/login', body, { auth: false });
      const key = await unwrapVaultKey(encKey, r.vault.wrappedVaultKey);
      await saveProfile({ username, secretKey: profile?.secretKey ? sk : undefined });
      await rememberSession({ sid: r.sid, share: r.unlockShare, encKey, wrappedVaultKey: r.vault.wrappedVaultKey });
      setPw('');
      onUnlocked({ accessToken: r.accessToken, sid: r.sid, revealUntil: r.revealUntil, key, wrappedVaultKey: r.vault.wrappedVaultKey, kdf: r.vault.kdf, usedRecovery: r.usedRecovery, recoveryCodesLeft: r.recoveryCodesLeft });
    } catch (e2) {
      if (e2.code === 'device_not_approved') {
        await forgetDevice();
        setErr('This device is no longer on the whitelist. Reload to request access again.');
      } else setErr(errMsg(e2));
      setOtp('');
    } finally {
      setBusy(false);
      setStage('');
    }
  };

  return (
    <div className="center">
      <form className="card stack" onSubmit={submit}>
        <Logo name={appName} />
        {reason && REASONS[reason] && <div className="muted small">{REASONS[reason]}</div>}
        <Field label="Username">
          <input className="input" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" />
        </Field>
        <Field label="Master password">
          <PasswordInput value={pw} onChange={setPw} autoFocus autoComplete="current-password" name="password" />
        </Field>
        {!profile?.secretKey ? (
          <Field label="Secret Key" hint="From your Emergency Kit (VK1-...)">
            <input className="input mono" value={sk} onChange={(e) => setSk(e.target.value.toUpperCase())} spellCheck={false} autoComplete="off" />
          </Field>
        ) : (
          <div className="muted small">Secret Key remembered on this device ({sk.slice(0, 10)}...)</div>
        )}
        {!useRecovery ? (
          <Field label="2FA code">
            <OtpInput value={otp} onChange={setOtp} autoFocus={false} />
          </Field>
        ) : (
          <Field label="Recovery code" hint="Single use. Re-enroll 2FA in Settings afterwards.">
            <input className="input mono" value={recovery} onChange={(e) => setRecovery(e.target.value)} autoComplete="off" />
          </Field>
        )}
        {err && <div className="error">{err}</div>}
        {stage && <div className="muted small">{stage}</div>}
        <button className="btn primary" disabled={busy || !pw || !sk || !username || (useRecovery ? recovery.length < 8 : otp.length !== 6)}>
          Unlock
        </button>
        <div className="row">
          <button type="button" className="btn ghost small" onClick={() => setUseRecovery((v) => !v)}>
            {useRecovery ? 'Use authenticator code' : 'Lost your authenticator?'}
          </button>
          <span className="spacer" />
          <span className="muted small">Device: {device.name}</span>
        </div>
      </form>
    </div>
  );
}
