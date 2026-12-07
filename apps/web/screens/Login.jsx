// Unlock: master password + Secret Key (remembered or typed) + TOTP (or a passkey, or a recovery code),
// signed with this device's key.
import { useEffect, useState } from 'react';
import { deriveMasterKeys, unwrapVaultKey, signLogin } from '@vaulturi/crypto';
import { POST } from '../libs/api.js';
import { getProfile, saveProfile, forgetDevice } from '../libs/deviceStore.js';
import { rememberSession } from '../libs/quickUnlock.js';
import { passkeySupported, signWithPasskey, passkeyError } from '../libs/passkey.js';
import { Logo, Field, OtpInput, PasswordInput, errMsg } from './ui.jsx';

const REASONS = {
  idle: 'Locked after inactivity.',
  expired: 'Your session ended. Sign in again.',
  revoked: 'This session was revoked from another device.',
  os_lock: 'Locked because your computer was locked.',
};

export default function Login({ appName, device, reason, onUnlocked, onOffline }) {
  const [profile, setProfile] = useState(null);
  const [username, setUsername] = useState('');
  const [pw, setPw] = useState('');
  const [sk, setSk] = useState('');
  const [remember, setRemember] = useState(true); // keep the Secret Key on this device after a good sign-in
  const [otp, setOtp] = useState('');
  const [factor, setFactor] = useState('otp'); // otp | passkey | recovery
  const useRecovery = factor === 'recovery';
  // Unknown on a new device (learned after the first unlock), so offer it until we know there are none.
  const canPasskey = passkeySupported() && profile?.passkeys !== 0;
  const [recovery, setRecovery] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [stage, setStage] = useState('');

  useEffect(() => {
    getProfile().then((p) => {
      setProfile(p);
      setUsername(p.username || '');
      setSk(p.secretKey || '');
      setRemember(true);
      if (p.factor === 'passkey' && p.passkeys > 0 && passkeySupported()) setFactor('passkey');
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
      else if (factor === 'passkey') {
        if (!ch.passkey) throw new Error('No passkey is registered for this address. Use your 2FA code.');
        setStage('Waiting for your passkey...');
        body.passkey = await signWithPasskey(ch.passkey);
        setStage('Signing in...');
      } else body.otp = otp;
      const r = await POST('/api/auth/login', body, { auth: false });
      const key = await unwrapVaultKey(encKey, r.vault.wrappedVaultKey);
      await saveProfile({ username, secretKey: remember ? sk : undefined, ...(useRecovery ? {} : { factor }) });
      await rememberSession({ sid: r.sid, share: r.unlockShare, encKey, wrappedVaultKey: r.vault.wrappedVaultKey });
      setPw('');
      onUnlocked({ accessToken: r.accessToken, sid: r.sid, revealUntil: r.revealUntil, key, wrappedVaultKey: r.vault.wrappedVaultKey, kdf: r.vault.kdf, usedRecovery: r.usedRecovery, recoveryCodesLeft: r.recoveryCodesLeft });
    } catch (e2) {
      if (e2.code === 'device_not_approved') {
        await forgetDevice();
        setErr('This device is no longer on the whitelist. Reload to request access again.');
      } else setErr(passkeyError(e2) || errMsg(e2));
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
          <>
            <Field label="Secret Key" hint="From your Emergency Kit (VK1-...). Needed once per device.">
              <input className="input mono" value={sk} onChange={(e) => setSk(e.target.value.toUpperCase())} spellCheck={false} autoComplete="off" />
            </Field>
            <label className="check small">
              <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
              Remember the Secret Key on this device, so I only type it once (you still need the master password and 2FA)
            </label>
          </>
        ) : (
          <div className="row small">
            <span className="muted">Secret Key remembered on this device ({sk.slice(0, 10)}...)</span>
            <span className="spacer" />
            <button
              type="button"
              className="btn ghost small"
              onClick={async () => {
                await saveProfile({ secretKey: undefined });
                setProfile({ ...profile, secretKey: undefined });
                setSk('');
                setRemember(false);
              }}
            >
              Forget
            </button>
          </div>
        )}
        {factor === 'otp' && (
          <Field label="2FA code">
            <OtpInput value={otp} onChange={setOtp} autoFocus={false} />
          </Field>
        )}
        {factor === 'passkey' && <div className="muted small">🔑 You will confirm with your passkey after pressing Unlock.</div>}
        {useRecovery && (
          <Field label="Recovery code" hint="Single use. Re-enroll 2FA in Settings afterwards.">
            <input className="input mono" value={recovery} onChange={(e) => setRecovery(e.target.value)} autoComplete="off" />
          </Field>
        )}
        {err && <div className="error">{err}</div>}
        {stage && <div className="muted small">{stage}</div>}
        <button className="btn primary" disabled={busy || !pw || !sk || !username || (useRecovery ? recovery.length < 8 : factor === 'otp' && otp.length !== 6)}>
          Unlock
        </button>
        {onOffline && <button type="button" className="btn" disabled={busy} onClick={onOffline}>📴 Server unreachable? Open the offline copy</button>}
        <div className="row wrap">
          {canPasskey && factor !== 'passkey' && <button type="button" className="btn ghost small" onClick={() => setFactor('passkey')}>🔑 Use passkey</button>}
          {factor !== 'otp' && <button type="button" className="btn ghost small" onClick={() => setFactor('otp')}>Use authenticator code</button>}
          {!useRecovery && <button type="button" className="btn ghost small" onClick={() => setFactor('recovery')}>Lost your authenticator?</button>}
          <span className="spacer" />
          <span className="muted small">Device: {device.name}</span>
        </div>
      </form>
    </div>
  );
}
