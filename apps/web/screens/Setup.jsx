// First-run setup wizard: deployment token -> account -> Emergency Kit -> 2FA -> recovery codes.
import { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import {
  generateSecretKey, newSalt, deriveMasterKeys, createVaultKey, KDF_DEFAULTS,
  generateDeviceKeyPair, exportPublicJwk,
} from '@vaulturi/crypto';
import { estimateEntropy } from '@vaulturi/shared';
import { POST, ApiError } from '../libs/api.js';
import { saveDevice, saveProfile, detectPlatform, defaultDeviceName } from '../libs/deviceStore.js';
import { Logo, Field, OtpInput, PasswordInput, StrengthMeter, errMsg, downloadText, emergencyKitText } from './ui.jsx';
import { copyText } from '../libs/clipboard.js';
import { rememberSession } from '../libs/quickUnlock.js';

const STEPS = ['Token', 'Account', 'Emergency Kit', '2FA', 'Recovery'];

export default function Setup({ appName, onDone }) {
  const [step, setStep] = useState(0);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [token, setToken] = useState('');
  const [begin, setBegin] = useState(null);
  const [username, setUsername] = useState('owner');
  const [pw, setPw] = useState('');
  const [pw2, setPw2] = useState('');
  const [secretKey] = useState(() => generateSecretKey());
  const [kitSaved, setKitSaved] = useState(false);
  const [rememberSk, setRememberSk] = useState(true);
  const [qr, setQr] = useState('');
  const [otp, setOtp] = useState('');
  const [deviceName, setDeviceName] = useState(defaultDeviceName());
  const [result, setResult] = useState(null);
  const [codesSaved, setCodesSaved] = useState(false);

  useEffect(() => {
    if (!begin?.otpauthUri) return;
    // The server issues the secret before you pick a username, so it labels the entry "owner".
    // Put the chosen username in the label (the label is cosmetic: codes depend only on the secret).
    const uri = new URL(begin.otpauthUri.replace('otpauth://totp/', 'https://x/'));
    const issuer = uri.searchParams.get('issuer') || appName;
    uri.pathname = `/${encodeURIComponent(`${issuer}:${username.trim() || 'owner'}`)}`;
    const label = uri.href.replace('https://x/', 'otpauth://totp/');
    QRCode.toDataURL(label, { margin: 1, width: 180 }).then(setQr);
  }, [begin, username, appName]);

  const run = async (fn) => {
    setErr('');
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      setErr(errMsg(e));
      if (e instanceof ApiError && e.code === 'bad_ticket') setStep(0);
    } finally {
      setBusy(false);
    }
  };

  const [kitCopied, setKitCopied] = useState('');
  const kitText = () => emergencyKitText({ appName, username, secretKey });
  const copyKit = async (what) => {
    try {
      // Cleared after 60 s so the Secret Key does not linger on the clipboard.
      await copyText(what === 'key' ? secretKey : kitText(), { clearAfterSec: 60 });
      setKitCopied(`${what === 'key' ? 'Secret Key' : 'Emergency Kit'} copied. The clipboard clears in 60 s.`);
    } catch {
      setKitCopied('Copy failed. Use Download instead.');
    }
  };

  const pwBits = estimateEntropy(pw);
  const pwOk = pw.length >= 12 && pwBits >= 60 && pw === pw2;

  const finish = () =>
    run(async () => {
      const salt = newSalt();
      const { encKey, authKey } = await deriveMasterKeys({ password: pw, secretKey, salt, params: KDF_DEFAULTS });
      const { wrapped, key } = await createVaultKey(encKey);
      const keyPair = await generateDeviceKeyPair(false);
      const publicJwk = await exportPublicJwk(keyPair.publicKey);
      const r = await POST(
        '/api/setup/complete',
        {
          ticket: begin.ticket,
          otp,
          username,
          authKey,
          kdf: { salt, params: KDF_DEFAULTS },
          wrappedVaultKey: wrapped,
          device: { name: deviceName, platform: detectPlatform(), publicJwk },
          client: 'web',
        },
        { auth: false },
      );
      await saveDevice({ deviceId: r.deviceId, keyPair, name: deviceName, status: 'approved' });
      await saveProfile({ username, secretKey: rememberSk ? secretKey : undefined });
      await rememberSession({ sid: r.sid, share: r.unlockShare, encKey, wrappedVaultKey: wrapped });
      setResult({ ...r, key, wrappedVaultKey: wrapped, kdf: { salt, params: KDF_DEFAULTS } });
      setStep(4);
    });

  return (
    <div className="center">
      <div className="card wide">
        <Logo name={appName} />
        <div className="steps">
          {STEPS.map((s, i) => (
            <i key={s} className={i <= step ? 'on' : ''} title={s} />
          ))}
        </div>

        {step === 0 && (
          <form className="stack" onSubmit={(e) => { e.preventDefault(); run(async () => { setBegin(await POST('/api/setup/begin', { deploymentToken: token.trim() }, { auth: false })); setStep(1); }); }}>
            <h2>First-time setup</h2>
            <p className="muted">
              Paste the <b>deployment token</b> (<code>DEPLOYMENT_TOKEN</code>). Docker: run <code>docker compose exec vaulturi node apps/server/bin/setup-token.js</code> on the server. Otherwise it is in the server's <code>.env</code>. Setup can run only once.
              After the owner account exists, this page is disabled for good.
            </p>
            <Field label="Deployment token">
              <PasswordInput value={token} onChange={setToken} autoFocus />
            </Field>
            {err && <div className="error">{err}</div>}
            <button className="btn primary" disabled={busy || token.length < 16}>Continue</button>
          </form>
        )}

        {step === 1 && (
          <form className="stack" onSubmit={(e) => { e.preventDefault(); if (pwOk) setStep(2); }}>
            <h2>Create your account</h2>
            <Field label="Username">
              <input className="input" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" />
            </Field>
            <Field label="Master password" hint="At least 12 characters, ~60+ bits. A long passphrase is easiest. It is never sent to the server.">
              <PasswordInput value={pw} onChange={setPw} autoFocus autoComplete="new-password" />
            </Field>
            <StrengthMeter value={pw} />
            <Field label="Confirm master password">
              <PasswordInput value={pw2} onChange={setPw2} autoComplete="new-password" />
            </Field>
            {pw2 && pw !== pw2 && <div className="error">Passwords do not match.</div>}
            <Field label="Name this device">
              <input className="input" value={deviceName} onChange={(e) => setDeviceName(e.target.value)} maxLength={64} />
            </Field>
            <button className="btn primary" disabled={!pwOk}>Continue</button>
          </form>
        )}

        {step === 2 && (
          <div className="stack">
            <h2>Your Emergency Kit</h2>
            <p className="muted">
              Your <b>Secret Key</b> is mixed with your master password to derive your encryption keys. Even if someone steals the
              server database, they cannot guess your password without it. <b>Nobody can recover it for you.</b>
            </p>
            <div className="kit">
              <div className="muted small">Secret Key</div>
              <div style={{ fontSize: 18 }}>{secretKey}</div>
              <div className="muted small" style={{ marginTop: 8 }}>Username: {username} · Server: {location.origin}</div>
            </div>
            <div className="row wrap">
              <button className="btn" onClick={() => downloadText(`${appName}-Emergency-Kit.txt`, kitText())}>Download Emergency Kit</button>
              <button className="btn" onClick={() => copyKit('kit')}>Copy kit</button>
              <button className="btn" onClick={() => copyKit('key')}>Copy Secret Key</button>
              <button className="btn" onClick={() => window.print()}>Print</button>
            </div>
            {kitCopied && <div className="muted small">{kitCopied}</div>}
            <label className="check">
              <input type="checkbox" checked={rememberSk} onChange={(e) => setRememberSk(e.target.checked)} />
              Remember the Secret Key on this device (you will still need the master password and 2FA)
            </label>
            <label className="check">
              <input type="checkbox" checked={kitSaved} onChange={(e) => setKitSaved(e.target.checked)} />
              I saved my Emergency Kit somewhere safe
            </label>
            <div className="row">
              <button className="btn" onClick={() => setStep(1)}>Back</button>
              <span className="spacer" />
              <button className="btn primary" disabled={!kitSaved} onClick={() => setStep(3)}>Continue</button>
            </div>
          </div>
        )}

        {step === 3 && (
          <form className="stack" onSubmit={(e) => { e.preventDefault(); finish(); }}>
            <h2>Turn on two-factor authentication</h2>
            <p className="muted">Scan with an authenticator app (Aegis, 2FAS, Google Authenticator, 1Password, Authy...). 2FA is required to sign in and to reveal secrets.</p>
            <div className="row wrap" style={{ alignItems: 'flex-start', gap: 16 }}>
              {qr && <img className="qr" src={qr} alt="TOTP QR code" />}
              <div className="stack" style={{ flex: 1, minWidth: 200 }}>
                <div className="muted small">Can't scan? Enter this key:</div>
                <div className="kit small">{begin?.totpSecret.replace(/(.{4})/g, '$1 ').trim()}</div>
              </div>
            </div>
            <Field label="6-digit code from the app">
              <OtpInput value={otp} onChange={setOtp} />
            </Field>
            {err && <div className="error">{err}</div>}
            {busy && <div className="muted">Deriving keys with Argon2id (64 MiB)... this takes a moment.</div>}
            <div className="row">
              <button type="button" className="btn" onClick={() => setStep(2)}>Back</button>
              <span className="spacer" />
              <button className="btn primary" disabled={busy || otp.length !== 6}>Create vault</button>
            </div>
          </form>
        )}

        {step === 4 && result && (
          <div className="stack">
            <h2>Save your recovery codes</h2>
            <p className="muted">
              Each code works <b>once</b> in place of a 2FA code if you lose your authenticator. They do not replace your master
              password or Secret Key. They are shown only now.
            </p>
            <div className="kit codes">{result.recoveryCodes.map((c) => <div key={c}>{c}</div>)}</div>
            <div className="row wrap">
              <button className="btn" onClick={() => downloadText(`${appName}-recovery-codes.txt`, result.recoveryCodes.join('\n'))}>Download codes</button>
              <button className="btn" onClick={() => copyText(result.recoveryCodes.join('\n'), { clearAfterSec: 60 }).catch(() => {})}>Copy codes</button>
            </div>
            <label className="check">
              <input type="checkbox" checked={codesSaved} onChange={(e) => setCodesSaved(e.target.checked)} />
              I saved my recovery codes
            </label>
            <button className="btn primary" disabled={!codesSaved} onClick={() => onDone({ accessToken: result.accessToken, sid: result.sid, revealUntil: result.revealUntil, key: result.key, wrappedVaultKey: result.wrappedVaultKey, kdf: result.kdf })}>
              Open my vault
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
