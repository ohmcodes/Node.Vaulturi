// A device that is not on the whitelist yet: create a device key, ask to join, wait for approval.
import { useEffect, useState } from 'react';
import { generateDeviceKeyPair, exportPublicJwk } from '@vaulturi/crypto';
import { POST } from '../libs/api.js';
import { saveDevice, forgetDevice, detectPlatform, defaultDeviceName } from '../libs/deviceStore.js';
import { Logo, Field, OtpInput, PasswordInput, errMsg } from './ui.jsx';

export default function Enroll({ appName, device, onApproved }) {
  const [name, setName] = useState(defaultDeviceName());
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [showToken, setShowToken] = useState(false);
  const [token, setToken] = useState('');
  const [otp, setOtp] = useState('');
  const pending = device?.status === 'pending';

  // Poll for approval while pending.
  useEffect(() => {
    if (!pending) return undefined;
    const t = setInterval(async () => {
      try {
        const r = await POST('/api/devices/status', { deviceId: device.deviceId }, { auth: false });
        if (r.status === 'approved') {
          await saveDevice({ ...device, status: 'approved' });
          onApproved();
        } else if (r.status === 'revoked') {
          setErr('This device was rejected.');
        }
      } catch (e) {
        if (e.status === 404) {
          await forgetDevice();
          location.reload();
        }
      }
    }, 4000);
    return () => clearInterval(t);
  }, [pending, device, onApproved]);

  const enroll = async () => {
    setErr('');
    setBusy(true);
    try {
      const keyPair = await generateDeviceKeyPair(false);
      const publicJwk = await exportPublicJwk(keyPair.publicKey);
      const r = await POST('/api/devices/enroll', { name, platform: detectPlatform(), publicJwk }, { auth: false });
      await saveDevice({ deviceId: r.deviceId, keyPair, name, status: 'pending', fingerprint: r.fingerprint });
      onApproved(false);
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  };

  const approveWithToken = async () => {
    setErr('');
    setBusy(true);
    try {
      await POST(`/api/devices/${device.deviceId}/approve-with-token`, { deploymentToken: token.trim(), otp }, { auth: false });
      await saveDevice({ ...device, status: 'approved' });
      onApproved();
    } catch (e) {
      setErr(errMsg(e));
      setOtp('');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="center">
      <div className="card">
        <Logo name={appName} />
        {!pending ? (
          <div className="stack" style={{ marginTop: 16 }}>
            <h2>New device</h2>
            <p className="muted">
              Only whitelisted devices can open this vault. This device will create its own key and ask to join. Approve it from a
              device you already trust, or with your deployment token + 2FA code.
            </p>
            <Field label="Device name">
              <input className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={64} />
            </Field>
            {err && <div className="error">{err}</div>}
            <button className="btn primary" disabled={busy || !name} onClick={enroll}>Request access</button>
          </div>
        ) : (
          <div className="stack" style={{ marginTop: 16 }}>
            <h2>Waiting for approval</h2>
            <p className="muted">On a trusted device open <b>Devices</b> and approve <b>{device.name}</b>. Check that the fingerprint matches:</p>
            <div className="fingerprint">{device.fingerprint}</div>
            <p className="muted small">This page continues on its own once approved.</p>
            {!showToken ? (
              <button className="btn" onClick={() => setShowToken(true)}>No trusted device? Use deployment token</button>
            ) : (
              <div className="stack">
                <Field label="Deployment token"><PasswordInput value={token} onChange={setToken} /></Field>
                <Field label="2FA code"><OtpInput value={otp} onChange={setOtp} autoFocus={false} /></Field>
                <button className="btn primary" disabled={busy || otp.length !== 6 || token.length < 16} onClick={approveWithToken}>Approve this device</button>
              </div>
            )}
            {err && <div className="error">{err}</div>}
            <button className="btn ghost small" onClick={async () => { await forgetDevice(); location.reload(); }}>Cancel request</button>
          </div>
        )}
      </div>
    </div>
  );
}
