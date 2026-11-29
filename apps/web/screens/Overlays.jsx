// Global overlays: 2FA step-up prompt, toasts, incoming clip.
import { useState } from 'react';
import { useVault } from '../libs/vault.jsx';
import { Modal, OtpInput, errMsg } from './ui.jsx';
import { passkeySupported, sessionPasskey, passkeyError } from '../libs/passkey.js';

function StepUp() {
  const v = useVault();
  const [otp, setOtp] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  if (!v.stepUpReq) return null;
  const canPasskey = v.account?.passkeys > 0 && passkeySupported();
  const withPasskey = async () => {
    setBusy(true);
    setErr('');
    try {
      await v.submitStepUp({ passkey: await sessionPasskey() });
    } catch (e) {
      setErr(passkeyError(e) || errMsg(e));
    } finally {
      setBusy(false);
    }
  };
  const submit = async (code = otp) => {
    setBusy(true);
    setErr('');
    try {
      await v.submitStepUp(code);
      setOtp('');
    } catch (e) {
      setErr(errMsg(e));
      setOtp('');
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal onClose={v.cancelStepUp}>
      <form className="stack" onSubmit={(e) => { e.preventDefault(); submit(); }}>
        <h3 style={{ margin: 0 }}>Confirm with 2FA</h3>
        <p className="muted small">Enter the code from your authenticator to unlock secrets for {Math.round((v.account?.revealWindowMs || 300000) / 60000)} minutes.</p>
        <OtpInput value={otp} onChange={setOtp} onComplete={(c) => !busy && submit(c)} />
        {err && <div className="error">{err}</div>}
        {canPasskey && <button type="button" className="btn" disabled={busy} onClick={withPasskey}>🔑 Use passkey instead</button>}
        <div className="row">
          <button type="button" className="btn" onClick={v.cancelStepUp}>Cancel</button>
          <span className="spacer" />
          <button className="btn primary" disabled={busy || otp.length !== 6}>Unlock</button>
        </div>
      </form>
    </Modal>
  );
}

function Clip() {
  const v = useVault();
  const c = v.incomingClip;
  if (!c || c.expiresAt < Date.now()) return null;
  return (
    <div className="clip">
      <div><b>📲 Clip from {c.from}</b></div>
      <div className="muted small" style={{ margin: '6px 0 10px' }}>End-to-end encrypted. Expires in under a minute.</div>
      <div className="row">
        <button className="btn primary" onClick={v.acceptClip}>Copy to clipboard</button>
        <button className="btn" onClick={v.dismissClip}>Dismiss</button>
      </div>
    </div>
  );
}

function Toasts() {
  const v = useVault();
  return (
    <div className="toasts" aria-live="polite">
      {v.toasts.map((t) => <div key={t.id} className={`toast ${t.kind}`}>{t.text}</div>)}
    </div>
  );
}

export default function Overlays() {
  return (
    <>
      <StepUp />
      <Clip />
      <Toasts />
    </>
  );
}
