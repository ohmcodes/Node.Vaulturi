// Open the offline copy kept by the desktop app: master password + Secret Key, derived on this computer.
import { useEffect, useState } from 'react';
import { getProfile } from '../libs/deviceStore.js';
import { readCache, unlockOffline } from '../libs/offline.js';
import { Logo, Field, PasswordInput, errMsg } from './ui.jsx';

export default function Offline({ appName, onUnlocked, onRetry }) {
  const [pw, setPw] = useState('');
  const [sk, setSk] = useState('');
  const [holder, setHolder] = useState(false);
  const [info, setInfo] = useState(null);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    getProfile().then((p) => { setSk(p.secretKey || ''); setHolder(!!p.secretKey); });
    readCache().then((c) => c && setInfo({ savedAt: c.savedAt, count: c.items.length, secrets: !!c.secrets }));
  }, []);

  const submit = async (e) => {
    e.preventDefault();
    setErr('');
    setBusy(true);
    try {
      await onUnlocked(await unlockOffline({ password: pw, secretKey: sk }));
      setPw('');
    } catch (e2) {
      setErr(errMsg(e2));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="center">
      <form className="card stack" onSubmit={submit}>
        <Logo name={appName} />
        <div className="muted small">
          📴 Cannot reach your vault server. Open the encrypted copy on this computer. It is read-only.
          {info && ` Last synced ${new Date(info.savedAt).toLocaleString()}, ${info.count} items${info.secrets ? '' : ', passwords are not stored offline'}.`}
        </div>
        <Field label="Master password">
          <PasswordInput value={pw} onChange={setPw} autoFocus autoComplete="current-password" name="password" />
        </Field>
        {!holder && (
          <Field label="Secret Key" hint="From your Emergency Kit (VK1-...).">
            <input className="input mono" value={sk} onChange={(e) => setSk(e.target.value.toUpperCase())} spellCheck={false} autoComplete="off" />
          </Field>
        )}
        {err && <div className="error">{err}</div>}
        <button className="btn primary" disabled={busy || !pw || !sk}>{busy ? 'Deriving the key...' : 'Open offline copy'}</button>
        <button type="button" className="btn" disabled={busy} onClick={onRetry}>Try the server again</button>
      </form>
    </div>
  );
}
