// Settings: preferences, custom categories, master password, 2FA, recovery codes, backup & import.
import { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import { deriveMasterKeys, rewrapVaultKey, newSalt, KDF_DEFAULTS, decryptJSON, aad } from '@vaulturi/crypto';
import { CATEGORIES, APP_NAME } from '@vaulturi/shared';
import { GET, POST, DEL } from '../libs/api.js';
import { getProfile, saveProfile, forgetDevice } from '../libs/deviceStore.js';
import { getPrefs, savePrefs, readCache, wipeCache, offlineSupported } from '../libs/offline.js';
import { OFFLINE_DAY_CHOICES } from '@vaulturi/shared';
import { detectAndParse } from '../libs/importers.js';
import { useVault } from '../libs/vault.jsx';
import { BackButton, Field, OtpInput, PasswordInput, StrengthMeter, errMsg, downloadText, emergencyKitText } from './ui.jsx';
import { copyText } from '../libs/clipboard.js';
import { passkeySupported, addPasskey, passkeyError } from '../libs/passkey.js';
import { estimateEntropy } from '@vaulturi/shared';

function Section({ title, children }) {
  return (
    <div className="section">
      <h3>{title}</h3>
      <div className="stack">{children}</div>
    </div>
  );
}

/** Desktop app only: the encrypted copy used when the server cannot be reached. */
function OfflineAccess() {
  const v = useVault();
  const [prefs, setPrefs] = useState(null);
  const [info, setInfo] = useState(null);
  const refresh = () => readCache().then((c) => setInfo(c && { savedAt: c.savedAt, count: c.items.length, secrets: !!c.secrets }));
  useEffect(() => {
    getPrefs().then(setPrefs);
    refresh();
  }, []);
  if (!prefs) return null;
  const sync = async () => {
    await v.syncOffline();
    await refresh();
  };
  const change = async (patch) => {
    const next = { ...prefs, ...patch };
    setPrefs(next);
    await savePrefs(next);
    await sync();
  };
  const max = v.account?.offlineMaxDays ?? 7;
  return (
    <Section title="Offline access">
      <p className="muted small">
        Keeps an encrypted copy of your vault on this computer, so you can still read it when your server is down or unreachable.
        Opening it needs your master password and Secret Key; there is no 2FA check offline. 10 wrong tries delete it, and so does signing out.
      </p>
      {!max ? (
        <div className="error">Your server turned offline copies off.</div>
      ) : (
        <>
          <label className="check small"><input type="checkbox" checked={prefs.enabled} onChange={(e) => change({ enabled: e.target.checked })} /> Keep an offline copy</label>
          {prefs.enabled && (
            <>
              <label className="check small"><input type="checkbox" checked={prefs.allowReveal} onChange={(e) => change({ allowReveal: e.target.checked })} /> Include passwords and other secrets</label>
              <Field label="Delete the copy after this many days without a sync">
                <select className="input" value={prefs.maxAgeDays} onChange={(e) => change({ maxAgeDays: Number(e.target.value) })}>
                  {OFFLINE_DAY_CHOICES.map((d) => <option key={d} value={d}>{d}{d > max ? ` (server limit ${max})` : ''}</option>)}
                </select>
              </Field>
              <div className="muted small">
                {info ? `Last synced ${new Date(info.savedAt).toLocaleString()}, ${info.count} items, ${info.secrets ? 'with' : 'without'} secrets.` : 'No copy saved yet.'}
                {info && prefs.allowReveal && !info.secrets && ' Reveal any password once, then press Sync now.'}
              </div>
              <div className="row">
                <button className="btn sm" onClick={async () => { if (prefs.allowReveal && v.revealUntil < Date.now()) await v.requestStepUp().catch(() => {}); setTimeout(sync, 100); }}>Sync now</button>
                <button className="btn sm danger" disabled={!info} onClick={() => wipeCache().then(refresh)}>Delete offline copy</button>
              </div>
            </>
          )}
        </>
      )}
    </Section>
  );
}

function Preferences() {
  const v = useVault();
  const [lock, setLock] = useState(v.settings.autoLockMinutes);
  const [clip, setClip] = useState(v.settings.clipboardClearSeconds);
  return (
    <Section title="Preferences">
      <div className="row wrap">
        <Field label="Auto-lock after (minutes idle)">
          <input className="input" type="number" min={1} max={120} value={lock} onChange={(e) => setLock(Number(e.target.value))} />
        </Field>
        <Field label="Clear clipboard after (seconds)">
          <input className="input" type="number" min={5} max={300} value={clip} onChange={(e) => setClip(Number(e.target.value))} />
        </Field>
      </div>
      <button className="btn" style={{ alignSelf: 'flex-start' }} onClick={() => v.saveSettings({ autoLockMinutes: Math.min(120, Math.max(1, lock)), clipboardClearSeconds: Math.min(300, Math.max(5, clip)) }).then(() => v.toast('Saved.'))}>
        Save preferences
      </button>
    </Section>
  );
}

function CustomCategories() {
  const v = useVault();
  const [label, setLabel] = useState('');
  const [base, setBase] = useState('login');
  const list = v.settings.customCategories || [];
  const add = async () => {
    const id = `c_${label.toLowerCase().replace(/[^a-z0-9]+/g, '_').slice(0, 24)}_${Math.random().toString(36).slice(2, 6)}`;
    await v.saveSettings({ customCategories: [...list, { id, label: label.trim(), base }] });
    setLabel('');
  };
  return (
    <Section title="Custom categories">
      <p className="muted small">Make your own categories (e.g. "Crypto wallets", "Clients"). Each one reuses the fields of a base category.</p>
      {list.map((c) => (
        <div key={c.id} className="row">
          <span style={{ flex: 1 }}>{c.label} <span className="muted small">({CATEGORIES.find((x) => x.id === c.base)?.label})</span></span>
          <button className="btn sm danger" onClick={() => v.saveSettings({ customCategories: list.filter((x) => x.id !== c.id) })}>Remove</button>
        </div>
      ))}
      <div className="row wrap">
        <input className="input" style={{ flex: 1, minWidth: 160 }} placeholder="Category name" value={label} onChange={(e) => setLabel(e.target.value)} maxLength={40} />
        <select className="select" style={{ width: 'auto' }} value={base} onChange={(e) => setBase(e.target.value)}>
          {CATEGORIES.map((c) => <option key={c.id} value={c.id}>{c.label} fields</option>)}
        </select>
        <button className="btn" disabled={!label.trim()} onClick={add}>Add</button>
      </div>
    </Section>
  );
}

function ChangePassword() {
  const v = useVault();
  const [cur, setCur] = useState('');
  const [next, setNext] = useState('');
  const [next2, setNext2] = useState('');
  const [sk, setSk] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => { getProfile().then((p) => setSk(p.secretKey || '')); }, []);
  const ok = next.length >= 12 && estimateEntropy(next) >= 60 && next === next2 && cur && sk;

  const submit = async () => {
    setErr('');
    setBusy(true);
    try {
      const km = v.getKeyMaterial();
      const old = await deriveMasterKeys({ password: cur, secretKey: sk, salt: km.kdf.salt, params: km.kdf.params });
      const salt = newSalt();
      const fresh = await deriveMasterKeys({ password: next, secretKey: sk, salt, params: KDF_DEFAULTS });
      const wrapped = await rewrapVaultKey(old.encKey, fresh.encKey, km.wrappedVaultKey);
      await POST('/api/vault/account/password', { currentAuthKey: old.authKey, newAuthKey: fresh.authKey, kdf: { salt, params: KDF_DEFAULTS }, wrappedVaultKey: wrapped });
      v.setKeyMaterial({ wrappedVaultKey: wrapped, kdf: { salt, params: KDF_DEFAULTS } });
      setCur(''); setNext(''); setNext2('');
      v.toast('Master password changed. Other devices were signed out.');
    } catch (e) {
      if (e.message !== 'cancelled') setErr(e.message.startsWith('decryption failed') ? 'Current master password or Secret Key is wrong.' : errMsg(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section title="Master password">
      <Field label="Current master password"><PasswordInput value={cur} onChange={setCur} autoComplete="current-password" /></Field>
      <Field label="Secret Key"><input className="input mono" value={sk} onChange={(e) => setSk(e.target.value.toUpperCase())} /></Field>
      <Field label="New master password"><PasswordInput value={next} onChange={setNext} autoComplete="new-password" /></Field>
      <StrengthMeter value={next} />
      <Field label="Confirm new master password"><PasswordInput value={next2} onChange={setNext2} autoComplete="new-password" /></Field>
      {err && <div className="error">{err}</div>}
      <button className="btn primary" style={{ alignSelf: 'flex-start' }} disabled={!ok || busy} onClick={submit}>{busy ? 'Re-encrypting...' : 'Change master password'}</button>
      <p className="muted small">Your items are not re-encrypted. Only the vault key gets wrapped with the new password, so this is instant and safe.</p>
    </Section>
  );
}

function TwoFactor() {
  const v = useVault();
  const [ticket, setTicket] = useState(null);
  const [qr, setQr] = useState('');
  const [otp, setOtp] = useState('');
  const [codes, setCodes] = useState(null);
  const [err, setErr] = useState('');
  const run = async (fn) => { setErr(''); try { await fn(); } catch (e) { if (e.message !== 'cancelled') setErr(errMsg(e)); } };
  return (
    <Section title="Two-factor authentication">
      <p className="muted small">Recovery codes left: <b>{v.account?.recoveryCodesLeft ?? '?'}</b></p>
      {!ticket ? (
        <div className="row wrap">
          <button className="btn" onClick={() => run(async () => { const t = await POST('/api/vault/account/totp/begin'); setTicket(t); setQr(await QRCode.toDataURL(t.otpauthUri, { margin: 1, width: 180 })); })}>Move 2FA to a new authenticator</button>
          <button className="btn" onClick={() => run(async () => setCodes((await POST('/api/vault/account/recovery-codes')).recoveryCodes))}>Generate new recovery codes</button>
        </div>
      ) : (
        <div className="stack">
          <p>Scan this with the new authenticator, then enter its code. The old one stops working.</p>
          {qr && <img className="qr" src={qr} alt="New TOTP QR" />}
          <div className="kit small">{ticket.totpSecret}</div>
          <OtpInput value={otp} onChange={setOtp} />
          <div className="row">
            <button className="btn primary" disabled={otp.length !== 6} onClick={() => run(async () => { await POST('/api/vault/account/totp/confirm', { ticket: ticket.ticket, otp }); setTicket(null); setOtp(''); v.toast('2FA moved to the new authenticator.'); })}>Confirm</button>
            <button className="btn" onClick={() => setTicket(null)}>Cancel</button>
          </div>
        </div>
      )}
      {codes && (
        <div className="stack">
          <div className="kit codes">{codes.map((c) => <div key={c}>{c}</div>)}</div>
          <button className="btn" style={{ alignSelf: 'flex-start' }} onClick={() => downloadText('recovery-codes.txt', codes.join('\n'))}>Download</button>
          <p className="muted small">Old codes no longer work.</p>
        </div>
      )}
      {err && <div className="error">{err}</div>}
    </Section>
  );
}

function Backup() {
  const v = useVault();
  const [preview, setPreview] = useState(null);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  const exportEncrypted = async () => {
    setErr('');
    try {
      const data = await GET('/api/vault/export');
      downloadText(`vaulturi-backup-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(data, null, 2), 'application/json');
    } catch (e) {
      if (e.message !== 'cancelled') setErr(errMsg(e));
    }
  };

  const onFile = async (file) => {
    setErr('');
    setPreview(null);
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = detectAndParse(file.name, text);
      if (parsed.kind === 'vaulturi') {
        const first = parsed.data.items[0];
        if (first) await decryptJSON(v.getVaultKey(), first.meta, aad.itemMeta(first.id)).catch(() => { throw new Error('This backup belongs to a different vault key. Sign in to that vault to export its items.'); });
        setPreview({ kind: 'vaulturi', count: parsed.data.items.length, data: parsed.data });
      } else {
        setPreview({ kind: 'plain', count: parsed.items.length, items: parsed.items, name: file.name });
      }
    } catch (e) {
      setErr(errMsg(e));
    }
  };

  const doImport = async () => {
    setBusy(true);
    setErr('');
    try {
      const r = preview.kind === 'vaulturi'
        ? await POST('/api/vault/import', { items: preview.data.items.map(({ id, meta, secret }) => ({ id, meta, secret })) })
        : await v.importPlainItems(preview.items);
      await v.refreshItems();
      v.toast(`Imported ${r.created} item(s)${r.skipped ? `, skipped ${r.skipped} already present` : ''}.`);
      if (preview.kind === 'plain') v.toast('Now securely delete the plaintext export file from your disk!', 'warn', 10000);
      setPreview(null);
    } catch (e) {
      if (e.message !== 'cancelled') setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section title="Backup & import">
      <div className="row wrap">
        <button className="btn" onClick={exportEncrypted}>Download encrypted backup</button>
        <label className="btn">
          Import file...
          <input type="file" accept=".json,.csv" className="hidden" onChange={(e) => onFile(e.target.files[0])} />
        </label>
      </div>
      <p className="muted small">
        Backups stay end-to-end encrypted. Restoring one needs this vault's key. Import supports Vaulturi backups, Bitwarden JSON/CSV and generic
        CSV exports (Chrome, Edge, Firefox, 1Password, LastPass: name,url,username,password,notes).
      </p>
      {preview && (
        <div className="stack">
          <div>Ready to import <b>{preview.count}</b> item(s) {preview.kind === 'plain' ? `from ${preview.name} (encrypted on this device before upload)` : 'from the encrypted backup'}.</div>
          <div className="row">
            <button className="btn primary" disabled={busy} onClick={doImport}>{busy ? 'Encrypting & uploading...' : 'Import'}</button>
            <button className="btn" onClick={() => setPreview(null)}>Cancel</button>
          </div>
        </div>
      )}
      {err && <div className="error">{err}</div>}
    </Section>
  );
}

function ThisDevice() {
  const v = useVault();
  const [p, setP] = useState(null);
  const [sure, setSure] = useState(false);
  useEffect(() => { getProfile().then(setP); }, []);
  return (
    <Section title="This device">
      <div>
        Level: <span className={`badge ${v.role === 'master' ? 'ok' : v.role === 'view' ? 'warn' : ''}`}>{v.role === 'master' ? '🔑 Master (key holder)' : v.role === 'edit' ? '✏️ Can edit' : '👁 Viewer'}</span>
        <span className="muted small"> {v.role === 'master' ? 'Manages devices and security.' : 'A master device sets this in Devices.'}</span>
      </div>
      <label className="check">
        <input type="checkbox" checked={!!p?.secretKey} onChange={async (e) => { if (!e.target.checked) { await saveProfile({ secretKey: undefined }); setP(await getProfile()); } }} disabled={!p?.secretKey} />
        Secret Key is remembered on this device {p?.secretKey ? '' : '(not remembered)'}
      </label>
      {p?.secretKey ? (
        <div className="row wrap">
          <button className="btn sm" onClick={() => downloadText(`${APP_NAME}-Emergency-Kit.txt`, emergencyKitText({ appName: APP_NAME, username: p.username, secretKey: p.secretKey }))}>Download Emergency Kit</button>
          <button className="btn sm" onClick={() => copyText(emergencyKitText({ appName: APP_NAME, username: p.username, secretKey: p.secretKey }), { clearAfterSec: 60 }).then(() => v.toast('Emergency Kit copied. The clipboard clears in 60 s.'))}>Copy Emergency Kit</button>
        </div>
      ) : (
        <p className="muted small">The Emergency Kit can be downloaded again here only on devices that remember the Secret Key.</p>
      )}
      <button className="btn danger" style={{ alignSelf: 'flex-start' }} onClick={async () => { if (!sure) return setSure(true); await v.lock('manual'); await forgetDevice(); location.reload(); }}>
        {sure ? 'Click again: forget this device' : 'Forget this device'}
      </button>
      <p className="muted small">Forgetting deletes this device's key. It must be approved again to sign in. Also revoke it under Devices.</p>
    </Section>
  );
}

function Passkeys() {
  const v = useVault();
  const [list, setList] = useState([]);
  const [name, setName] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [otpReq, setOtpReq] = useState(null); // { resolve } while waiting for the confirming 2FA code
  const [otp, setOtp] = useState('');
  const askOtp = () => new Promise((resolve) => { setOtp(''); setOtpReq({ resolve }); });
  const load = () => GET('/api/passkeys').then((r) => setList(r.passkeys)).catch((e) => setErr(errMsg(e)));
  useEffect(() => { load(); }, []);
  const run = async (fn) => {
    setErr('');
    setBusy(true);
    try {
      await fn();
      await load();
      await v.reloadAccount();
    } catch (e) {
      if (e.message !== 'cancelled') setErr(passkeyError(e) || errMsg(e));
    } finally {
      setBusy(false);
      setOtpReq(null);
    }
  };
  return (
    <Section title="Passkeys">
      <p className="muted small">Use Windows Hello, Touch ID, your phone or a security key instead of the 2FA code. You still need your master password to sign in, and your authenticator app keeps working as a fallback.</p>
      {list.map((k) => (
        <div key={k.id} className="row">
          <span style={{ flex: 1 }}>🔑 {k.name} <span className="muted small">added {new Date(k.createdAt).toLocaleDateString()}{k.lastUsedAt ? `, last used ${new Date(k.lastUsedAt).toLocaleDateString()}` : ''}</span></span>
          <button className="btn sm danger" disabled={busy} onClick={() => run(() => DEL(`/api/passkeys/${k.id}`))}>Remove</button>
        </div>
      ))}
      {passkeySupported() ? (
        <div className="row wrap">
          <input className="input" style={{ flex: 1, minWidth: 160 }} placeholder="Name, e.g. Laptop" value={name} onChange={(e) => setName(e.target.value)} maxLength={64} />
          <button className="btn" disabled={busy || !name.trim()} onClick={() => run(async () => { await addPasskey(name.trim(), askOtp); setName(''); v.toast('Passkey added.'); })}>Add passkey</button>
        </div>
      ) : (
        <div className="muted small">This browser does not support passkeys.</div>
      )}
      {otpReq && (
        <Field label="Confirm with a 2FA code" hint="Adding a sign-in factor needs a fresh code. If you just entered one, wait for the next.">
          <OtpInput value={otp} onChange={setOtp} onComplete={(c) => otpReq.resolve(c)} />
        </Field>
      )}
      {err && <div className="error">{err}</div>}
    </Section>
  );
}

function About() {
  return (
    <Section title="About">
      <div className="muted small">{APP_NAME} web client, build <span className="mono">{__BUILD__}</span>. If this is older than the newest version on GitHub, your server has not pulled the latest image yet.</div>
    </Section>
  );
}

export default function Settings({ onBack }) {
  const v = useVault();
  if (!v.isMaster && v.canEdit) {
    // Editors: preferences, categories and backup; security settings stay with the master devices.
    return (
      <>
        <div className="head"><BackButton onClick={onBack} /><h2 style={{ margin: 0, fontSize: 18 }}>Settings</h2></div>
        <div className="body">
          <div className="section">
            <h3>Can edit</h3>
            <p className="muted">This device can change items and preferences. The master password, 2FA, passkeys and devices are managed from a master (key holder) device.</p>
          </div>
          <Preferences />
          {offlineSupported() && <OfflineAccess />}
          <CustomCategories />
          <Backup />
          <About />
          <ThisDevice />
        </div>
      </>
    );
  }
  if (!v.canEdit) {
    return (
      <>
        <div className="head"><BackButton onClick={onBack} /><h2 style={{ margin: 0, fontSize: 18 }}>Settings</h2></div>
        <div className="body">
          <div className="section">
            <h3>Viewer</h3>
            <p className="muted">This device can read, reveal (with 2FA) and copy, but not change anything. A master device can change that in Devices.</p>
          </div>
          {offlineSupported() && <OfflineAccess />}
          <About />
          <ThisDevice />
        </div>
      </>
    );
  }
  return (
    <>
      <div className="head"><BackButton onClick={onBack} /><h2 style={{ margin: 0, fontSize: 18 }}>Settings</h2></div>
      <div className="body">
        <Preferences />
        {offlineSupported() && <OfflineAccess />}
        <CustomCategories />
        <ChangePassword />
        <TwoFactor />
        <Passkeys />
        <Backup />
        <About />
        <ThisDevice />
      </div>
    </>
  );
}
