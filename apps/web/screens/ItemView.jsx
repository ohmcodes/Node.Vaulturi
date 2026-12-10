// Item detail. Meta fields show immediately; secret fields stay masked until the user reveals them
// (server releases the secret blob only inside a TOTP step-up window). Revealed values are dropped
// from memory when the window closes.
import { useEffect, useState } from 'react';
import { getCategory, fieldSections, itemGroups, totpCode } from '@vaulturi/shared';
import { useVault } from '../libs/vault.jsx';
import { BackButton, Icon, useCountdown, downloadText } from './ui.jsx';

function TotpLive({ secret, onCopy }) {
  const [state, setState] = useState(null);
  useEffect(() => {
    let alive = true;
    const tick = () => totpCode(secret).then((r) => alive && setState(r)).catch(() => alive && setState({ code: 'invalid', remaining: 0 }));
    tick();
    const t = setInterval(tick, 1000);
    return () => { alive = false; clearInterval(t); };
  }, [secret]);
  if (!state) return null;
  return (
    <span className="row">
      <b className="mono" style={{ fontSize: 18, letterSpacing: 2 }}>{state.code.replace(/(\d{3})(\d{3})/, '$1 $2')}</b>
      <span className="muted small">{state.remaining}s</span>
      <button className="btn sm" onClick={() => onCopy(state.code)}>Copy</button>
    </span>
  );
}

export default function ItemView({ item, onEdit, onClose }) {
  const v = useVault();
  const cat = getCategory(item.meta.category, v.settings.customCategories);
  const sections = fieldSections(item.meta.category, itemGroups(item.meta), v.settings.customCategories);
  const [secret, setSecret] = useState(null);
  const [shown, setShown] = useState({});
  const [busy, setBusy] = useState(false);
  const [confirmDel, setConfirmDel] = useState(false);
  const m = item.meta;
  const window_ = useCountdown(v.revealUntil);

  // Drop decrypted secrets when the reveal window ends.
  useEffect(() => {
    if (!secret || v.offline) return undefined; // offline there is no reveal window; auto-lock still applies
    const ms = v.revealUntil - Date.now();
    if (ms <= 0) {
      setSecret(null);
      setShown({});
      return undefined;
    }
    const t = setTimeout(() => { setSecret(null); setShown({}); }, ms);
    return () => clearTimeout(t);
  }, [secret, v.revealUntil, v.offline]);

  const loadSecret = async () => {
    if (secret) return secret;
    setBusy(true);
    try {
      const s = await v.reveal(item.id);
      setSecret(s);
      return s;
    } catch (e) {
      if (e.message !== 'cancelled') v.toast(e.message, 'error');
      return null;
    } finally {
      setBusy(false);
    }
  };

  const toggle = async (key) => {
    if (shown[key]) return setShown((s) => ({ ...s, [key]: false }));
    if (await loadSecret()) setShown((s) => ({ ...s, [key]: true }));
  };

  const copySecretField = async (key, label) => {
    const s = await loadSecret();
    if (s && s[key] != null) await v.copy(s[key], { itemId: item.id, field: label });
  };

  const sendSecretField = async (key) => {
    const s = await loadSecret();
    if (!s || s[key] == null) return;
    try {
      await v.sendClip(s[key]);
    } catch {
      v.toast('Clip relay is not connected.', 'error');
    }
  };

  const rows = [];
  for (const s of sections) {
  const headerAt = rows.length;
  if (s.prefix) rows.push(<div key={`h-${s.prefix}`} className="k" style={{ gridColumn: '1 / -1', fontWeight: 600, marginTop: 8 }}>{s.label}</div>);
  for (const f of s.fields) {
    if (!f.secret) {
      if (m[f.key] == null || m[f.key] === '') continue;
      rows.push(
        <Row key={f.key} label={f.label}>
          <div className="v">{f.type === 'url' ? <a href={safeUrl(m[f.key])} target="_blank" rel="noreferrer noopener">{m[f.key]}</a> : String(m[f.key])}</div>
          <div className="acts">
            {f.type === 'url' && safeUrl(m[f.key]) !== '#' && (
              <button className="btn sm" title="Open in browser" onClick={() => window.open(safeUrl(m[f.key]), '_blank', 'noopener,noreferrer')}>Open</button>
            )}
            {f.copy !== false && <button className="btn sm" onClick={() => v.copy(m[f.key], { sensitive: false })}>Copy</button>}
          </div>
        </Row>,
      );
    } else {
      if (secret && (secret[f.key] == null || secret[f.key] === '')) continue;
      if (!secret && Array.isArray(m.secretFields) && !m.secretFields.includes(f.key)) continue;
      if (f.type === 'totp') {
        rows.push(
          <Row key={f.key} label="One-time code">
            <div className="v">{secret ? <TotpLive secret={secret[f.key]} onCopy={(c) => v.copy(c, { itemId: item.id, field: 'totp' })} /> : '••••••'}</div>
            <div className="acts">{!secret && <button className="btn sm" disabled={busy} onClick={loadSecret}>Show</button>}</div>
          </Row>,
        );
        continue;
      }
      if (f.type === 'image') {
        rows.push(
          <Row key={f.key} label={f.label}>
            <div className="v">{shown[f.key] && secret
              ? <img className="card-scan" src={secret[f.key]} alt={f.label} />
              : '••••••••••••'}</div>
            <div className="acts">
              <button className="btn sm" disabled={busy} onClick={() => toggle(f.key)}>{shown[f.key] ? 'Hide' : 'Reveal'}</button>
            </div>
          </Row>,
        );
        continue;
      }
      rows.push(
        <Row key={f.key} label={f.label}>
          <div className="v">{shown[f.key] && secret ? secret[f.key] : '••••••••••••'}</div>
          <div className="acts">
            <button className="btn sm" disabled={busy} onClick={() => toggle(f.key)}>{shown[f.key] ? 'Hide' : 'Reveal'}</button>
            <button className="btn sm" disabled={busy} onClick={() => copySecretField(f.key, f.label)}>Copy</button>
            {f.type === 'codes' && shown[f.key] && secret && (
              <button className="btn sm" title="Save as a .txt file" onClick={() => downloadText(`${m.title.replace(/[^\w.-]+/g, '_')}-backup-codes.txt`, secret[f.key])}>Download</button>
            )}
            {!v.offline && <button className="btn sm" disabled={busy} title="Send to my other devices (end-to-end encrypted, 60 s)" onClick={() => sendSecretField(f.key)}>📲</button>}
          </div>
        </Row>,
      );
    }
  }
  if (s.prefix && rows.length === headerAt + 1) rows.pop(); // a group with nothing filled in shows no heading
  }
  for (const [i, cf] of (m.customFields || []).entries()) {
    rows.push(
      <Row key={`cfm${i}`} label={cf.label}>
        <div className="v">{cf.value}</div>
        <div className="acts"><button className="btn sm" onClick={() => v.copy(cf.value, { sensitive: false })}>Copy</button></div>
      </Row>,
    );
  }
  if (secret) {
    for (const [i, cf] of (secret.customFields || []).entries()) {
      rows.push(
        <Row key={`cfs${i}`} label={`${cf.label} 🔒`}>
          <div className="v">{shown[`cf${i}`] ? cf.value : '••••••••••••'}</div>
          <div className="acts">
            <button className="btn sm" onClick={() => setShown((s) => ({ ...s, [`cf${i}`]: !s[`cf${i}`] }))}>{shown[`cf${i}`] ? 'Hide' : 'Reveal'}</button>
            <button className="btn sm" onClick={() => v.copy(cf.value, { itemId: item.id, field: cf.label })}>Copy</button>
          </div>
        </Row>,
      );
    }
    if (secret.notes) {
      rows.push(
        <Row key="notes" label="Notes">
          <div className="v">{shown.notes ? secret.notes : '••••••••'}</div>
          <div className="acts"><button className="btn sm" onClick={() => setShown((s) => ({ ...s, notes: !s.notes }))}>{shown.notes ? 'Hide' : 'Reveal'}</button></div>
        </Row>,
      );
    }
  }

  return (
    <>
      <div className="head">
        <BackButton onClick={onClose} />
        <div className="avatar"><Icon name={cat.icon} /></div>
        <div style={{ minWidth: 0 }}>
          <h2 style={{ margin: 0, fontSize: 18 }}>{m.title}</h2>
          <div className="muted small">{[...new Set(sections.map((s) => s.category.label))].join(' + ')}</div>
        </div>
        <span className="spacer" />
        {v.canEdit && <button className="btn sm" onClick={() => v.toggleFavorite(item)} title="Favorite">{m.favorite ? '★' : '☆'}</button>}
        {v.canEdit && <button className="btn sm" onClick={onEdit}>Edit</button>}
        {v.canEdit && <button className="btn sm danger" onClick={() => setConfirmDel(true)}>Delete</button>}
      </div>
      <div className="body stack">
        {!v.offline && !secret && !window_.active && (
          <div className="reveal-bar">
            🔒 Secret fields are locked. Revealing or copying asks for your 2FA code, then stays open for a few minutes.
            <span className="spacer" />
            <button className="btn sm" disabled={busy} onClick={loadSecret}>Unlock secrets</button>
          </div>
        )}
        <div className="kv">{rows}</div>
        {(m.tags || []).length > 0 && <div>{m.tags.map((t) => <span key={t} className="tag">#{t}</span>)}</div>}
        <div className="muted small">Updated {new Date(item.updatedAt).toLocaleString()} · revision {item.revision}</div>
        {confirmDel && (
          <div className="section">
            <p>Move <b>{m.title}</b> to trash? You can restore it later from Trash.</p>
            <div className="row">
              <button className="btn danger" onClick={async () => { await v.trashItem(item.id); onClose(); }}>Move to trash</button>
              <button className="btn" onClick={() => setConfirmDel(false)}>Cancel</button>
            </div>
          </div>
        )}
      </div>
    </>
  );
}

function Row({ label, children }) {
  return (
    <>
      <div className="k">{label}</div>
      {children}
    </>
  );
}

function safeUrl(u) {
  try {
    const url = new URL(/^[a-z]+:\/\//i.test(u) ? u : `https://${u}`);
    return ['http:', 'https:'].includes(url.protocol) ? url.href : '#';
  } catch {
    return '#';
  }
}
