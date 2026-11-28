// Generators: passwords, passphrases, PINs, keys, JWT secrets, UUIDs, API keys, usernames,
// Wi-Fi keys and backup codes. Everything runs locally with crypto.getRandomValues.
import { useState } from 'react';
import { GENERATORS } from '@vaulturi/shared';
import { useVault } from '../libs/vault.jsx';
import { BackButton, Field, StrengthMeter } from './ui.jsx';

const defaults = (g) => Object.fromEntries(g.options.map((o) => [o.key, o.default]));
const make = (g, opts) => {
  try {
    return g.make(opts);
  } catch {
    return '';
  }
};
// Strength only makes sense for things a person types as a password.
const SHOW_STRENGTH = new Set(['password', 'passphrase', 'alnum', 'wifi']);

export default function Generator({ onBack }) {
  const v = useVault();
  const [gid, setGid] = useState('password');
  const [opts, setOpts] = useState(() => Object.fromEntries(GENERATORS.map((g) => [g.id, defaults(g)])));
  const g = GENERATORS.find((x) => x.id === gid);
  const [value, setValue] = useState(() => make(g, opts[gid]));

  const pick = (id) => {
    setGid(id);
    setValue(make(GENERATORS.find((x) => x.id === id), opts[id]));
  };
  const upd = (patch) => {
    const next = { ...opts[gid], ...patch };
    setOpts((s) => ({ ...s, [gid]: next }));
    setValue(make(g, next));
  };
  const lines = value.split('\n').length;

  return (
    <>
      <div className="head"><BackButton onClick={onBack} /><h2 style={{ margin: 0, fontSize: 18 }}>Generator</h2></div>
      <div className="body stack">
        <div className="row wrap" role="tablist">
          {GENERATORS.map((x) => (
            <button key={x.id} role="tab" aria-selected={x.id === gid} className={`btn sm${x.id === gid ? ' primary' : ''}`} onClick={() => pick(x.id)}>{x.label}</button>
          ))}
        </div>
        <div className="kit" style={{ fontSize: 18, whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{value || 'Pick at least one character set'}</div>
        {SHOW_STRENGTH.has(gid) ? (
          <StrengthMeter value={value} />
        ) : (
          <small className="muted">{[...value].length} characters{lines > 1 ? ` · ${lines} lines` : ''}</small>
        )}
        <div className="row wrap">
          <button className="btn primary" onClick={() => setValue(make(g, opts[gid]))}>Regenerate</button>
          <button className="btn" disabled={!value} onClick={() => v.copy(value)}>Copy</button>
          <button className="btn" disabled={!value} onClick={() => v.sendClip(value).catch(() => v.toast('Clip relay not connected', 'error'))}>📲 Send to devices</button>
        </div>
        <div className="stack">
          {g.options.map((o) => {
            const cur = opts[gid][o.key];
            const label = o.label || o.key;
            if (o.type === 'range') {
              return (
                <Field key={o.key} label={`${label[0].toUpperCase()}${label.slice(1)}: ${cur}`}>
                  <input type="range" min={o.min} max={o.max} value={cur} onChange={(e) => upd({ [o.key]: Number(e.target.value) })} />
                </Field>
              );
            }
            if (o.type === 'text') {
              return (
                <Field key={o.key} label={`${label[0].toUpperCase()}${label.slice(1)}`}>
                  <input className="input" style={{ maxWidth: 160 }} maxLength={o.maxLength} value={cur} onChange={(e) => upd({ [o.key]: e.target.value })} />
                </Field>
              );
            }
            if (o.type === 'select') {
              return (
                <Field key={o.key} label={`${label[0].toUpperCase()}${label.slice(1)}`}>
                  <select className="select" style={{ width: 'auto' }} value={cur} onChange={(e) => upd({ [o.key]: e.target.value })}>
                    {o.choices.map((c) => <option key={c} value={c}>{c}</option>)}
                  </select>
                </Field>
              );
            }
            return null;
          })}
          {g.options.some((o) => o.type === 'check') && (
            <div className="row wrap">
              {g.options.filter((o) => o.type === 'check').map((o) => (
                <label key={o.key} className="check"><input type="checkbox" checked={!!opts[gid][o.key]} onChange={(e) => upd({ [o.key]: e.target.checked })} /> {o.label || o.key}</label>
              ))}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
