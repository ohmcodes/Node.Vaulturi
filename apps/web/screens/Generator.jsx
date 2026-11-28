import { useState } from 'react';
import { generatePassword, generatePassphrase } from '@vaulturi/shared';
import { useVault } from '../libs/vault.jsx';
import { Field, StrengthMeter } from './ui.jsx';

export default function Generator() {
  const v = useVault();
  const [mode, setMode] = useState('password');
  const [o, setO] = useState({ length: 24, lower: true, upper: true, digits: true, symbols: true, words: 8, separator: '-' });
  const make = (opts = o, m = mode) => {
    try {
      return m === 'password' ? generatePassword(opts) : generatePassphrase({ words: opts.words, separator: opts.separator });
    } catch {
      return '';
    }
  };
  const [value, setValue] = useState(() => make());
  const upd = (patch) => {
    const n = { ...o, ...patch };
    setO(n);
    setValue(make(n));
  };

  return (
    <>
      <div className="head"><h2 style={{ margin: 0, fontSize: 18 }}>Password generator</h2></div>
      <div className="body stack">
        <div className="kit" style={{ fontSize: 18 }}>{value || 'Pick at least one character set'}</div>
        <StrengthMeter value={value} />
        <div className="row wrap">
          <button className="btn primary" onClick={() => setValue(make())}>Regenerate</button>
          <button className="btn" disabled={!value} onClick={() => v.copy(value)}>Copy</button>
          <button className="btn" disabled={!value} onClick={() => v.sendClip(value).catch(() => v.toast('Clip relay not connected', 'error'))}>📲 Send to devices</button>
        </div>
        <div className="row">
          <label className="check"><input type="radio" checked={mode === 'password'} onChange={() => { setMode('password'); setValue(make(o, 'password')); }} /> Password</label>
          <label className="check"><input type="radio" checked={mode === 'passphrase'} onChange={() => { setMode('passphrase'); setValue(make(o, 'passphrase')); }} /> Passphrase</label>
        </div>
        {mode === 'password' ? (
          <div className="stack">
            <Field label={`Length: ${o.length}`}>
              <input type="range" min={8} max={128} value={o.length} onChange={(e) => upd({ length: Number(e.target.value) })} />
            </Field>
            <div className="row wrap">
              {['lower', 'upper', 'digits', 'symbols'].map((k) => (
                <label key={k} className="check"><input type="checkbox" checked={o[k]} onChange={(e) => upd({ [k]: e.target.checked })} /> {k}</label>
              ))}
            </div>
          </div>
        ) : (
          <div className="stack">
            <Field label={`Words: ${o.words}`}>
              <input type="range" min={4} max={16} value={o.words} onChange={(e) => upd({ words: Number(e.target.value) })} />
            </Field>
            <Field label="Separator">
              <input className="input" style={{ maxWidth: 80 }} maxLength={3} value={o.separator} onChange={(e) => upd({ separator: e.target.value })} />
            </Field>
          </div>
        )}
      </div>
    </>
  );
}
