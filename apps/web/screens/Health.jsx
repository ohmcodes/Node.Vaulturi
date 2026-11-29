// Password health: weak, reused, old and breached passwords. Everything is decrypted and checked in
// this browser (libs/health.js); the results hold item titles and field names, never passwords.
import { useState } from 'react';
import { HEALTH } from '@vaulturi/shared';
import { useVault } from '../libs/vault.jsx';
import { scanHealth } from '../libs/health.js';
import { BackButton, errMsg } from './ui.jsx';

function Entry({ e, onOpen, extra }) {
  return (
    <div className="row" style={{ padding: '6px 0', borderTop: '1px solid var(--line)' }}>
      <button type="button" className="btn ghost sm" style={{ flex: 1, textAlign: 'left', justifyContent: 'flex-start' }} onClick={() => onOpen(e.itemId)}>
        <b>{e.title}</b>&nbsp;<span className="muted small">· {e.label}</span>
      </button>
      {extra && <span className="muted small">{extra}</span>}
    </div>
  );
}

function Group({ title, hint, kind, children, count }) {
  return (
    <div className="section">
      <h3>{title} <span className={`badge ${count ? kind : 'ok'}`}>{count}</span></h3>
      <p className="muted small" style={{ margin: '0 0 6px' }}>{hint}</p>
      {count ? children : <div className="muted small">None. 👍</div>}
    </div>
  );
}

export default function Health({ onBack, onOpen }) {
  const v = useVault();
  const [checkBreaches, setCheckBreaches] = useState(true);
  const [busy, setBusy] = useState(false);
  const [stage, setStage] = useState('');
  const [err, setErr] = useState('');
  const [r, setR] = useState(null);

  const scan = async () => {
    setErr('');
    setBusy(true);
    try {
      setR(await scanHealth({ items: v.items, vaultKey: v.getVaultKey(), customCategories: v.settings.customCategories, checkBreaches, onProgress: setStage }));
    } catch (e) {
      if (e.message !== 'cancelled') setErr(errMsg(e));
    } finally {
      setBusy(false);
      setStage('');
    }
  };

  const scoreKind = !r ? '' : r.score >= 90 ? 'ok' : r.score >= 60 ? 'warn' : 'bad';

  return (
    <>
      <div className="head"><BackButton onClick={onBack} /><h2 style={{ margin: 0, fontSize: 18 }}>Password health</h2></div>
      <div className="body stack">
        <p className="muted">
          Finds weak, reused, old and breached passwords. Your passwords are decrypted and checked only in this browser. Needs a 2FA step-up.
        </p>
        <label className="row small" style={{ gap: 8 }}>
          <input type="checkbox" checked={checkBreaches} onChange={(e) => setCheckBreaches(e.target.checked)} />
          <span>
            Check against known data breaches (Have I Been Pwned). Only the first 5 characters of each password's SHA-1 hash leave this
            browser, through your server, shuffled and mixed with random decoys. Each prefix matches hundreds of different passwords.
          </span>
        </label>
        <button className="btn primary" style={{ alignSelf: 'flex-start' }} disabled={busy} onClick={scan}>{busy ? 'Scanning...' : r ? 'Scan again' : 'Scan passwords'}</button>
        {stage && <div className="muted small">{stage}</div>}
        {err && <div className="error">{err}</div>}

        {r && (
          <>
            <div className="section">
              <h3>Score <span className={`badge ${scoreKind}`}>{r.score} / 100</span></h3>
              <div className="muted small">
                {r.total} password{r.total === 1 ? '' : 's'} checked · {new Date(r.scannedAt).toLocaleTimeString()}
                {checkBreaches && !r.breachChecked && ' · breach check is turned off on this server'}
              </div>
            </div>
            {r.breachChecked && (
              <Group title="Found in data breaches" kind="bad" count={r.breached.length} hint="Change these first: attackers try them on every site.">
                {r.breached.map((e) => <Entry key={`${e.itemId}/${e.field}`} e={e} onOpen={onOpen} extra={`seen ${e.count.toLocaleString()}×`} />)}
              </Group>
            )}
            <Group title="Reused" kind="bad" count={r.reused.length} hint="The same password on several items. One leak opens all of them.">
              {r.reused.map((g, i) => (
                <div key={i} style={{ marginBottom: 8 }}>
                  <div className="muted small">Group {i + 1}: {g.length} items</div>
                  {g.map((e) => <Entry key={`${e.itemId}/${e.field}`} e={e} onOpen={onOpen} />)}
                </div>
              ))}
            </Group>
            <Group title="Weak" kind="warn" count={r.weak.length} hint={`Estimated under ${HEALTH.weakBits} bits. Use the generator for a long random one.`}>
              {r.weak.map((e) => <Entry key={`${e.itemId}/${e.field}`} e={e} onOpen={onOpen} extra={`~${e.bits} bits`} />)}
            </Group>
            <Group title="Old" kind="warn" count={r.old.length} hint={`Item not changed in over ${HEALTH.oldDays} days.`}>
              {r.old.map((e) => <Entry key={`${e.itemId}/${e.field}`} e={e} onOpen={onOpen} />)}
            </Group>
          </>
        )}
      </div>
    </>
  );
}
