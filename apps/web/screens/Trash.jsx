import { useEffect, useState } from 'react';
import { useVault } from '../libs/vault.jsx';
import { BackButton, errMsg } from './ui.jsx';

export default function Trash({ onBack }) {
  const v = useVault();
  const [items, setItems] = useState([]);
  const [err, setErr] = useState('');
  const [pendingPurge, setPendingPurge] = useState(null);
  const load = () => v.loadTrash().then(setItems).catch((e) => setErr(errMsg(e)));
  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [v.items.length]);

  return (
    <>
      <div className="head"><BackButton onClick={onBack} /><h2 style={{ margin: 0, fontSize: 18 }}>Trash</h2></div>
      <div className="body stack">
        <p className="muted">Deleted items stay here until you delete them for good, which needs a 2FA step-up.</p>
        {err && <div className="error">{err}</div>}
        {items.length === 0 && <div className="empty">Trash is empty.</div>}
        {items.map((it) => (
          <div key={it.id} className="row section" style={{ marginBottom: 0 }}>
            <div style={{ flex: 1 }}>
              <b>{it.meta.title}</b>
              <div className="muted small">Deleted {new Date(it.deletedAt).toLocaleString()}</div>
            </div>
            {v.canEdit && <button className="btn sm" onClick={async () => { await v.restoreItem(it.id); load(); }}>Restore</button>}
            {v.canEdit && <button
              className="btn sm danger"
              onClick={async () => {
                if (pendingPurge !== it.id) return setPendingPurge(it.id);
                try {
                  await v.purgeItem(it.id);
                  load();
                } catch (e) {
                  if (e.message !== 'cancelled') setErr(errMsg(e));
                }
              }}
            >
              {pendingPurge === it.id ? 'Click again to confirm' : 'Delete forever'}
            </button>}
          </div>
        ))}
      </div>
    </>
  );
}
