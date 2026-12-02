// Device whitelist management. Approving or revoking needs a fresh 2FA step-up.
import { useCallback, useEffect, useState } from 'react';
import { GET, POST, PATCH, PUT } from '../libs/api.js';
import { useVault } from '../libs/vault.jsx';
import { BackButton, errMsg } from './ui.jsx';

const STATUS = { approved: 'ok', pending: 'warn', revoked: 'bad' };

export default function Devices({ onBack }) {
  const v = useVault();
  const [devices, setDevices] = useState([]);
  const [err, setErr] = useState('');
  const [confirm, setConfirm] = useState(null);
  const canEdit = v.canEdit; // view-only devices cannot approve, revoke or change permissions

  const load = useCallback(async () => {
    try {
      setDevices((await GET('/api/devices')).devices);
    } catch (e) {
      setErr(errMsg(e));
    }
  }, []);
  useEffect(() => {
    load();
  }, [load, v.pendingDevices.length]);

  const act = async (fn, msg) => {
    setErr('');
    try {
      await fn();
      v.toast(msg);
      v.setPendingDevices([]);
      setConfirm(null);
      load();
    } catch (e) {
      if (e.message !== 'cancelled') setErr(errMsg(e));
    }
  };

  return (
    <>
      <div className="head"><BackButton onClick={onBack} /><h2 style={{ margin: 0, fontSize: 18 }}>Devices</h2><span className="spacer" /><button className="btn sm" onClick={load}>Refresh</button></div>
      <div className="body stack">
        <p className="muted">
          Only approved devices can sign in. A new device shows a fingerprint. Approve it only if the fingerprint matches what that device shows.
          Each device is either <b>can edit</b> or <b>view only</b> (read, reveal with 2FA and copy, but no changes). {!canEdit && 'This device is view only, so it cannot change permissions.'}
        </p>
        {err && <div className="error">{err}</div>}
        <table className="grid">
          <thead>
            <tr><th>Device</th><th>Status</th><th>Permission</th><th>Fingerprint</th><th>Last seen</th><th /></tr>
          </thead>
          <tbody>
            {devices.map((d) => (
              <tr key={d.id}>
                <td>
                  <b>{d.name}</b> {d.current && <span className="badge ok">this device</span>}
                  <div className="muted small">{d.platform} · {d.lastIp || ''}</div>
                </td>
                <td><span className={`badge ${STATUS[d.status]}`}>{d.status}</span></td>
                <td>
                  {d.status !== 'approved' ? <span className="muted small">-</span> : canEdit ? (
                    <select className="select" style={{ width: 'auto' }} value={d.role} aria-label={`Permission for ${d.name}`}
                      onChange={(e) => act(() => PUT(`/api/devices/${d.id}/role`, { role: e.target.value }), e.target.value === 'view' ? 'Now view only.' : 'Can edit now.')}>
                      <option value="edit">Can edit</option>
                      <option value="view">View only</option>
                    </select>
                  ) : <span className={`badge ${d.role === 'view' ? 'warn' : 'ok'}`}>{d.role === 'view' ? 'view only' : 'can edit'}</span>}
                </td>
                <td className="mono small">{d.fingerprint}</td>
                <td className="small">{d.lastSeenAt ? new Date(d.lastSeenAt).toLocaleString() : '-'}</td>
                <td>
                  <div className="row">
                    {canEdit && d.status === 'pending' && <button className="btn sm primary" onClick={() => setConfirm({ type: 'approve', d, role: 'edit' })}>Approve</button>}
                    {canEdit && d.status !== 'revoked' && !d.current && <button className="btn sm danger" onClick={() => setConfirm({ type: 'revoke', d })}>{d.status === 'pending' ? 'Reject' : 'Revoke'}</button>}
                    {canEdit && <button className="btn sm" onClick={() => setConfirm({ type: 'rename', d, name: d.name })}>Rename</button>}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>

        {confirm && (
          <div className="section">
            {confirm.type === 'rename' ? (
              <form className="row" onSubmit={(e) => { e.preventDefault(); act(() => PATCH(`/api/devices/${confirm.d.id}`, { name: confirm.name }), 'Renamed.'); }}>
                <input className="input" autoFocus maxLength={64} value={confirm.name} onChange={(e) => setConfirm({ ...confirm, name: e.target.value })} />
                <button className="btn primary" disabled={!confirm.name.trim()}>Save</button>
                <button type="button" className="btn" onClick={() => setConfirm(null)}>Cancel</button>
              </form>
            ) : confirm.type === 'approve' ? (
              <>
                <h3>Approve "{confirm.d.name}"?</h3>
                <p>Check that the new device shows exactly this fingerprint:</p>
                <div className="fingerprint">{confirm.d.fingerprint}</div>
                <div style={{ marginTop: 12 }}>
                  <label className="field">
                    <span>What may this device do?</span>
                    <select className="select" value={confirm.role} onChange={(e) => setConfirm({ ...confirm, role: e.target.value })}>
                      <option value="edit">Can edit: add, change and delete items</option>
                      <option value="view">View only: read, reveal with 2FA and copy</option>
                    </select>
                  </label>
                </div>
                <div className="row" style={{ marginTop: 12 }}>
                  <button className="btn primary" onClick={() => act(() => POST(`/api/devices/${confirm.d.id}/approve`, { role: confirm.role }), 'Device approved.')}>Fingerprints match, approve</button>
                  <button className="btn" onClick={() => setConfirm(null)}>Cancel</button>
                </div>
              </>
            ) : (
              <>
                <h3>{confirm.d.status === 'pending' ? 'Reject' : 'Revoke'} "{confirm.d.name}"?</h3>
                <p className="muted">Its sessions end immediately and it can no longer sign in. To use it again it must request access again.</p>
                <div className="row">
                  <button className="btn danger" onClick={() => act(() => POST(`/api/devices/${confirm.d.id}/revoke`), 'Device revoked.')}>Confirm</button>
                  <button className="btn" onClick={() => setConfirm(null)}>Cancel</button>
                </div>
              </>
            )}
          </div>
        )}
      </div>
    </>
  );
}
