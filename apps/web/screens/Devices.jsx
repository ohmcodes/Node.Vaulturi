// Device whitelist management. Approving or revoking needs a fresh 2FA step-up.
import { useCallback, useEffect, useState } from 'react';
import { GET, POST, PATCH, PUT } from '../libs/api.js';
import { useVault } from '../libs/vault.jsx';
import { BackButton, OtpInput, PasswordInput, errMsg } from './ui.jsx';

const STATUS = { approved: 'ok', pending: 'warn', revoked: 'bad' };
const LEVEL = { master: 'Master', edit: 'Can edit', view: 'Viewer' };

export default function Devices({ onBack }) {
  const v = useVault();
  const [devices, setDevices] = useState([]);
  const [err, setErr] = useState('');
  const [confirm, setConfirm] = useState(null);
  const isMaster = v.isMaster; // only master (key holder) devices manage devices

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
          Each device has a level. A <b>master</b> (key holder) does everything, including approving, locking and revoking devices and changing the master password, 2FA and passkeys. <b>Can edit</b> devices add, change and delete items. <b>Viewers</b> only read, reveal with 2FA and copy. {!isMaster && 'This device is not a master, so it cannot change any of this.'}
        </p>
        <div className="section">
          <div className="row wrap">
            <span>
              This device is {isMaster ? <span className="badge ok">🔑 a master (key holder)</span> : <span className="badge warn">not a master</span>}
            </span>
            <span className="spacer" />
            {!isMaster && <button className="btn sm" onClick={() => setConfirm({ type: 'promote', token: '', otp: '' })}>Make this device a master...</button>}
          </div>
          <div className="muted small" style={{ marginTop: 6 }}>
            Masters: {devices.filter((d) => d.role === 'master' && d.status === 'approved').map((d) => d.name).join(', ') || 'none'}
            {!isMaster && '. Open Devices on a master, or use the button to promote this device with your deployment token and a 2FA code.'}
          </div>
        </div>
        {err && <div className="error">{err}</div>}
        <table className="grid">
          <thead>
            <tr><th>Device</th><th>Status</th><th>Level</th><th>Fingerprint</th><th>Last seen</th><th /></tr>
          </thead>
          <tbody>
            {devices.map((d) => (
              <tr key={d.id}>
                <td>
                  <b>{d.name}</b> {d.current && <span className="badge ok">this device</span>}{' '}
                  {d.status === 'approved' && <span className={`badge ${d.role === 'master' ? 'ok' : d.role === 'view' ? 'warn' : ''}`} title={d.role === 'master' ? 'Master (key holder): manages devices and security' : d.role === 'edit' ? 'Can edit items' : 'Viewer: read only'}>{d.role === 'master' ? '🔑 Master' : d.role === 'edit' ? '✏️ Editor' : '👁 Viewer'}</span>}
                  <div className="muted small">{d.platform} · {d.lastIp || ''}</div>
                </td>
                <td><span className={`badge ${STATUS[d.status]}`}>{d.status}</span></td>
                <td>
                  {d.status !== 'approved' ? <span className="muted small">-</span> : isMaster ? (
                    <select className="select" style={{ width: 'auto' }} value={d.role} aria-label={`Level of ${d.name}`}
                      onChange={(e) => act(() => PUT(`/api/devices/${d.id}/role`, { role: e.target.value }), `${d.name} is now ${LEVEL[e.target.value].toLowerCase()}.`)}>
                      <option value="master">Master (key holder)</option>
                      <option value="edit">Can edit</option>
                      <option value="view">Viewer</option>
                    </select>
                  ) : <span className={`badge ${d.role === 'view' ? 'warn' : 'ok'}`}>{LEVEL[d.role] || d.role}</span>}
                  {d.locked && <div><span className="badge bad">locked</span></div>}
                  {d.status === 'approved' && ['android', 'ios'].includes(d.platform) && (isMaster ? (
                    <label className="check small" title="Lets this phone use its fingerprint instead of a 2FA code to unlock and to reveal secrets. A new sign-in still needs the master password.">
                      <input type="checkbox" checked={!!d.biometric} onChange={(e) => act(() => PUT(`/api/devices/${d.id}/biometric`, { enabled: e.target.checked }), e.target.checked ? `Fingerprint unlock allowed for ${d.name}.` : `Fingerprint unlock turned off for ${d.name}.`)} />
                      👆 Fingerprint unlock
                    </label>
                  ) : d.biometric ? <div><span className="badge">👆 fingerprint</span></div> : null)}
                </td>
                <td className="mono small">{d.fingerprint}</td>
                <td className="small">{d.lastSeenAt ? new Date(d.lastSeenAt).toLocaleString() : '-'}</td>
                <td>
                  <div className="row">
                    {isMaster && d.status === 'pending' && <button className="btn sm primary" onClick={() => setConfirm({ type: 'approve', d, role: 'edit' })}>Approve</button>}
                    {isMaster && d.status === 'approved' && !d.current && (d.locked
                      ? <button className="btn sm" onClick={() => act(() => POST(`/api/devices/${d.id}/unlock`), `${d.name} unlocked.`)}>Unlock</button>
                      : <button className="btn sm" title="Sign this device out now and block it until you unlock it" onClick={() => setConfirm({ type: 'lock', d })}>Lock</button>)}
                    {isMaster && d.status !== 'revoked' && !d.current && <button className="btn sm danger" onClick={() => setConfirm({ type: 'revoke', d })}>{d.status === 'pending' ? 'Reject' : 'Revoke'}</button>}
                    {isMaster && <button className="btn sm" onClick={() => setConfirm({ type: 'rename', d, name: d.name })}>Rename</button>}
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
            ) : confirm.type === 'promote' ? (
              <form className="stack" onSubmit={(e) => { e.preventDefault(); act(async () => { await POST('/api/devices/me/promote', { deploymentToken: confirm.token.trim(), otp: confirm.otp }, { retry: false }); await v.reloadAccount(); }, 'This device is now a master.'); }}>
                <h3>Make this device a master</h3>
                <p className="muted small">This is the owner's recovery path: it needs the server's deployment token and a current 2FA code. Docker: <code>docker compose exec vaulturi node apps/server/bin/setup-token.js</code>.</p>
                <label className="field"><span>Deployment token</span><PasswordInput value={confirm.token} onChange={(t) => setConfirm({ ...confirm, token: t })} autoComplete="off" /></label>
                <label className="field"><span>2FA code</span><OtpInput value={confirm.otp} onChange={(o) => setConfirm({ ...confirm, otp: o })} autoFocus={false} /></label>
                <div className="row">
                  <button className="btn primary" disabled={confirm.token.trim().length < 16 || confirm.otp.length !== 6}>Make master</button>
                  <button type="button" className="btn" onClick={() => setConfirm(null)}>Cancel</button>
                </div>
              </form>
            ) : confirm.type === 'lock' ? (
              <>
                <h3>Lock "{confirm.d.name}"?</h3>
                <p className="muted">It is signed out right away and cannot sign in again until you unlock it here. Nothing is deleted. Use Revoke to remove a device for good.</p>
                <div className="row">
                  <button className="btn primary" onClick={() => act(() => POST(`/api/devices/${confirm.d.id}/lock`), `${confirm.d.name} locked.`)}>Lock it</button>
                  <button className="btn" onClick={() => setConfirm(null)}>Cancel</button>
                </div>
              </>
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
                      <option value="view">Viewer: read, reveal with 2FA and copy</option>
                      <option value="master">Master (key holder): everything, including devices and security</option>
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
