import { useEffect, useState } from 'react';
import { GET } from '../libs/api.js';
import { useVault } from '../libs/vault.jsx';
import { BackButton } from './ui.jsx';

const LABELS = {
  setup_completed: 'Vault created',
  login: 'Signed in',
  login_recovery_code: 'Signed in with a recovery code',
  login_failed: 'Failed sign-in',
  login_bad_device_signature: 'Sign-in with an invalid device signature',
  logout: 'Signed out / locked',
  step_up: '2FA step-up (secrets unlocked)',
  step_up_failed: 'Failed 2FA step-up',
  quick_unlock: 'Unlocked with 2FA after a refresh',
  passkey_added: 'Passkey added',
  passkey_add_failed: 'Passkey could not be added',
  passkey_removed: 'Passkey removed',
  health_check: 'Password health scan (secrets decrypted in the browser)',
  quick_unlock_failed: 'Failed 2FA unlock after a refresh',
  quick_unlock_expired: '2FA unlock refused (idle or too old)',
  item_created: 'Item created',
  item_updated: 'Item updated',
  item_trashed: 'Item moved to trash',
  item_restored: 'Item restored',
  item_purged: 'Item permanently deleted',
  item_revealed: 'Secret revealed',
  client_copy: 'Secret copied',
  clip_relayed: 'Clip sent to devices',
  device_enrolled: 'Device requested access',
  device_approved: 'Device approved',
  device_revoked: 'Device revoked',
  device_rejected: 'Device rejected',
  device_approve_token_failed: 'Failed device approval with token',
  vault_exported: 'Encrypted backup exported',
  vault_imported: 'Items imported',
  master_password_changed: 'Master password changed',
  totp_reset: '2FA re-enrolled',
  recovery_codes_regenerated: 'Recovery codes regenerated',
  refresh_reuse_detected: '⚠ Refresh token reuse detected (session killed)',
  setup_bad_token: 'Setup attempt with a wrong token',
};
const BAD = /failed|bad|reuse/;

export default function Audit({ onBack }) {
  const v = useVault();
  const [events, setEvents] = useState([]);
  const [chain, setChain] = useState(null);
  const titles = Object.fromEntries(v.items.map((i) => [i.id, i.meta.title]));

  const load = async (before) => {
    const r = await GET(`/api/vault/audit?limit=100${before ? `&before=${before}` : ''}`);
    setEvents((e) => (before ? [...e, ...r.events] : r.events));
  };
  useEffect(() => {
    load();
    GET('/api/vault/audit/verify').then(setChain);
  }, []);

  return (
    <>
      <div className="head">
        <BackButton onClick={onBack} />
        <h2 style={{ margin: 0, fontSize: 18 }}>Activity log</h2>
        <span className="spacer" />
        {chain && <span className={`badge ${chain.ok ? 'ok' : 'bad'}`}>{chain.ok ? `Hash chain intact (${chain.count})` : `Chain broken at #${chain.brokenAt}`}</span>}
      </div>
      <div className="body">
        <table className="grid">
          <thead><tr><th>When</th><th>Event</th><th>Device</th><th>IP</th></tr></thead>
          <tbody>
            {events.map((e) => (
              <tr key={e.seq}>
                <td className="small">{new Date(e.ts).toLocaleString()}</td>
                <td style={{ color: BAD.test(e.event) ? 'var(--danger)' : undefined }}>
                  {LABELS[e.event] || e.event}
                  {e.detail?.itemId && <span className="muted small"> · {titles[e.detail.itemId] || 'item'}</span>}
                  {e.detail?.name && <span className="muted small"> · {e.detail.name}</span>}
                </td>
                <td className="small">{e.deviceName || '-'}</td>
                <td className="small mono">{e.ip || ''}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {events.length >= 100 && <button className="btn" style={{ marginTop: 12 }} onClick={() => load(events[events.length - 1].seq)}>Load more</button>}
      </div>
    </>
  );
}
