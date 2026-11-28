// Quick unlock: after a page refresh, the same session unlocks with 2FA only.
//
// - sessionStorage (this tab, survives refresh, gone when the tab closes) holds the session id, the
//   idle limit and the last activity time. Nothing secret.
// - IndexedDB holds, per session, a NON-EXTRACTABLE AES key and the vault key sealed with it plus
//   the server's share (packages/crypto sealVaultKeyForQuickUnlock). The server releases the share
//   only after a valid TOTP (POST /api/auth/quick-unlock).
// - Lock, idle timeout and sign-out delete both, so the next unlock needs the master password.
import { generateLocalKey, sealVaultKeyForQuickUnlock, openQuickUnlock } from '@vaulturi/crypto';
import { CLIENT_DEFAULTS } from '@vaulturi/shared';
import { kvGet, kvSet, kvDel, kvKeys } from './deviceStore.js';

const SS_KEY = 'vaulturi.session';
const KV_PREFIX = 'qu:';
const MAX_AGE_MS = 12 * 3_600_000; // matches the server's QUICK_UNLOCK_MAX_HOURS default

function readSS() {
  try {
    return JSON.parse(sessionStorage.getItem(SS_KEY) || 'null');
  } catch {
    return null;
  }
}
function writeSS(v) {
  try {
    if (v) sessionStorage.setItem(SS_KEY, JSON.stringify(v));
    else sessionStorage.removeItem(SS_KEY);
  } catch {
    /* private mode: quick unlock just stays off */
  }
}

/** After a full login (master password + 2FA). Drops expired records; other open tabs keep theirs. */
export async function rememberSession({ sid, share, encKey, wrappedVaultKey }) {
  if (!share || !sid) return;
  try {
    for (const k of await kvKeys()) {
      if (!String(k).startsWith(KV_PREFIX)) continue;
      const rec = await kvGet(k).catch(() => null);
      if (!rec || Date.now() - (rec.createdAt || 0) > MAX_AGE_MS) await kvDel(k);
    }
    const localKey = await generateLocalKey();
    const sealed = await sealVaultKeyForQuickUnlock({ encKey, wrappedVaultKey, localKey, share, sid });
    await kvSet(KV_PREFIX + sid, { localKey, sealed, createdAt: Date.now() });
    writeSS({ sid, lastActive: Date.now(), idleMs: CLIENT_DEFAULTS.autoLockMinutes * 60_000 });
  } catch {
    writeSS(null);
    await kvDel(KV_PREFIX + sid).catch(() => {});
  }
}

let lastWrite = 0;
/** Record activity (throttled) so a refresh after the idle limit still needs the master password. */
export function touch(idleMs) {
  const s = readSS();
  if (!s) return;
  const now = Date.now();
  if (now - lastWrite < 10_000 && (!idleMs || idleMs === s.idleMs)) return;
  lastWrite = now;
  writeSS({ ...s, lastActive: now, ...(idleMs ? { idleMs } : {}) });
}

/**
 * What the login screen should offer.
 * @returns {Promise<{ sid:string } | { expiredSid:string } | null>}
 */
export async function pendingQuickUnlock() {
  const s = readSS();
  if (!s?.sid) return null;
  if (Date.now() - (s.lastActive || 0) > (s.idleMs || CLIENT_DEFAULTS.autoLockMinutes * 60_000)) return { expiredSid: s.sid };
  const rec = await kvGet(KV_PREFIX + s.sid).catch(() => null);
  return rec && Date.now() - (rec.createdAt || 0) < MAX_AGE_MS ? { sid: s.sid } : { expiredSid: s.sid };
}

export async function openVaultKey(sid, share) {
  const rec = await kvGet(KV_PREFIX + sid);
  if (!rec) throw new Error('quick unlock data missing');
  return openQuickUnlock({ sealed: rec.sealed, localKey: rec.localKey, share, sid });
}

/** Forget this tab's quick unlock (lock, idle, sign-out, or switching to a full login). */
export async function forgetSession(sid = readSS()?.sid) {
  writeSS(null);
  if (sid) await kvDel(KV_PREFIX + sid).catch(() => {});
}
