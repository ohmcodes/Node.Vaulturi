// 2FA-only unlock after a lock (mobile). After a full login the vault key is sealed twice: with the
// server's per-session share (released only for a valid 2FA code) and with a random key kept in the
// OS keystore. Neither alone opens it. Lock keeps this record; sign-out and a rejected session wipe it.
import { sealVaultKeyForQuickUnlock, openQuickUnlock, randomBytes, b64u, fromB64u } from '@vaulturi/crypto';
import { getQuick, saveQuick, clearQuick } from './storage';

const importLocal = (raw) => globalThis.crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);

/** After a full login. Fails quietly (the next unlock then just asks for the master password). */
export async function rememberQuick({ sid, share, encKey, wrappedVaultKey }) {
  try {
    if (!sid || !share) return;
    const raw = randomBytes(32);
    const sealed = await sealVaultKeyForQuickUnlock({ encKey, wrappedVaultKey, localKey: await importLocal(raw), share, sid });
    await saveQuick({ sid, sealed, local: b64u(raw), at: Date.now() });
  } catch {
    await clearQuick().catch(() => {});
  }
}

/** The vault key, from the sealed record and the share the server released. */
export async function openQuick(share) {
  const q = await getQuick();
  if (!q) throw new Error('quick unlock data missing');
  return openQuickUnlock({ sealed: q.sealed, localKey: await importLocal(fromB64u(q.local)), share, sid: q.sid });
}

export { getQuick, clearQuick };
