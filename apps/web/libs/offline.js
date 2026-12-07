// Offline copy of the vault for the desktop app (read-only). Same design as the phone
// (apps/mobile/libs/offline.js): only ciphertext the server already stores, plus the KDF salt and the
// wrapped vault key. Opening it re-derives the key from master password + Secret Key (Argon2id).
// Desktop app only: a plain browser tab (maybe on a shared computer) never keeps a copy.
import { deriveMasterKeys, unwrapVaultKey } from '@vaulturi/crypto';
import { OFFLINE_DEFAULT_PREFS, OFFLINE_MAX_FAILS, offlineIsFresh, offlineAfterFail } from '@vaulturi/shared';
import { kvGet, kvSet, kvDel } from './deviceStore.js';

export const offlineSupported = () => !!window.vaulturiDesktop;

export const getPrefs = async () => ({ ...OFFLINE_DEFAULT_PREFS, ...((await kvGet('offlinePrefs')) || {}) });
export async function savePrefs(p) {
  await kvSet('offlinePrefs', p);
  if (!p.enabled) await wipeCache();
}

export const readCache = async () => (offlineSupported() ? (await kvGet('offline')) || null : null);
export async function wipeCache() {
  await kvDel('offline');
  await kvDel('offlineFails');
}

/** The usable copy, or null. Deletes an expired one. */
export async function availableCache() {
  const cache = await readCache();
  if (!cache) return null;
  const prefs = await getPrefs();
  if (!prefs.enabled || !offlineIsFresh(cache, prefs)) {
    await wipeCache();
    return null;
  }
  return cache;
}

/**
 * Save the current encrypted state. `rows` are item rows as the server sent them (ciphertext).
 * `fetchSecrets` resolves to { id: secretCiphertext } or null (no open reveal window).
 */
export async function writeCache({ appName, role, offlineMaxDays, kdf, wrappedVaultKey, rows, settingsCt, fetchSecrets }) {
  if (!offlineSupported()) return;
  const prefs = await getPrefs();
  if (!prefs.enabled || !offlineMaxDays) return wipeCache();
  const fresh = prefs.allowReveal ? await fetchSecrets() : null;
  const prev = await readCache();
  // Keep earlier secret copies when this sync could not fetch fresh ones.
  const secrets = prefs.allowReveal ? fresh ?? prev?.secrets ?? null : null;
  await kvSet('offline', {
    v: 1,
    savedAt: Date.now(),
    appName,
    role,
    offlineMaxDays,
    kdf,
    wrappedVaultKey,
    settingsCt: settingsCt ?? prev?.settingsCt ?? null,
    items: rows.map((r) => ({ id: r.id, meta: r.meta, revision: r.revision, createdAt: r.createdAt, updatedAt: r.updatedAt })),
    secrets: secrets && Object.fromEntries(rows.filter((r) => secrets[r.id]).map((r) => [r.id, secrets[r.id]])),
  });
}

/** Derive the key offline. 10 wrong tries delete the copy. */
export async function unlockOffline({ password, secretKey }) {
  const fails = (await kvGet('offlineFails')) || { n: 0, until: 0 };
  const wait = fails.until - Date.now();
  if (wait > 0) throw new Error(`Too many wrong attempts. Try again in ${Math.ceil(wait / 60_000)} min.`);
  const cache = await availableCache();
  if (!cache) throw new Error('There is no usable offline copy on this computer. Sign in while the server is reachable.');
  try {
    const { encKey } = await deriveMasterKeys({ password, secretKey, salt: cache.kdf.salt, params: cache.kdf.params });
    const key = await unwrapVaultKey(encKey, cache.wrappedVaultKey);
    await kvDel('offlineFails');
    return { key, cache };
  } catch {
    const f = offlineAfterFail(fails);
    if (f.wipe) {
      await wipeCache();
      throw new Error('Too many wrong attempts. The offline copy was deleted.');
    }
    await kvSet('offlineFails', { n: f.n, until: f.until });
    throw new Error(`Wrong master password or Secret Key. ${OFFLINE_MAX_FAILS - f.n} tries left before the offline copy is deleted.`);
  }
}
