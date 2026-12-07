// Offline copy of the vault on the phone (read-only). On by default, with secrets, so an outage of the
// server never locks the owner out; both can be turned off per device.
//
// What is stored: ONLY ciphertext the server already sends (item metas, and the secret parts if the
// user allows revealing offline), plus what the phone needs to derive the key again (KDF salt and
// parameters, the wrapped vault key). Nothing readable, no keys, no master password, no Secret Key.
// How it unlocks offline: the phone re-derives the key from the master password + Secret Key (Argon2id)
// and opens the wrapped vault key. A wrong password simply fails to decrypt.
// Limits: a maximum age (the user's choice, never above the server's OFFLINE_MAX_DAYS), 10 wrong
// attempts wipe the copy, and every hard lock (sign out, revoked or locked device) wipes it.
// Weak point, said plainly: the 2FA code cannot be checked offline.
import * as FileSystem from 'expo-file-system/legacy';
import { deriveMasterKeys, unwrapVaultKey } from '@vaulturi/crypto';
import { OFFLINE_DAY_CHOICES, OFFLINE_DEFAULT_PREFS, OFFLINE_MAX_FAILS, offlineIsFresh, offlineAfterFail } from '@vaulturi/shared';
import { getOfflinePrefs, saveOfflinePrefs, getOfflineFails, saveOfflineFails } from './storage';

const FILE = `${FileSystem.documentDirectory}vaulturi-offline.json`;

export const DAY_CHOICES = OFFLINE_DAY_CHOICES;
export const DEFAULT_PREFS = OFFLINE_DEFAULT_PREFS;

export const getPrefs = async () => ({ ...DEFAULT_PREFS, ...((await getOfflinePrefs()) || {}) });
export const savePrefs = (p) => saveOfflinePrefs(p);

export async function readCache() {
  try {
    const info = await FileSystem.getInfoAsync(FILE);
    if (!info.exists) return null;
    return JSON.parse(await FileSystem.readAsStringAsync(FILE));
  } catch {
    return null;
  }
}

export async function wipeCache() {
  await FileSystem.deleteAsync(FILE, { idempotent: true }).catch(() => {});
  await saveOfflineFails({ n: 0, until: 0 }).catch(() => {});
}

/** Is there an offline copy the user may open right now? Deletes an expired one. */
export async function offlineAvailable() {
  const prefs = await getPrefs();
  if (!prefs.enabled) return { ok: false };
  const cache = await readCache();
  if (!cache) return { ok: false };
  if (!offlineIsFresh(cache, prefs)) {
    await wipeCache();
    return { ok: false, expired: true };
  }
  return { ok: true, savedAt: cache.savedAt, count: cache.items.length, allowReveal: !!cache.secrets && prefs.allowReveal };
}

/**
 * Save the current encrypted state. `rows` are the item rows as the server sent them (ciphertext),
 * `secrets` is { id: secretCiphertext } or null.
 */
export async function writeCache({ serverUrl, appName, role, offlineMaxDays, vault, rows, settingsCt, secrets }) {
  const prefs = await getPrefs();
  if (!prefs.enabled || !offlineMaxDays) {
    await wipeCache();
    return false;
  }
  const prev = await readCache();
  await FileSystem.writeAsStringAsync(
    FILE,
    JSON.stringify({
      v: 1,
      savedAt: Date.now(),
      serverUrl,
      appName,
      role,
      offlineMaxDays,
      kdf: vault.kdf,
      wrappedVaultKey: vault.wrappedVaultKey,
      settingsCt: settingsCt ?? prev?.settingsCt ?? null,
      items: rows.map((r) => ({ id: r.id, meta: r.meta, revision: r.revision, createdAt: r.createdAt, updatedAt: r.updatedAt })),
      // Keep the previous secret copies if this sync could not fetch fresh ones (no open reveal window).
      secrets: prefs.allowReveal ? secrets ?? prev?.secrets ?? null : null,
    }),
  );
  return true;
}

/** Wait time after repeated wrong attempts: none for 5, then 1, 2, 4... minutes (capped at 30). */
export async function lockoutLeft() {
  const f = (await getOfflineFails()) || { n: 0, until: 0 };
  return Math.max(0, f.until - Date.now());
}

/** Open the offline copy with a vault key we already have (the fingerprint path). Same age check. */
export async function unlockOfflineWithKey(key) {
  const cache = await readCache();
  if (!cache) throw new Error('There is no offline copy on this phone.');
  if (!offlineIsFresh(cache, await getPrefs())) {
    await wipeCache();
    throw new Error('The offline copy expired. Connect to the internet and sign in to refresh it.');
  }
  return { key, cache };
}

/**
 * Derive the key offline. Throws on a wrong password / Secret Key; 10 wrong tries wipe the offline copy.
 * @returns {Promise<{ key: CryptoKey, cache: object }>}
 */
export async function unlockOffline({ password, secretKey }) {
  const left = await lockoutLeft();
  if (left > 0) throw new Error(`Too many wrong attempts. Try again in ${Math.ceil(left / 60_000)} min.`);
  const cache = await readCache();
  if (!cache) throw new Error('There is no offline copy on this phone.');
  const prefs = await getPrefs();
  if (!offlineIsFresh(cache, prefs)) {
    await wipeCache();
    throw new Error('The offline copy expired. Connect to the internet and sign in to refresh it.');
  }
  try {
    const { encKey } = await deriveMasterKeys({ password, secretKey, salt: cache.kdf.salt, params: cache.kdf.params });
    const key = await unwrapVaultKey(encKey, cache.wrappedVaultKey);
    await saveOfflineFails({ n: 0, until: 0 });
    return { key, cache };
  } catch {
    const f = offlineAfterFail(await getOfflineFails());
    if (f.wipe) {
      await wipeCache();
      throw new Error('Too many wrong attempts. The offline copy was deleted. Connect to the internet and sign in.');
    }
    await saveOfflineFails({ n: f.n, until: f.until });
    throw new Error(`Wrong master password or Secret Key. ${OFFLINE_MAX_FAILS - f.n} tries left before the offline copy is deleted.`);
  }
}
