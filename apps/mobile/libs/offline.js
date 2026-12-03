// Optional offline copy of the vault on the phone (read-only).
//
// What is stored: ONLY ciphertext the server already sends (item metas, and the secret parts if the
// user allows revealing offline), plus what the phone needs to derive the key again (KDF salt and
// parameters, the wrapped vault key). Nothing readable, no keys, no master password, no Secret Key.
// How it unlocks offline: the phone re-derives the key from the master password + Secret Key (Argon2id)
// and opens the wrapped vault key. A wrong password simply fails to decrypt.
// Limits: a maximum age (the user's choice, never above the server's OFFLINE_MAX_DAYS), 10 wrong
// attempts wipe the copy, and every hard lock (sign out, revoked or locked device) wipes it.
// Weak point, said plainly: the 2FA code cannot be checked offline, so revealing secrets offline is an
// explicit opt-in and the copy is short-lived.
import * as FileSystem from 'expo-file-system/legacy';
import { deriveMasterKeys, unwrapVaultKey } from '@vaulturi/crypto';
import { getOfflinePrefs, saveOfflinePrefs, getOfflineFails, saveOfflineFails } from './storage';

const FILE = `${FileSystem.documentDirectory}vaulturi-offline.json`;
const MAX_FAILS = 10;
const FREE_FAILS = 5;

export const DAY_CHOICES = [1, 3, 7, 14, 30];
export const DEFAULT_PREFS = { enabled: false, maxAgeDays: 3, allowReveal: false };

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

/** The usable number of days: the user's choice, capped by the server's policy (0 = offline copies are off). */
export const effectiveDays = (prefs, serverMaxDays) => Math.max(0, Math.min(prefs.maxAgeDays, serverMaxDays ?? 7));

export function isFresh(cache, prefs, serverMaxDays = cache?.offlineMaxDays) {
  const days = effectiveDays(prefs, serverMaxDays);
  return !!cache && days > 0 && Date.now() - cache.savedAt <= days * 86_400_000;
}

/** Is there an offline copy the user may open right now? Deletes an expired one. */
export async function offlineAvailable() {
  const prefs = await getPrefs();
  if (!prefs.enabled) return { ok: false };
  const cache = await readCache();
  if (!cache) return { ok: false };
  if (!isFresh(cache, prefs)) {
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
  if (!prefs.enabled || !offlineMaxDays) return false;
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
  if (!isFresh(cache, await getPrefs())) {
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
  if (!isFresh(cache, prefs)) {
    await wipeCache();
    throw new Error('The offline copy expired. Connect to the internet and sign in to refresh it.');
  }
  try {
    const { encKey } = await deriveMasterKeys({ password, secretKey, salt: cache.kdf.salt, params: cache.kdf.params });
    const key = await unwrapVaultKey(encKey, cache.wrappedVaultKey);
    await saveOfflineFails({ n: 0, until: 0 });
    return { key, cache };
  } catch {
    const f = (await getOfflineFails()) || { n: 0, until: 0 };
    const n = f.n + 1;
    if (n >= MAX_FAILS) {
      await wipeCache();
      throw new Error('Too many wrong attempts. The offline copy was deleted. Connect to the internet and sign in.');
    }
    await saveOfflineFails({ n, until: n >= FREE_FAILS ? Date.now() + Math.min(2 ** (n - FREE_FAILS) * 60_000, 30 * 60_000) : 0 });
    throw new Error(`Wrong master password or Secret Key. ${MAX_FAILS - n} tries left before the offline copy is deleted.`);
  }
}
