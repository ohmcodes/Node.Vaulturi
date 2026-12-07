// Everything persisted on the phone goes to the OS keystore (Android Keystore / iOS Keychain)
// via expo-secure-store, readable only while the device is unlocked.
import * as SecureStore from 'expo-secure-store';

const OPTS = { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY };

async function getJson(key) {
  const v = await SecureStore.getItemAsync(key, OPTS);
  return v ? JSON.parse(v) : null;
}
const setJson = (key, val) => SecureStore.setItemAsync(key, JSON.stringify(val), OPTS);
const del = (key) => SecureStore.deleteItemAsync(key, OPTS);

/** { serverUrl } */
export const getServer = () => getJson('vt.server');
export const saveServer = (s) => setJson('vt.server', s);

/** { deviceId, name, status, fingerprint, privateJwk, publicJwk } */
export const getDevice = () => getJson('vt.device');
export const saveDevice = (d) => setJson('vt.device', d);
export const forgetDevice = () => del('vt.device');

/** { username, secretKey? } */
export const getProfile = async () => (await getJson('vt.profile')) || {};
export const saveProfile = async (p) => setJson('vt.profile', { ...(await getProfile()), ...p });

/**
 * 2FA-only unlock after a lock: { sid, sealed, local }. `sealed` is the vault key encrypted under the
 * server's per-session share and under `local` (a random key that lives only here, in the keystore).
 * Neither half opens it alone. Same design as the web client (packages/crypto quick unlock).
 */
export const getQuick = () => getJson('vt.quick');
export const saveQuick = (q) => setJson('vt.quick', q);
export const clearQuick = () => del('vt.quick');

/** Preferences for the optional offline copy: { enabled, maxAgeDays, allowReveal }. */
export const getOfflinePrefs = () => getJson('vt.offline.prefs');
export const saveOfflinePrefs = (p) => setJson('vt.offline.prefs', p);
/** Wrong offline unlock attempts: { n, until }. */
export const getOfflineFails = () => getJson('vt.offline.fails');
export const saveOfflineFails = (f) => setJson('vt.offline.fails', f);

/** { sealed, at }: for fingerprint sign-in (the rest of it lives behind the fingerprint). */
export const getBioSignin = () => getJson('vt.bio.signin.sealed');
export const saveBioSignin = (v) => setJson('vt.bio.signin.sealed', v);
export const clearBioSignin = () => del('vt.bio.signin.sealed');

/** Fingerprint preferences: { unlock, offline }. unlock = fingerprint to unlock and sign in; offline = fingerprint opens the offline copy. */
export const getBioPrefs = async () => ({ unlock: false, offline: false, ...((await getJson('vt.bio.prefs')) || {}) });
export const saveBioPrefs = (p) => setJson('vt.bio.prefs', p);
/** { sealed, at }: the vault key encrypted with a key that lives behind the fingerprint. */
export const getBioSealed = () => getJson('vt.bio.sealed');
export const saveBioSealed = (v) => setJson('vt.bio.sealed', v);
export const clearBioSealed = () => del('vt.bio.sealed');

export const getRefreshToken = () => SecureStore.getItemAsync('vt.rt', OPTS);
export const saveRefreshToken = (t) => (t ? SecureStore.setItemAsync('vt.rt', t, OPTS) : del('vt.rt'));
