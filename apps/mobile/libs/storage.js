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

export const getRefreshToken = () => SecureStore.getItemAsync('vt.rt', OPTS);
export const saveRefreshToken = (t) => (t ? SecureStore.setItemAsync('vt.rt', t, OPTS) : del('vt.rt'));
