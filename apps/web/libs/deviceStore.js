// Per-device storage in IndexedDB. The device private key is stored as a NON-EXTRACTABLE CryptoKey:
// script on the page can use it to sign, but can never read the key bytes out.
const DB = 'vaulturi';
const STORE = 'kv';

function open() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function run(mode, fn) {
  const db = await open();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, mode);
    const r = fn(tx.objectStore(STORE));
    tx.oncomplete = () => resolve(r?.result);
    tx.onerror = () => reject(tx.error);
  });
}

export const kvGet = (k) => run('readonly', (s) => s.get(k));
export const kvSet = (k, v) => run('readwrite', (s) => s.put(v, k));
export const kvDel = (k) => run('readwrite', (s) => s.delete(k));
export const kvKeys = () => run('readonly', (s) => s.getAllKeys());

/** { deviceId, keyPair, name, fingerprint, status } */
export const getDevice = () => kvGet('device');
export const saveDevice = (d) => kvSet('device', d);
/** Removing the device also removes its offline copy. */
export const forgetDevice = () => Promise.all([kvDel('device'), kvDel('offline'), kvDel('offlineFails')]);

/** { username, secretKey? } — Secret Key is remembered only if the user opts in on this device. */
export const getProfile = async () => (await kvGet('profile')) || {};
export const saveProfile = async (p) => kvSet('profile', { ...(await getProfile()), ...p });

export function detectPlatform() {
  if (window.vaulturiDesktop) return 'windows';
  const ua = navigator.userAgent;
  if (/Android/i.test(ua)) return 'android';
  if (/iPhone|iPad/i.test(ua)) return 'ios';
  return 'web';
}

export function defaultDeviceName() {
  const ua = navigator.userAgent;
  const browser = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : 'Browser';
  const os = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Mac OS/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : '';
  return window.vaulturiDesktop ? `Desktop app (${os || 'Windows'})` : `${browser}${os ? ` on ${os}` : ''}`;
}
