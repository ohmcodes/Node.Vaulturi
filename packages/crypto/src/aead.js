// AES-256-GCM envelope:  "v1.<iv b64u>.<ciphertext+tag b64u>"
// Every encryption uses a fresh random 96-bit IV. Associated data (AAD) binds a ciphertext to its
// context (item id + part), so a blob cannot be swapped onto another item without detection.

import { utf8, fromUtf8, b64u, fromB64u, randomBytes, wipe } from './encoding.js';

const subtle = () => globalThis.crypto.subtle;
const PREFIX = 'v1';
const VAULT_KEY_AAD = 'vaulturi/vault-key/v1';

export async function encryptBytes(key, plaintext, aad = '') {
  const iv = randomBytes(12);
  const ct = await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: utf8(aad), tagLength: 128 }, key, plaintext);
  return `${PREFIX}.${b64u(iv)}.${b64u(new Uint8Array(ct))}`;
}

export async function decryptBytes(key, envelope, aad = '') {
  const parts = String(envelope).split('.');
  if (parts.length !== 3 || parts[0] !== PREFIX) throw new Error('bad envelope');
  const iv = fromB64u(parts[1]);
  if (iv.length !== 12) throw new Error('bad iv');
  try {
    const pt = await subtle().decrypt(
      { name: 'AES-GCM', iv, additionalData: utf8(aad), tagLength: 128 },
      key,
      fromB64u(parts[2]),
    );
    return new Uint8Array(pt);
  } catch {
    throw new Error('decryption failed (wrong key or tampered data)');
  }
}

export async function encryptJSON(key, value, aad = '') {
  const pt = utf8(JSON.stringify(value));
  try {
    return await encryptBytes(key, pt, aad);
  } finally {
    wipe(pt);
  }
}

export async function decryptJSON(key, envelope, aad = '') {
  const pt = await decryptBytes(key, envelope, aad);
  try {
    return JSON.parse(fromUtf8(pt));
  } finally {
    wipe(pt);
  }
}

async function importAes(raw) {
  return subtle().importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

/** Generate a fresh vault key; returns it wrapped (for the server) and as a usable CryptoKey. */
export async function createVaultKey(encKey) {
  const raw = randomBytes(32);
  try {
    const wrapped = await encryptBytes(encKey, raw, VAULT_KEY_AAD);
    const key = await importAes(raw);
    return { wrapped, key };
  } finally {
    wipe(raw);
  }
}

export async function unwrapVaultKey(encKey, wrapped) {
  const raw = await decryptBytes(encKey, wrapped, VAULT_KEY_AAD);
  try {
    if (raw.length !== 32) throw new Error('bad vault key');
    return await importAes(raw);
  } finally {
    wipe(raw);
  }
}

/** Re-wrap the same vault key under a new encKey (master password change). */
export async function rewrapVaultKey(oldEncKey, newEncKey, wrapped) {
  const raw = await decryptBytes(oldEncKey, wrapped, VAULT_KEY_AAD);
  try {
    return await encryptBytes(newEncKey, raw, VAULT_KEY_AAD);
  } finally {
    wipe(raw);
  }
}

// AAD builders live in one place so every client produces identical strings.
export const aad = {
  itemMeta: (id) => `vaulturi/item/${id}/meta`,
  itemSecret: (id) => `vaulturi/item/${id}/secret`,
  settings: () => 'vaulturi/settings',
  clip: (clipId) => `vaulturi/clip/${clipId}`,
  quickUnlockInner: (sid) => `vaulturi/quick-unlock/${sid}/share`,
  quickUnlockOuter: (sid) => `vaulturi/quick-unlock/${sid}/device`,
  deviceSealed: (deviceId) => `vaulturi/device-sealed/${deviceId}/vault-key`,
};

// ---------- quick unlock (2FA only, same session, e.g. after a page refresh) ----------
// The raw vault key is encrypted twice: inside with a 32-byte share the SERVER holds for this
// session and releases only after a valid TOTP; outside with a NON-EXTRACTABLE key that never
// leaves this browser. Neither side alone can open it. New functions: existing outputs unchanged.

/** A device-held AES key for quick unlock. Non-extractable: page script can use it, never read it. */
export async function generateLocalKey() {
  return subtle().generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function sealVaultKeyForQuickUnlock({ encKey, wrappedVaultKey, localKey, share, sid }) {
  const raw = await decryptBytes(encKey, wrappedVaultKey, VAULT_KEY_AAD);
  const shareRaw = fromB64u(share);
  try {
    if (raw.length !== 32 || shareRaw.length !== 32) throw new Error('bad key length');
    const inner = await encryptBytes(await importAes(shareRaw), raw, aad.quickUnlockInner(sid));
    return await encryptBytes(localKey, utf8(inner), aad.quickUnlockOuter(sid));
  } finally {
    wipe(raw);
    wipe(shareRaw);
  }
}

export async function openQuickUnlock({ sealed, localKey, share, sid }) {
  const inner = await decryptBytes(localKey, sealed, aad.quickUnlockOuter(sid));
  const shareRaw = fromB64u(share);
  let raw = null;
  try {
    if (shareRaw.length !== 32) throw new Error('bad share');
    raw = await decryptBytes(await importAes(shareRaw), fromUtf8(inner), aad.quickUnlockInner(sid));
    if (raw.length !== 32) throw new Error('bad vault key');
    return await importAes(raw);
  } finally {
    wipe(inner);
    wipe(shareRaw);
    if (raw) wipe(raw);
  }
}

// ---------- fingerprint-opened vault key (phone) ----------
// At a full login the vault key is encrypted with a random device key that the phone keeps behind the
// fingerprint (OS keystore). Opening it later needs that key, i.e. the finger. Used to open the
// offline copy without typing the master password. New functions: existing outputs unchanged.

export async function sealVaultKeyForDevice({ encKey, wrappedVaultKey, localKey, deviceId }) {
  const raw = await decryptBytes(encKey, wrappedVaultKey, VAULT_KEY_AAD);
  try {
    if (raw.length !== 32) throw new Error('bad key length');
    return await encryptBytes(localKey, raw, aad.deviceSealed(deviceId));
  } finally {
    wipe(raw);
  }
}

export async function openDeviceSealed({ sealed, localKey, deviceId }) {
  const raw = await decryptBytes(localKey, sealed, aad.deviceSealed(deviceId));
  try {
    if (raw.length !== 32) throw new Error('bad vault key');
    return await importAes(raw);
  } finally {
    wipe(raw);
  }
}
