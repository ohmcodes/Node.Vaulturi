// Fingerprint (or face) unlock on the phone. Two independent uses:
//
// 1. Fingerprint instead of the 2FA code (unlock after Lock, and reveal secrets). The phone keeps a copy
//    of its device key behind the fingerprint in the OS keystore. To unlock it signs a fresh server nonce
//    with that key; the server accepts the signature in place of a 2FA code, but only for a device a
//    master allowed (Devices), and never for a new sign-in. Without the finger the key cannot be read.
// 2. Fingerprint instead of typing the master password to open the OFFLINE copy. At a full sign-in the
//    vault key is sealed with a random key that lives behind the fingerprint; the fingerprint opens it.
//
// Nothing here weakens a new sign-in: that always needs the master password (+ Secret Key) and 2FA.
// If the phone's fingerprints change, Android invalidates the keystore entries; everything then falls
// back to the 2FA code / master password and the user can switch it on again.
import * as LocalAuthentication from 'expo-local-authentication';
import * as SecureStore from 'expo-secure-store';
import { signBiometric, sealVaultKeyForDevice, openDeviceSealed, randomBytes, b64u, fromB64u } from '@vaulturi/crypto';
import { getBioSealed, saveBioSealed, clearBioSealed } from './storage';

const ALG = { name: 'ECDSA', namedCurve: 'P-256' };
const GATED = { requireAuthentication: true, authenticationPrompt: 'Unlock Vaulturi' };
const KEY_DEVICE = 'vt.bio.devkey';
const KEY_LOCAL = 'vt.bio.local';
const subtle = () => globalThis.crypto.subtle;
const importAes = (raw) => subtle().importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);

/** Does this phone have a fingerprint / face sensor with something enrolled? */
export async function fingerprintAvailable() {
  try {
    return (await LocalAuthentication.hasHardwareAsync()) && (await LocalAuthentication.isEnrolledAsync());
  } catch {
    return false;
  }
}

/** A plain confirmation prompt (used when switching the feature on). */
export async function confirmFingerprint(message) {
  const r = await LocalAuthentication.authenticateAsync({ promptMessage: message, cancelLabel: 'Cancel' });
  return !!r.success;
}

// ---- 1. fingerprint instead of the 2FA code ----
export async function storeUnlockKey(privateJwk) {
  await SecureStore.setItemAsync(KEY_DEVICE, JSON.stringify(privateJwk), GATED);
}

/** Prompts for the fingerprint, then signs the server's nonce. Throws if cancelled or not set up. */
export async function signWithFingerprint(nonce, deviceId) {
  const raw = await SecureStore.getItemAsync(KEY_DEVICE, GATED);
  if (!raw) throw new Error('Fingerprint unlock is not set up on this phone.');
  const key = await subtle().importKey('jwk', JSON.parse(raw), ALG, false, ['sign']);
  return signBiometric(key, nonce, deviceId);
}

export const removeUnlockKey = () => SecureStore.deleteItemAsync(KEY_DEVICE, GATED).catch(() => {});

// ---- 2. fingerprint instead of the master password for the offline copy ----
/** At a full sign-in (we have the master-password-derived key): seal the vault key behind the fingerprint. */
export async function sealForFingerprint({ encKey, wrappedVaultKey, deviceId }) {
  const raw = randomBytes(32);
  const sealed = await sealVaultKeyForDevice({ encKey, wrappedVaultKey, localKey: await importAes(raw), deviceId });
  await SecureStore.setItemAsync(KEY_LOCAL, b64u(raw), GATED);
  await saveBioSealed({ sealed, at: Date.now() });
}

export async function hasFingerprintSeal() {
  return !!(await getBioSealed());
}

/** Prompts for the fingerprint and returns the vault key (a non-extractable CryptoKey). */
export async function openWithFingerprint(deviceId) {
  const s = await getBioSealed();
  if (!s) throw new Error('Sign in with your master password once to set up fingerprint unlock for the offline copy.');
  const raw = await SecureStore.getItemAsync(KEY_LOCAL, GATED);
  if (!raw) throw new Error('Fingerprint unlock is not set up on this phone.');
  return openDeviceSealed({ sealed: s.sealed, localKey: await importAes(fromB64u(raw)), deviceId });
}

export async function wipeFingerprintOffline() {
  await SecureStore.deleteItemAsync(KEY_LOCAL, GATED).catch(() => {});
  await clearBioSealed().catch(() => {});
}
