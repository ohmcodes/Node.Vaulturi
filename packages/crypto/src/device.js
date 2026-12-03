// Device identity: one ECDSA P-256 keypair per device. The public key is registered with the server;
// login requires signing a fresh server nonce, so a stolen password + TOTP is useless from a
// device that has not been approved.

import { utf8, b64u, fromB64u } from './encoding.js';

const subtle = () => globalThis.crypto.subtle;
const ALG = { name: 'ECDSA', namedCurve: 'P-256' };

/** @param {boolean} extractable false on web, where the key stays in IndexedDB as a CryptoKey */
export async function generateDeviceKeyPair(extractable = false) {
  return subtle().generateKey(ALG, extractable, ['sign', 'verify']);
}

export async function exportPublicJwk(publicKey) {
  const { kty, crv, x, y } = await subtle().exportKey('jwk', publicKey);
  return { kty, crv, x, y };
}

export const loginMessage = (nonce, deviceId) => `vaulturi-login/v1|${nonce}|${deviceId}`;

/** Returns a base64url IEEE-P1363 (r||s) signature, the native WebCrypto format. */
export async function signLogin(privateKey, nonce, deviceId) {
  const sig = await subtle().sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, utf8(loginMessage(nonce, deviceId)));
  return b64u(new Uint8Array(sig));
}

export async function verifyLogin(publicJwk, nonce, deviceId, signature) {
  const key = await subtle().importKey('jwk', { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y }, ALG, false, ['verify']);
  return subtle().verify({ name: 'ECDSA', hash: 'SHA-256' }, key, fromB64u(signature), utf8(loginMessage(nonce, deviceId)));
}

// Biometric unlock: the phone keeps a copy of its device key behind the fingerprint. Signing a fresh
// server nonce proves "this approved phone, and its owner's finger" to the server, which then accepts
// it in place of a 2FA code (only for devices a master allowed). A different message prefix from
// login, so a login signature can never be replayed here or the other way round.
export const biometricMessage = (nonce, deviceId) => `vaulturi-biometric/v1|${nonce}|${deviceId}`;

export async function signBiometric(privateKey, nonce, deviceId) {
  const sig = await subtle().sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, utf8(biometricMessage(nonce, deviceId)));
  return b64u(new Uint8Array(sig));
}

export async function verifyBiometric(publicJwk, nonce, deviceId, signature) {
  const key = await subtle().importKey('jwk', { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y }, ALG, false, ['verify']);
  return subtle().verify({ name: 'ECDSA', hash: 'SHA-256' }, key, fromB64u(signature), utf8(biometricMessage(nonce, deviceId)));
}
