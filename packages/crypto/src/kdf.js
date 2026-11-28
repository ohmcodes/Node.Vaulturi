// Key derivation: master password + Secret Key  ->  encKey (wraps vault key) + authKey (proves identity).
//
//   pwKey   = Argon2id(NFKC(password), ascii(saltB64u), m=64MiB t=3 p=1)    (slow, memory-hard)
//             The salt is 16 random bytes, passed to Argon2 as its 22-char base64url text so that
//             string-only native Argon2 libraries (React Native) produce identical output.
//   master  = HKDF-SHA256(ikm = pwKey, salt = SecretKey, info = "vaulturi/master/v1")
//   encKey  = HKDF(master, info = "vaulturi/enc/v1")   -> AES-256-GCM key, never leaves the client
//   authKey = HKDF(master, info = "vaulturi/auth/v1")  -> sent to the server, which stores Argon2id(authKey)
//
// The Secret Key (128-bit, shown once in the Emergency Kit) means a stolen server database cannot be
// brute-forced on password guesses alone (same idea as 1Password's two-secret key derivation).

import { argon2id } from 'hash-wasm';
import { utf8, fromB64u, randomBytes, b64u, base32, fromBase32, wipe } from './encoding.js';

const SALT_RE = /^[A-Za-z0-9_-]{22,64}$/;

const subtle = () => globalThis.crypto.subtle;

export const KDF_DEFAULTS = Object.freeze({ alg: 'argon2id', memoryKiB: 65536, iterations: 3, parallelism: 1, v: 1 });
export const KDF_MIN = Object.freeze({ memoryKiB: 19456, iterations: 2, parallelism: 1 }); // OWASP floor

let argon2Impl = async ({ password, salt, memoryKiB, iterations, parallelism, hashLength }) =>
  argon2id({ password, salt, memorySize: memoryKiB, iterations, parallelism, hashLength, outputType: 'binary' });

/**
 * Replace the Argon2id implementation. React Native has no WebAssembly, so the mobile app
 * injects a native one. Must resolve to a Uint8Array of `hashLength` bytes.
 */
export function setArgon2Impl(fn) {
  argon2Impl = fn;
}

export function newSalt() {
  return b64u(randomBytes(16));
}

/** Secret Key shown to the user: "VK1-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XX" (128 bits). */
export function generateSecretKey() {
  const s = base32(randomBytes(16)); // 26 chars
  return `VK1-${s.slice(0, 6)}-${s.slice(6, 12)}-${s.slice(12, 18)}-${s.slice(18, 24)}-${s.slice(24)}`;
}

export function parseSecretKey(str) {
  const m = /^VK1-?(.+)$/i.exec(String(str).trim());
  if (!m) throw new Error('Secret Key must start with VK1-');
  const bytes = fromBase32(m[1]);
  if (bytes.length !== 16) throw new Error('Secret Key has the wrong length');
  return bytes;
}

export function validateKdfParams(p) {
  if (!p || p.alg !== 'argon2id') throw new Error('unsupported kdf');
  const ok = (v, lo, hi) => Number.isInteger(v) && v >= lo && v <= hi;
  if (!ok(p.memoryKiB, KDF_MIN.memoryKiB, 1048576)) throw new Error('kdf memory out of range');
  if (!ok(p.iterations, KDF_MIN.iterations, 20)) throw new Error('kdf iterations out of range');
  if (!ok(p.parallelism, 1, 8)) throw new Error('kdf parallelism out of range');
  return p;
}

async function hkdfBytes(ikmKey, salt, info, len = 32) {
  const bits = await subtle().deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: utf8(info) }, ikmKey, len * 8);
  return new Uint8Array(bits);
}

/**
 * @returns {Promise<{ encKey: CryptoKey, authKey: string }>} authKey is base64url
 */
export async function deriveMasterKeys({ password, secretKey, salt, params = KDF_DEFAULTS }) {
  validateKdfParams(params);
  const skBytes = typeof secretKey === 'string' ? parseSecretKey(secretKey) : secretKey;
  if (!SALT_RE.test(String(salt)) || fromB64u(salt).length < 16) throw new Error('bad salt');
  const pw = utf8(String(password).normalize('NFKC'));
  const pwKey = await argon2Impl({
    password: pw,
    salt: utf8(salt),
    memoryKiB: params.memoryKiB,
    iterations: params.iterations,
    parallelism: params.parallelism,
    hashLength: 32,
  });
  wipe(pw);
  const ikm = await subtle().importKey('raw', pwKey, 'HKDF', false, ['deriveBits']);
  wipe(pwKey);
  const master = await hkdfBytes(ikm, skBytes, 'vaulturi/master/v1');
  const masterKey = await subtle().importKey('raw', master, 'HKDF', false, ['deriveBits']);
  wipe(master);
  const zero = new Uint8Array(32);
  const encRaw = await hkdfBytes(masterKey, zero, 'vaulturi/enc/v1');
  const authRaw = await hkdfBytes(masterKey, zero, 'vaulturi/auth/v1');
  const encKey = await subtle().importKey('raw', encRaw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  wipe(encRaw);
  const authKey = b64u(authRaw);
  wipe(authRaw);
  return { encKey, authKey };
}
