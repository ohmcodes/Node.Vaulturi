// Server-side crypto: hashing the client's authKey, encrypting the TOTP seed at rest,
// keyed hashes for recovery codes / refresh tokens, constant-time comparisons.
import crypto from 'node:crypto';
import { argon2id, argon2Verify } from 'hash-wasm';

export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');
export const uuid = () => crypto.randomUUID();

export function safeEqual(a, b) {
  const ab = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ab.length !== bb.length) {
    crypto.timingSafeEqual(ab, ab); // burn similar time
    return false;
  }
  return crypto.timingSafeEqual(ab, bb);
}

// authKey is already a 256-bit HKDF output, so this hash is defense in depth, not the main barrier.
const AUTH_HASH = { iterations: 2, memorySize: 19456, parallelism: 1, hashLength: 32 };

export async function hashAuthKey(authKey) {
  return argon2id({ password: authKey, salt: crypto.randomBytes(16), ...AUTH_HASH, outputType: 'encoded' });
}

export async function verifyAuthKey(authKey, encoded) {
  try {
    return await argon2Verify({ password: authKey, hash: encoded });
  } catch {
    return false;
  }
}

export function createServerKeys(serverEncKeyB64u) {
  const root = Buffer.from(serverEncKeyB64u, 'base64url');
  const sub = (info) => Buffer.from(crypto.hkdfSync('sha256', root, Buffer.alloc(0), info, 32));
  const encKey = sub('vaulturi/server/enc/v1');
  const macKey = sub('vaulturi/server/mac/v1');

  return {
    encrypt(plaintext, aad = '') {
      const iv = crypto.randomBytes(12);
      const c = crypto.createCipheriv('aes-256-gcm', encKey, iv);
      c.setAAD(Buffer.from(aad));
      const ct = Buffer.concat([c.update(String(plaintext), 'utf8'), c.final()]);
      return `s1.${iv.toString('base64url')}.${Buffer.concat([ct, c.getAuthTag()]).toString('base64url')}`;
    },
    decrypt(envelope, aad = '') {
      const [v, ivS, dataS] = String(envelope).split('.');
      if (v !== 's1') throw new Error('bad server envelope');
      const iv = Buffer.from(ivS, 'base64url');
      const data = Buffer.from(dataS, 'base64url');
      const d = crypto.createDecipheriv('aes-256-gcm', encKey, iv);
      d.setAAD(Buffer.from(aad));
      d.setAuthTag(data.subarray(data.length - 16));
      return Buffer.concat([d.update(data.subarray(0, data.length - 16)), d.final()]).toString('utf8');
    },
    /** keyed hash for high-entropy values (refresh tokens, recovery codes, fake salts) */
    mac(value) {
      return crypto.createHmac('sha256', macKey).update(String(value)).digest('base64url');
    },
  };
}

export function sha256(s) {
  return crypto.createHash('sha256').update(s).digest('base64url');
}

/** Short human-comparable fingerprint of a device public key, e.g. "4F2A-9C1B-77DE". */
export function jwkFingerprint(jwk) {
  const canon = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  const hex = crypto.createHash('sha256').update(canon).digest('hex').slice(0, 12).toUpperCase();
  return `${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}`;
}
