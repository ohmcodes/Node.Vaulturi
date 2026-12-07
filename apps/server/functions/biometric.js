// Fingerprint unlock for phones: instead of a 2FA code, the phone signs a fresh server nonce with its
// device key, which it keeps behind the fingerprint (OS keystore). It works only for a device a master
// switched on: for step-up (reveal), quick unlock, and as the second factor of a new sign-in (the phone
// also sends the sign-in key it keeps behind the fingerprint). Challenges are single use, 2 minutes.
import { verifyBiometric } from '@vaulturi/crypto';
import { randomToken } from '../libs/serverCrypto.js';
import { forbidden } from '../libs/errors.js';

const TTL = 2 * 60_000;

export function issueBiometricChallenge(ctx, auth) {
  const d = ctx.db.prepare('SELECT biometric, status, locked FROM devices WHERE id = ?').get(auth.deviceId);
  if (!d || d.status !== 'approved' || d.locked || !d.biometric) {
    throw forbidden('biometric_not_allowed', 'A master device has not allowed fingerprint unlock for this device. Use your 2FA code.');
  }
  const now = Date.now();
  ctx.db.prepare('DELETE FROM challenges WHERE expires_at < ?').run(now);
  const nonce = `bio.${randomToken(32)}`;
  ctx.db.prepare('INSERT INTO challenges (nonce, device_id, expires_at) VALUES (?, ?, ?)').run(nonce, auth.deviceId, now + TTL);
  return { nonce, expiresInSec: TTL / 1000 };
}

/** Sign-in: the caller has already consumed the login nonce and checked that `dev` is approved and unlocked. */
export async function checkBiometricLogin(dev, nonce, signature) {
  if (!dev.biometric) return false;
  try {
    return await verifyBiometric(JSON.parse(dev.public_jwk), nonce, dev.id, signature);
  } catch {
    return false;
  }
}

/** true only for a valid signature over a live challenge issued to THIS device, from a device allowed to use it. */
export async function checkBiometric(ctx, auth, { nonce, signature }) {
  const ch = ctx.db.prepare('DELETE FROM challenges WHERE nonce = ? RETURNING device_id, expires_at').get(nonce); // single use, win or lose
  if (!ch || ch.device_id !== auth.deviceId || ch.expires_at < Date.now()) return false;
  const d = ctx.db.prepare('SELECT public_jwk, biometric, status, locked FROM devices WHERE id = ?').get(auth.deviceId);
  if (!d || d.status !== 'approved' || d.locked || !d.biometric) return false;
  try {
    return await verifyBiometric(JSON.parse(d.public_jwk), nonce, auth.deviceId, signature);
  } catch {
    return false;
  }
}
