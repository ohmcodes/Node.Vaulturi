// Login: prelogin (KDF params) -> challenge (nonce for this device) -> login (authKey + TOTP + signature).
import { verifyLogin } from '@vaulturi/crypto';
import { KDF_DEFAULTS } from '@vaulturi/crypto';
import { randomToken, verifyAuthKey, safeEqual } from '../libs/serverCrypto.js';
import { isInitialized } from '../libs/db.js';
import { forbidden, unauthorized, conflict } from '../libs/errors.js';
import {
  getOwner, assertNotLocked, recordFailure, resetFailures, checkOwnerTotp, consumeRecoveryCode, remainingRecoveryCodes,
} from './owner.js';
import { createSession, grantStepUp, getUnlockShare, wipeUnlockShare } from './sessions.js';
import { audit } from './audit.js';
import { assertionOptions, verifyAssertion } from './passkeys.js';
import { checkBiometric, checkBiometricLogin } from './biometric.js';

const CHALLENGE_TTL = 2 * 60_000;

/** Returns KDF salt + params. Unknown usernames get a stable fake salt (no account enumeration). */
export function prelogin(ctx, { username }) {
  if (!isInitialized(ctx.db)) throw conflict('not_initialized');
  const o = getOwner(ctx);
  if (o && safeEqual(o.username.toLowerCase(), username.toLowerCase())) {
    return { salt: o.kdf_salt, params: JSON.parse(o.kdf_params) };
  }
  return { salt: ctx.keys.mac(`fake-salt|${username.toLowerCase()}`).slice(0, 22), params: KDF_DEFAULTS };
}

const factorDetail = (b) => (b.passkey ? { detail: { factor: 'passkey' } } : b.biometric ? { detail: { factor: 'biometric' } } : {});

/** Second factor for step-up / quick unlock: a TOTP code or a passkey assertion bound to this session. */
async function checkSecondFactor(ctx, auth, { otp, passkey, biometric }, rp) {
  if (biometric) return checkBiometric(ctx, auth, biometric);
  if (passkey) return verifyAssertion(ctx, 'step_up', auth.sid, passkey, rp);
  return checkOwnerTotp(ctx, otp);
}

export async function issueChallenge(ctx, { deviceId }, rp) {
  const d = ctx.db.prepare('SELECT status, locked FROM devices WHERE id = ?').get(deviceId);
  if (!d || d.status === 'revoked') throw forbidden('device_not_approved', 'This device is not on the whitelist.');
  if (d.locked) throw forbidden('device_locked', 'This device was locked by a master device. Ask the owner to unlock it.');
  if (d.status === 'pending') throw forbidden('device_pending', 'This device is waiting for approval.', { status: 'pending' });
  const nonce = randomToken(32);
  ctx.db.prepare('INSERT INTO challenges (nonce, device_id, expires_at) VALUES (?, ?, ?)').run(nonce, deviceId, Date.now() + CHALLENGE_TTL);
  // Passkey options too (only for whitelisted devices, so credential ids are not public).
  const passkey = rp ? await assertionOptions(ctx, 'login', deviceId, rp) : null;
  return { nonce, expiresInSec: CHALLENGE_TTL / 1000, ...(passkey ? { passkey } : {}) };
}

export async function login(ctx, body, ip, rp) {
  if (!isInitialized(ctx.db)) throw conflict('not_initialized');
  assertNotLocked(ctx);

  // 1. one-time nonce for this device
  const ch = ctx.db.prepare('DELETE FROM challenges WHERE nonce = ? RETURNING device_id, expires_at').get(body.nonce);
  if (!ch || ch.device_id !== body.deviceId || ch.expires_at < Date.now()) throw unauthorized('bad_challenge', 'Login challenge expired. Try again.');

  // 2. device must be approved and the signature must verify with its registered key
  const dev = ctx.db.prepare('SELECT * FROM devices WHERE id = ?').get(body.deviceId);
  if (!dev || dev.status !== 'approved') throw forbidden('device_not_approved');
  if (dev.locked) throw forbidden('device_locked', 'This device was locked by a master device.');
  let sigOk = false;
  try {
    sigOk = await verifyLogin(JSON.parse(dev.public_jwk), body.nonce, body.deviceId, body.signature);
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    audit(ctx, 'login_bad_device_signature', { deviceId: dev.id, ip });
    throw unauthorized('invalid_credentials');
  }

  if (body.biometric && !dev.biometric) {
    throw forbidden('biometric_not_allowed', 'A master device has not allowed fingerprint unlock for this phone. Use your master password and 2FA.');
  }

  // 3. knowledge factor (authKey) + possession factor (TOTP, passkey, one-time recovery code, or the
  //    fingerprint on a phone a master allowed)
  const o = getOwner(ctx);
  const userOk = safeEqual(o.username.toLowerCase(), body.username.toLowerCase());
  const keyOk = await verifyAuthKey(body.authKey, o.auth_hash);
  let secondOk = false;
  let usedRecovery = false;
  if (userOk && keyOk) {
    if (body.passkey) secondOk = await verifyAssertion(ctx, 'login', body.deviceId, body.passkey, rp);
    else if (body.otp) secondOk = checkOwnerTotp(ctx, body.otp);
    else if (body.biometric) secondOk = await checkBiometricLogin(dev, body.nonce, body.biometric.signature);
    else if (body.recoveryCode) secondOk = usedRecovery = consumeRecoveryCode(ctx, body.recoveryCode);
  }
  if (!(userOk && keyOk && secondOk)) {
    recordFailure(ctx);
    audit(ctx, 'login_failed', { deviceId: dev.id, ip, detail: { stage: userOk && keyOk ? 'second_factor' : 'password' } });
    throw unauthorized('invalid_credentials', 'Login failed. Check your master password, Secret Key and 2FA code.');
  }

  resetFailures(ctx);
  ctx.db.prepare('UPDATE devices SET last_seen_at = ?, last_ip = ? WHERE id = ?').run(Date.now(), ip, dev.id);
  const session = await createSession(ctx, dev.id, { stepUp: true });
  audit(ctx, usedRecovery ? 'login_recovery_code' : 'login', { deviceId: dev.id, ip, ...(body.passkey || body.biometric ? { detail: { factor: body.passkey ? 'passkey' : 'biometric' } } : {}) });
  return {
    session,
    vault: { wrappedVaultKey: o.wrapped_vault_key, kdf: { salt: o.kdf_salt, params: JSON.parse(o.kdf_params) } },
    usedRecovery,
    recoveryCodesLeft: remainingRecoveryCodes(ctx),
  };
}

/** 2FA-only unlock of an existing session (web, after a page refresh). Same checks as step-up. */
export async function quickUnlock(ctx, auth, body, ip, rp) {
  assertNotLocked(ctx);
  const got = getUnlockShare(ctx, auth.sid);
  if (!got) throw unauthorized('quick_unlock_unavailable', 'Sign in with your master password.');
  // Server-side limits, checked before the TOTP so no code is spent: idle since the last
  // authenticated request (a closed tab makes none) and a hard maximum age since the full login.
  const now = Date.now();
  if (now - auth.lastActiveAt > ctx.cfg.quickUnlockIdleMs || now - got.issuedAt > ctx.cfg.quickUnlockMaxMs) {
    wipeUnlockShare(ctx, auth.sid);
    audit(ctx, 'quick_unlock_expired', { deviceId: auth.deviceId, ip });
    throw unauthorized('quick_unlock_unavailable', 'Sign in with your master password.');
  }
  const { share } = got;
  if (!(await checkSecondFactor(ctx, auth, body, rp))) {
    recordFailure(ctx);
    audit(ctx, 'quick_unlock_failed', { deviceId: auth.deviceId, ip });
    throw unauthorized('bad_otp', 'That 2FA code did not match.');
  }
  resetFailures(ctx);
  const revealUntil = grantStepUp(ctx, auth.sid);
  audit(ctx, 'quick_unlock', { deviceId: auth.deviceId, ip, ...(factorDetail(body)) });
  const o = getOwner(ctx);
  return { share, revealUntil, vault: { wrappedVaultKey: o.wrapped_vault_key, kdf: { salt: o.kdf_salt, params: JSON.parse(o.kdf_params) } } };
}

export async function stepUp(ctx, auth, body, ip, rp) {
  assertNotLocked(ctx);
  if (!(await checkSecondFactor(ctx, auth, body, rp))) {
    recordFailure(ctx);
    audit(ctx, 'step_up_failed', { deviceId: auth.deviceId, ip });
    throw unauthorized('bad_otp', 'That 2FA code did not match.');
  }
  resetFailures(ctx);
  const until = grantStepUp(ctx, auth.sid);
  audit(ctx, 'step_up', { deviceId: auth.deviceId, ip, ...(factorDetail(body)) });
  return { revealUntil: until };
}
