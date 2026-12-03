// Account maintenance: master password change, TOTP re-enrollment, recovery code regeneration.
import { randomToken, hashAuthKey, verifyAuthKey } from '../libs/serverCrypto.js';
import { newTotpSecret, otpauthUri, verifyTotp } from '../libs/totp.js';
import { tx } from '../libs/db.js';
import { unauthorized, forbidden, badRequest } from '../libs/errors.js';
import { getOwner, generateRecoveryCodes, remainingRecoveryCodes, recordFailure, assertNotLocked, resetFailures } from './owner.js';
import { revokeAllSessions } from './sessions.js';
import { audit } from './audit.js';
import { passkeyCount } from './passkeys.js';

export async function changePassword(ctx, body, auth, ip) {
  assertNotLocked(ctx);
  const o = getOwner(ctx);
  if (!(await verifyAuthKey(body.currentAuthKey, o.auth_hash))) {
    recordFailure(ctx);
    throw unauthorized('invalid_credentials', 'Current master password is wrong.');
  }
  resetFailures(ctx);
  const newHash = await hashAuthKey(body.newAuthKey);
  tx(ctx.db, () => {
    ctx.db
      .prepare('UPDATE owner SET auth_hash = ?, kdf_salt = ?, kdf_params = ?, wrapped_vault_key = ?, updated_at = ? WHERE id = 1')
      .run(newHash, body.kdf.salt, JSON.stringify(body.kdf.params), body.wrappedVaultKey, Date.now());
  });
  revokeAllSessions(ctx, auth.sid); // every other device must log in again with the new password
  audit(ctx, 'master_password_changed', { deviceId: auth.deviceId, ip });
  return { ok: true };
}

export function beginTotpReset(ctx, auth) {
  const ticket = randomToken(32);
  const secret = newTotpSecret();
  ctx.pending.set(ticket, { purpose: 'totp_reset', totpSecret: secret, sid: auth.sid, expiresAt: Date.now() + 10 * 60_000 });
  const o = getOwner(ctx);
  return { ticket, totpSecret: secret, otpauthUri: otpauthUri({ secret, account: o.username, issuer: ctx.cfg.appName }) };
}

export function confirmTotpReset(ctx, { ticket, otp }, auth, ip) {
  const p = ctx.pending.get(ticket);
  if (!p || p.purpose !== 'totp_reset' || p.sid !== auth.sid || p.expiresAt < Date.now()) throw forbidden('bad_ticket');
  const counter = verifyTotp(p.totpSecret, otp, 0);
  if (counter === null) throw badRequest('bad_otp', 'That code did not match the new authenticator entry.');
  ctx.db.prepare('UPDATE owner SET totp_secret_enc = ?, totp_last_counter = ?, updated_at = ? WHERE id = 1').run(ctx.keys.encrypt(p.totpSecret, 'totp'), counter, Date.now());
  ctx.pending.delete(ticket);
  audit(ctx, 'totp_reset', { deviceId: auth.deviceId, ip });
  return { ok: true };
}

export function regenerateRecoveryCodes(ctx, auth, ip) {
  const codes = generateRecoveryCodes(ctx);
  audit(ctx, 'recovery_codes_regenerated', { deviceId: auth.deviceId, ip });
  return { recoveryCodes: codes };
}

export function accountInfo(ctx, auth, rpID) {
  const o = getOwner(ctx);
  const s = ctx.db.prepare('SELECT step_up_until FROM sessions WHERE id = ?').get(auth.sid);
  return {
    username: o.username,
    appName: ctx.cfg.appName,
    deviceId: auth.deviceId,
    role: ctx.db.prepare('SELECT role FROM devices WHERE id = ?').get(auth.deviceId)?.role || 'edit',
    biometric: !!ctx.db.prepare('SELECT biometric FROM devices WHERE id = ?').get(auth.deviceId)?.biometric,
    revealUntil: s?.step_up_until ?? 0,
    recoveryCodesLeft: remainingRecoveryCodes(ctx),
    revealWindowMs: ctx.cfg.revealWindowMs,
    offlineMaxDays: ctx.cfg.offlineMaxDays,
    passkeys: passkeyCount(ctx, rpID), // usable here (passkeys are bound to the address)
    createdAt: o.created_at,
  };
}
