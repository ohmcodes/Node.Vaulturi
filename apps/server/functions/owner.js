// Owner account helpers: lockout/backoff, TOTP checks (with replay protection), recovery codes.
import crypto from 'node:crypto';
import { base32 } from '@vaulturi/crypto';
import { locked } from '../libs/errors.js';
import { verifyTotp } from '../libs/totp.js';

const FREE_ATTEMPTS = 5;
const MAX_LOCK_MS = 60 * 60_000;

export const getOwner = (ctx) => ctx.db.prepare('SELECT * FROM owner WHERE id = 1').get();

export function assertNotLocked(ctx) {
  const o = getOwner(ctx);
  if (o && o.locked_until > Date.now()) {
    throw locked('Too many failed attempts. Try again later.', { retryAfterMs: o.locked_until - Date.now() });
  }
}

/** Exponential backoff after 5 failures: 1, 2, 4, 8 ... minutes, capped at 1 hour. */
export function recordFailure(ctx) {
  const o = getOwner(ctx);
  if (!o) return;
  const fails = o.failed_logins + 1;
  const lockMs = fails >= FREE_ATTEMPTS ? Math.min(2 ** (fails - FREE_ATTEMPTS) * 60_000, MAX_LOCK_MS) : 0;
  ctx.db.prepare('UPDATE owner SET failed_logins = ?, locked_until = ? WHERE id = 1').run(fails, lockMs ? Date.now() + lockMs : 0);
}

export function resetFailures(ctx) {
  ctx.db.prepare('UPDATE owner SET failed_logins = 0, locked_until = 0 WHERE id = 1').run();
}

export function totpSecretOf(ctx, owner = getOwner(ctx)) {
  return ctx.keys.decrypt(owner.totp_secret_enc, 'totp');
}

/** Check a TOTP code against the owner's secret; on success stores the counter (no replays). */
export function checkOwnerTotp(ctx, code) {
  const o = getOwner(ctx);
  const counter = verifyTotp(totpSecretOf(ctx, o), code, o.totp_last_counter);
  if (counter === null) return false;
  ctx.db.prepare('UPDATE owner SET totp_last_counter = ? WHERE id = 1').run(counter);
  return true;
}

export function generateRecoveryCodes(ctx) {
  const codes = [];
  ctx.db.prepare('DELETE FROM recovery_codes').run();
  const ins = ctx.db.prepare('INSERT INTO recovery_codes (hash, used_at) VALUES (?, NULL)');
  for (let i = 0; i < 10; i++) {
    const raw = base32(crypto.randomBytes(10)).slice(0, 16); // 80 bits
    const code = `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}-${raw.slice(12, 16)}`;
    codes.push(code);
    ins.run(ctx.keys.mac(normalizeRecovery(code)));
  }
  return codes;
}

const normalizeRecovery = (c) => String(c).toUpperCase().replace(/[^0-9A-Z]/g, '');

export function consumeRecoveryCode(ctx, code) {
  const h = ctx.keys.mac(normalizeRecovery(code));
  const r = ctx.db.prepare('UPDATE recovery_codes SET used_at = ? WHERE hash = ? AND used_at IS NULL').run(Date.now(), h);
  return r.changes === 1;
}

export function remainingRecoveryCodes(ctx) {
  return ctx.db.prepare('SELECT COUNT(*) AS n FROM recovery_codes WHERE used_at IS NULL').get().n;
}

export function checkDeploymentToken(ctx, token) {
  const a = crypto.createHash('sha256').update(String(token)).digest();
  const b = crypto.createHash('sha256').update(ctx.cfg.deploymentToken).digest();
  return crypto.timingSafeEqual(a, b);
}
