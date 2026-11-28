// Session lifecycle: create, rotate refresh token (with reuse detection), step-up, revoke.
import { randomToken, uuid } from '../libs/serverCrypto.js';
import { unauthorized } from '../libs/errors.js';
import { audit } from './audit.js';

export async function createSession(ctx, deviceId, { stepUp = false } = {}) {
  const now = Date.now();
  const sid = uuid();
  const refreshToken = randomToken(32);
  const stepUpUntil = stepUp ? now + ctx.cfg.revealWindowMs : 0;
  ctx.db
    .prepare('INSERT INTO sessions (id, device_id, refresh_hash, created_at, expires_at, step_up_until) VALUES (?, ?, ?, ?, ?, ?)')
    .run(sid, deviceId, ctx.keys.mac(refreshToken), now, now + ctx.cfg.refreshTtlMs, stepUpUntil);
  const accessToken = await ctx.tokens.signAccess({ sid, did: deviceId });
  return { sid, accessToken, refreshToken, expiresIn: ctx.cfg.accessTtlSec, revealUntil: stepUpUntil };
}

export async function rotateRefresh(ctx, refreshToken, ip) {
  const h = ctx.keys.mac(refreshToken);
  const reused = ctx.db.prepare('SELECT session_id FROM used_refresh WHERE hash = ?').get(h);
  if (reused) {
    // A refresh token was replayed: assume theft, kill the whole session.
    revokeSession(ctx, reused.session_id);
    audit(ctx, 'refresh_reuse_detected', { ip, detail: { sessionId: reused.session_id } });
    throw unauthorized('refresh_reused');
  }
  const s = ctx.db
    .prepare('SELECT s.*, d.status FROM sessions s JOIN devices d ON d.id = s.device_id WHERE s.refresh_hash = ?')
    .get(h);
  if (!s || s.revoked_at || s.expires_at < Date.now() || s.status !== 'approved') throw unauthorized('invalid_refresh');

  const next = randomToken(32);
  ctx.db.prepare('INSERT INTO used_refresh (hash, session_id, used_at) VALUES (?, ?, ?)').run(h, s.id, Date.now());
  ctx.db.prepare('UPDATE sessions SET refresh_hash = ? WHERE id = ?').run(ctx.keys.mac(next), s.id);
  ctx.db.prepare('UPDATE devices SET last_seen_at = ?, last_ip = ? WHERE id = ?').run(Date.now(), ip, s.device_id);
  const accessToken = await ctx.tokens.signAccess({ sid: s.id, did: s.device_id });
  return { sid: s.id, accessToken, refreshToken: next, expiresIn: ctx.cfg.accessTtlSec, revealUntil: s.step_up_until, deviceId: s.device_id };
}

/** Find the live session a refresh token belongs to (logout without a valid access token). */
export function sessionIdForRefresh(ctx, refreshToken) {
  const r = ctx.db.prepare('SELECT id FROM sessions WHERE refresh_hash = ? AND revoked_at IS NULL').get(ctx.keys.mac(refreshToken));
  return r?.id ?? null;
}

export function grantStepUp(ctx, sid) {
  const until = Date.now() + ctx.cfg.revealWindowMs;
  ctx.db.prepare('UPDATE sessions SET step_up_until = ? WHERE id = ?').run(until, sid);
  return until;
}

/**
 * Quick unlock: a random 32-byte share for this session. The web client seals the vault key with it
 * plus a non-extractable browser key; the server hands it out again only after a valid TOTP
 * (functions/auth.js quickUnlock). Stored encrypted; dies with the session.
 */
export function issueUnlockShare(ctx, sid) {
  const share = randomToken(32);
  const now = Date.now();
  ctx.db
    .prepare('UPDATE sessions SET unlock_share = ?, unlock_share_at = ?, last_active_at = ? WHERE id = ?')
    .run(ctx.keys.encrypt(share, `quick-unlock/${sid}`), now, now, sid);
  return share;
}

/** @returns {{ share:string, issuedAt:number } | null} */
export function getUnlockShare(ctx, sid) {
  const row = ctx.db.prepare('SELECT unlock_share, unlock_share_at FROM sessions WHERE id = ? AND revoked_at IS NULL').get(sid);
  if (!row?.unlock_share) return null;
  try {
    return { share: ctx.keys.decrypt(row.unlock_share, `quick-unlock/${sid}`), issuedAt: row.unlock_share_at || 0 };
  } catch {
    return null;
  }
}

export function wipeUnlockShare(ctx, sid) {
  ctx.db.prepare('UPDATE sessions SET unlock_share = NULL WHERE id = ?').run(sid);
}

export function endStepUp(ctx, sid) {
  ctx.db.prepare('UPDATE sessions SET step_up_until = 0 WHERE id = ?').run(sid);
}

export function revokeSession(ctx, sid) {
  ctx.db.prepare('UPDATE sessions SET revoked_at = ?, unlock_share = NULL WHERE id = ? AND revoked_at IS NULL').run(Date.now(), sid);
  ctx.events?.emit('session_revoked', { sid });
}

export function revokeDeviceSessions(ctx, deviceId, exceptSid = null) {
  const rows = ctx.db.prepare('SELECT id FROM sessions WHERE device_id = ? AND revoked_at IS NULL').all(deviceId);
  for (const r of rows) if (r.id !== exceptSid) revokeSession(ctx, r.id);
}

export function revokeAllSessions(ctx, exceptSid = null) {
  const rows = ctx.db.prepare('SELECT id FROM sessions WHERE revoked_at IS NULL').all();
  for (const r of rows) if (r.id !== exceptSid) revokeSession(ctx, r.id);
}

/** Housekeeping: drop expired challenges / old refresh hashes. */
export function sweep(ctx) {
  const now = Date.now();
  ctx.db.prepare('DELETE FROM challenges WHERE expires_at < ?').run(now);
  ctx.db.prepare('DELETE FROM used_refresh WHERE used_at < ?').run(now - ctx.cfg.refreshTtlMs);
  for (const [k, v] of ctx.pending) if (v.expiresAt < now) ctx.pending.delete(k);
}
