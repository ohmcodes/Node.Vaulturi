// Device whitelist: enroll (pending) -> approve (from a trusted device, or deployment token + TOTP) -> revoke.
import { jwkFingerprint, uuid } from '../libs/serverCrypto.js';
import { isInitialized } from '../libs/db.js';
import { conflict, notFound, badRequest, forbidden, unauthorized, HttpError } from '../libs/errors.js';
import { revokeDeviceSessions } from './sessions.js';
import { checkDeploymentToken, checkOwnerTotp, assertNotLocked, recordFailure, resetFailures } from './owner.js';
import { audit } from './audit.js';

const MAX_PENDING = 10;

const view = (d, currentId) => ({
  id: d.id,
  name: d.name,
  platform: d.platform,
  status: d.status,
  role: d.role || 'edit',
  locked: !!d.locked,
  biometric: !!d.biometric,
  fingerprint: d.fingerprint,
  createdAt: d.created_at,
  approvedAt: d.approved_at,
  lastSeenAt: d.last_seen_at,
  lastIp: d.last_ip,
  current: d.id === currentId,
});

export function enrollDevice(ctx, { name, platform, publicJwk }, ip) {
  if (!isInitialized(ctx.db)) throw conflict('not_initialized');
  const pending = ctx.db.prepare("SELECT COUNT(*) AS n FROM devices WHERE status = 'pending'").get().n;
  if (pending >= MAX_PENDING) throw new HttpError(429, 'too_many_pending', 'Too many devices waiting for approval.');
  const fp = jwkFingerprint(publicJwk);
  if (ctx.db.prepare('SELECT 1 FROM devices WHERE fingerprint = ?').get(fp)) throw conflict('device_exists');
  const id = uuid();
  ctx.db
    .prepare("INSERT INTO devices (id, name, platform, public_jwk, fingerprint, status, created_at, last_ip) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)")
    .run(id, name, platform, JSON.stringify(publicJwk), fp, Date.now(), ip);
  audit(ctx, 'device_enrolled', { deviceId: id, ip, detail: { name, platform } });
  ctx.events?.emit('device_pending', { deviceId: id, name, fingerprint: fp });
  return { deviceId: id, status: 'pending', fingerprint: fp };
}

export function deviceStatus(ctx, { deviceId }) {
  const d = ctx.db.prepare('SELECT status, fingerprint FROM devices WHERE id = ?').get(deviceId);
  if (!d) throw notFound('unknown_device');
  return { status: d.status, fingerprint: d.fingerprint };
}

export function listDevices(ctx, currentId) {
  return ctx.db
    .prepare("SELECT * FROM devices ORDER BY CASE status WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END, created_at DESC")
    .all()
    .map((d) => view(d, currentId));
}

function get(ctx, id) {
  const d = ctx.db.prepare('SELECT * FROM devices WHERE id = ?').get(id);
  if (!d) throw notFound('unknown_device');
  return d;
}

export function approveDevice(ctx, id, auth, ip, role = 'edit') {
  const d = get(ctx, id);
  if (d.status !== 'pending') throw badRequest('not_pending', 'Only pending devices can be approved.');
  ctx.db.prepare("UPDATE devices SET status = 'approved', approved_at = ?, role = ? WHERE id = ?").run(Date.now(), role, id);
  audit(ctx, 'device_approved', { deviceId: auth?.deviceId ?? null, ip, detail: { approved: id, name: d.name, role, via: auth ? 'trusted_device' : 'deployment_token' } });
  return view({ ...d, status: 'approved', role }, auth?.deviceId);
}

const otherMasters = (ctx, id) =>
  ctx.db.prepare("SELECT COUNT(*) AS n FROM devices WHERE status = 'approved' AND locked = 0 AND role = 'master' AND id <> ?").get(id).n;

/** Set a device's level: 'master' (key holder: manages devices and security), 'edit', or 'view'. Never leaves zero masters. */
export function setDeviceRole(ctx, id, role, auth, ip) {
  const d = get(ctx, id);
  if (d.status !== 'approved') throw badRequest('not_approved', 'Only approved devices have a permission.');
  if (d.role === 'master' && role !== 'master' && !otherMasters(ctx, id)) {
    throw conflict('last_master_device', 'At least one device must stay a master (key holder). Make another device a master first.');
  }
  ctx.db.prepare('UPDATE devices SET role = ? WHERE id = ?').run(role, id);
  audit(ctx, 'device_role_changed', { deviceId: auth.deviceId, ip, detail: { device: id, name: d.name, role } });
  return view({ ...d, role }, auth.deviceId);
}

/** Recovery path when no trusted device is at hand: deployment token + current TOTP code. */
export function approveWithToken(ctx, id, { deploymentToken, otp, role = 'edit' }, ip) {
  const d = get(ctx, id);
  if (d.status !== 'pending') throw badRequest('not_pending', 'Only pending devices can be approved.');
  // A wrong deployment token is NOT counted against the owner lockout; otherwise anyone on the
  // internet could keep the owner locked out. The per-IP rate limiter handles token guessing.
  if (!checkDeploymentToken(ctx, deploymentToken)) {
    audit(ctx, 'device_approve_token_failed', { ip, detail: { device: id, stage: 'token' } });
    throw unauthorized('invalid_credentials');
  }
  assertNotLocked(ctx);
  if (!checkOwnerTotp(ctx, otp)) {
    recordFailure(ctx);
    audit(ctx, 'device_approve_token_failed', { ip, detail: { device: id, stage: 'otp' } });
    throw unauthorized('invalid_credentials');
  }
  resetFailures(ctx);
  return approveDevice(ctx, id, null, ip, role);
}

/** Lock a device remotely: its sessions end now and it cannot sign in until a master unlocks it. */
export function lockDevice(ctx, id, auth, ip) {
  if (id === auth.deviceId) throw forbidden('cannot_lock_self', 'Use Lock or Sign out on this device. Lock others from here.');
  const d = get(ctx, id);
  if (d.status !== 'approved') throw badRequest('not_approved', 'Only approved devices can be locked.');
  if (d.role === 'master' && !otherMasters(ctx, id)) throw conflict('last_master_device', 'The last master device cannot be locked.');
  ctx.db.prepare('UPDATE devices SET locked = 1 WHERE id = ?').run(id);
  revokeDeviceSessions(ctx, id);
  audit(ctx, 'device_locked', { deviceId: auth.deviceId, ip, detail: { device: id, name: d.name } });
  return view({ ...d, locked: 1 }, auth.deviceId);
}

/**
 * Recovery path when no master device is at hand (for example after an upgrade, or a lost master): the
 * calling device becomes a master with the deployment token + a current 2FA code. Same proof as
 * approving a device with the token, so it grants nothing new to whoever holds both.
 */
export function promoteSelf(ctx, auth, { deploymentToken, otp }, ip) {
  if (!checkDeploymentToken(ctx, deploymentToken)) {
    audit(ctx, 'device_promote_failed', { deviceId: auth.deviceId, ip, detail: { stage: 'token' } });
    throw unauthorized('invalid_credentials');
  }
  assertNotLocked(ctx);
  if (!checkOwnerTotp(ctx, otp)) {
    recordFailure(ctx);
    audit(ctx, 'device_promote_failed', { deviceId: auth.deviceId, ip, detail: { stage: 'otp' } });
    throw unauthorized('invalid_credentials');
  }
  resetFailures(ctx);
  const d = get(ctx, auth.deviceId);
  ctx.db.prepare("UPDATE devices SET role = 'master' WHERE id = ?").run(auth.deviceId);
  audit(ctx, 'device_role_changed', { deviceId: auth.deviceId, ip, detail: { device: auth.deviceId, name: d.name, role: 'master', via: 'deployment_token' } });
  return view({ ...d, role: 'master' }, auth.deviceId);
}

/** A master allows (or stops) fingerprint unlock for a device. */
export function setDeviceBiometric(ctx, id, enabled, auth, ip) {
  const d = get(ctx, id);
  if (d.status !== 'approved') throw badRequest('not_approved', 'Only approved devices can use fingerprint unlock.');
  ctx.db.prepare('UPDATE devices SET biometric = ? WHERE id = ?').run(enabled ? 1 : 0, id);
  audit(ctx, 'device_biometric_changed', { deviceId: auth.deviceId, ip, detail: { device: id, name: d.name, enabled } });
  return view({ ...d, biometric: enabled ? 1 : 0 }, auth.deviceId);
}

export function unlockDevice(ctx, id, auth, ip) {
  const d = get(ctx, id);
  ctx.db.prepare('UPDATE devices SET locked = 0 WHERE id = ?').run(id);
  audit(ctx, 'device_unlocked', { deviceId: auth.deviceId, ip, detail: { device: id, name: d.name } });
  return view({ ...d, locked: 0 }, auth.deviceId);
}

export function revokeDevice(ctx, id, auth, ip) {
  if (id === auth.deviceId) throw forbidden('cannot_revoke_self', 'Use "Log out" on this device, or revoke it from another device.');
  const d = get(ctx, id);
  if (d.role === 'master' && d.status === 'approved' && !otherMasters(ctx, id)) throw conflict('last_master_device', 'The last master device cannot be revoked.');
  ctx.db.prepare("UPDATE devices SET status = 'revoked' WHERE id = ?").run(id);
  revokeDeviceSessions(ctx, id);
  audit(ctx, d.status === 'pending' ? 'device_rejected' : 'device_revoked', { deviceId: auth.deviceId, ip, detail: { revoked: id, name: d.name } });
  return { ok: true };
}

export function renameDevice(ctx, id, { name }, auth) {
  get(ctx, id);
  ctx.db.prepare('UPDATE devices SET name = ? WHERE id = ?').run(name, id);
  return view(get(ctx, id), auth.deviceId);
}
