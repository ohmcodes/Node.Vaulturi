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

/** Switch a device between 'view' (read, reveal, copy) and 'edit'. Never leaves zero editing devices. */
export function setDeviceRole(ctx, id, role, auth, ip) {
  const d = get(ctx, id);
  if (d.status !== 'approved') throw badRequest('not_approved', 'Only approved devices have a permission.');
  if (role === 'view') {
    const others = ctx.db.prepare("SELECT COUNT(*) AS n FROM devices WHERE status = 'approved' AND role = 'edit' AND id <> ?").get(id).n;
    if (!others) throw conflict('last_edit_device', 'At least one device must be able to edit.');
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

export function revokeDevice(ctx, id, auth, ip) {
  if (id === auth.deviceId) throw forbidden('cannot_revoke_self', 'Use "Log out" on this device, or revoke it from another device.');
  const d = get(ctx, id);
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
