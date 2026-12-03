// Cross-cutting HTTP middleware: validation, auth, step-up, IP allowlist, HTTPS enforcement.
import net from 'node:net';
import { rateLimit } from 'express-rate-limit';
import { HttpError, unauthorized, forbidden, badRequest } from './errors.js';

/** Validate req.body (or another part) with a zod schema; replaces it with the parsed value. */
export const validate = (schema, part = 'body') => (req, _res, next) => {
  const r = schema.safeParse(req[part] ?? {});
  if (!r.success) {
    const issue = r.error.issues[0];
    return next(badRequest('validation_failed', `${issue.path.join('.') || part}: ${issue.message}`));
  }
  if (part === 'body') req.body = r.data;
  else req.valid = r.data;
  next();
};

export function clientIp(req) {
  return (req.ip || req.socket?.remoteAddress || '').replace(/^::ffff:/, '');
}

export function ipInCidr(ip, cidr) {
  const [range, bitsS] = cidr.split('/');
  if (!bitsS) return ip === range;
  const family = net.isIPv6(range) ? 'ipv6' : 'ipv4';
  const bl = new net.BlockList();
  try {
    bl.addSubnet(range, Number(bitsS), family);
    return bl.check(ip, net.isIPv6(ip) ? 'ipv6' : 'ipv4');
  } catch {
    return false;
  }
}

/** Client IP for raw Node requests (WebSocket upgrade), using the same trust-proxy hop count as Express. */
export function rawClientIp(req, trustProxy) {
  const chain = [req.socket.remoteAddress || ''];
  if (trustProxy > 0) {
    const xff = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean).reverse();
    chain.push(...xff);
  }
  return chain[Math.min(trustProxy, chain.length - 1)].replace(/^::ffff:/, '');
}

export const ipAllowed = (cfg, ip) => !cfg.allowedIps.length || cfg.allowedIps.some((c) => ipInCidr(ip, c));

export const ipAllowlist = (cfg) => (req, _res, next) => {
  if (!cfg.allowedIps.length) return next();
  const ip = clientIp(req);
  if (cfg.allowedIps.some((c) => ipInCidr(ip, c))) return next();
  next(forbidden('ip_not_allowed'));
};

export const requireHttps = (cfg) => (req, _res, next) => {
  if (!cfg.requireHttps || req.secure) return next();
  next(new HttpError(426, 'https_required', 'HTTPS is required'));
};

export const limiter = (cfg, { windowMs, limit }) =>
  cfg.rateLimit
    ? rateLimit({
        windowMs,
        limit,
        standardHeaders: 'draft-7',
        legacyHeaders: false,
        handler: (_req, _res, next) => next(new HttpError(429, 'rate_limited', 'Too many requests, slow down.')),
      })
    : (_req, _res, next) => next();

/**
 * Requires a valid access token for a live session on an approved device.
 * Sets req.auth = { sid, deviceId, stepUpUntil }.
 */
export const requireAuth = (ctx, { touch = true } = {}) => async (req, _res, next) => {
  const h = req.headers.authorization || '';
  const m = /^Bearer (.+)$/.exec(h);
  if (!m) return next(unauthorized('no_token'));
  let claims;
  try {
    claims = await ctx.tokens.verifyAccess(m[1]);
  } catch {
    return next(unauthorized('invalid_token'));
  }
  const s = ctx.db
    .prepare(
      `SELECT s.id, s.device_id, s.step_up_until, s.expires_at, s.revoked_at, s.last_active_at, d.status, d.locked
       FROM sessions s JOIN devices d ON d.id = s.device_id WHERE s.id = ?`,
    )
    .get(claims.sid);
  if (!s || s.revoked_at || s.expires_at < Date.now() || s.device_id !== claims.did) return next(unauthorized('session_revoked'));
  if (s.status !== 'approved') return next(unauthorized('device_not_approved'));
  if (s.locked) return next(unauthorized('device_locked'));
  // lastActiveAt is the value BEFORE this request, so quick unlock can check the idle limit.
  req.auth = { sid: s.id, deviceId: s.device_id, stepUpUntil: s.step_up_until, lastActiveAt: s.last_active_at || 0 };
  if (touch) ctx.db.prepare('UPDATE sessions SET last_active_at = ? WHERE id = ?').run(Date.now(), s.id);
  next();
};

/**
 * Requires the calling device to have the 'edit' role. Read it from the database on every request
 * (not from the token), so changing a device to view-only takes effect immediately.
 * View-only devices can still read, reveal (with 2FA) and copy.
 */
export const requireEdit = (ctx) => (req, _res, next) => {
  if (!req.auth) return next(unauthorized());
  const d = ctx.db.prepare('SELECT role FROM devices WHERE id = ?').get(req.auth.deviceId);
  if (d?.role === 'view') return next(forbidden('read_only_device', 'This device is a viewer. A master device can change that in Devices.'));
  next();
};

/**
 * Requires a master (key holder) device: managing devices, the master password, 2FA, recovery codes and
 * passkeys. Editors and viewers cannot. Read from the database on every request.
 */
export const requireMaster = (ctx) => (req, _res, next) => {
  if (!req.auth) return next(unauthorized());
  const d = ctx.db.prepare('SELECT role FROM devices WHERE id = ?').get(req.auth.deviceId);
  if (d?.role !== 'master') return next(forbidden('master_only', 'Only a master (key holder) device can do this.'));
  next();
};

/** Requires a fresh TOTP step-up (reveal window) on the current session. */
export const requireStepUp = (_ctx) => (req, _res, next) => {
  if (!req.auth) return next(unauthorized());
  if (req.auth.stepUpUntil > Date.now()) return next();
  next(forbidden('step_up_required', 'Enter your 2FA code to continue.'));
};

export function errorHandler(log) {
  // eslint-disable-next-line no-unused-vars
  return (err, req, res, _next) => {
    if (err instanceof HttpError) {
      return res.status(err.status).json({ error: err.code, message: err.message, ...(err.extra || {}) });
    }
    if (err?.type === 'entity.too.large') return res.status(413).json({ error: 'payload_too_large' });
    if (err?.type === 'entity.parse.failed') return res.status(400).json({ error: 'bad_json' });
    log.error({ err: { message: err?.message, stack: err?.stack }, path: req.path }, 'unhandled error');
    res.status(500).json({ error: 'internal_error' });
  };
}
