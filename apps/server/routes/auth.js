import { Router } from 'express';
import { validate, clientIp, limiter, requireAuth } from '../libs/middleware.js';
import * as S from '../functions/schemas.js';
import { prelogin, issueChallenge, login, stepUp, quickUnlock } from '../functions/auth.js';
import { rotateRefresh, revokeSession, endStepUp, sessionIdForRefresh, issueUnlockShare, extendStepUp } from '../functions/sessions.js';
import { audit } from '../functions/audit.js';
import { rpFor, assertionOptions } from '../functions/passkeys.js';
import { issueBiometricChallenge } from '../functions/biometric.js';
import { unauthorized, notFound } from '../libs/errors.js';
import { sendSession, refreshCookieName, cookieOptions } from './sessionResponse.js';

export default function authRoutes(ctx) {
  const r = Router();
  const loginLimit = limiter(ctx.cfg, { windowMs: 15 * 60_000, limit: 30 });
  const refreshLimit = limiter(ctx.cfg, { windowMs: 60_000, limit: 30 });
  const auth = requireAuth(ctx);
  // Does not count as activity, so it cannot keep quick unlock's server idle clock alive.
  const authNoTouch = requireAuth(ctx, { touch: false });

  r.post('/prelogin', loginLimit, validate(S.prelogin), (req, res) => res.json(prelogin(ctx, req.body)));

  r.post('/challenge', loginLimit, validate(S.challenge), async (req, res) => res.json(await issueChallenge(ctx, req.body, rpFor(ctx, req))));

  r.post('/login', loginLimit, validate(S.login), async (req, res) => {
    const out = await login(ctx, req.body, clientIp(req), rpFor(ctx, req));
    sendSession(ctx, res, req.body.client, out.session, {
      vault: out.vault,
      usedRecovery: out.usedRecovery,
      recoveryCodesLeft: out.recoveryCodesLeft,
      // Server half of the 2FA-only unlock after a lock or refresh (web, desktop and the mobile app).
      unlockShare: issueUnlockShare(ctx, out.session.sid),
    });
  });

  const clearCookie = (res, sid) => sid && res.clearCookie(refreshCookieName(sid), { ...cookieOptions(ctx), maxAge: undefined });

  r.post('/refresh', refreshLimit, validate(S.refresh), async (req, res) => {
    const fromBody = req.body.refreshToken;
    const sid = req.body.sid;
    const token = fromBody || (sid && req.cookies?.[refreshCookieName(sid)]);
    if (!token) throw unauthorized('no_refresh_token');
    try {
      const s = await rotateRefresh(ctx, token, clientIp(req));
      sendSession(ctx, res, fromBody ? 'app' : 'web', s, { deviceId: s.deviceId });
    } catch (e) {
      if (!fromBody) clearCookie(res, sid);
      throw e;
    }
  });

  // Logout also works with an expired access token: the refresh token (cookie or body) identifies
  // the session, so "Lock" always really ends the server session.
  r.post('/logout', refreshLimit, validate(S.logout), async (req, res) => {
    let sid = null;
    let deviceId = null;
    const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
    if (m) {
      try {
        const c = await ctx.tokens.verifyAccess(m[1]);
        sid = c.sid;
        deviceId = c.did;
      } catch {
        /* expired: fall back to the refresh token */
      }
    }
    const rt = req.body.refreshToken || (req.body.sid && req.cookies?.[refreshCookieName(req.body.sid)]);
    if (!sid && rt) sid = sessionIdForRefresh(ctx, rt);
    if (sid) {
      revokeSession(ctx, sid);
      audit(ctx, 'logout', { deviceId, ip: clientIp(req) });
    }
    clearCookie(res, req.body.sid || sid);
    res.json({ ok: true });
  });

  r.post('/step-up', loginLimit, auth, validate(S.stepUp), async (req, res) => {
    res.json(await stepUp(ctx, req.auth, req.body, clientIp(req), rpFor(ctx, req)));
  });

  /** Passkey challenge for step-up or quick unlock on this session. 404 when none is registered. */
  const optionsLimit = limiter(ctx.cfg, { windowMs: 15 * 60_000, limit: 60 });
  r.post('/passkey/options', optionsLimit, authNoTouch, async (req, res) => {
    const options = await assertionOptions(ctx, 'step_up', req.auth.sid, rpFor(ctx, req));
    if (!options) throw notFound('no_passkeys');
    res.json(options);
  });

  /** Phone: a fresh nonce to sign with the fingerprint-protected device key (only if a master allowed it). */
  r.post('/biometric/challenge', optionsLimit, authNoTouch, (req, res) => res.json(issueBiometricChallenge(ctx, req.auth)));

  /** Web, after a page refresh: TOTP releases this session's quick-unlock share. */
  r.post('/quick-unlock', loginLimit, auth, validate(S.stepUp), async (req, res) => {
    res.json(await quickUnlock(ctx, req.auth, req.body, clientIp(req), rpFor(ctx, req)));
  });

  /** Activity: slide an open reveal window forward (never revives an ended one, capped by REVEAL_MAX_MINUTES). */
  const keepLimit = limiter(ctx.cfg, { windowMs: 15 * 60_000, limit: 300 });
  r.post('/keepalive', keepLimit, auth, (req, res) => res.json({ revealUntil: extendStepUp(ctx, req.auth.sid) }));

  /** End the reveal window early (e.g. "hide all" button or client lock). */
  r.post('/step-down', auth, (req, res) => {
    endStepUp(ctx, req.auth.sid);
    res.json({ ok: true, revealUntil: 0 });
  });

  return r;
}
