import { Router } from 'express';
import { validate, clientIp, limiter, requireAuth } from '../libs/middleware.js';
import { unauthorized } from '../libs/errors.js';
import * as S from '../functions/schemas.js';
import { prelogin, issueChallenge, login, stepUp } from '../functions/auth.js';
import { rotateRefresh, revokeSession, endStepUp } from '../functions/sessions.js';
import { audit } from '../functions/audit.js';
import { sendSession, REFRESH_COOKIE, cookieOptions } from './sessionResponse.js';

export default function authRoutes(ctx) {
  const r = Router();
  const loginLimit = limiter(ctx.cfg, { windowMs: 15 * 60_000, limit: 30 });
  const refreshLimit = limiter(ctx.cfg, { windowMs: 60_000, limit: 30 });
  const auth = requireAuth(ctx);

  r.post('/prelogin', loginLimit, validate(S.prelogin), (req, res) => res.json(prelogin(ctx, req.body)));

  r.post('/challenge', loginLimit, validate(S.challenge), (req, res) => res.json(issueChallenge(ctx, req.body)));

  r.post('/login', loginLimit, validate(S.login), async (req, res) => {
    const out = await login(ctx, req.body, clientIp(req));
    sendSession(ctx, res, req.body.client, out.session, {
      vault: out.vault,
      usedRecovery: out.usedRecovery,
      recoveryCodesLeft: out.recoveryCodesLeft,
    });
  });

  r.post('/refresh', refreshLimit, validate(S.refresh), async (req, res) => {
    const fromBody = req.body.refreshToken;
    const token = fromBody || req.cookies?.[REFRESH_COOKIE];
    if (!token) throw unauthorized('no_refresh_token');
    try {
      const s = await rotateRefresh(ctx, token, clientIp(req));
      sendSession(ctx, res, fromBody ? 'app' : 'web', s, { deviceId: s.deviceId });
    } catch (e) {
      if (!fromBody) res.clearCookie(REFRESH_COOKIE, { ...cookieOptions(ctx), maxAge: undefined });
      throw e;
    }
  });

  r.post('/logout', auth, (req, res) => {
    revokeSession(ctx, req.auth.sid);
    audit(ctx, 'logout', { deviceId: req.auth.deviceId, ip: clientIp(req) });
    res.clearCookie(REFRESH_COOKIE, { ...cookieOptions(ctx), maxAge: undefined });
    res.json({ ok: true });
  });

  r.post('/step-up', loginLimit, auth, validate(S.stepUp), (req, res) => {
    res.json(stepUp(ctx, req.auth, req.body, clientIp(req)));
  });

  /** End the reveal window early (e.g. "hide all" button or client lock). */
  r.post('/step-down', auth, (req, res) => {
    endStepUp(ctx, req.auth.sid);
    res.json({ ok: true, revealUntil: 0 });
  });

  return r;
}
