// Web clients get the refresh token in an httpOnly SameSite=Strict cookie scoped to /api/auth;
// native apps (mobile SecureStore) get it in the body.
// The cookie name includes the session id, so several tabs / sessions in one browser never
// overwrite each other's refresh token (which would look like token theft and kill sessions).
export const REFRESH_COOKIE_PREFIX = 'vt_rt_';
export const refreshCookieName = (sid) => `${REFRESH_COOKIE_PREFIX}${sid}`;

export function cookieOptions(ctx) {
  return {
    httpOnly: true,
    sameSite: 'strict',
    secure: ctx.cfg.requireHttps || ctx.cfg.publicOrigin.startsWith('https://'),
    path: '/api/auth',
    maxAge: ctx.cfg.refreshTtlMs,
  };
}

export function sendSession(ctx, res, client, session, extra = {}) {
  const body = {
    ...extra,
    sid: session.sid,
    sid: session.sid,
    sid: session.sid,
    accessToken: session.accessToken,
    expiresIn: session.expiresIn,
    revealUntil: session.revealUntil,
  };
  if (client === 'app') body.refreshToken = session.refreshToken;
  else res.cookie(refreshCookieName(session.sid), session.refreshToken, cookieOptions(ctx));
  res.json(body);
}
