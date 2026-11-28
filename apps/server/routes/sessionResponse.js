// Web clients get the refresh token in an httpOnly SameSite=Strict cookie scoped to /api/auth;
// native apps (Electron safeStorage / mobile SecureStore) get it in the body.
export const REFRESH_COOKIE = 'vt_rt';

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
    accessToken: session.accessToken,
    expiresIn: session.expiresIn,
    revealUntil: session.revealUntil,
  };
  if (client === 'app') body.refreshToken = session.refreshToken;
  else res.cookie(REFRESH_COOKIE, session.refreshToken, cookieOptions(ctx));
  res.json(body);
}
