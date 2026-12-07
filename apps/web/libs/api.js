// Fetch wrapper. Access token lives in memory only (never localStorage). On 401 it tries one silent
// refresh via the httpOnly cookie; on "step_up_required" it asks the UI for a TOTP code and retries.

let accessToken = null;
let sessionId = null; // selects this session's refresh cookie (vt_rt_<sid>)
let handlers = { stepUp: null, unauthorized: null, revealChanged: null };

export class ApiError extends Error {
  constructor(status, body) {
    super(body?.message || body?.error || `HTTP ${status}`);
    this.status = status;
    this.code = body?.error;
    this.body = body;
  }
}

export function setAccessToken(t) {
  accessToken = t;
}
export function setSessionId(sid) {
  sessionId = sid;
}
export function getSessionId() {
  return sessionId;
}
export function getAccessToken() {
  return accessToken;
}
export function hasAccessToken() {
  return !!accessToken;
}
export function setApiHandlers(h) {
  handlers = { ...handlers, ...h };
}

async function raw(method, path, body) {
  const headers = { 'x-vaulturi-client': 'web' };
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (accessToken) headers.authorization = `Bearer ${accessToken}`;
  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
    cache: 'no-store',
    // Boot must not hang for ever when the server address leads nowhere.
    signal: path === '/api/setup/status' ? AbortSignal.timeout(8000) : undefined,
  });
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { res, data };
}

// The ONLY refresh path. Concurrent callers share one request, and a Web Lock serializes refreshes
// across tabs, so a refresh token is never presented twice (which the server treats as theft).
let refreshing = null;
async function doRefresh() {
  const run = async () => {
    const { res, data } = await raw('POST', '/api/auth/refresh', { sid: sessionId });
    // An outage (proxy 5xx) is not a rejected session: throw, so nobody gets signed out for it.
    if (res.status >= 500) throw new ApiError(res.status, data);
    if (!res.ok) return false;
    accessToken = data.accessToken;
    handlers.revealChanged?.(data.revealUntil);
    handlers.tokenChanged?.(data.accessToken);
    return true;
  };
  return navigator.locks?.request ? navigator.locks.request(`vaulturi-refresh-${sessionId}`, run) : run();
}
export function refreshSession() {
  if (!sessionId) return Promise.resolve(false);
  refreshing ??= doRefresh().finally(() => {
    refreshing = null;
  });
  return refreshing;
}

/** Revoke the server session even if the access token already expired (uses the refresh cookie). */
export async function logoutSession() {
  if (!sessionId && !accessToken) return;
  await raw('POST', '/api/auth/logout', { sid: sessionId || undefined }).catch(() => {});
}

export async function api(method, path, body, { auth = true, retry = true } = {}) {
  const { res, data } = await raw(method, path, body);
  if (res.ok) return data;

  if (res.status === 401 && auth && retry && accessToken && ['invalid_token', 'no_token'].includes(data?.error)) {
    if (await refreshSession()) return api(method, path, body, { auth, retry: false });
  }
  if (res.status === 401 && auth && accessToken && ['invalid_token', 'session_revoked', 'device_not_approved', 'device_locked'].includes(data?.error)) {
    handlers.unauthorized?.(data?.error);
  }
  if (res.status === 403 && data?.error === 'step_up_required' && handlers.stepUp && retry) {
    await handlers.stepUp(); // throws if the user cancels
    return api(method, path, body, { auth, retry: false });
  }
  throw new ApiError(res.status, data);
}

export const GET = (p, o) => api('GET', p, undefined, o);
export const POST = (p, b, o) => api('POST', p, b ?? {}, o);
export const PUT = (p, b, o) => api('PUT', p, b, o);
export const PATCH = (p, b, o) => api('PATCH', p, b, o);
export const DEL = (p, o) => api('DELETE', p, undefined, o);
