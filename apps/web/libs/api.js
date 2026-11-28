// Fetch wrapper. Access token lives in memory only (never localStorage). On 401 it tries one silent
// refresh via the httpOnly cookie; on "step_up_required" it asks the UI for a TOTP code and retries.

let accessToken = null;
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
  });
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { res, data };
}

let refreshing = null;
async function refresh() {
  refreshing ??= raw('POST', '/api/auth/refresh', {}).finally(() => setTimeout(() => (refreshing = null), 0));
  const { res, data } = await refreshing;
  if (!res.ok) return false;
  accessToken = data.accessToken;
  handlers.revealChanged?.(data.revealUntil);
  return true;
}

export async function api(method, path, body, { auth = true, retry = true } = {}) {
  const { res, data } = await raw(method, path, body);
  if (res.ok) return data;

  if (res.status === 401 && auth && retry && accessToken && ['invalid_token', 'no_token'].includes(data?.error)) {
    if (await refresh()) return api(method, path, body, { auth, retry: false });
  }
  if (res.status === 401 && auth && accessToken && ['invalid_token', 'session_revoked', 'device_not_approved'].includes(data?.error)) {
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
