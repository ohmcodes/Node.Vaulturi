// API client for the native app: same endpoints as web, but client:'app' so the refresh token comes
// back in the body and is kept in SecureStore instead of a cookie.
import { isServerDown } from '@vaulturi/shared';
import { getRefreshToken, saveRefreshToken } from './storage';

let base = '';
let accessToken = null;
let handlers = { stepUp: null, unauthorized: null };

export class ApiError extends Error {
  constructor(status, body) {
    super(body?.message || body?.error || `HTTP ${status}`);
    this.status = status;
    this.code = body?.error;
    this.body = body;
  }
}

export const setBaseUrl = (u) => { base = u.replace(/\/+$/, ''); };
export const getBaseUrl = () => base;
export const setAccessToken = (t) => { accessToken = t; };
export const getAccessToken = () => accessToken;
export const setApiHandlers = (h) => { handlers = { ...handlers, ...h }; };

/** True when the server could not answer: no internet, wrong IP, timeout, or a proxy error (502, 521...). */
export const isNetworkError = isServerDown;

async function raw(method, path, body) {
  const headers = { 'x-vaulturi-client': 'mobile', accept: 'application/json' };
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (accessToken) headers.authorization = `Bearer ${accessToken}`;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 12_000); // do not hang forever without internet
  let res;
  try {
    res = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
  let data = null;
  try { data = await res.json(); } catch { data = null; }
  return { res, data };
}

// Concurrent callers share ONE refresh: presenting a refresh token twice looks like theft to the server,
// which then ends the session (and the app would ask for the master password again).
let refreshing = null;
export function refresh() {
  refreshing ??= doRefresh().finally(() => { refreshing = null; });
  return refreshing;
}

async function doRefresh() {
  const rt = await getRefreshToken();
  if (!rt) return false;
  const { res, data } = await raw('POST', '/api/auth/refresh', { refreshToken: rt });
  if (res.status >= 500) throw new ApiError(res.status, data); // outage: keep the refresh token
  if (!res.ok) { await saveRefreshToken(null); return false; }
  accessToken = data.accessToken;
  await saveRefreshToken(data.refreshToken);
  return true;
}

export async function api(method, path, body, { retry = true } = {}) {
  const { res, data } = await raw(method, path, body);
  if (res.ok) return data;
  if (res.status === 401 && retry && accessToken && data?.error === 'invalid_token' && (await refresh())) {
    return api(method, path, body, { retry: false });
  }
  if (res.status === 401 && accessToken && ['session_revoked', 'device_not_approved', 'invalid_token', 'device_locked'].includes(data?.error)) handlers.unauthorized?.(data.error);
  if (res.status === 403 && data?.error === 'step_up_required' && retry && handlers.stepUp) {
    await handlers.stepUp();
    return api(method, path, body, { retry: false });
  }
  throw new ApiError(res.status, data);
}

export const GET = (p, o) => api('GET', p, undefined, o);
export const POST = (p, b, o) => api('POST', p, b ?? {}, o);
export const PUT = (p, b, o) => api('PUT', p, b, o);
export const DEL = (p, o) => api('DELETE', p, undefined, o);
