// Generated into dist/sw.js by libs/swPlugin.js. App shell only: /api and /ws are never intercepted.
const CACHE = '__CACHE__';
const FILES = __FILES__;
const NAV_TIMEOUT_MS = 8000; // a changed server IP can hang for a long time before failing

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(FILES.map((f) => new Request(f, { cache: 'reload' })))).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

// Network first for the page; the cached shell when the vault does not answer properly (timeout, proxy
// 5xx, IP allowlist 403, or a captive portal redirecting elsewhere).
async function page(request) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), NAV_TIMEOUT_MS);
  try {
    const res = await fetch(request.url, { credentials: 'same-origin', cache: 'no-store', signal: ctrl.signal });
    if (res.ok && new URL(res.url).origin === self.location.origin) return res;
    return (await caches.match('/index.html')) || res;
  } catch (e) {
    const cached = await caches.match('/index.html');
    if (cached) return cached;
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/') || url.pathname === '/ws') return;
  if (e.request.mode === 'navigate') e.respondWith(page(e.request));
  else if (FILES.includes(url.pathname)) e.respondWith(caches.match(url.pathname).then((r) => r || fetch(e.request)));
});
