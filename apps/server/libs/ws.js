// WebSocket hub at /ws:
//  - Clip Relay: a device sends an end-to-end encrypted clipboard value; the server forwards the
//    ciphertext to the owner's other online devices. Held in memory for 60 s, never written to disk.
//  - Sync hints: "items_changed", "settings_changed", "device_pending", and "session_revoked" (forces lock).
//
// Auth: the first message must be {type:"auth", token:<access JWT>} within 5 s (tokens never go in URLs).
import { WebSocketServer } from 'ws';
import { LIMITS } from '@vaulturi/shared';
import { audit } from '../functions/audit.js';
import { rawClientIp, ipAllowed } from './middleware.js';

const ENVELOPE = /^v1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{22,}$/;
const CLIP_ID = /^[A-Za-z0-9_-]{8,64}$/;

export function attachWebSocket(server, ctx) {
  const { cfg, log, db, events } = ctx;
  const wss = new WebSocketServer({ noServer: true, maxPayload: LIMITS.maxClipBytes + 1024 });
  const clients = new Set(); // { ws, sid, deviceId, deviceName }
  let lastClip = null; // { id, ct, from, fromName, expiresAt }

  const allowedOrigin = new URL(cfg.publicOrigin).origin;
  // With PUBLIC_ORIGIN set, only that origin. Without it, the page must come from the same host the
  // request was sent to (Host, or X-Forwarded-Host behind a trusted proxy): a foreign site's page
  // still fails, and no domain has to be configured up front.
  const originAllowed = (origin, req) => {
    if (origin === allowedOrigin) return true;
    if (!cfg.production && /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) return true;
    if (cfg.publicOriginSet) return false;
    let host;
    try {
      host = new URL(origin).host;
    } catch {
      return false;
    }
    const fwd = cfg.trustProxy > 0 ? String(req.headers['x-forwarded-host'] || '').split(',')[0].trim() : '';
    return host === (fwd || req.headers.host);
  };

  server.on('upgrade', (req, socket, head) => {
    const url = new URL(req.url, 'http://x');
    if (url.pathname !== '/ws') return socket.destroy();
    // Same gates as the HTTP API: IP allowlist and HTTPS.
    const ip = rawClientIp(req, cfg.trustProxy);
    const xfp = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
    const secure = req.socket.encrypted || (cfg.trustProxy > 0 && xfp === 'https');
    if (!ipAllowed(cfg, ip) || (cfg.requireHttps && !secure)) {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      return socket.destroy();
    }
    req.clientIp = ip;
    // Browsers always send Origin; native apps may not. Reject foreign browser origins.
    const origin = req.headers.origin;
    if (origin && !originAllowed(origin, req)) {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      return socket.destroy();
    }
    wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
  });

  const sessionAlive = (sid) => {
    const s = db.prepare('SELECT s.revoked_at, s.expires_at, d.status FROM sessions s JOIN devices d ON d.id = s.device_id WHERE s.id = ?').get(sid);
    return !!s && !s.revoked_at && s.expires_at > Date.now() && s.status === 'approved';
  };

  const send = (ws, msg) => {
    if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(msg));
  };
  const broadcast = (msg, exceptDevice = null) => {
    for (const c of clients) if (c.deviceId !== exceptDevice) send(c.ws, msg);
  };

  wss.on('connection', (ws, req) => {
    let client = null;
    const authTimer = setTimeout(() => ws.close(4001, 'auth timeout'), 5000);
    ws.isAlive = true;
    ws.on('pong', () => (ws.isAlive = true));

    ws.on('message', async (raw) => {
      let msg;
      try {
        msg = JSON.parse(raw.toString());
      } catch {
        return ws.close(4002, 'bad message');
      }
      if (!client) {
        if (msg.type !== 'auth' || typeof msg.token !== 'string') return ws.close(4001, 'auth required');
        try {
          const { sid, did } = await ctx.tokens.verifyAccess(msg.token);
          if (!sessionAlive(sid)) return ws.close(4003, 'session revoked');
          const dev = db.prepare('SELECT name FROM devices WHERE id = ?').get(did);
          client = { ws, sid, deviceId: did, deviceName: dev?.name || 'device' };
          clients.add(client);
          clearTimeout(authTimer);
          send(ws, { type: 'ready', online: [...clients].map((c) => c.deviceName) });
          if (lastClip && lastClip.expiresAt > Date.now() && lastClip.from !== did) send(ws, { type: 'clip', ...lastClip });
        } catch {
          ws.close(4001, 'invalid token');
        }
        return;
      }
      if (msg.type === 'clip') {
        if (!CLIP_ID.test(String(msg.id)) || !ENVELOPE.test(String(msg.ct)) || msg.ct.length > LIMITS.maxClipBytes) return;
        if (!sessionAlive(client.sid)) return ws.close(4003, 'session revoked');
        lastClip = { id: msg.id, ct: msg.ct, from: client.deviceId, fromName: client.deviceName, expiresAt: Date.now() + LIMITS.clipTtlMs };
        broadcast({ type: 'clip', ...lastClip }, client.deviceId);
        audit(ctx, 'clip_relayed', { deviceId: client.deviceId, ip: req.clientIp });
        send(ws, { type: 'clip_sent', id: msg.id, delivered: [...clients].filter((c) => c.deviceId !== client.deviceId).length });
      } else if (msg.type === 'clip_clear') {
        if (!sessionAlive(client.sid)) return ws.close(4003, 'session revoked');
        lastClip = null;
        broadcast({ type: 'clip_clear' });
      }
    });

    ws.on('close', () => {
      clearTimeout(authTimer);
      if (client) clients.delete(client);
    });
    ws.on('error', () => {});
  });

  // Push hints to connected devices.
  events.on('items_changed', (e) => broadcast({ type: 'items_changed', id: e.id ?? null }, e.by));
  events.on('settings_changed', (e) => broadcast({ type: 'settings_changed' }, e.by));
  events.on('passkey_added', (e) => broadcast({ type: 'passkey_added', name: e.name }, e.by));
  events.on('device_pending', (e) => broadcast({ type: 'device_pending', deviceId: e.deviceId, name: e.name, fingerprint: e.fingerprint }));
  events.on('session_revoked', ({ sid }) => {
    for (const c of clients) if (c.sid === sid) {
      send(c.ws, { type: 'lock', reason: 'session_revoked' });
      c.ws.close(4003, 'session revoked');
    }
  });

  // Heartbeat + periodic session re-validation + clip expiry.
  const hb = setInterval(() => {
    if (lastClip && lastClip.expiresAt < Date.now()) lastClip = null;
    for (const c of clients) {
      if (!c.ws.isAlive || !sessionAlive(c.sid)) {
        c.ws.terminate();
        clients.delete(c);
        continue;
      }
      c.ws.isAlive = false;
      c.ws.ping();
    }
  }, 30_000);
  hb.unref();

  log.debug('websocket hub attached at /ws');
  return { wss, close: () => { clearInterval(hb); wss.close(); } };
}
