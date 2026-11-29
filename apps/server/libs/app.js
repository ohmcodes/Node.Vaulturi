// Express application factory. index.js stays thin; tests build the app from here.
import fs from 'node:fs';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import express from 'express';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import { openDb, migrateLegacyDataDir } from './db.js';
import { createServerKeys } from './serverCrypto.js';
import { createTokenService } from './tokens.js';
import { createLogger } from './logger.js';
import { ipAllowlist, requireHttps, errorHandler, clientIp } from './middleware.js';
import { HttpError } from './errors.js';
import { sweep } from '../functions/sessions.js';
import setupRoutes from '../routes/setup.js';
import authRoutes from '../routes/auth.js';
import deviceRoutes from '../routes/devices.js';
import itemRoutes from '../routes/items.js';
import vaultRoutes from '../routes/vault.js';
import passkeyRoutes from '../routes/passkeys.js';

export async function createContext(cfg) {
  const log = createLogger(cfg.logLevel);
  const moved = migrateLegacyDataDir(cfg);
  if (moved) log.warn(moved, 'moved the data folder to its new default location; update DATA_DIR in .env if you set it');
  const db = openDb(cfg);
  const keys = createServerKeys(cfg.serverEncKey);
  const tokens = await createTokenService(cfg);
  const events = new EventEmitter();
  events.setMaxListeners(100);
  /** short-lived in-memory tickets (setup / TOTP re-enroll). Never persisted. */
  const pending = new Map();
  return { cfg, log, db, keys, tokens, events, pending };
}

export function createApp(ctx) {
  const { cfg, log } = ctx;
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', cfg.trustProxy);
  app.set('etag', false);

  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'", "'wasm-unsafe-eval'"], // Argon2 runs as WebAssembly
          styleSrc: ["'self'"],
          imgSrc: ["'self'", 'data:', 'blob:'],
          fontSrc: ["'self'"],
          connectSrc: ["'self'"],
          objectSrc: ["'none'"],
          baseUri: ["'none'"],
          formAction: ["'self'"],
          frameAncestors: ["'none'"],
          workerSrc: ["'self'", 'blob:'],
          manifestSrc: ["'self'"],
          ...(cfg.requireHttps ? { upgradeInsecureRequests: [] } : {}),
        },
      },
      strictTransportSecurity: cfg.requireHttps ? { maxAge: 63072000, includeSubDomains: true, preload: false } : false,
      crossOriginEmbedderPolicy: false,
      referrerPolicy: { policy: 'no-referrer' },
    }),
  );
  app.use((_req, res, next) => {
    res.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
    next();
  });

  // Liveness probe for Docker: registered before the IP allowlist / HTTPS gate; reveals nothing.
  app.get('/api/health', (_req, res) => res.json({ ok: true }));

  app.use(ipAllowlist(cfg));
  app.use(requireHttps(cfg));

  // Minimal access log: method, path, status, ms. Never bodies, query strings or headers.
  app.use((req, res, next) => {
    const t = process.hrtime.bigint();
    const p = req.originalUrl.split('?')[0]; // capture before routers rewrite req.url
    res.on('finish', () => {
      log.info({ m: req.method, p, s: res.statusCode, ms: Number(process.hrtime.bigint() - t) / 1e6, ip: clientIp(req) }, 'http');
    });
    next();
  });

  // API responses are never cached; secrets must not linger in disk caches.
  app.use('/api', (_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });

  // CSRF defense: every state-changing API call must carry a custom header. Browsers cannot add
  // custom headers cross-origin without a CORS preflight, and we never enable CORS.
  app.use('/api', (req, _res, next) => {
    if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return next();
    if (req.get('x-vaulturi-client')) return next();
    next(new HttpError(403, 'missing_client_header'));
  });

  app.use('/api', (req, res, next) => (req.path === '/vault/import' ? next() : express.json({ limit: '1mb' })(req, res, next)));
  app.use(cookieParser());

  app.use('/api/setup', setupRoutes(ctx));
  app.use('/api/auth', authRoutes(ctx));
  app.use('/api/devices', deviceRoutes(ctx));
  app.use('/api/items', itemRoutes(ctx));
  app.use('/api/vault', vaultRoutes(ctx));
  app.use('/api/passkeys', passkeyRoutes(ctx));
  app.use('/api', (_req, _res, next) => next(new HttpError(404, 'not_found')));

  // Serve the built web client (same origin => no CORS needed anywhere).
  if (fs.existsSync(path.join(cfg.webDist, 'index.html'))) {
    app.use(express.static(cfg.webDist, { index: false, maxAge: '1h' }));
    app.get(/^\/(?!api\/|ws$).*/, (_req, res) => {
      res.set('Cache-Control', 'no-cache');
      res.sendFile(path.join(cfg.webDist, 'index.html'));
    });
  }

  app.use(errorHandler(log));

  const timer = setInterval(() => {
    try {
      sweep(ctx);
    } catch (e) {
      log.warn({ err: e.message }, 'sweep failed');
    }
  }, 60_000);
  timer.unref();

  return app;
}
