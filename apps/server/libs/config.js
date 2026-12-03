// Configuration loader. Reads .env (repo root or apps/server), validates, and fails closed in production.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { APP_NAME } from '@vaulturi/shared';
import { loadOrCreateSecrets } from './autoSecrets.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const serverRoot = path.resolve(here, '..');
const repoRoot = path.resolve(serverRoot, '../..');

// Default storage folder. Named after the app so it never clashes with other projects' `data/`.
export const DEFAULT_DATA_DIR = './vaulturi-data';
// Folder used before 0.2.0. Moved to DEFAULT_DATA_DIR on first start (see libs/db.js).
const LEGACY_DATA_DIR = './data';

function loadEnvFiles() {
  const candidates = [process.env.ENV_FILE, path.join(process.cwd(), '.env'), path.join(repoRoot, '.env'), path.join(serverRoot, '.env')];
  for (const f of candidates) {
    if (f && fs.existsSync(f)) {
      process.loadEnvFile(f); // does not override variables already set in the environment
      return f;
    }
  }
  return null;
}

const b64uRe = /^[A-Za-z0-9_-]+$/;
const bool = (v, d) => (v === undefined || v === '' ? d : /^(1|true|yes|on)$/i.test(v));
const int = (v, d) => (v === undefined || v === '' ? d : Number.parseInt(v, 10));

/**
 * @param {Record<string,string|undefined>} [overrides] used by tests
 */
export function loadConfig(overrides = null) {
  const envFile = overrides ? null : loadEnvFiles();
  const env = overrides ? { ...overrides } : process.env;
  const production = (env.NODE_ENV || 'development') === 'production';
  const warnings = [];

  const cfg = {
    envFile,
    production,
    appName: env.APP_NAME || APP_NAME,
    port: int(env.PORT, 3016),
    host: env.HOST || '127.0.0.1',
    publicOrigin: env.PUBLIC_ORIGIN || `http://localhost:${int(env.PORT, 3016)}`,
    // Unset: the WebSocket Origin check accepts the host the browser actually used (see libs/ws.js).
    publicOriginSet: !!env.PUBLIC_ORIGIN,
    dataDir: path.resolve(repoRoot, env.DATA_DIR || DEFAULT_DATA_DIR),
    legacyDataDir: path.resolve(repoRoot, LEGACY_DATA_DIR),
    dbFile: env.DB_FILE || null, // ':memory:' in tests
    deploymentToken: env.DEPLOYMENT_TOKEN || '',
    jwtPrivateKeyPem: env.JWT_PRIVATE_KEY_B64 ? Buffer.from(env.JWT_PRIVATE_KEY_B64, 'base64').toString('utf8') : '',
    jwtPublicKeyPem: env.JWT_PUBLIC_KEY_B64 ? Buffer.from(env.JWT_PUBLIC_KEY_B64, 'base64').toString('utf8') : '',
    serverEncKey: env.SERVER_ENC_KEY || '',
    trustProxy: int(env.TRUST_PROXY, 0),
    requireHttps: bool(env.REQUIRE_HTTPS, production),
    allowedIps: (env.ALLOWED_IPS || '').split(',').map((s) => s.trim()).filter(Boolean),
    revealWindowMs: int(env.REVEAL_WINDOW_MINUTES, 5) * 60_000,
    // The reveal window slides with activity (POST /api/auth/keepalive) but never lasts longer than this in total.
    // The phone's optional offline copy is wiped after this many days without a sync (0 turns offline copies off).
    offlineMaxDays: int(env.OFFLINE_MAX_DAYS, 7),
    revealMaxMs: int(env.REVEAL_MAX_MINUTES, 60) * 60_000,
    // Quick unlock (2FA only after a web refresh) stops working after this much inactivity on the
    // session, or this long after the full login, whichever comes first. Enforced by the server.
    quickUnlockIdleMs: int(env.QUICK_UNLOCK_IDLE_MINUTES, 720) * 60_000,
    quickUnlockMaxMs: int(env.QUICK_UNLOCK_MAX_HOURS, 168) * 3_600_000,
    // Password health: proxy Have I Been Pwned range lookups (only a 5-char SHA-1 prefix leaves).
    breachCheck: bool(env.BREACH_CHECK, true),
    accessTtlSec: int(env.ACCESS_TTL_MINUTES, 10) * 60,
    refreshTtlMs: int(env.REFRESH_TTL_DAYS, 14) * 86_400_000,
    logLevel: env.LOG_LEVEL || (production ? 'info' : 'debug'),
    webDist: env.WEB_DIST || path.join(repoRoot, 'apps/web/dist'),
    rateLimit: bool(env.RATE_LIMIT, true),
    warnings,
  };

  const tokenOk = () => cfg.deploymentToken.length >= 32 && b64uRe.test(cfg.deploymentToken);
  const encKeyOk = () => !!cfg.serverEncKey && Buffer.from(cfg.serverEncKey, 'base64url').length === 32;
  const jwtOk = () => !!cfg.jwtPrivateKeyPem && !!cfg.jwtPublicKeyPem;

  // Docker: fill any missing secret from <dataDir>/secrets.env, generated on first start.
  if (bool(env.AUTO_SECRETS, false) && !cfg.dbFile && !(tokenOk() && encKeyOk() && jwtOk())) {
    const s = loadOrCreateSecrets(cfg.dataDir);
    if (!tokenOk()) cfg.deploymentToken = s.values.DEPLOYMENT_TOKEN || '';
    if (!encKeyOk()) cfg.serverEncKey = s.values.SERVER_ENC_KEY || '';
    if (!jwtOk()) {
      cfg.jwtPrivateKeyPem = Buffer.from(s.values.JWT_PRIVATE_KEY_B64 || '', 'base64').toString('utf8');
      cfg.jwtPublicKeyPem = Buffer.from(s.values.JWT_PUBLIC_KEY_B64 || '', 'base64').toString('utf8');
    }
    cfg.secretsFile = s.file;
    warnings.push(
      s.created
        ? `Generated server secrets in ${s.file}. The one-time setup token is DEPLOYMENT_TOKEN in that file.`
        : `Using server secrets from ${s.file}.`,
    );
  }

  const missing = [];
  if (!tokenOk()) missing.push('DEPLOYMENT_TOKEN');
  if (!encKeyOk()) missing.push('SERVER_ENC_KEY');
  if (!jwtOk()) missing.push('JWT_PRIVATE_KEY_B64/JWT_PUBLIC_KEY_B64');

  if (missing.length) {
    if (production) {
      throw new Error(`Missing or invalid secrets: ${missing.join(', ')}. Run "npm run gen:secrets".`);
    }
    // Development convenience: ephemeral secrets. Data encrypted with them is lost on restart.
    if (missing.includes('DEPLOYMENT_TOKEN')) {
      cfg.deploymentToken = crypto.randomBytes(32).toString('base64url');
      warnings.push(`DEV ONLY: ephemeral DEPLOYMENT_TOKEN = ${cfg.deploymentToken}`);
    }
    if (missing.includes('SERVER_ENC_KEY')) {
      cfg.serverEncKey = crypto.randomBytes(32).toString('base64url');
      warnings.push('DEV ONLY: ephemeral SERVER_ENC_KEY (TOTP will break after restart). Run npm run gen:secrets.');
    }
    if (missing.some((m) => m.startsWith('JWT'))) {
      const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
      cfg.jwtPrivateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
      cfg.jwtPublicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });
      warnings.push('DEV ONLY: ephemeral JWT keys.');
    }
  }
  if (production && cfg.publicOriginSet && cfg.publicOrigin.startsWith('http://')) warnings.push('PUBLIC_ORIGIN is not https in production.');
  return cfg;
}
