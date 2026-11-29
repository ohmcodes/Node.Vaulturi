// Test harness: builds an in-memory server and a fake "client" that does real client-side crypto.
import crypto from 'node:crypto';
import request from 'supertest';
import {
  newSalt, generateSecretKey, deriveMasterKeys, createVaultKey, unwrapVaultKey,
  generateDeviceKeyPair, exportPublicJwk, signLogin, encryptJSON, decryptJSON, aad,
} from '@vaulturi/crypto';
import { loadConfig } from '../libs/config.js';
import { createContext, createApp } from '../libs/app.js';
import { codeAt, currentCounter } from '../libs/totp.js';

export const FAST_KDF = { alg: 'argon2id', memoryKiB: 19456, iterations: 2, parallelism: 1, v: 1 };

// Controllable clock so TOTP replay protection can be exercised without waiting 30 s.
const realNow = Date.now.bind(Date);
let offset = 0;
Date.now = () => realNow() + offset;
export const advance = (ms) => { offset += ms; };

export async function makeServer(env = {}) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const cfg = loadConfig({
    NODE_ENV: 'test',
    DB_FILE: ':memory:',
    DEPLOYMENT_TOKEN: crypto.randomBytes(32).toString('base64url'),
    SERVER_ENC_KEY: crypto.randomBytes(32).toString('base64url'),
    JWT_PRIVATE_KEY_B64: Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64'),
    JWT_PUBLIC_KEY_B64: Buffer.from(publicKey.export({ type: 'spki', format: 'pem' })).toString('base64'),
    LOG_LEVEL: 'silent',
    RATE_LIMIT: 'false',
    REQUIRE_HTTPS: 'false',
    WEB_DIST: '/nonexistent',
    ...env,
  });
  const ctx = await createContext(cfg);
  const app = createApp(ctx);
  return { cfg, ctx, app, http: request(app) };
}

/** POST helper that always sends the CSRF header. */
export const post = (http, url, body, token) => {
  const r = http.post(url).set('x-vaulturi-client', 'test');
  if (token) r.set('authorization', `Bearer ${token}`);
  return r.send(body ?? {});
};
export const get = (http, url, token) => {
  const r = http.get(url);
  if (token) r.set('authorization', `Bearer ${token}`);
  return r;
};

export const totpNow = (secret, step = 0) => codeAt(secret, currentCounter() + step);

export async function newDevice(name = 'Test device') {
  const kp = await generateDeviceKeyPair(false);
  return { kp, info: { name, platform: 'web', publicJwk: await exportPublicJwk(kp.publicKey) } };
}

/** Full first-run setup. Returns everything later tests need. */
export async function setupOwner(srv, { password = 'correct horse battery staple' } = {}) {
  const begin = await post(srv.http, '/api/setup/begin', { deploymentToken: srv.cfg.deploymentToken });
  if (begin.status !== 200) throw new Error(`setup begin ${begin.status} ${JSON.stringify(begin.body)}`);
  const secretKey = generateSecretKey();
  const salt = newSalt();
  const { encKey, authKey } = await deriveMasterKeys({ password, secretKey, salt, params: FAST_KDF });
  const { wrapped, key } = await createVaultKey(encKey);
  const dev = await newDevice('Setup PC');
  const res = await post(srv.http, '/api/setup/complete', {
    ticket: begin.body.ticket,
    otp: totpNow(begin.body.totpSecret, -1),
    username: 'owner',
    authKey,
    kdf: { salt, params: FAST_KDF },
    wrappedVaultKey: wrapped,
    device: dev.info,
    client: 'app',
  });
  if (res.status !== 200) throw new Error(`setup complete ${res.status} ${JSON.stringify(res.body)}`);
  return {
    password, secretKey, salt, authKey, vaultKey: key, totpSecret: begin.body.totpSecret,
    device: { ...dev, id: res.body.deviceId }, session: res.body,
  };
}

/** Full login (prelogin -> challenge -> sign -> login). */
export async function loginAs(srv, owner, device, { otp, recoveryCode, passkey, password, client = 'app' } = {}) {
  const pre = await post(srv.http, '/api/auth/prelogin', { username: 'owner' });
  const { authKey, encKey } = await deriveMasterKeys({ password: password ?? owner.password, secretKey: owner.secretKey, salt: pre.body.salt, params: pre.body.params });
  const ch = await post(srv.http, '/api/auth/challenge', { deviceId: device.id });
  if (ch.status !== 200) return ch;
  const signature = await signLogin(device.kp.privateKey, ch.body.nonce, device.id);
  const body = { username: 'owner', authKey, deviceId: device.id, nonce: ch.body.nonce, signature, client };
  if (recoveryCode) body.recoveryCode = recoveryCode;
  else if (passkey) body.passkey = passkey(ch.body.passkey); // (options) => assertion
  else body.otp = otp;
  const res = await post(srv.http, '/api/auth/login', body);
  res.encKey = encKey;
  return res;
}

export { encryptJSON, decryptJSON, aad, unwrapVaultKey };
