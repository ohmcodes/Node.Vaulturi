// Plain `docker compose up`: secrets are generated once in the data volume, and the WebSocket Origin
// check works without PUBLIC_ORIGIN.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { WebSocket } from 'ws';
import { loadConfig } from '../libs/config.js';
import { SECRETS_FILE } from '../libs/autoSecrets.js';
import { attachWebSocket } from '../libs/ws.js';
import { makeServer, setupOwner } from './helpers.js';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'vaulturi-as-'));
const base = (dir) => ({ NODE_ENV: 'production', DATA_DIR: dir, AUTO_SECRETS: 'true' });

test('AUTO_SECRETS generates secrets once and reuses them', () => {
  const dir = tmp();
  const a = loadConfig(base(dir));
  const file = path.join(dir, SECRETS_FILE);
  assert.ok(fs.existsSync(file));
  if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  assert.ok(a.deploymentToken.length >= 32);
  assert.match(a.jwtPrivateKeyPem, /BEGIN PRIVATE KEY/);
  assert.ok(a.warnings.some((w) => w.includes('Generated server secrets')));
  assert.ok(!a.warnings.some((w) => w.includes(a.deploymentToken)), 'token must never be in a log line');

  const b = loadConfig(base(dir));
  assert.equal(b.deploymentToken, a.deploymentToken);
  assert.equal(b.serverEncKey, a.serverEncKey);
  assert.equal(b.jwtPublicKeyPem, a.jwtPublicKeyPem);
});

test('environment secrets win over secrets.env; without AUTO_SECRETS production still fails closed', () => {
  const dir = tmp();
  loadConfig(base(dir));
  const own = crypto.randomBytes(32).toString('base64url');
  assert.equal(loadConfig({ ...base(dir), DEPLOYMENT_TOKEN: own }).deploymentToken, own);
  assert.throws(() => loadConfig({ NODE_ENV: 'production', DATA_DIR: tmp() }), /Missing or invalid secrets/);
});

test('without PUBLIC_ORIGIN the WebSocket accepts the same host and refuses others', async () => {
  const srv = await makeServer({ NODE_ENV: 'production' });
  assert.equal(srv.cfg.publicOriginSet, false);
  const owner = await setupOwner(srv);
  const server = http.createServer(srv.app);
  const hub = attachWebSocket(server, srv.ctx);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const open = (origin) =>
    new Promise((resolve, reject) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`, { origin });
      ws.on('open', () => resolve(ws));
      ws.on('unexpected-response', (_q, res) => reject(new Error(`HTTP ${res.statusCode}`)));
      ws.on('error', reject);
    });
  try {
    await assert.rejects(open('https://evil.example'), /403/);
    const ws = await open(`http://127.0.0.1:${port}`);
    const ready = new Promise((r) => ws.on('message', (d) => JSON.parse(d.toString()).type === 'ready' && r()));
    ws.send(JSON.stringify({ type: 'auth', token: owner.session.accessToken }));
    await ready;
    ws.close();
  } finally {
    hub.close();
    await new Promise((r) => server.close(r));
    srv.ctx.db.close();
  }
});
