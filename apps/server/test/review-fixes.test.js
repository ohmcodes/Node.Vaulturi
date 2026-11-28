// Regression tests for the security review findings (see CHANGELOG 0.1.0 "Security").
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { WebSocket } from 'ws';
import { makeServer, setupOwner, loginAs, newDevice, post, get, totpNow, advance } from './helpers.js';
import { attachWebSocket } from '../libs/ws.js';

test('wrong deployment tokens on approve-with-token cannot lock the owner out', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  const dev = await newDevice('Attacker laptop');
  const en = await post(srv.http, '/api/devices/enroll', dev.info);
  for (let i = 0; i < 12; i++) {
    const r = await post(srv.http, `/api/devices/${en.body.deviceId}/approve-with-token`, { deploymentToken: 'x'.repeat(43), otp: '000000' });
    assert.equal(r.status, 401);
  }
  // unknown device id -> 404 without touching TOTP
  const unknown = await post(srv.http, '/api/devices/00000000-0000-4000-8000-000000000000/approve-with-token', { deploymentToken: srv.cfg.deploymentToken, otp: '000000' });
  assert.equal(unknown.status, 404);
  advance(30_000);
  const ok = await loginAs(srv, owner, owner.device, { otp: totpNow(owner.totpSecret, 0) });
  assert.equal(ok.status, 200, 'owner can still sign in');
});

test('logout revokes the session even when the access token has expired', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  advance(30_000);
  const login = await loginAs(srv, owner, owner.device, { otp: totpNow(owner.totpSecret, 0) });
  const rt = login.body.refreshToken;
  // An expired/invalid bearer must not prevent logout (jose reads the real clock, so simulate it).
  const out = await post(srv.http, '/api/auth/logout', { refreshToken: rt }, 'expired.invalid.token');
  assert.equal(out.status, 200);
  const ref = await post(srv.http, '/api/auth/refresh', { refreshToken: rt });
  assert.equal(ref.status, 401, 'refresh token no longer works after logout');
});

test('web logout via sid cookie clears the cookie and revokes the session', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  const agent = (await import('supertest')).default.agent(srv.app);
  advance(30_000);
  const { deriveMasterKeys, signLogin } = await import('@vaulturi/crypto');
  const pre = await agent.post('/api/auth/prelogin').set('x-vaulturi-client', 't').send({ username: 'owner' });
  const { authKey } = await deriveMasterKeys({ password: owner.password, secretKey: owner.secretKey, salt: pre.body.salt, params: pre.body.params });
  const ch = await agent.post('/api/auth/challenge').set('x-vaulturi-client', 't').send({ deviceId: owner.device.id });
  const signature = await signLogin(owner.device.kp.privateKey, ch.body.nonce, owner.device.id);
  const login = await agent.post('/api/auth/login').set('x-vaulturi-client', 't').send({ username: 'owner', authKey, otp: totpNow(owner.totpSecret, 0), deviceId: owner.device.id, nonce: ch.body.nonce, signature, client: 'web' });
  assert.equal(login.status, 200);
  const sid = login.body.sid;
  // cookie-based refresh works with the sid
  const ref = await agent.post('/api/auth/refresh').set('x-vaulturi-client', 't').send({ sid });
  assert.equal(ref.status, 200);
  // logout with only the cookie (no bearer)
  const out = await agent.post('/api/auth/logout').set('x-vaulturi-client', 't').send({ sid });
  assert.equal(out.status, 200);
  assert.match(out.headers['set-cookie'].join(';'), new RegExp(`vt_rt_${sid}=;`));
  assert.equal((await get(srv.http, '/api/items', ref.body.accessToken)).status, 401);
});

test('TOTP re-enroll confirm works after the reveal window closed', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  const token = owner.session.accessToken;
  const begin = await post(srv.http, '/api/vault/account/totp/begin', {}, token);
  assert.equal(begin.status, 200);
  advance(srv.cfg.revealWindowMs + 1000);
  const { codeAt, currentCounter } = await import('../libs/totp.js');
  const r = await post(srv.http, '/api/vault/account/totp/confirm', { ticket: begin.body.ticket, otp: codeAt(begin.body.totpSecret, currentCounter()) }, token);
  assert.equal(r.status, 200, JSON.stringify(r.body));
});

test('health check passes the HTTPS gate and allowlist; WebSocket honours both', async () => {
  const srv = await makeServer({ REQUIRE_HTTPS: 'true', ALLOWED_IPS: '10.1.2.3' });
  assert.equal((await get(srv.http, '/api/health')).status, 200);
  assert.equal((await get(srv.http, '/api/setup/status')).status, 403);

  const server = http.createServer(srv.app);
  const hub = attachWebSocket(server, srv.ctx);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const ws = new WebSocket(`ws://127.0.0.1:${server.address().port}/ws`);
    const status = await new Promise((resolve) => {
      ws.on('unexpected-response', (_q, res) => resolve(res.statusCode));
      ws.on('open', () => resolve('open'));
      ws.on('error', () => resolve('error'));
    });
    assert.equal(status, 403);
  } finally {
    hub.close();
    server.close();
  }
});

test('import refuses to exceed the vault item cap', async () => {
  const { LIMITS } = await import('@vaulturi/shared');
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  const now = Date.now();
  const ins = srv.ctx.db.prepare('INSERT INTO items (id, meta_ct, secret_ct, revision, created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?)');
  srv.ctx.db.exec('BEGIN');
  for (let i = 0; i < LIMITS.maxItems; i++) ins.run(crypto.randomUUID(), 'x', 'x', now, now);
  srv.ctx.db.exec('COMMIT');
  const env = `v1.${'A'.repeat(16)}.${'B'.repeat(40)}`;
  const r = await post(srv.http, '/api/vault/import', { items: [{ id: crypto.randomUUID(), meta: env, secret: env }] }, owner.session.accessToken);
  assert.equal(r.status, 507);
});
