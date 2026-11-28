import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { WebSocket } from 'ws';
import { makeServer, setupOwner, loginAs, newDevice, post, totpNow, advance } from './helpers.js';
import { attachWebSocket } from '../libs/ws.js';

function connect(port, token, origin) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`, origin ? { origin } : {});
    const inbox = [];
    const waiters = [];
    ws.on('message', (d) => {
      const m = JSON.parse(d.toString());
      const w = waiters.findIndex((x) => x.type === m.type);
      if (w >= 0) waiters.splice(w, 1)[0].resolve(m);
      else inbox.push(m);
    });
    ws.next = (type, ms = 2000) =>
      new Promise((res, rej) => {
        const i = inbox.findIndex((m) => m.type === type);
        if (i >= 0) return res(inbox.splice(i, 1)[0]);
        waiters.push({ type, resolve: res });
        setTimeout(() => rej(new Error(`timeout waiting for ${type}`)), ms);
      });
    ws.on('open', () => {
      ws.send(JSON.stringify({ type: 'auth', token }));
      resolve(ws);
    });
    ws.on('unexpected-response', (_req, res) => reject(new Error(`HTTP ${res.statusCode}`)));
    ws.on('error', reject);
  });
}

test('clip relay forwards ciphertext between approved devices and closes revoked sessions', async () => {
  const srv = await makeServer({ PUBLIC_ORIGIN: 'https://vault.example.com', NODE_ENV: 'production' });
  const owner = await setupOwner(srv);
  // second device
  const phone = await newDevice('Phone');
  const en = await post(srv.http, '/api/devices/enroll', phone.info);
  phone.id = en.body.deviceId;
  await post(srv.http, `/api/devices/${phone.id}/approve`, {}, owner.session.accessToken);
  advance(30_000);
  const pl = await loginAs(srv, owner, phone, { otp: totpNow(owner.totpSecret, 0) });
  assert.equal(pl.status, 200);

  const server = http.createServer(srv.app);
  const hub = attachWebSocket(server, srv.ctx);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  try {
    // foreign browser origin is refused
    await assert.rejects(connect(port, owner.session.accessToken, 'https://evil.example'), /403/);

    const pc = await connect(port, owner.session.accessToken);
    await pc.next('ready');
    const ph = await connect(port, pl.body.accessToken, 'https://vault.example.com');
    await ph.next('ready');

    const ct = `v1.${'A'.repeat(16)}.${'B'.repeat(40)}`;
    pc.send(JSON.stringify({ type: 'clip', id: 'clip_123456', ct }));
    const got = await ph.next('clip');
    assert.equal(got.ct, ct);
    assert.equal(got.fromName, 'Setup PC');
    const ack = await pc.next('clip_sent');
    assert.equal(ack.delivered, 1);

    // plaintext is rejected (not an envelope) and not forwarded
    pc.send(JSON.stringify({ type: 'clip', id: 'clip_abcdefg', ct: 'my password' }));
    await assert.rejects(ph.next('clip', 300));

    // revoke phone -> its socket gets a lock message and is closed
    const closed = new Promise((r) => ph.on('close', (code) => r(code)));
    await post(srv.http, `/api/devices/${phone.id}/revoke`, {}, owner.session.accessToken);
    const lock = await ph.next('lock');
    assert.equal(lock.reason, 'session_revoked');
    assert.equal(await closed, 4003);
    pc.close();
  } finally {
    hub.close();
    server.close();
  }
});

test('socket without auth message is closed', async () => {
  const srv = await makeServer();
  const server = http.createServer(srv.app);
  const hub = attachWebSocket(server, srv.ctx);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const ws = new WebSocket(`ws://127.0.0.1:${server.address().port}/ws`);
    await new Promise((r) => ws.on('open', r));
    ws.send(JSON.stringify({ type: 'auth', token: 'garbage' }));
    const code = await new Promise((r) => ws.on('close', (c) => r(c)));
    assert.equal(code, 4001);
  } finally {
    hub.close();
    server.close();
  }
});
