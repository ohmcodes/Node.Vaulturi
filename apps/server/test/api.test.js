import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  makeServer, setupOwner, loginAs, newDevice, post, get, totpNow, advance,
  encryptJSON, decryptJSON, aad, unwrapVaultKey,
} from './helpers.js';

test('setup gate: needs deployment token, then is disabled forever', async () => {
  const srv = await makeServer();
  const st = await get(srv.http, '/api/setup/status');
  assert.equal(st.body.initialized, false);

  const bad = await post(srv.http, '/api/setup/begin', { deploymentToken: 'x'.repeat(43) });
  assert.equal(bad.status, 403);

  const noHeader = await srv.http.post('/api/setup/begin').send({ deploymentToken: srv.cfg.deploymentToken });
  assert.equal(noHeader.status, 403, 'CSRF header is required');

  await setupOwner(srv);
  assert.equal((await get(srv.http, '/api/setup/status')).body.initialized, true);
  const again = await post(srv.http, '/api/setup/begin', { deploymentToken: srv.cfg.deploymentToken });
  assert.equal(again.status, 409);
});

test('setup rejects weak KDF params and a wrong TOTP code', async () => {
  const srv = await makeServer();
  const begin = await post(srv.http, '/api/setup/begin', { deploymentToken: srv.cfg.deploymentToken });
  const dev = await newDevice();
  const base = {
    ticket: begin.body.ticket,
    username: 'owner',
    authKey: 'A'.repeat(43),
    kdf: { salt: 'A'.repeat(22), params: { alg: 'argon2id', memoryKiB: 1024, iterations: 1, parallelism: 1, v: 1 } },
    wrappedVaultKey: `v1.${'A'.repeat(16)}.${'A'.repeat(64)}`,
    device: dev.info,
    otp: '000000',
  };
  assert.equal((await post(srv.http, '/api/setup/complete', base)).status, 400);
  const ok = { ...base, kdf: { ...base.kdf, params: { alg: 'argon2id', memoryKiB: 65536, iterations: 3, parallelism: 1, v: 1 } } };
  const r = await post(srv.http, '/api/setup/complete', ok);
  assert.equal(r.status, 400);
  assert.equal(r.body.error, 'bad_otp');
});

test('full flow: login, items, step-up enforcement, zero-knowledge storage', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  assert.equal(owner.session.recoveryCodes.length, 10);
  assert.ok(owner.session.refreshToken);

  // Login from the approved setup device
  const login = await loginAs(srv, owner, owner.device, { otp: totpNow(owner.totpSecret, 0) });
  assert.equal(login.status, 200, JSON.stringify(login.body));
  const token = login.body.accessToken;
  const vaultKey = await unwrapVaultKey(login.encKey, login.body.vault.wrappedVaultKey);

  // The same TOTP code cannot be replayed
  const replay = await post(srv.http, '/api/auth/step-up', { otp: totpNow(owner.totpSecret, 0) }, token);
  assert.equal(replay.status, 401);

  // Create an item (client-side encrypted)
  const id = crypto.randomUUID();
  const meta = await encryptJSON(vaultKey, { category: 'server', title: 'Prod VPS', host: '203.0.113.10' }, aad.itemMeta(id));
  const secret = await encryptJSON(vaultKey, { password: 'S3cr3t-P@ss!' }, aad.itemSecret(id));
  const created = await post(srv.http, '/api/items', { id, meta, secret }, token);
  assert.equal(created.status, 201);

  // Nothing readable is stored server-side
  const row = srv.ctx.db.prepare('SELECT * FROM items WHERE id = ?').get(id);
  assert.ok(!JSON.stringify(row).includes('S3cr3t'));
  assert.ok(!JSON.stringify(row).includes('203.0.113.10'));

  // List returns meta only
  const list = await get(srv.http, '/api/items', token);
  assert.equal(list.body.items.length, 1);
  assert.equal(list.body.items[0].secret, undefined);
  assert.equal((await decryptJSON(vaultKey, list.body.items[0].meta, aad.itemMeta(id))).title, 'Prod VPS');

  // Login granted a reveal window, so reveal works now
  const rev = await get(srv.http, `/api/items/${id}/secret`, token);
  assert.equal(rev.status, 200);
  assert.equal((await decryptJSON(vaultKey, rev.body.secret, aad.itemSecret(id))).password, 'S3cr3t-P@ss!');

  // End the window: reveal is refused until a new TOTP step-up
  await post(srv.http, '/api/auth/step-down', {}, token);
  const denied = await get(srv.http, `/api/items/${id}/secret`, token);
  assert.equal(denied.status, 403);
  assert.equal(denied.body.error, 'step_up_required');

  advance(30_000);
  const up = await post(srv.http, '/api/auth/step-up', { otp: totpNow(owner.totpSecret, 0) }, token);
  assert.equal(up.status, 200);
  assert.ok(up.body.revealUntil > Date.now());
  assert.equal((await get(srv.http, `/api/items/${id}/secret`, token)).status, 200);

  // Window expires on its own
  advance(srv.cfg.revealWindowMs + 1000);
  assert.equal((await get(srv.http, `/api/items/${id}/secret`, token)).status, 403);

  // Optimistic concurrency
  const upd = await srv.http.put(`/api/items/${id}`).set('x-vaulturi-client', 't').set('authorization', `Bearer ${token}`).send({ meta, revision: 1 });
  assert.equal(upd.status, 200);
  const stale = await srv.http.put(`/api/items/${id}`).set('x-vaulturi-client', 't').set('authorization', `Bearer ${token}`).send({ meta, revision: 1 });
  assert.equal(stale.status, 409);

  // Trash / restore
  const del = await srv.http.delete(`/api/items/${id}`).set('x-vaulturi-client', 't').set('authorization', `Bearer ${token}`);
  assert.equal(del.status, 200);
  assert.equal((await get(srv.http, '/api/items', token)).body.items.length, 0);
  assert.equal((await get(srv.http, '/api/items?trash=1', token)).body.items.length, 1);

  // Audit chain is intact and recorded the reveal
  const v = await get(srv.http, '/api/vault/audit/verify', token);
  assert.equal(v.body.ok, true);
  const events = (await get(srv.http, '/api/vault/audit', token)).body.events.map((e) => e.event);
  assert.ok(events.includes('item_revealed'));
  assert.ok(events.includes('setup_completed'));
  assert.throws(() => srv.ctx.db.prepare('DELETE FROM audit').run(), /append-only/);
});

test('device whitelist: unknown/pending devices cannot log in; approval needs step-up', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  advance(30_000);
  const login = await loginAs(srv, owner, owner.device, { otp: totpNow(owner.totpSecret, 0) });
  const token = login.body.accessToken;

  // Unknown device id
  const unknown = await post(srv.http, '/api/auth/challenge', { deviceId: crypto.randomUUID() });
  assert.equal(unknown.status, 403);

  // New device enrolls -> pending
  const phone = await newDevice('Phone');
  const en = await post(srv.http, '/api/devices/enroll', phone.info);
  assert.equal(en.status, 200);
  assert.equal(en.body.status, 'pending');
  phone.id = en.body.deviceId;
  const pend = await post(srv.http, '/api/auth/challenge', { deviceId: phone.id });
  assert.equal(pend.status, 403);
  assert.equal(pend.body.error, 'device_pending');

  // Approval requires a step-up window
  await post(srv.http, '/api/auth/step-down', {}, token);
  assert.equal((await post(srv.http, `/api/devices/${phone.id}/approve`, {}, token)).status, 403);
  advance(30_000);
  await post(srv.http, '/api/auth/step-up', { otp: totpNow(owner.totpSecret, 0) }, token);
  const ap = await post(srv.http, `/api/devices/${phone.id}/approve`, {}, token);
  assert.equal(ap.status, 200);

  // Phone can now log in
  advance(30_000);
  const pl = await loginAs(srv, owner, phone, { otp: totpNow(owner.totpSecret, 0) });
  assert.equal(pl.status, 200);
  const phoneToken = pl.body.accessToken;

  // Signature from a different key is rejected even with the right password + TOTP
  const impostor = await newDevice('Impostor');
  advance(30_000);
  const bad = await loginAs(srv, owner, { ...impostor, id: phone.id }, { otp: totpNow(owner.totpSecret, 0) });
  assert.equal(bad.status, 401);

  // Revoking the phone kills its session immediately
  advance(30_000);
  await post(srv.http, '/api/auth/step-up', { otp: totpNow(owner.totpSecret, 0) }, token);
  assert.equal((await post(srv.http, `/api/devices/${phone.id}/revoke`, {}, token)).status, 200);
  assert.equal((await get(srv.http, '/api/items', phoneToken)).status, 401);
  // Cannot revoke yourself
  assert.equal((await post(srv.http, `/api/devices/${owner.device.id}/revoke`, {}, token)).status, 403);
});

test('approve a device with deployment token + TOTP', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  const laptop = await newDevice('Laptop');
  const en = await post(srv.http, '/api/devices/enroll', laptop.info);
  advance(30_000);
  const wrong = await post(srv.http, `/api/devices/${en.body.deviceId}/approve-with-token`, { deploymentToken: 'y'.repeat(43), otp: totpNow(owner.totpSecret, 0) });
  assert.equal(wrong.status, 401);
  advance(30_000);
  const ok = await post(srv.http, `/api/devices/${en.body.deviceId}/approve-with-token`, { deploymentToken: srv.cfg.deploymentToken, otp: totpNow(owner.totpSecret, 0) });
  assert.equal(ok.status, 200);
  assert.equal((await post(srv.http, '/api/devices/status', { deviceId: en.body.deviceId })).body.status, 'approved');
});

test('wrong password fails; lockout after repeated failures', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  for (let i = 0; i < 5; i++) {
    advance(30_000);
    const r = await loginAs(srv, owner, owner.device, { otp: totpNow(owner.totpSecret, 0), password: 'wrong' });
    assert.equal(r.status, 401);
  }
  advance(1000);
  const lockedOut = await loginAs(srv, owner, owner.device, { otp: totpNow(owner.totpSecret, 0) });
  assert.equal(lockedOut.status, 423);
  advance(61_000);
  const ok = await loginAs(srv, owner, owner.device, { otp: totpNow(owner.totpSecret, 0) });
  assert.equal(ok.status, 200);
});

test('recovery code logs in once; refresh rotation detects reuse', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  const code = owner.session.recoveryCodes[0];
  const r1 = await loginAs(srv, owner, owner.device, { recoveryCode: code });
  assert.equal(r1.status, 200);
  assert.equal(r1.body.usedRecovery, true);
  assert.equal(r1.body.recoveryCodesLeft, 9);
  const r2 = await loginAs(srv, owner, owner.device, { recoveryCode: code });
  assert.equal(r2.status, 401);

  const rt1 = r1.body.refreshToken;
  const ref1 = await post(srv.http, '/api/auth/refresh', { refreshToken: rt1 });
  assert.equal(ref1.status, 200);
  const rt2 = ref1.body.refreshToken;
  assert.notEqual(rt1, rt2);
  // Replaying the old token revokes the session (theft detection)
  assert.equal((await post(srv.http, '/api/auth/refresh', { refreshToken: rt1 })).status, 401);
  assert.equal((await post(srv.http, '/api/auth/refresh', { refreshToken: rt2 })).status, 401);
});

test('web clients receive the refresh token as an httpOnly cookie, not in the body', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  advance(30_000);
  const pre = await post(srv.http, '/api/auth/prelogin', { username: 'owner' });
  assert.ok(pre.body.salt);
  const fake = await post(srv.http, '/api/auth/prelogin', { username: 'someone-else' });
  assert.equal(fake.status, 200, 'unknown usernames get a decoy salt');
  assert.notEqual(fake.body.salt, pre.body.salt);

  const { deriveMasterKeys, signLogin } = await import('@vaulturi/crypto');
  const { authKey } = await deriveMasterKeys({ password: owner.password, secretKey: owner.secretKey, salt: pre.body.salt, params: pre.body.params });
  const ch = await post(srv.http, '/api/auth/challenge', { deviceId: owner.device.id });
  const signature = await signLogin(owner.device.kp.privateKey, ch.body.nonce, owner.device.id);
  const res = await post(srv.http, '/api/auth/login', { username: 'owner', authKey, otp: totpNow(owner.totpSecret, 0), deviceId: owner.device.id, nonce: ch.body.nonce, signature, client: 'web' });
  assert.equal(res.status, 200);
  assert.equal(res.body.refreshToken, undefined);
  const cookie = res.headers['set-cookie'].join(';');
  assert.match(cookie, /vt_rt_[0-9a-f-]{36}=/);
  assert.match(res.body.sid, /^[0-9a-f-]{36}$/);
  assert.match(cookie, /HttpOnly/i);
  assert.match(cookie, /SameSite=Strict/i);
  assert.match(cookie, /Path=\/api\/auth/);
  // Nonce is single-use
  const again = await post(srv.http, '/api/auth/login', { username: 'owner', authKey, otp: totpNow(owner.totpSecret, 1), deviceId: owner.device.id, nonce: ch.body.nonce, signature, client: 'web' });
  assert.equal(again.status, 401);
});

test('security headers are present', async () => {
  const srv = await makeServer();
  const r = await get(srv.http, '/api/setup/status');
  assert.match(r.headers['content-security-policy'], /default-src 'self'/);
  assert.match(r.headers['content-security-policy'], /frame-ancestors 'none'/);
  assert.equal(r.headers['x-content-type-options'], 'nosniff');
  assert.equal(r.headers['cache-control'], 'no-store');
  assert.equal(r.headers['x-powered-by'], undefined);
});

test('IP allowlist and HTTPS enforcement', async () => {
  const srv = await makeServer({ ALLOWED_IPS: '10.9.9.9' });
  assert.equal((await get(srv.http, '/api/setup/status')).status, 403);
  const srv2 = await makeServer({ REQUIRE_HTTPS: 'true' });
  assert.equal((await get(srv2.http, '/api/setup/status')).status, 426);
  const srv3 = await makeServer({ REQUIRE_HTTPS: 'true', TRUST_PROXY: '1' });
  assert.equal((await get(srv3.http, '/api/setup/status').set('x-forwarded-proto', 'https')).status, 200);
});

test('master password change re-wraps the key and revokes other sessions', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  const setupToken = owner.session.accessToken;
  advance(30_000);
  const login = await loginAs(srv, owner, owner.device, { otp: totpNow(owner.totpSecret, 0) });
  const token = login.body.accessToken;

  const { deriveMasterKeys, rewrapVaultKey, newSalt } = await import('@vaulturi/crypto');
  const { FAST_KDF } = await import('./helpers.js');
  const salt = newSalt();
  const next = await deriveMasterKeys({ password: 'new password 123', secretKey: owner.secretKey, salt, params: FAST_KDF });
  const wrapped = await rewrapVaultKey(login.encKey, next.encKey, login.body.vault.wrappedVaultKey);
  const r = await post(srv.http, '/api/vault/account/password', { currentAuthKey: owner.authKey, newAuthKey: next.authKey, kdf: { salt, params: FAST_KDF }, wrappedVaultKey: wrapped }, token);
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal((await get(srv.http, '/api/items', setupToken)).status, 401, 'other sessions revoked');
  assert.equal((await get(srv.http, '/api/items', token)).status, 200, 'current session kept');

  advance(30_000);
  assert.equal((await loginAs(srv, owner, owner.device, { otp: totpNow(owner.totpSecret, 0) })).status, 401);
  advance(30_000);
  const ok = await loginAs(srv, { ...owner, password: 'new password 123' }, owner.device, { otp: totpNow(owner.totpSecret, 0) });
  assert.equal(ok.status, 200);
});
