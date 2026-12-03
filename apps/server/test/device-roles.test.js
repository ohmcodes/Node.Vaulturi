// Device levels: master (key holder: manages devices and security), edit (changes items), view (reads,
// reveals with 2FA, copies). Plus remote device lock and the sliding reveal window.
import test from 'node:test';
import assert from 'node:assert/strict';
import { makeServer, setupOwner, loginAs, post, get, totpNow, advance, newDevice, encryptJSON, aad } from './helpers.js';

const send = (srv, method, url, token, body) => srv.http[method](url).set('x-vaulturi-client', 'test').set('authorization', `Bearer ${token}`).send(body ?? {});
const put = (srv, url, body, token) => send(srv, 'put', url, token, body);
const del = (srv, url, token) => send(srv, 'delete', url, token);

async function withDevice(role = 'view') {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  const token = owner.session.accessToken; // setup device: master, inside a step-up window
  const id = crypto.randomUUID();
  const meta = await encryptJSON(owner.vaultKey, { title: 'x', category: 'login' }, aad.itemMeta(id));
  const secret = await encryptJSON(owner.vaultKey, { password: 'p' }, aad.itemSecret(id));
  assert.equal((await post(srv.http, '/api/items', { id, meta, secret }, token)).status, 201);

  const phone = await newDevice('Phone');
  phone.id = (await post(srv.http, '/api/devices/enroll', phone.info)).body.deviceId;
  const ap = await post(srv.http, `/api/devices/${phone.id}/approve`, { role }, token);
  assert.equal(ap.status, 200);
  assert.equal(ap.body.role, role);
  advance(30_000);
  const login = await loginAs(srv, owner, phone, { otp: totpNow(owner.totpSecret, 0) });
  assert.equal(login.status, 200, JSON.stringify(login.body));
  return { srv, owner, token, phone, id, meta, secret, deviceToken: login.body.accessToken };
}

const blocked = (res, code) => {
  assert.equal(res.status, 403, JSON.stringify(res.body));
  assert.equal(res.body.error, code);
};

test('levels: the setup device is a master; a viewer can read and reveal but not change anything', async () => {
  const { srv, owner, token, id, meta, secret, deviceToken } = await withDevice('view');
  assert.equal((await get(srv.http, '/api/vault/account', token)).body.role, 'master');

  assert.equal((await get(srv.http, '/api/items', deviceToken)).status, 200);
  assert.equal((await get(srv.http, `/api/items/${id}/secret`, deviceToken)).status, 200, 'login opens a reveal window');
  assert.equal((await get(srv.http, '/api/vault/account', deviceToken)).body.role, 'view');
  assert.equal((await post(srv.http, '/api/vault/audit/event', { event: 'copy', itemId: id, field: 'p' }, deviceToken)).status, 200, 'copy is still audited');

  const id2 = crypto.randomUUID();
  blocked(await post(srv.http, '/api/items', { id: id2, meta, secret }, deviceToken), 'read_only_device');
  blocked(await put(srv, `/api/items/${id}`, { meta, revision: 1 }, deviceToken), 'read_only_device');
  blocked(await del(srv, `/api/items/${id}`, deviceToken), 'read_only_device');
  blocked(await post(srv.http, `/api/items/${id}/restore`, {}, deviceToken), 'read_only_device');
  blocked(await del(srv, `/api/items/${id}/purge`, deviceToken), 'read_only_device');
  blocked(await post(srv.http, '/api/vault/import', { items: [{ id: id2, meta, secret }] }, deviceToken), 'read_only_device');
  blocked(await put(srv, '/api/vault/settings', { settings: meta }, deviceToken), 'read_only_device');
  // security and device management are master-only
  blocked(await post(srv.http, '/api/vault/account/recovery-codes', {}, deviceToken), 'master_only');
  blocked(await post(srv.http, '/api/passkeys/register/options', {}, deviceToken), 'master_only');
  blocked(await post(srv.http, `/api/devices/${crypto.randomUUID()}/approve`, {}, deviceToken), 'master_only');
  blocked(await post(srv.http, `/api/devices/${crypto.randomUUID()}/lock`, {}, deviceToken), 'master_only');

  assert.equal((await get(srv.http, '/api/items', token)).body.items.length, 1, 'nothing was created');
  assert.ok(owner);
});

test('levels: an editor changes items but not security or devices; masters are chosen by a master', async () => {
  const { srv, owner, token, phone, meta, secret, deviceToken } = await withDevice('edit');

  const id2 = crypto.randomUUID();
  assert.equal((await post(srv.http, '/api/items', { id: id2, meta, secret }, deviceToken)).status, 201);
  assert.equal((await put(srv, '/api/vault/settings', { settings: meta }, deviceToken)).status, 200);
  blocked(await put(srv, `/api/devices/${phone.id}/role`, { role: 'master' }, deviceToken), 'master_only');
  blocked(await post(srv.http, '/api/vault/account/recovery-codes', {}, deviceToken), 'master_only');

  // a master demotes the phone to viewer: effective at once for the same token
  assert.equal((await put(srv, `/api/devices/${phone.id}/role`, { role: 'view' }, token)).body.role, 'view');
  blocked(await post(srv.http, '/api/items', { id: crypto.randomUUID(), meta, secret }, deviceToken), 'read_only_device');

  // promote it to master: it can now manage security, and the original master can step down
  assert.equal((await put(srv, `/api/devices/${phone.id}/role`, { role: 'master' }, token)).body.role, 'master');
  assert.equal((await post(srv.http, '/api/vault/account/recovery-codes', {}, deviceToken)).status, 200);
  assert.equal((await put(srv, `/api/devices/${owner.device.id}/role`, { role: 'edit' }, token)).status, 200);

  // the last master cannot be demoted, locked or revoked
  const last = await put(srv, `/api/devices/${phone.id}/role`, { role: 'edit' }, deviceToken);
  assert.equal(last.status, 409);
  assert.equal(last.body.error, 'last_master_device');
  assert.equal((await put(srv, `/api/devices/${phone.id}/role`, { role: 'admin' }, deviceToken)).status, 400);

  const events = srv.ctx.db.prepare("SELECT event FROM audit").all().map((r) => r.event);
  assert.ok(events.includes('device_role_changed'));
});

test('levels: approving by deployment token can set the level; default is edit', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  const laptop = await newDevice('Laptop');
  const en = await post(srv.http, '/api/devices/enroll', laptop.info);
  advance(30_000);
  const ok = await post(srv.http, `/api/devices/${en.body.deviceId}/approve-with-token`, { deploymentToken: srv.cfg.deploymentToken, otp: totpNow(owner.totpSecret, 0), role: 'view' });
  assert.equal(ok.body.role, 'view');
  const tablet = await newDevice('Tablet');
  const en2 = await post(srv.http, '/api/devices/enroll', tablet.info);
  assert.equal((await post(srv.http, `/api/devices/${en2.body.deviceId}/approve`, {}, owner.session.accessToken)).body.role, 'edit');
  const list = await get(srv.http, '/api/devices', owner.session.accessToken);
  assert.deepEqual(list.body.devices.map((d) => d.role).sort(), ['edit', 'master', 'view']);
});

test('lock: a master can lock a device remotely and unlock it again', async () => {
  const { srv, owner, token, phone, deviceToken } = await withDevice('edit');
  assert.equal((await get(srv.http, '/api/items', deviceToken)).status, 200);

  blocked(await post(srv.http, `/api/devices/${owner.device.id}/lock`, {}, token), 'cannot_lock_self');
  const lk = await post(srv.http, `/api/devices/${phone.id}/lock`, {}, token);
  assert.equal(lk.status, 200);
  assert.equal(lk.body.locked, true);

  // its session ended, and it cannot sign in until unlocked
  assert.equal((await get(srv.http, '/api/items', deviceToken)).status, 401);
  const ch = await post(srv.http, '/api/auth/challenge', { deviceId: phone.id });
  blocked(ch, 'device_locked');
  advance(30_000);
  assert.equal((await loginAs(srv, owner, phone, { otp: totpNow(owner.totpSecret, 0) })).status, 403);

  const un = await post(srv.http, `/api/devices/${phone.id}/unlock`, {}, token);
  assert.equal(un.body.locked, false);
  advance(30_000);
  assert.equal((await loginAs(srv, owner, phone, { otp: totpNow(owner.totpSecret, 0) })).status, 200);

  // the last master cannot be locked by another master-less path, and locking is audited
  const events = srv.ctx.db.prepare("SELECT event FROM audit WHERE event LIKE 'device_%lock%'").all().map((r) => r.event);
  assert.deepEqual(events, ['device_locked', 'device_unlocked']);
  assert.equal((await get(srv.http, '/api/devices', token)).body.devices.find((d) => d.id === phone.id).locked, false);
});

test('reveal window: activity slides an open window, up to a maximum, and never revives an ended one', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  const token = owner.session.accessToken; // window opened at setup: 5 minutes
  const first = (await get(srv.http, '/api/vault/account', token)).body.revealUntil;
  assert.ok(first > Date.now());

  advance(4 * 60_000);
  const k1 = await post(srv.http, '/api/auth/keepalive', {}, token);
  assert.equal(k1.status, 200);
  assert.ok(k1.body.revealUntil > first, 'slid forward');
  assert.ok(k1.body.revealUntil - Date.now() > 4.9 * 60_000, 'a full window again');

  // keeps sliding while active, but never past REVEAL_MAX_MINUTES (60) after the 2FA that opened it
  const since = srv.ctx.db.prepare('SELECT step_up_since FROM sessions WHERE id = ?').get(owner.session.sid).step_up_since;
  let last = k1.body.revealUntil;
  let endedAt = null;
  for (let i = 0; i < 30; i++) {
    advance(4 * 60_000);
    const u = (await post(srv.http, '/api/auth/keepalive', {}, token)).body.revealUntil;
    if (!u) { endedAt = Date.now(); break; }
    assert.ok(u - since <= 60 * 60_000, 'never past the maximum');
    last = u;
  }
  assert.ok(endedAt, 'the window finally ended even with constant activity');
  assert.ok(last - since > 50 * 60_000, 'it did slide for most of the hour');

  // once it ends it stays ended
  advance(6 * 60_000);
  assert.equal((await post(srv.http, '/api/auth/keepalive', {}, token)).body.revealUntil, 0);
  assert.equal((await get(srv.http, '/api/vault/account', token)).body.revealUntil <= Date.now(), true);
  assert.equal((await post(srv.http, '/api/auth/keepalive', {})).status, 401, 'auth required');
});

test('master recovery: any device can become a master with the deployment token + 2FA', async () => {
  const { srv, owner, deviceToken, phone } = await withDevice('view');
  const bad = await post(srv.http, '/api/devices/me/promote', { deploymentToken: 'x'.repeat(43), otp: totpNow(owner.totpSecret, 0) }, deviceToken);
  assert.equal(bad.status, 401);
  advance(30_000);
  const wrongOtp = await post(srv.http, '/api/devices/me/promote', { deploymentToken: srv.cfg.deploymentToken, otp: '000000' }, deviceToken);
  assert.equal(wrongOtp.status, 401);
  advance(30_000);
  const ok = await post(srv.http, '/api/devices/me/promote', { deploymentToken: srv.cfg.deploymentToken, otp: totpNow(owner.totpSecret, 0) }, deviceToken);
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  assert.equal(ok.body.role, 'master');
  assert.equal((await get(srv.http, '/api/vault/account', deviceToken)).body.role, 'master');
  assert.equal((await post(srv.http, '/api/vault/account/recovery-codes', {}, deviceToken)).status, 200, 'it can now manage security');
  assert.equal((await post(srv.http, '/api/devices/me/promote', {}, deviceToken)).status, 400);
  const ev = srv.ctx.db.prepare("SELECT event FROM audit WHERE event IN ('device_promote_failed','device_role_changed')").all().map((r) => r.event);
  assert.equal(ev.filter((e) => e === 'device_promote_failed').length, 2);
  assert.ok(ev.includes('device_role_changed'));
  assert.ok(phone);
});

test('offline policy: the server reports the maximum age and labels the bulk secret sync', async () => {
  const srv = await makeServer({ OFFLINE_MAX_DAYS: '3' });
  const owner = await setupOwner(srv);
  const token = owner.session.accessToken;
  assert.equal((await get(srv.http, '/api/vault/account', token)).body.offlineMaxDays, 3);
  assert.equal((await get(srv.http, '/api/vault/secrets?for=offline', token)).status, 200);
  assert.equal((await get(srv.http, '/api/vault/secrets', token)).status, 200);
  const ev = srv.ctx.db.prepare("SELECT event FROM audit WHERE event IN ('offline_sync','health_check')").all().map((r) => r.event);
  assert.deepEqual(ev, ['offline_sync', 'health_check']);

  const off = await makeServer({ OFFLINE_MAX_DAYS: '0' });
  const o2 = await setupOwner(off);
  assert.equal((await get(off.http, '/api/vault/account', o2.session.accessToken)).body.offlineMaxDays, 0);
  await get(off.http, '/api/vault/secrets?for=offline', o2.session.accessToken);
  assert.equal(off.ctx.db.prepare("SELECT COUNT(*) AS n FROM audit WHERE event = 'offline_sync'").get().n, 0, 'disabled: logged as a normal read');
});
