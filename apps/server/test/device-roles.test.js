// Per-device permission: 'view' devices read, reveal (with 2FA) and copy; only 'edit' devices change things.
import test from 'node:test';
import assert from 'node:assert/strict';
import { makeServer, setupOwner, loginAs, post, get, totpNow, advance, newDevice, encryptJSON, aad } from './helpers.js';

const del = (srv, url, token) => srv.http.delete(url).set('x-vaulturi-client', 'test').set('authorization', `Bearer ${token}`);
const put = (srv, url, body, token) => srv.http.put(url).set('x-vaulturi-client', 'test').set('authorization', `Bearer ${token}`).send(body);

async function withViewer() {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  const token = owner.session.accessToken; // main device, inside a step-up window
  const id = crypto.randomUUID();
  const meta = await encryptJSON(owner.vaultKey, { title: 'x', category: 'login' }, aad.itemMeta(id));
  const secret = await encryptJSON(owner.vaultKey, { password: 'p' }, aad.itemSecret(id));
  assert.equal((await post(srv.http, '/api/items', { id, meta, secret }, token)).status, 201);

  const phone = await newDevice('Phone');
  const en = await post(srv.http, '/api/devices/enroll', phone.info);
  phone.id = en.body.deviceId;
  const ap = await post(srv.http, `/api/devices/${phone.id}/approve`, { role: 'view' }, token);
  assert.equal(ap.status, 200);
  assert.equal(ap.body.role, 'view');
  advance(30_000);
  const login = await loginAs(srv, owner, phone, { otp: totpNow(owner.totpSecret, 0) });
  assert.equal(login.status, 200, JSON.stringify(login.body));
  return { srv, owner, token, phone, id, meta, secret, viewToken: login.body.accessToken };
}

test('roles: a view-only device can read and reveal but not change anything', async () => {
  const { srv, token, id, meta, secret, viewToken } = await withViewer();

  assert.equal((await get(srv.http, '/api/items', viewToken)).status, 200);
  assert.equal((await get(srv.http, `/api/items/${id}/secret`, viewToken)).status, 200, 'login opens a reveal window');
  assert.equal((await get(srv.http, '/api/vault/account', viewToken)).body.role, 'view');
  assert.equal((await post(srv.http, '/api/vault/audit/event', { event: 'copy', itemId: id, field: 'p' }, viewToken)).status, 200, 'copy is still audited');

  const blocked = async (res) => {
    assert.equal(res.status, 403);
    assert.equal(res.body.error, 'read_only_device');
  };
  const id2 = crypto.randomUUID();
  await blocked(await post(srv.http, '/api/items', { id: id2, meta, secret }, viewToken));
  await blocked(await put(srv, `/api/items/${id}`, { meta, revision: 1 }, viewToken));
  await blocked(await del(srv, `/api/items/${id}`, viewToken));
  await blocked(await post(srv.http, `/api/items/${id}/restore`, {}, viewToken));
  await blocked(await del(srv, `/api/items/${id}/purge`, viewToken));
  await blocked(await post(srv.http, '/api/vault/import', { items: [{ id: id2, meta, secret }] }, viewToken));
  await blocked(await put(srv, '/api/vault/settings', { settings: meta }, viewToken));
  await blocked(await post(srv.http, '/api/vault/account/recovery-codes', {}, viewToken));
  await blocked(await post(srv.http, '/api/passkeys/register/options', {}, viewToken));
  await blocked(await post(srv.http, `/api/devices/${crypto.randomUUID()}/approve`, {}, viewToken));

  // the main device is unaffected, and nothing was created
  assert.equal((await get(srv.http, '/api/items', token)).body.items.length, 1);
});

test('roles: switching a device to edit takes effect immediately; the last editor cannot be demoted', async () => {
  const { srv, owner, token, phone, meta, secret, viewToken } = await withViewer();

  // view-only device cannot change permissions
  const self = await put(srv, `/api/devices/${phone.id}/role`, { role: 'edit' }, viewToken);
  assert.equal(self.status, 403);
  assert.equal(self.body.error, 'read_only_device');

  const up = await put(srv, `/api/devices/${phone.id}/role`, { role: 'edit' }, token);
  assert.equal(up.status, 200, JSON.stringify(up.body));
  assert.equal(up.body.role, 'edit');
  const id2 = crypto.randomUUID();
  assert.equal((await post(srv.http, '/api/items', { id: id2, meta, secret }, viewToken)).status, 201, 'same token, new permission');

  // demote the phone again, then try to demote the only editing device
  assert.equal((await put(srv, `/api/devices/${phone.id}/role`, { role: 'view' }, token)).status, 200);
  const last = await put(srv, `/api/devices/${owner.device.id}/role`, { role: 'view' }, token);
  assert.equal(last.status, 409);
  assert.equal(last.body.error, 'last_edit_device');

  assert.equal((await put(srv, `/api/devices/${phone.id}/role`, { role: 'admin' }, token)).status, 400);
  const events = srv.ctx.db.prepare("SELECT event, detail FROM audit WHERE event IN ('device_role_changed', 'device_approved')").all();
  assert.ok(events.some((e) => e.event === 'device_role_changed'));
  assert.ok(events.some((e) => e.event === 'device_approved' && e.detail.includes('"role":"view"')));
});

test('roles: devices approved by deployment token can start as view-only; default is edit', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  const laptop = await newDevice('Laptop');
  const en = await post(srv.http, '/api/devices/enroll', laptop.info);
  advance(30_000);
  const ok = await post(srv.http, `/api/devices/${en.body.deviceId}/approve-with-token`, { deploymentToken: srv.cfg.deploymentToken, otp: totpNow(owner.totpSecret, 0), role: 'view' });
  assert.equal(ok.body.role, 'view');
  const tablet = await newDevice('Tablet');
  const en2 = await post(srv.http, '/api/devices/enroll', tablet.info);
  const ap = await post(srv.http, `/api/devices/${en2.body.deviceId}/approve`, {}, owner.session.accessToken);
  assert.equal(ap.body.role, 'edit');
  const list = await get(srv.http, '/api/devices', owner.session.accessToken);
  assert.deepEqual(list.body.devices.map((d) => d.role).sort(), ['edit', 'edit', 'view']);
});
