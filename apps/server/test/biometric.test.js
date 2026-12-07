// Fingerprint unlock: a device-key signature over a fresh server nonce replaces the 2FA code for step-up
// quick unlock and sign-in, only on devices a master allowed.
import test from 'node:test';
import assert from 'node:assert/strict';
import { signBiometric, signLogin, deriveMasterKeys } from '@vaulturi/crypto';
import { makeServer, setupOwner, loginAs, post, get, totpNow, advance, newDevice } from './helpers.js';

const put = (srv, url, body, token) => srv.http.put(url).set('x-vaulturi-client', 'test').set('authorization', `Bearer ${token}`).send(body ?? {});

async function withPhone() {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  const token = owner.session.accessToken; // master, inside a step-up window
  const phone = await newDevice('Phone');
  phone.id = (await post(srv.http, '/api/devices/enroll', phone.info)).body.deviceId;
  assert.equal((await post(srv.http, `/api/devices/${phone.id}/approve`, { role: 'view' }, token)).status, 200);
  advance(30_000);
  const login = await loginAs(srv, owner, phone, { otp: totpNow(owner.totpSecret, 0), client: 'app' });
  assert.equal(login.status, 200, JSON.stringify(login.body));
  advance(6 * 60_000); // login's reveal window has ended
  return { srv, owner, token, phone, pt: login.body.accessToken, share: login.body.unlockShare };
}

/** The master confirms with 2FA, then switches the phone's fingerprint permission. */
const allow = async (srv, owner, token, phoneId, enabled) => {
  advance(30_000);
  await post(srv.http, '/api/auth/step-up', { otp: totpNow(owner.totpSecret, 0) }, token);
  return put(srv, `/api/devices/${phoneId}/biometric`, { enabled }, token);
};

const proof = async (srv, phone, pt, key = phone.kp.privateKey, deviceId = phone.id) => {
  const ch = await post(srv.http, '/api/auth/biometric/challenge', {}, pt);
  assert.equal(ch.status, 200, JSON.stringify(ch.body));
  return { nonce: ch.body.nonce, signature: await signBiometric(key, ch.body.nonce, deviceId) };
};

test('biometric: refused until a master allows it, and only a master can allow it', async () => {
  const { srv, owner, token, phone, pt } = await withPhone();
  const no = await post(srv.http, '/api/auth/biometric/challenge', {}, pt);
  assert.equal(no.status, 403);
  assert.equal(no.body.error, 'biometric_not_allowed');
  assert.equal((await get(srv.http, '/api/vault/account', pt)).body.biometric, false);

  const own = await put(srv, `/api/devices/${phone.id}/biometric`, { enabled: true }, pt);
  assert.equal(own.status, 403, 'a non-master cannot allow it, not even for itself');
  assert.equal(own.body.error, 'master_only');

  const ok = await allow(srv, owner, token, phone.id, true);
  assert.equal(ok.status, 200);
  assert.equal(ok.body.biometric, true);
  assert.equal((await get(srv.http, '/api/vault/account', pt)).body.biometric, true);
  assert.equal((await get(srv.http, '/api/devices', token)).body.devices.find((d) => d.id === phone.id).biometric, true);
  assert.equal((await put(srv, `/api/devices/${phone.id}/biometric`, { enabled: 'yes' }, token)).status, 400);
  assert.ok(srv.ctx.db.prepare("SELECT 1 FROM audit WHERE event = 'device_biometric_changed'").get());
});

test('biometric: a valid proof opens the reveal window and releases the quick-unlock share', async () => {
  const { srv, owner, token, phone, pt, share } = await withPhone();
  await allow(srv, owner, token, phone.id, true);

  const p1 = await proof(srv, phone, pt);
  const su = await post(srv.http, '/api/auth/step-up', { biometric: p1 }, pt);
  assert.equal(su.status, 200, JSON.stringify(su.body));
  assert.ok(su.body.revealUntil > Date.now());

  const replay = await post(srv.http, '/api/auth/step-up', { biometric: p1 }, pt);
  assert.equal(replay.status, 401, 'a challenge is single use');

  const p2 = await proof(srv, phone, pt);
  const qu = await post(srv.http, '/api/auth/quick-unlock', { biometric: p2 }, pt);
  assert.equal(qu.status, 200, JSON.stringify(qu.body));
  assert.equal(qu.body.share, share);

  const bio = srv.ctx.db.prepare("SELECT event FROM audit WHERE event IN ('step_up', 'quick_unlock') AND detail LIKE '%biometric%'").all().map((e) => e.event);
  assert.deepEqual(bio.sort(), ['quick_unlock', 'step_up'], 'both are logged with the biometric factor');
});

test('biometric: wrong key, login signatures, other devices and a withdrawn permission are all refused', async () => {
  const { srv, owner, token, phone, pt } = await withPhone();
  await allow(srv, owner, token, phone.id, true);

  const stranger = await newDevice('Stranger');
  const forged = await proof(srv, phone, pt, stranger.kp.privateKey);
  assert.equal((await post(srv.http, '/api/auth/step-up', { biometric: forged }, pt)).status, 401, 'signed with another key');

  const ch = await post(srv.http, '/api/auth/biometric/challenge', {}, pt);
  const asLogin = await signLogin(phone.kp.privateKey, ch.body.nonce, phone.id);
  assert.equal((await post(srv.http, '/api/auth/step-up', { biometric: { nonce: ch.body.nonce, signature: asLogin } }, pt)).status, 401, 'a login signature is not a biometric proof');

  // another device cannot use this device's challenge
  const mine = await post(srv.http, '/api/auth/biometric/challenge', {}, pt);
  const sig = await signBiometric(phone.kp.privateKey, mine.body.nonce, phone.id);
  assert.equal((await post(srv.http, '/api/auth/step-up', { biometric: { nonce: mine.body.nonce, signature: sig } }, token)).status, 401);

  // the master withdraws it: refused even with a good proof in hand
  const p = await proof(srv, phone, pt);
  await allow(srv, owner, token, phone.id, false);
  assert.equal((await post(srv.http, '/api/auth/step-up', { biometric: p }, pt)).status, 401);
  assert.equal((await post(srv.http, '/api/auth/biometric/challenge', {}, pt)).status, 403);

  // never a way to sign in: login still needs otp / recovery code / passkey
  assert.equal((await post(srv.http, '/api/auth/step-up', {}, pt)).status, 400);
  assert.ok(owner);
});

test('biometric: wrong proofs count toward the lockout like wrong codes', async () => {
  const { srv, owner, token, phone, pt } = await withPhone();
  await allow(srv, owner, token, phone.id, true);
  const stranger = await newDevice('Stranger');
  for (let i = 0; i < 5; i++) {
    const bad = await proof(srv, phone, pt, stranger.kp.privateKey);
    assert.equal((await post(srv.http, '/api/auth/step-up', { biometric: bad }, pt)).status, 401);
  }
  const good = await proof(srv, phone, pt);
  const locked = await post(srv.http, '/api/auth/step-up', { biometric: good }, pt);
  assert.equal(locked.status, 423, 'locked out after 5 failures');
});

test('biometric sign-in: replaces 2FA only for an allowed phone, with the sign-in key and its own signature', async () => {
  const { srv, owner, token, phone } = await withPhone();
  const pre = await post(srv.http, '/api/auth/prelogin', { username: 'owner' });
  const { authKey } = await deriveMasterKeys({ password: owner.password, secretKey: owner.secretKey, salt: pre.body.salt, params: pre.body.params });
  const attempt = async ({ key = authKey, client = 'app', sign = signBiometric } = {}) => {
    const { nonce } = (await post(srv.http, '/api/auth/challenge', { deviceId: phone.id })).body;
    return post(srv.http, '/api/auth/login', {
      username: 'owner', authKey: key, deviceId: phone.id, nonce, client,
      signature: await signLogin(phone.kp.privateKey, nonce, phone.id),
      biometric: { signature: await sign(phone.kp.privateKey, nonce, phone.id) },
    });
  };

  const refused = await attempt();
  assert.equal(refused.status, 403);
  assert.equal(refused.body.error, 'biometric_not_allowed');

  await allow(srv, owner, token, phone.id, true);
  const ok = await attempt();
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  assert.ok(ok.body.refreshToken);
  assert.ok(srv.ctx.db.prepare("SELECT 1 FROM audit WHERE event = 'login' AND detail LIKE '%biometric%'").get());

  assert.equal((await attempt({ sign: signLogin })).status, 401, 'a login signature is not a fingerprint proof');
  assert.equal((await attempt({ key: 'A'.repeat(43) })).status, 401, 'the sign-in key is still required');
  assert.equal((await attempt({ client: 'web' })).status, 400, 'phone app only');

  await allow(srv, owner, token, phone.id, false);
  assert.equal((await attempt()).status, 403, 'a master can withdraw it');
});
