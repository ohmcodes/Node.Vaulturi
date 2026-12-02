// Passkeys (WebAuthn) as an alternative second factor, driven by a software authenticator.
import test from 'node:test';
import assert from 'node:assert/strict';
import { makeServer, setupOwner, loginAs, post, get, totpNow, advance } from './helpers.js';
import { createSoftAuthenticator } from './softAuthenticator.js';

const ORIGIN = 'https://vault.test';

async function withPasskey() {
  const srv = await makeServer({ PUBLIC_ORIGIN: ORIGIN });
  const owner = await setupOwner(srv);
  const token = owner.session.accessToken; // setup session is inside a step-up window
  const authn = createSoftAuthenticator({ origin: ORIGIN });
  const opts = await post(srv.http, '/api/passkeys/register/options', {}, token);
  assert.equal(opts.status, 200, JSON.stringify(opts.body));
  assert.equal(opts.body.rp.id, 'vault.test');
  assert.equal(opts.body.authenticatorSelection.userVerification, 'required');
  advance(30_000);
  const reg = await post(srv.http, '/api/passkeys/register/verify', { name: 'Laptop', response: authn.register(opts.body), otp: totpNow(owner.totpSecret, 0) }, token);
  assert.equal(reg.status, 200, JSON.stringify(reg.body));
  return { srv, owner, token, authn };
}

test('passkeys: registration needs step-up, checks origin, and is listed and audited', async () => {
  const srv = await makeServer({ PUBLIC_ORIGIN: ORIGIN });
  const owner = await setupOwner(srv);
  const token = owner.session.accessToken;
  const authn = createSoftAuthenticator({ origin: ORIGIN });

  const code = () => { advance(30_000); return totpNow(owner.totpSecret, 0); };

  // an open reveal window alone is not enough: a fresh 2FA code is required
  const o0 = await post(srv.http, '/api/passkeys/register/options', {}, token);
  assert.equal((await post(srv.http, '/api/passkeys/register/verify', { name: 'X', response: authn.register(o0.body) }, token)).status, 400);
  assert.equal((await post(srv.http, '/api/passkeys/register/verify', { name: 'X', response: authn.register(o0.body), otp: '000000' }, token)).body.error, 'bad_otp');

  // wrong origin (phishing site) is refused, and its challenge is gone
  const o1 = await post(srv.http, '/api/passkeys/register/options', {}, token);
  const bad = await post(srv.http, '/api/passkeys/register/verify', { name: 'X', response: authn.register(o1.body, { originOverride: 'https://evil.test' }), otp: code() }, token);
  assert.equal(bad.body.error, 'passkey_invalid');
  const reuse = await post(srv.http, '/api/passkeys/register/verify', { name: 'X', response: authn.register(o1.body), otp: code() }, token);
  assert.equal(reuse.status, 400, 'a challenge is single use');

  const o2 = await post(srv.http, '/api/passkeys/register/options', {}, token);
  const ok = await post(srv.http, '/api/passkeys/register/verify', { name: 'Laptop', response: authn.register(o2.body), otp: code() }, token);
  assert.equal(ok.status, 200);

  const list = await get(srv.http, '/api/passkeys', token);
  assert.equal(list.body.passkeys.length, 1);
  assert.equal(list.body.passkeys[0].name, 'Laptop');
  assert.equal((await get(srv.http, '/api/vault/account', token)).body.passkeys, 1);

  // the account count covers only passkeys usable on this address
  srv.ctx.db.prepare("UPDATE passkeys SET rp_id = 'other.test'").run();
  assert.equal((await get(srv.http, '/api/vault/account', token)).body.passkeys, 0);
  srv.ctx.db.prepare("UPDATE passkeys SET rp_id = 'vault.test'").run();

  // outside the reveal window: adding or removing needs step-up
  advance(6 * 60_000);
  assert.equal((await post(srv.http, '/api/passkeys/register/options', {}, token)).body.error, 'step_up_required');
  const del = await srv.http.delete(`/api/passkeys/${authn.id}`).set('x-vaulturi-client', 'test').set('authorization', `Bearer ${token}`);
  assert.equal(del.body.error, 'step_up_required');

  const events = srv.ctx.db.prepare('SELECT event FROM audit').all().map((r) => r.event);
  assert.ok(events.includes('passkey_added'));
  assert.ok(events.includes('passkey_add_failed'));
});

test('passkeys: login with a passkey instead of TOTP; assertions are single use and origin bound', async () => {
  const { srv, owner, authn } = await withPasskey();

  let captured;
  const ok = await loginAs(srv, owner, owner.device, { passkey: (o) => (captured = authn.sign(o)) });
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  assert.ok(ok.body.vault.wrappedVaultKey);

  // replaying the same assertion fails (challenge consumed)
  const replay = await loginAs(srv, owner, owner.device, { passkey: () => captured });
  assert.equal(replay.status, 401);

  // assertion made for another site fails
  const phish = await loginAs(srv, owner, owner.device, { passkey: (o) => authn.sign(o, { originOverride: 'https://evil.test' }) });
  assert.equal(phish.status, 401);
  const wrongRp = await loginAs(srv, owner, owner.device, { passkey: (o) => authn.sign(o, { rpId: 'evil.test' }) });
  assert.equal(wrongRp.status, 401);

  // a passkey still needs the master password
  const noPw = await loginAs(srv, owner, owner.device, { passkey: (o) => authn.sign(o), password: 'wrong password!!' });
  assert.equal(noPw.status, 401);

  // an authenticator that did not verify the user (no PIN / biometric) is refused
  const lazy = createSoftAuthenticator({ origin: ORIGIN, userVerified: false });
  const lazyLogin = await loginAs(srv, owner, owner.device, { passkey: (o) => lazy.sign(o) });
  assert.equal(lazyLogin.status, 401);

  const audit = srv.ctx.db.prepare("SELECT detail FROM audit WHERE event = 'login'").all();
  assert.ok(audit.some((r) => (r.detail || '').includes('passkey')));
});

test('passkeys: step-up and quick unlock with a passkey; challenges are bound to the session', async () => {
  const { srv, owner, authn } = await withPasskey();
  advance(30_000);
  const a = await loginAs(srv, owner, owner.device, { otp: totpNow(owner.totpSecret, 0), client: 'web' });
  advance(30_000);
  const b = await loginAs(srv, owner, owner.device, { otp: totpNow(owner.totpSecret, 0), client: 'web' });
  assert.equal(a.status, 200);
  assert.equal(b.status, 200);
  advance(6 * 60_000); // reveal windows closed

  // options issued for session A cannot step up session B
  const optsA = await post(srv.http, '/api/auth/passkey/options', {}, a.body.accessToken);
  assert.equal(optsA.status, 200);
  const cross = await post(srv.http, '/api/auth/step-up', { passkey: authn.sign(optsA.body) }, b.body.accessToken);
  assert.equal(cross.status, 401);

  const optsB = await post(srv.http, '/api/auth/passkey/options', {}, b.body.accessToken);
  const su = await post(srv.http, '/api/auth/step-up', { passkey: authn.sign(optsB.body) }, b.body.accessToken);
  assert.equal(su.status, 200);
  assert.ok(su.body.revealUntil > Date.now());

  // quick unlock (web) with a passkey releases the share
  const optsQ = await post(srv.http, '/api/auth/passkey/options', {}, a.body.accessToken);
  const qu = await post(srv.http, '/api/auth/quick-unlock', { passkey: authn.sign(optsQ.body) }, a.body.accessToken);
  assert.equal(qu.status, 200, JSON.stringify(qu.body));
  assert.equal(qu.body.share, a.body.unlockShare);

  // both factors at once is a validation error
  const both = await post(srv.http, '/api/auth/step-up', { otp: '123456', passkey: authn.sign(optsB.body) }, b.body.accessToken);
  assert.equal(both.status, 400);
});

test('passkeys: the options call does not reset the quick unlock idle clock', async () => {
  const { srv, owner, authn } = await withPasskey();
  advance(30_000);
  const web = await loginAs(srv, owner, owner.device, { otp: totpNow(owner.totpSecret, 0), client: 'web' });
  advance(13 * 3_600_000);
  const opts = await post(srv.http, '/api/auth/passkey/options', {}, web.body.accessToken);
  // access token may have expired after 13 h; refresh the way the web client does
  let token = web.body.accessToken;
  if (opts.status === 401) {
    const rt = web.headers['set-cookie'].find((c) => c.startsWith(`vt_rt_${web.body.sid}=`)).split(';')[0];
    const ref = await srv.http.post('/api/auth/refresh').set('x-vaulturi-client', 'test').set('cookie', rt).send({ sid: web.body.sid });
    token = ref.body.accessToken;
  }
  const o2 = await post(srv.http, '/api/auth/passkey/options', {}, token);
  assert.equal(o2.status, 200);
  const qu = await post(srv.http, '/api/auth/quick-unlock', { passkey: authn.sign(o2.body) }, token);
  assert.equal(qu.status, 401);
  assert.equal(qu.body.error, 'quick_unlock_unavailable');
});

test('passkeys: removing one stops it working; no passkey means no options', async () => {
  const { srv, owner, token, authn } = await withPasskey();
  const del = await srv.http.delete(`/api/passkeys/${authn.id}`).set('x-vaulturi-client', 'test').set('authorization', `Bearer ${token}`);
  assert.equal(del.status, 200);
  const ch = await post(srv.http, '/api/auth/challenge', { deviceId: owner.device.id });
  assert.equal(ch.body.passkey, undefined);
  assert.equal((await post(srv.http, '/api/auth/passkey/options', {}, token)).status, 404);
  const events = srv.ctx.db.prepare('SELECT event FROM audit').all().map((r) => r.event);
  assert.ok(events.includes('passkey_removed'));
});
