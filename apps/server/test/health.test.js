// Password health: bulk encrypted secrets (step-up + audit) and the breach-check range proxy.
import test from 'node:test';
import assert from 'node:assert/strict';
import { makeServer, setupOwner, post, get, advance, encryptJSON, aad } from './helpers.js';

test('health: all secrets need step-up and are audited', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  const token = owner.session.accessToken;
  const id = crypto.randomUUID();
  const meta = await encryptJSON(owner.vaultKey, { title: 'x', category: 'login' }, aad.itemMeta(id));
  const secret = await encryptJSON(owner.vaultKey, { password: 'hunter2' }, aad.itemSecret(id));
  assert.equal((await post(srv.http, '/api/items', { id, meta, secret }, token)).status, 201);

  const ok = await get(srv.http, '/api/vault/secrets', token);
  assert.equal(ok.status, 200);
  assert.deepEqual(ok.body.items, [{ id, secret }]);
  assert.ok(srv.ctx.db.prepare("SELECT 1 FROM audit WHERE event = 'health_check'").get());

  advance(6 * 60_000);
  assert.equal((await get(srv.http, '/api/vault/secrets', token)).body.error, 'step_up_required');
});

test('health: breach range proxy forwards only the prefix and drops padding', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  const token = owner.session.accessToken;
  const calls = [];
  srv.ctx.fetch = async (url, opts) => {
    calls.push({ url, opts });
    return new Response('0018A45C4D1DEF81644B54AB7F969B88D65:10\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n', { status: 200 });
  };
  const r = await post(srv.http, '/api/vault/breach', { prefixes: ['21bd1'] }, token);
  assert.equal(r.status, 200);
  assert.deepEqual(r.body.results, { '21BD1': [['0018A45C4D1DEF81644B54AB7F969B88D65', 10]] });
  assert.equal(calls[0].url, 'https://api.pwnedpasswords.com/range/21BD1');
  assert.equal(calls[0].opts.headers['Add-Padding'], 'true');

  const many = await post(srv.http, '/api/vault/breach', { prefixes: ['AAAAA', 'BBBBB', 'aaaaa'] }, token);
  assert.deepEqual(Object.keys(many.body.results).sort(), ['AAAAA', 'BBBBB'], 'deduplicated');

  assert.equal((await post(srv.http, '/api/vault/breach', { prefixes: ['21bd1f'] }, token)).status, 400, 'only 5-char prefixes');
  assert.equal((await post(srv.http, '/api/vault/breach', { prefixes: ['zzzzz'] }, token)).status, 400);
  assert.equal((await post(srv.http, '/api/vault/breach', { prefixes: Array(101).fill('AAAAA') }, token)).status, 400, 'at most 100');
  assert.equal((await post(srv.http, '/api/vault/breach', { prefixes: ['21bd1'] })).status, 401, 'auth required');

  srv.ctx.fetch = async () => { throw new Error('offline'); };
  assert.equal((await post(srv.http, '/api/vault/breach', { prefixes: ['21bd1'] }, token)).status, 502);
});

test('health: breach check can be turned off', async () => {
  const srv = await makeServer({ BREACH_CHECK: 'false' });
  const owner = await setupOwner(srv);
  const r = await post(srv.http, '/api/vault/breach', { prefixes: ['21bd1'] }, owner.session.accessToken);
  assert.equal(r.status, 404);
  assert.equal(r.body.error, 'breach_check_disabled');
});
