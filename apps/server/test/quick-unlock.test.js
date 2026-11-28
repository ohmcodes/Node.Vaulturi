// 2FA-only unlock after a web page refresh: the server releases the session's share only after a
// valid, non-replayed TOTP, never to app clients, and never after the session ends.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateLocalKey, sealVaultKeyForQuickUnlock, openQuickUnlock } from '@vaulturi/crypto';
import { makeServer, setupOwner, loginAs, post, totpNow, advance, encryptJSON, decryptJSON } from './helpers.js';

test('quick unlock: web login gets a share; TOTP releases it again; logout kills it', async () => {
  const srv = await makeServer();
  const owner = await setupOwner(srv);
  assert.equal(owner.session.unlockShare, undefined, 'app clients never get a share');

  advance(30_000);
  const web = await loginAs(srv, owner, owner.device, { otp: totpNow(owner.totpSecret, 0), client: 'web' });
  assert.equal(web.status, 200);
  const { unlockShare: share, sid, accessToken } = web.body;
  assert.match(share, /^[A-Za-z0-9_-]{43}$/);

  // client seals the vault key with a browser key + the share
  const localKey = await generateLocalKey();
  const sealed = await sealVaultKeyForQuickUnlock({ encKey: web.encKey, wrappedVaultKey: web.body.vault.wrappedVaultKey, localKey, share, sid });

  // wrong or replayed code: refused
  const bad = await post(srv.http, '/api/auth/quick-unlock', { otp: '000000' }, accessToken);
  assert.equal(bad.status, 401);
  const replay = await post(srv.http, '/api/auth/quick-unlock', { otp: totpNow(owner.totpSecret, 0) }, accessToken);
  assert.equal(replay.status, 401, 'the login code cannot be reused');

  advance(30_000);
  const ok = await post(srv.http, '/api/auth/quick-unlock', { otp: totpNow(owner.totpSecret, 0) }, accessToken);
  assert.equal(ok.status, 200);
  assert.equal(ok.body.share, share);
  assert.ok(ok.body.revealUntil > Date.now());
  const key = await openQuickUnlock({ sealed, localKey, share: ok.body.share, sid });
  const ct = await encryptJSON(owner.vaultKey, { hello: 'vault' }, 'x');
  assert.deepEqual(await decryptJSON(key, ct, 'x'), { hello: 'vault' });

  const actions = srv.ctx.db.prepare("SELECT event FROM audit WHERE event LIKE 'quick_unlock%' ORDER BY seq").all().map((r) => r.event);
  assert.deepEqual(actions, ['quick_unlock_failed', 'quick_unlock_failed', 'quick_unlock']);

  // a session without a share (app) is refused
  advance(30_000);
  const app = await post(srv.http, '/api/auth/quick-unlock', { otp: totpNow(owner.totpSecret, 0) }, owner.session.accessToken);
  assert.equal(app.status, 401);
  assert.equal(app.body.error, 'quick_unlock_unavailable');

  // after logout the share is gone
  await post(srv.http, '/api/auth/logout', {}, accessToken);
  advance(30_000);
  const gone = await post(srv.http, '/api/auth/quick-unlock', { otp: totpNow(owner.totpSecret, 0) }, accessToken);
  assert.equal(gone.status, 401);

  // server-side idle limit: no authenticated request for > QUICK_UNLOCK_IDLE_MINUTES (15) -> refused
  // before the code is checked, and the share is wiped even if the browser storage was edited
  advance(30_000);
  const web2 = await loginAs(srv, owner, owner.device, { otp: totpNow(owner.totpSecret, 0), client: 'web' });
  assert.equal(web2.status, 200);
  advance(16 * 60_000);
  const idle = await post(srv.http, '/api/auth/quick-unlock', { otp: totpNow(owner.totpSecret, 0) }, web2.body.accessToken);
  assert.equal(idle.status, 401);
  assert.equal(idle.body.error, 'quick_unlock_unavailable');
  advance(30_000);
  const after = await post(srv.http, '/api/auth/quick-unlock', { otp: totpNow(owner.totpSecret, 0) }, web2.body.accessToken);
  assert.equal(after.body.error, 'quick_unlock_unavailable', 'share stays wiped');
  assert.ok(srv.ctx.db.prepare("SELECT 1 FROM audit WHERE event = 'quick_unlock_expired'").get());
  srv.ctx.db.close();
});
