import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzePasswords, passwordFields } from '../src/index.js';

test('passwordFields picks only non-empty password-type fields, incl. custom categories', () => {
  const f = passwordFields('server', { password: 'a', rootPassword: '', sshKey: 'KEY' });
  assert.deepEqual(f.map((x) => x.field), ['password']);
  const c = passwordFields('c_x', { password: 'p' }, [{ id: 'c_x', label: 'X', base: 'login' }]);
  assert.equal(c[0].value, 'p');
});

test('analyzePasswords flags weak, reused, old and breached without returning values', () => {
  const now = Date.UTC(2026, 10, 28);
  const strong = 'Vq7#mR2!xLp9$wZ4@nB6';
  const entries = [
    { itemId: 'a', title: 'A', field: 'password', label: 'Password', value: 'password1', updatedAt: now },
    { itemId: 'b', title: 'B', field: 'password', label: 'Password', value: strong, updatedAt: now },
    { itemId: 'c', title: 'C', field: 'password', label: 'Password', value: strong, updatedAt: now },
    { itemId: 'd', title: 'D', field: 'password', label: 'Password', value: 'Kd8$uW3!qZr7^mN1&pT5', updatedAt: now - 400 * 86_400_000 },
    { itemId: 'e', title: 'E', field: 'password', label: 'Password', value: 'Yh2@cF9#eJ4!sG7%vR0*', updatedAt: now },
  ];
  const r = analyzePasswords(entries, { now, breached: new Map([['password1', 12345]]) });
  assert.deepEqual(r.weak.map((e) => e.itemId), ['a']);
  assert.deepEqual(r.reused.map((g) => g.map((e) => e.itemId)), [['b', 'c']]);
  assert.deepEqual(r.old.map((e) => e.itemId), ['d']);
  assert.deepEqual(r.breached.map((e) => [e.itemId, e.count]), [['a', 12345]]);
  assert.equal(r.score, 20); // only E is clean
  assert.ok(!JSON.stringify(r).includes('password1') && !JSON.stringify(r).includes(strong), 'no values in the result');
  assert.equal(analyzePasswords([]).score, 100);
});

import { splitFields, fieldSections, searchItems, itemGroups } from '../src/index.js';

test('one entry can hold fields from several categories, under prefixed keys', () => {
  const values = { title: 'Stripe', category: 'token', token: 'jwt-abc', issuer: 'stripe', groups: [{ key: 'apikey', category: 'apikey' }, { key: 'x', category: 'nope' }], 'apikey.service': 'Stripe API', 'apikey.keyId': 'pk_1', 'apikey.secret': 'sk_live_x' };
  const { meta, secret } = splitFields('token', values);
  assert.deepEqual(meta.groups, [{ key: 'apikey', category: 'apikey' }], 'unknown categories are dropped');
  assert.deepEqual(meta.extraCategories, ['apikey']);
  assert.equal(meta.issuer, 'stripe');
  assert.equal(meta['apikey.service'], 'Stripe API');
  assert.equal(secret.token, 'jwt-abc');
  assert.equal(secret['apikey.secret'], 'sk_live_x');
  assert.ok(meta.secretFields.includes('apikey.secret') && meta.secretFields.includes('token'));
  assert.ok(!('apikey.secret' in meta));

  // an entry without groups is stored exactly as before
  const plain = splitFields('token', { title: 'x', token: 't' }).meta;
  assert.equal(plain.groups, undefined);
  assert.equal(plain.extraCategories, undefined);
  assert.deepEqual(fieldSections('token', ['apikey']).map((s) => s.prefix), ['', 'apikey.'], 'earlier extraCategories shape still reads');
});

test('the same category can repeat in one entry (RustDesk and AnyDesk), each group keeps its own fields', () => {
  const values = {
    title: 'Office PC', category: 'remote', remoteId: '111', password: 'p-main', app: 'RustDesk',
    groups: [{ key: 'g1', category: 'remote', label: 'AnyDesk' }, { key: 'g2', category: 'remote', label: 'TeamViewer' }],
    'g1.app': 'AnyDesk', 'g1.remoteId': '222', 'g1.password': 'p-any', 'g2.remoteId': '333',
  };
  const { meta, secret } = splitFields('remote', values);
  assert.equal(meta.remoteId, '111');
  assert.equal(meta['g1.remoteId'], '222');
  assert.equal(meta['g2.remoteId'], '333');
  assert.equal(secret.password, 'p-main');
  assert.equal(secret['g1.password'], 'p-any');
  assert.deepEqual(meta.extraCategories, [], 'same category as the entry adds nothing new to the sidebar');
  const secs = fieldSections('remote', meta.groups);
  assert.deepEqual(secs.map((s) => s.label), ['Remote Access', 'AnyDesk (Remote Access)', 'TeamViewer (Remote Access)']);
  assert.deepEqual(itemGroups({ groups: [{ key: 'a', category: 'x' }, { key: 'a', category: 'y' }, { key: 'bad key!', category: 'z' }] }).map((g) => g.key), ['a'], 'duplicate and invalid keys are ignored');
  // searchable by group name and by its fields
  const items = [{ id: '1', meta }];
  assert.equal(searchItems(items, 'anydesk').length, 1);
  assert.equal(searchItems(items, '333').length, 0, 'remoteId is not a search field, only its label/host-like fields are');
  // health sees every group's password
  assert.deepEqual(passwordFields('remote', secret, [], meta.groups).map((f) => f.field), ['password', 'g1.password']);
});

test('extra categories are found by category filter, search and the health check', () => {
  const { meta, secret } = splitFields('token', { title: 'Stripe', token: 't', groups: [{ key: 'apikey', category: 'apikey' }], 'apikey.service': 'Billing', 'apikey.secret': 'short' });
  const items = [{ id: '1', meta }, { id: '2', meta: { title: 'Other', category: 'login', tags: [] } }];
  assert.deepEqual(searchItems(items, '', { category: 'apikey' }).map((i) => i.id), ['1'], 'listed under the added category too');
  assert.deepEqual(searchItems(items, '', { category: 'token' }).map((i) => i.id), ['1']);
  assert.deepEqual(searchItems(items, 'billing').map((i) => i.id), ['1'], 'extra fields are searchable');
  const f = passwordFields('token', secret, [], meta.groups);
  assert.deepEqual(f.map((x) => x.field), ['apikey.secret']);
  assert.match(f[0].label, /API Keys & Secrets: Secret/);
});
