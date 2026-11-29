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
