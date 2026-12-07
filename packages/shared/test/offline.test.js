import test from 'node:test';
import assert from 'node:assert/strict';
import { OFFLINE_DEFAULT_PREFS, offlineDays, offlineIsFresh, offlineAfterFail, isServerDown } from '../src/index.js';

const DAY = 86_400_000;

test('offline copy is on by default, with secrets', () => {
  assert.equal(OFFLINE_DEFAULT_PREFS.enabled, true);
  assert.equal(OFFLINE_DEFAULT_PREFS.allowReveal, true);
});

test('age is capped by the server and 0 turns copies off', () => {
  assert.equal(offlineDays({ maxAgeDays: 30 }, 7), 7);
  assert.equal(offlineDays({ maxAgeDays: 3 }, 7), 3);
  assert.equal(offlineDays({ maxAgeDays: 7 }, 0), 0);
  const now = 100 * DAY;
  const cache = { savedAt: now - 5 * DAY, offlineMaxDays: 7 };
  assert.equal(offlineIsFresh(cache, { maxAgeDays: 7 }, now), true);
  assert.equal(offlineIsFresh(cache, { maxAgeDays: 3 }, now), false);
  assert.equal(offlineIsFresh({ ...cache, offlineMaxDays: 0 }, { maxAgeDays: 7 }, now), false);
  assert.equal(offlineIsFresh(null, { maxAgeDays: 7 }, now), false);
});

test('wrong attempts delay, then wipe', () => {
  let f = { n: 0 };
  for (let i = 1; i <= 4; i++) { f = offlineAfterFail(f, 0); assert.equal(f.until, 0); }
  f = offlineAfterFail(f, 0);
  assert.equal(f.until, 60_000);
  for (let i = 6; i <= 9; i++) f = offlineAfterFail(f, 0);
  assert.equal(f.wipe, false);
  assert.equal(offlineAfterFail(f, 0).wipe, true);
});

test('outages are told apart from rejections', () => {
  assert.equal(isServerDown(new TypeError('Failed to fetch')), true);
  assert.equal(isServerDown({ name: 'AbortError' }), true);
  assert.equal(isServerDown({ status: 502 }), true);
  assert.equal(isServerDown({ status: 521 }), true);
  assert.equal(isServerDown({ status: 401 }), false);
  assert.equal(isServerDown(new Error('wrong password')), false);
});
