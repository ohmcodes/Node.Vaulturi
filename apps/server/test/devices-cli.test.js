// bin/devices.js: list devices, set a level, unlock; refuses to remove the last master.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../libs/config.js';
import { openDb } from '../libs/db.js';

const script = path.join(path.dirname(fileURLToPath(import.meta.url)), '../bin/devices.js');

test('devices CLI: list, set level, last-master protection, unlock', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vaulturi-dev-'));
  const env = { ...process.env, NODE_ENV: 'production', DATA_DIR: dir, AUTO_SECRETS: 'true' };
  const db = openDb(loadConfig({ NODE_ENV: 'production', DATA_DIR: dir, AUTO_SECRETS: 'true' }));
  const ins = db.prepare("INSERT INTO devices (id, name, platform, public_jwk, fingerprint, status, role, locked, created_at) VALUES (?, ?, 'web', '{}', ?, 'approved', ?, ?, ?)");
  ins.run('11111111-1111-4111-8111-111111111111', 'Chrome PC', 'fp1', 'master', 0, 1);
  ins.run('22222222-2222-4222-8222-222222222222', 'Pixel phone', 'fp2', 'edit', 1, 2);
  db.close();
  const run = (...a) => spawnSync(process.execPath, [script, ...a], { encoding: 'utf8', env });

  const list = run('list');
  assert.equal(list.status, 0, list.stderr);
  assert.match(list.stdout, /master.*Chrome PC/);
  assert.match(list.stdout, /LOCKED.*Pixel phone/);

  assert.equal(run('set', 'phone', 'master').status, 0);
  assert.match(run('list').stdout, /master.*Pixel phone/);
  const blockedByLock = run('set', 'Chrome', 'edit');
  assert.equal(blockedByLock.status, 1, 'a locked master does not count as another master');
  assert.equal(run('unlock', 'Pixel').status, 0);
  assert.equal(run('set', 'Chrome', 'edit').status, 0, 'another unlocked master exists, so this is allowed');
  const last = run('set', 'Pixel', 'view');
  assert.equal(last.status, 1);
  assert.match(last.stderr, /last master/);
  assert.equal(run('set', '1111', 'bogus').status, 2);
  assert.equal(run('set', 'nope', 'edit').status, 1);

  assert.doesNotMatch(run('list').stdout, /LOCKED/);
});
