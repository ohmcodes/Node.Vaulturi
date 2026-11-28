// The default storage folder moved from ./data to ./vaulturi-data. An existing vault must follow it.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { migrateLegacyDataDir, openDb } from '../libs/db.js';

function tmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'vaulturi-dd-'));
}

test('an old data/ vault is moved to vaulturi-data/ before opening', () => {
  const root = tmp();
  const legacyDataDir = path.join(root, 'data');
  const dataDir = path.join(root, 'vaulturi-data');
  const old = openDb({ dataDir: legacyDataDir });
  old.prepare("INSERT INTO meta (k, v) VALUES ('marker', 'kept')").run();
  old.close();

  const moved = migrateLegacyDataDir({ dataDir, legacyDataDir });
  assert.deepEqual(moved, { from: legacyDataDir, to: dataDir });
  assert.ok(!fs.existsSync(legacyDataDir));
  const db = openDb({ dataDir });
  assert.equal(db.prepare("SELECT v FROM meta WHERE k = 'marker'").get().v, 'kept');
  db.close();
  fs.rmSync(root, { recursive: true, force: true });
});

test('nothing moves when the new folder exists or DATA_DIR is custom', () => {
  const root = tmp();
  const legacyDataDir = path.join(root, 'data');
  openDb({ dataDir: legacyDataDir }).close();

  const existing = path.join(root, 'vaulturi-data');
  fs.mkdirSync(existing);
  assert.equal(migrateLegacyDataDir({ dataDir: existing, legacyDataDir }), null);
  assert.equal(migrateLegacyDataDir({ dataDir: path.join(root, 'my-vault'), legacyDataDir }), null);
  assert.equal(migrateLegacyDataDir({ dataDir: path.join(root, 'vaulturi-data'), legacyDataDir, dbFile: ':memory:' }), null);
  assert.ok(fs.existsSync(path.join(legacyDataDir, 'vaulturi.db')));
  fs.rmSync(root, { recursive: true, force: true });
});
