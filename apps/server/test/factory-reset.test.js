// bin/factory-reset.js: wipes the data dir's database (and secrets.env) only on explicit confirmation.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../libs/config.js';
import { openDb } from '../libs/db.js';

const script = path.join(path.dirname(fileURLToPath(import.meta.url)), '../bin/factory-reset.js');
const run = (dir, ...args) =>
  spawnSync(process.execPath, [script, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, NODE_ENV: 'production', DATA_DIR: dir, AUTO_SECRETS: 'true' },
  });

function deployment() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vaulturi-fr-'));
  const cfg = loadConfig({ NODE_ENV: 'production', DATA_DIR: dir, AUTO_SECRETS: 'true' }); // creates secrets.env
  const db = openDb(cfg);
  db.prepare("INSERT INTO meta (k, v) VALUES ('initialized', '1')").run();
  db.close();
  return { dir, db: path.join(dir, 'vaulturi.db'), secrets: path.join(dir, 'secrets.env'), token: cfg.deploymentToken };
}

test('factory reset: refuses without confirmation and changes nothing', () => {
  const d = deployment();
  const r = run(d.dir);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /--yes/);
  assert.ok(fs.existsSync(d.db) && fs.existsSync(d.secrets));
  assert.equal(run(d.dir, '--nope').status, 2);
});

test('factory reset: --yes --backup removes db and secrets, keeps a backup, prints no secrets', () => {
  const d = deployment();
  const r = run(d.dir, '--yes', '--backup');
  assert.equal(r.status, 0, r.stderr);
  assert.ok(!fs.existsSync(d.db) && !fs.existsSync(d.secrets));
  const backups = fs.readdirSync(path.join(d.dir, 'backups'));
  assert.equal(backups.length, 1);
  assert.ok(fs.existsSync(path.join(d.dir, 'backups', backups[0], 'vaulturi.db')));
  assert.ok(!(r.stdout + r.stderr).includes(d.token), 'secret values are never printed');
  // a fresh start generates a NEW deployment token
  assert.notEqual(loadConfig({ NODE_ENV: 'production', DATA_DIR: d.dir, AUTO_SECRETS: 'true' }).deploymentToken, d.token);
  assert.match(run(d.dir, '--yes', '--keep-secrets').stdout, /Nothing to reset|Done/);
});

test('factory reset: --keep-secrets keeps the setup token', () => {
  const d = deployment();
  assert.equal(run(d.dir, '--yes', '--keep-secrets').status, 0);
  assert.ok(!fs.existsSync(d.db));
  assert.ok(fs.existsSync(d.secrets));
  assert.equal(loadConfig({ NODE_ENV: 'production', DATA_DIR: d.dir, AUTO_SECRETS: 'true' }).deploymentToken, d.token);
});
