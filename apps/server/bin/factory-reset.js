#!/usr/bin/env node
// Factory reset: delete the vault database (and by default the generated secrets.env) so the next
// start is a brand-new deployment: new setup token, first-run setup again, no owner, no devices.
//
//   Docker: docker compose down
//           docker compose run --rm vaulturi node apps/server/bin/factory-reset.js
//           docker compose up -d
//   Local:  stop the server, then: npm run factory-reset
//
// Options:  --backup        first copy the database to <DATA_DIR>/backups/pre-reset-<time>/
//           --keep-secrets  keep secrets.env (same setup token, JWT and 2FA keys; only the data goes)
//           --yes           skip the typed confirmation (scripts)
// The server must be STOPPED: SQLite files held open by a running server cannot be replaced safely.
// Nothing outside the data directory is touched. Secret values are never printed.
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { loadConfig } from '../libs/config.js';
import { SECRETS_FILE } from '../libs/autoSecrets.js';

const args = new Set(process.argv.slice(2));
const unknown = [...args].filter((a) => !['--backup', '--keep-secrets', '--yes'].includes(a));
if (unknown.length) {
  console.error(`Unknown option: ${unknown.join(' ')}\nUsage: factory-reset.js [--backup] [--keep-secrets] [--yes]`);
  process.exit(2);
}

let cfg;
try {
  cfg = loadConfig();
} catch (err) {
  console.error(err.message);
  process.exit(1);
}

const dbFile = cfg.dbFile && cfg.dbFile !== ':memory:' ? path.resolve(cfg.dbFile) : path.join(cfg.dataDir, 'vaulturi.db');
const dbFiles = [dbFile, `${dbFile}-wal`, `${dbFile}-shm`].filter((f) => fs.existsSync(f));
const secretsFile = path.join(cfg.dataDir, SECRETS_FILE);
const dropSecrets = !args.has('--keep-secrets') && fs.existsSync(secretsFile);

if (!dbFiles.length && !dropSecrets) {
  console.log(`Nothing to reset in ${cfg.dataDir}: already a factory-fresh deployment.`);
  process.exit(0);
}

console.log('FACTORY RESET: this permanently deletes');
for (const f of dbFiles) console.log(`  ${f}`);
if (dropSecrets) console.log(`  ${secretsFile}  (a new setup token and server keys are generated on next start)`);
console.log('Every item, device, passkey, session and the owner account is lost. Make sure the server is stopped.');
if (!args.has('--backup')) console.log('Tip: add --backup to keep a copy of the encrypted database first.');
if (!args.has('--keep-secrets')) console.log('Note: without secrets.env, an old backup can no longer be used for 2FA. Keep your own copy if you may want it.');

if (!args.has('--yes')) {
  if (!process.stdin.isTTY) {
    console.error('Not a terminal: pass --yes to confirm.');
    process.exit(1);
  }
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const answer = (await rl.question('Type RESET to continue: ')).trim();
  rl.close();
  if (answer !== 'RESET') {
    console.log('Cancelled. Nothing was changed.');
    process.exit(1);
  }
}

try {
  if (args.has('--backup') && dbFiles.length) {
    const dir = path.join(cfg.dataDir, 'backups', `pre-reset-${new Date().toISOString().replace(/[:.]/g, '-')}`);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    for (const f of dbFiles) fs.copyFileSync(f, path.join(dir, path.basename(f)));
    if (args.has('--keep-secrets') === false && dropSecrets) fs.copyFileSync(secretsFile, path.join(dir, SECRETS_FILE));
    console.log(`Backup saved to ${dir}`);
  }
  for (const f of dbFiles) fs.rmSync(f);
  if (dropSecrets) fs.rmSync(secretsFile);
} catch (err) {
  console.error(`Reset failed: ${err.message}`);
  process.exit(1);
}
console.log('Done. Start the server again: it begins first-run setup with a fresh deployment token.');
console.log('Docker: docker compose up -d, then docker compose exec vaulturi node apps/server/bin/setup-token.js');
