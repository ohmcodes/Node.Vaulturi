#!/usr/bin/env node
// Consistent online backup of the SQLite database (VACUUM INTO). The DB only holds ciphertext,
// but the backup still includes the encrypted TOTP seed, so keep backups private.
//   node deploy/scripts/backup.js [outDir]
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
if (fs.existsSync(path.join(root, '.env'))) process.loadEnvFile(path.join(root, '.env'));
const dataDir = path.resolve(root, process.env.DATA_DIR || './vaulturi-data');
const src = path.join(dataDir, 'vaulturi.db');
const outDir = path.resolve(process.argv[2] || path.join(dataDir, 'backups'));
fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
const out = path.join(outDir, `vaulturi-${new Date().toISOString().replace(/[:.]/g, '-')}.db`);

const db = new DatabaseSync(src, { readOnly: true });
db.exec(`VACUUM INTO '${out.replace(/'/g, "''")}'`);
db.close();
console.log(`Backup written: ${out}`);
