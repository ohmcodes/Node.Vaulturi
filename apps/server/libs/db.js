// SQLite via Node's built-in node:sqlite (no native build step on Windows / Docker).
// The database only ever holds ciphertext for vault content. See docs/SECURITY.md.
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const MIGRATIONS = [
  // v1
  `
  CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);

  CREATE TABLE owner (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    username TEXT NOT NULL,
    auth_hash TEXT NOT NULL,
    kdf_salt TEXT NOT NULL,
    kdf_params TEXT NOT NULL,
    wrapped_vault_key TEXT NOT NULL,
    totp_secret_enc TEXT NOT NULL,
    totp_last_counter INTEGER NOT NULL DEFAULT 0,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    settings_ct TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE TABLE recovery_codes (hash TEXT PRIMARY KEY, used_at INTEGER);

  CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    platform TEXT NOT NULL,
    public_jwk TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending','approved','revoked')),
    created_at INTEGER NOT NULL,
    approved_at INTEGER,
    last_seen_at INTEGER,
    last_ip TEXT
  );

  CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    device_id TEXT NOT NULL REFERENCES devices(id),
    refresh_hash TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    step_up_until INTEGER NOT NULL DEFAULT 0,
    revoked_at INTEGER
  );
  CREATE INDEX sessions_device ON sessions(device_id);

  CREATE TABLE used_refresh (hash TEXT PRIMARY KEY, session_id TEXT NOT NULL, used_at INTEGER NOT NULL);

  CREATE TABLE challenges (nonce TEXT PRIMARY KEY, device_id TEXT NOT NULL, expires_at INTEGER NOT NULL);

  CREATE TABLE items (
    id TEXT PRIMARY KEY,
    meta_ct TEXT NOT NULL,
    secret_ct TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    deleted_at INTEGER
  );

  CREATE TABLE audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    event TEXT NOT NULL,
    device_id TEXT,
    ip TEXT,
    detail TEXT,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
  );
  CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
  CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
  `,
  // v2: quick unlock. Server half of the web client's 2FA-only unlock (encrypted with SERVER_ENC_KEY),
  // when it was issued (hard max age) and the last authenticated request (server-side idle limit).
  `ALTER TABLE sessions ADD COLUMN unlock_share TEXT;
   ALTER TABLE sessions ADD COLUMN unlock_share_at INTEGER;
   ALTER TABLE sessions ADD COLUMN last_active_at INTEGER;`,
  // v3: passkeys (WebAuthn) as an alternative second factor, and their one-time challenges.
  `CREATE TABLE passkeys (
    id TEXT PRIMARY KEY,
    public_key TEXT NOT NULL,
    counter INTEGER NOT NULL DEFAULT 0,
    transports TEXT,
    name TEXT NOT NULL,
    rp_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
  );
  CREATE TABLE webauthn_challenges (
    challenge TEXT PRIMARY KEY,
    purpose TEXT NOT NULL,
    bind TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );`,
  // v4: per-device permission. 'edit' (default, the old behaviour) or 'view' (read, reveal and copy only).
  `ALTER TABLE devices ADD COLUMN role TEXT NOT NULL DEFAULT 'edit';`,
  // v5: 'master' (key holder) level, remote device lock, and the start of the current reveal window
  // (so it can slide with activity up to a maximum). The oldest approved editing device (the one set up
  // first) becomes the master, so an existing deployment keeps a device that can manage the others.
  `ALTER TABLE devices ADD COLUMN locked INTEGER NOT NULL DEFAULT 0;
   ALTER TABLE sessions ADD COLUMN step_up_since INTEGER;
   UPDATE devices SET role = 'master'
     WHERE id = (SELECT id FROM devices WHERE status = 'approved' AND role = 'edit' ORDER BY created_at ASC, rowid ASC LIMIT 1);`,
  // v6: a master can allow a phone to use its fingerprint (a device-key signature) instead of a 2FA code.
  `ALTER TABLE devices ADD COLUMN biometric INTEGER NOT NULL DEFAULT 0;`,
];

/**
 * One-time move of the pre-0.2.0 `./data` folder to the new default (`./vaulturi-data`).
 * Runs before the database is opened, so the SQLite file and its -wal/-shm move together.
 * Only acts when the new folder does not exist yet and the old one holds a Vaulturi database.
 * @returns {{ from:string, to:string } | null}
 */
export function migrateLegacyDataDir(cfg) {
  const { dataDir, legacyDataDir } = cfg;
  if (cfg.dbFile || !legacyDataDir || path.resolve(legacyDataDir) === path.resolve(dataDir)) return null;
  if (path.basename(dataDir) !== 'vaulturi-data') return null; // custom DATA_DIR: leave everything alone
  if (fs.existsSync(dataDir) || !fs.existsSync(path.join(legacyDataDir, 'vaulturi.db'))) return null;
  fs.renameSync(legacyDataDir, dataDir);
  return { from: legacyDataDir, to: dataDir };
}

export function openDb(cfg) {
  let file = cfg.dbFile;
  if (!file) {
    fs.mkdirSync(cfg.dataDir, { recursive: true, mode: 0o700 });
    file = path.join(cfg.dataDir, 'vaulturi.db');
  }
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON; PRAGMA busy_timeout = 5000;');
  migrate(db);
  return db;
}

function migrate(db) {
  db.exec('CREATE TABLE IF NOT EXISTS schema_version (v INTEGER NOT NULL)');
  const row = db.prepare('SELECT v FROM schema_version').get();
  let v = row ? row.v : 0;
  if (!row) db.prepare('INSERT INTO schema_version (v) VALUES (0)').run();
  while (v < MIGRATIONS.length) {
    db.exec('BEGIN');
    try {
      db.exec(MIGRATIONS[v]);
      v += 1;
      db.prepare('UPDATE schema_version SET v = ?').run(v);
      db.exec('COMMIT');
    } catch (e) {
      db.exec('ROLLBACK');
      throw e;
    }
  }
}

/** Run fn inside a transaction. */
export function tx(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const r = fn();
    db.exec('COMMIT');
    return r;
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
}

export function isInitialized(db) {
  return !!db.prepare("SELECT v FROM meta WHERE k = 'initialized'").get();
}
