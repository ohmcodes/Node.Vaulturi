#!/usr/bin/env node
// Operator tool for the device whitelist, straight on the database (works while the server runs).
// Use it when no master device is at hand, for example after an upgrade.
//   Docker: docker compose exec vaulturi node apps/server/bin/devices.js list
//           docker compose exec vaulturi node apps/server/bin/devices.js set <id-or-name> master|edit|view
//           docker compose exec vaulturi node apps/server/bin/devices.js unlock <id-or-name>
//   Local:  npm run devices -- list
// <id-or-name> is a device id, the start of one, or part of its name; it must match exactly one device.
import { loadConfig } from '../libs/config.js';
import { openDb } from '../libs/db.js';
import { audit } from '../functions/audit.js';

const [cmd, target, level] = process.argv.slice(2);
const usage = () => {
  console.error('Usage: devices.js list | set <id-or-name> master|edit|view | unlock <id-or-name>');
  process.exit(2);
};
if (!['list', 'set', 'unlock'].includes(cmd)) usage();

let db;
try {
  db = openDb(loadConfig());
} catch (err) {
  console.error(err.message);
  process.exit(1);
}

const rows = db.prepare("SELECT id, name, platform, status, role, locked, last_seen_at FROM devices ORDER BY created_at").all();
if (cmd === 'list') {
  for (const d of rows) {
    console.log(`${d.id}  ${String(d.role).padEnd(6)} ${d.status.padEnd(9)} ${d.locked ? 'LOCKED ' : '       '}${d.name} (${d.platform})`);
  }
  process.exit(0);
}

if (!target) usage();
const hits = rows.filter((d) => d.id.startsWith(target) || d.name.toLowerCase().includes(target.toLowerCase()));
if (hits.length !== 1) {
  console.error(hits.length ? `"${target}" matches ${hits.length} devices. Use the id.` : `No device matches "${target}". Run: devices.js list`);
  process.exit(1);
}
const d = hits[0];
if (cmd === 'set') {
  if (!['master', 'edit', 'view'].includes(level)) usage();
  if (d.status !== 'approved') {
    console.error('Only approved devices have a level.');
    process.exit(1);
  }
  if (d.role === 'master' && level !== 'master') {
    const others = db.prepare("SELECT COUNT(*) AS n FROM devices WHERE status = 'approved' AND locked = 0 AND role = 'master' AND id <> ?").get(d.id).n;
    if (!others) {
      console.error('That is the last master. Make another device a master first.');
      process.exit(1);
    }
  }
  db.prepare('UPDATE devices SET role = ? WHERE id = ?').run(level, d.id);
  audit({ db }, 'device_role_changed', { detail: { device: d.id, name: d.name, role: level, via: 'cli' } });
  console.log(`${d.name} is now ${level}.`);
} else {
  db.prepare('UPDATE devices SET locked = 0 WHERE id = ?').run(d.id);
  audit({ db }, 'device_unlocked', { detail: { device: d.id, name: d.name, via: 'cli' } });
  console.log(`${d.name} unlocked.`);
}
