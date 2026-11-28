// Desktop config: just the vault server URL, stored in the per-user app data folder.
const fs = require('node:fs');
const path = require('node:path');

const file = (app) => path.join(app.getPath('userData'), 'config.json');

function loadConfig(app) {
  try {
    return JSON.parse(fs.readFileSync(file(app), 'utf8'));
  } catch {
    return { serverUrl: process.env.VAULTURI_URL || '' };
  }
}

function saveConfig(app, cfg) {
  fs.mkdirSync(path.dirname(file(app)), { recursive: true });
  fs.writeFileSync(file(app), JSON.stringify({ ...loadConfig(app), ...cfg }, null, 2), { mode: 0o600 });
}

/** HTTPS required, except plain http to localhost for development. */
function validateServerUrl(input) {
  let u;
  try {
    u = new URL(String(input).trim());
  } catch {
    return { ok: false, error: 'Not a valid URL.' };
  }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) {
    return { ok: false, error: 'Use https:// (plain http is only allowed for localhost).' };
  }
  if (u.username || u.password) return { ok: false, error: 'URL must not contain credentials.' };
  return { ok: true, url: `${u.origin}/` };
}

module.exports = { loadConfig, saveConfig, validateServerUrl };
