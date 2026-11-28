#!/usr/bin/env node
// Generate all server secrets.
//   node deploy/scripts/gen-secrets.js            -> print KEY=value lines to stdout
//   node deploy/scripts/gen-secrets.js --write    -> create .env from .env.example (refuses to overwrite)
//   node deploy/scripts/gen-secrets.js --write --dev  -> same, with local-development settings
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const args = new Set(process.argv.slice(2));

const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
const secrets = {
  DEPLOYMENT_TOKEN: crypto.randomBytes(32).toString('base64url'),
  SERVER_ENC_KEY: crypto.randomBytes(32).toString('base64url'),
  JWT_PRIVATE_KEY_B64: Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64'),
  JWT_PUBLIC_KEY_B64: Buffer.from(publicKey.export({ type: 'spki', format: 'pem' })).toString('base64'),
};
const dev = {
  NODE_ENV: 'development',
  HOST: '127.0.0.1',
  PUBLIC_ORIGIN: 'http://localhost:8787',
  TRUST_PROXY: '0',
  REQUIRE_HTTPS: 'false',
  LOG_LEVEL: 'debug',
};

if (!args.has('--write')) {
  for (const [k, v] of Object.entries(secrets)) console.log(`${k}=${v}`);
  process.exit(0);
}

const target = path.join(root, '.env');
if (fs.existsSync(target)) {
  console.error('.env already exists. Refusing to overwrite (rotating SERVER_ENC_KEY would break 2FA).');
  process.exit(1);
}
let text = fs.readFileSync(path.join(root, '.env.example'), 'utf8');
const values = { ...secrets, ...(args.has('--dev') ? dev : {}) };
for (const [k, v] of Object.entries(values)) {
  const re = new RegExp(`^${k}=.*$`, 'm');
  text = re.test(text) ? text.replace(re, `${k}=${v}`) : `${text}\n${k}=${v}\n`;
}
fs.writeFileSync(target, text, { mode: 0o600 });
console.log(`Wrote ${target} (mode 600).`);
console.log('Your DEPLOYMENT_TOKEN is in that file. You need it once, for first-run setup. Keep it secret.');
