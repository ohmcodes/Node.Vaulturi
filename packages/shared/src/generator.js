// Password / passphrase generator using the CSPRNG with rejection sampling (no modulo bias).
import { WORDS } from './wordlist.js';

const SETS = {
  lower: 'abcdefghijkmnopqrstuvwxyz',
  upper: 'ABCDEFGHJKLMNPQRSTUVWXYZ',
  digits: '23456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.?/~',
  ambiguous: 'lIO01',
};

export function randomInt(max) {
  if (!Number.isInteger(max) || max <= 0 || max > 2 ** 32) throw new Error('bad range');
  const limit = Math.floor(2 ** 32 / max) * max;
  const buf = new Uint32Array(1);
  for (;;) {
    globalThis.crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % max;
  }
}

/**
 * @param {{ length?:number, lower?:boolean, upper?:boolean, digits?:boolean, symbols?:boolean, ambiguous?:boolean }} o
 */
export function generatePassword(o = {}) {
  const opts = { length: 24, lower: true, upper: true, digits: true, symbols: true, ambiguous: false, ...o };
  const length = Math.min(Math.max(opts.length | 0, 8), 256);
  const groups = ['lower', 'upper', 'digits', 'symbols'].filter((k) => opts[k]).map((k) => SETS[k]);
  // Look-alike characters (l I O 0 1) are excluded by default; opt in with `ambiguous: true`.
  if (opts.ambiguous && groups.length) groups[0] += SETS.ambiguous;
  if (!groups.length) throw new Error('pick at least one character set');
  const all = groups.join('');
  // Guarantee one char from each chosen group, then fill, then shuffle (Fisher-Yates).
  const out = groups.map((g) => g[randomInt(g.length)]);
  while (out.length < length) out.push(all[randomInt(all.length)]);
  for (let i = out.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out.join('');
}

// 409-word list ~ 8.7 bits/word: 8 words + digit ~ 73 bits.
export function generatePassphrase({ words = 8, separator = '-', capitalize = true, number = true } = {}) {
  const n = Math.min(Math.max(words | 0, 4), 20);
  const parts = [];
  for (let i = 0; i < n; i++) {
    const w = WORDS[randomInt(WORDS.length)];
    parts.push(capitalize ? w[0].toUpperCase() + w.slice(1) : w);
  }
  if (number) parts[randomInt(parts.length)] += String(randomInt(10));
  return parts.join(separator);
}

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const clamp = (n, lo, hi) => Math.min(Math.max(n | 0, lo), hi);

function randomBytes(n) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}
function fromSet(set, n) {
  let s = '';
  for (let i = 0; i < n; i++) s += set[randomInt(set.length)];
  return s;
}
function b64(bytes, urlSafe) {
  let bin = '';
  for (const x of bytes) bin += String.fromCharCode(x);
  const s = btoa(bin);
  return urlSafe ? s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') : s;
}

/** Numeric PIN. Avoids all-same digits and simple runs like 1234 / 9876. */
export function generatePin({ length = 6 } = {}) {
  const n = clamp(length, 4, 16);
  for (;;) {
    const pin = fromSet('0123456789', n);
    const d = [...pin].map(Number);
    const same = d.every((x) => x === d[0]);
    const up = d.every((x, i) => i === 0 || x === (d[i - 1] + 1) % 10);
    const down = d.every((x, i) => i === 0 || x === (d[i - 1] + 9) % 10);
    if (!same && !up && !down) return pin;
  }
}

/** Random key as hex, e.g. 32 bytes = 256-bit (AES-256 keys, APP_KEY, session secrets). */
export function generateHex({ bytes = 32, uppercase = false } = {}) {
  const h = [...randomBytes(clamp(bytes, 8, 128))].map((x) => x.toString(16).padStart(2, '0')).join('');
  return uppercase ? h.toUpperCase() : h;
}

/** Random key as Base64 / Base64url. */
export function generateBase64({ bytes = 32, urlSafe = false } = {}) {
  return b64(randomBytes(clamp(bytes, 8, 128)), urlSafe);
}

/** HMAC secret for HS256/384/512 JWTs: key length equals the hash size, Base64url encoded. */
export function generateJwtSecret({ alg = 'HS256' } = {}) {
  const bytes = { HS256: 32, HS384: 48, HS512: 64 }[alg] || 32;
  return b64(randomBytes(bytes), true);
}

/** RFC 4122 version 4 UUID. */
export function generateUuid() {
  if (globalThis.crypto.randomUUID) return globalThis.crypto.randomUUID();
  const b = randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/** API-key style token: optional prefix + base62 body (e.g. sk_live_...). */
export function generateApiKey({ prefix = 'sk_', length = 40 } = {}) {
  const p = String(prefix || '').replace(/[^\w.-]/g, '').slice(0, 16);
  return p + fromSet(ALNUM, clamp(length, 16, 128));
}

/** Random alphanumeric string (no symbols), handy for systems that reject special characters. */
export function generateAlphanumeric({ length = 32 } = {}) {
  return fromSet(ALNUM, clamp(length, 8, 256));
}

/** Username: two words + digits, e.g. "amber-falcon-4821". */
export function generateUsername({ separator = '-', digits = 4 } = {}) {
  const w = () => WORDS[randomInt(WORDS.length)];
  const n = clamp(digits, 0, 8);
  return [w(), w(), n ? fromSet('0123456789', n) : ''].filter(Boolean).join(separator);
}

/** Wi-Fi (WPA2/WPA3) key: 8..63 printable chars. Excludes look-alikes and quotes so it is easy to type. */
export function generateWifiKey({ length = 20 } = {}) {
  return fromSet('ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+=?@', clamp(length, 8, 63));
}

/** A set of one-time backup codes, formatted XXXX-XXXX (Crockford-style, no look-alikes). */
export function generateBackupCodes({ count = 10, groups = 2 } = {}) {
  const set = '23456789ABCDEFGHJKMNPQRSTVWXYZ';
  const out = [];
  for (let i = 0; i < clamp(count, 1, 50); i++) out.push(Array.from({ length: clamp(groups, 1, 4) }, () => fromSet(set, 4)).join('-'));
  return out.join('\n');
}

/**
 * Generator catalogue for the UI. Each `make(opts)` returns a string; `options` describes the
 * controls (range | check | text | select). All use crypto.getRandomValues with rejection sampling.
 */
export const GENERATORS = [
  { id: 'password', label: 'Password', options: [
    { key: 'length', type: 'range', min: 8, max: 128, default: 24 },
    { key: 'lower', type: 'check', default: true }, { key: 'upper', type: 'check', default: true },
    { key: 'digits', type: 'check', default: true }, { key: 'symbols', type: 'check', default: true },
    { key: 'ambiguous', label: 'look-alikes (l I O 0 1)', type: 'check', default: false },
  ], make: (o) => generatePassword(o) },
  { id: 'passphrase', label: 'Passphrase', options: [
    { key: 'words', type: 'range', min: 4, max: 16, default: 8 },
    { key: 'separator', type: 'text', maxLength: 3, default: '-' },
    { key: 'capitalize', type: 'check', default: true }, { key: 'number', label: 'add a digit', type: 'check', default: true },
  ], make: (o) => generatePassphrase(o) },
  { id: 'pin', label: 'PIN', options: [{ key: 'length', type: 'range', min: 4, max: 16, default: 6 }], make: (o) => generatePin(o) },
  { id: 'alnum', label: 'Alphanumeric (no symbols)', options: [{ key: 'length', type: 'range', min: 8, max: 128, default: 32 }], make: (o) => generateAlphanumeric(o) },
  { id: 'hex', label: 'Hex key', options: [
    { key: 'bytes', label: 'bytes', type: 'range', min: 8, max: 128, default: 32 },
    { key: 'uppercase', type: 'check', default: false },
  ], make: (o) => generateHex(o) },
  { id: 'base64', label: 'Base64 key', options: [
    { key: 'bytes', label: 'bytes', type: 'range', min: 8, max: 128, default: 32 },
    { key: 'urlSafe', label: 'URL-safe (base64url)', type: 'check', default: false },
  ], make: (o) => generateBase64(o) },
  { id: 'jwt', label: 'JWT secret (HMAC)', options: [
    { key: 'alg', type: 'select', choices: ['HS256', 'HS384', 'HS512'], default: 'HS256' },
  ], make: (o) => generateJwtSecret(o) },
  { id: 'apikey', label: 'API key', options: [
    { key: 'prefix', type: 'text', maxLength: 16, default: 'sk_' },
    { key: 'length', type: 'range', min: 16, max: 128, default: 40 },
  ], make: (o) => generateApiKey(o) },
  { id: 'uuid', label: 'UUID v4', options: [], make: () => generateUuid() },
  { id: 'username', label: 'Username', options: [
    { key: 'separator', type: 'text', maxLength: 2, default: '-' },
    { key: 'digits', type: 'range', min: 0, max: 8, default: 4 },
  ], make: (o) => generateUsername(o) },
  { id: 'wifi', label: 'Wi-Fi key', options: [{ key: 'length', type: 'range', min: 8, max: 63, default: 20 }], make: (o) => generateWifiKey(o) },
  { id: 'codes', label: 'Backup codes', options: [
    { key: 'count', type: 'range', min: 1, max: 30, default: 10 },
    { key: 'groups', label: 'groups of 4', type: 'range', min: 1, max: 4, default: 2 },
  ], make: (o) => generateBackupCodes(o) },
];

/** Rough entropy estimate in bits, used for the strength meter. */
export function estimateEntropy(pw) {
  if (!pw) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  const unique = new Set(pw).size;
  // Penalize heavy repetition.
  const effLen = Math.min(pw.length, unique * 2);
  let bits = effLen * Math.log2(pool || 1);
  if (/^(password|qwerty|letmein|admin|welcome|123456)/i.test(pw)) bits = Math.min(bits, 10);
  return Math.round(bits);
}

export function strengthLabel(bits) {
  if (bits < 40) return { score: 0, label: 'Weak' };
  if (bits < 60) return { score: 1, label: 'Fair' };
  if (bits < 80) return { score: 2, label: 'Good' };
  if (bits < 110) return { score: 3, label: 'Strong' };
  return { score: 4, label: 'Excellent' };
}
