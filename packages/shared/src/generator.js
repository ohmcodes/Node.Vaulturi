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
