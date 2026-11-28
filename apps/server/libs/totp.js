// Server-side TOTP (RFC 6238, SHA-1, 6 digits, 30 s) with replay protection.
// Implemented on node:crypto directly to keep the dependency surface small.
import crypto from 'node:crypto';

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const PERIOD = 30;
const DIGITS = 6;

export function newTotpSecret() {
  const bytes = crypto.randomBytes(20);
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = ((value << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

function decode(secret) {
  let bits = 0;
  let value = 0;
  const out = [];
  for (const c of secret.toUpperCase().replace(/=+$/, '')) {
    const v = B32.indexOf(c);
    if (v < 0) throw new Error('bad base32');
    value = ((value << 5) | v) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function codeAt(secret, counter) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const mac = crypto.createHmac('sha1', decode(secret)).update(msg).digest();
  const off = mac[mac.length - 1] & 0x0f;
  const bin = mac.readUInt32BE(off) & 0x7fffffff;
  return String(bin % 10 ** DIGITS).padStart(DIGITS, '0');
}

export const currentCounter = (now = Date.now()) => Math.floor(now / 1000 / PERIOD);

/**
 * Verify a code within +/-1 step. Returns the matched counter, or null.
 * Codes at or below `lastCounter` are rejected (replay protection).
 */
export function verifyTotp(secret, code, lastCounter = 0, now = Date.now()) {
  if (!/^\d{6}$/.test(String(code || ''))) return null;
  const c = currentCounter(now);
  let match = null;
  for (const k of [c - 1, c, c + 1]) {
    const expected = codeAt(secret, k);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(String(code))) && k > lastCounter) match = k;
  }
  return match;
}

export function otpauthUri({ secret, account, issuer }) {
  const label = encodeURIComponent(`${issuer}:${account}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=${DIGITS}&period=${PERIOD}`;
}
