// RFC 6238 TOTP for 2FA secrets stored inside vault entries (client side, WebCrypto HMAC).
// Accepts a raw base32 secret or an otpauth:// URI.

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function decodeBase32Rfc4648(str) {
  const clean = String(str).toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const c of clean) {
    const v = B32.indexOf(c);
    if (v < 0) throw new Error('invalid base32 secret');
    value = ((value << 5) | v) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export function parseOtpInput(input) {
  const s = String(input || '').trim();
  if (s.toLowerCase().startsWith('otpauth://')) {
    const u = new URL(s);
    const p = u.searchParams;
    return {
      secret: p.get('secret') || '',
      digits: Number(p.get('digits') || 6),
      period: Number(p.get('period') || 30),
      algorithm: (p.get('algorithm') || 'SHA1').toUpperCase(),
    };
  }
  return { secret: s, digits: 6, period: 30, algorithm: 'SHA1' };
}

const HASH = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

export async function totpCode(input, now = Date.now()) {
  const { secret, digits, period, algorithm } = parseOtpInput(input);
  const keyBytes = decodeBase32Rfc4648(secret);
  const counter = Math.floor(now / 1000 / period);
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  const key = await globalThis.crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: HASH[algorithm] || 'SHA-1' }, false, ['sign']);
  const mac = new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', key, msg));
  const off = mac[mac.length - 1] & 0x0f;
  const bin = ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
  const code = String(bin % 10 ** digits).padStart(digits, '0');
  const remaining = period - (Math.floor(now / 1000) % period);
  return { code, remaining, period };
}
