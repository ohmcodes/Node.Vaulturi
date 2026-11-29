// A minimal software WebAuthn authenticator (ES256, "none" attestation) for API tests.
// Produces the same JSON shapes @simplewebauthn/browser sends.
import crypto from 'node:crypto';

const b64u = (b) => Buffer.from(b).toString('base64url');

// --- tiny CBOR encoder: unsigned/negative ints, byte strings, text strings, maps ---
function head(major, n) {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  const b = Buffer.alloc(3);
  b[0] = (major << 5) | 25;
  b.writeUInt16BE(n, 1);
  return b;
}
function cbor(v) {
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === 'string') return Buffer.concat([head(3, Buffer.byteLength(v)), Buffer.from(v)]);
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (v instanceof Map) {
    const parts = [head(5, v.size)];
    for (const [k, val] of v) parts.push(cbor(k), cbor(val));
    return Buffer.concat(parts);
  }
  throw new Error('unsupported cbor value');
}

export function createSoftAuthenticator({ origin, userVerified = true } = {}) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const credId = crypto.randomBytes(32);
  let counter = 0;
  const flags = (attested) => 0x01 | (userVerified ? 0x04 : 0) | (attested ? 0x40 : 0);
  const rpHash = (rpId) => crypto.createHash('sha256').update(rpId).digest();
  const clientData = (type, challenge, o) => Buffer.from(JSON.stringify({ type, challenge, origin: o ?? origin, crossOrigin: false }));

  return {
    id: b64u(credId),
    /** navigator.credentials.create() result for these options */
    register(options, { originOverride } = {}) {
      const cose = new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, 'base64url')], [-3, Buffer.from(jwk.y, 'base64url')]]);
      const len = Buffer.alloc(2);
      len.writeUInt16BE(credId.length);
      const cnt = Buffer.alloc(4);
      cnt.writeUInt32BE(counter);
      const authData = Buffer.concat([rpHash(options.rp.id), Buffer.from([flags(true)]), cnt, Buffer.alloc(16), len, credId, cbor(cose)]);
      const attObj = cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));
      return {
        id: b64u(credId),
        rawId: b64u(credId),
        type: 'public-key',
        response: { clientDataJSON: b64u(clientData('webauthn.create', options.challenge, originOverride)), attestationObject: b64u(attObj), transports: ['internal'] },
        clientExtensionResults: {},
        authenticatorAttachment: 'platform',
      };
    },
    /** navigator.credentials.get() result for these options */
    sign(options, { rpId, originOverride } = {}) {
      counter += 1;
      const cnt = Buffer.alloc(4);
      cnt.writeUInt32BE(counter);
      const authData = Buffer.concat([rpHash(rpId ?? options.rpId), Buffer.from([flags(false)]), cnt]);
      const cd = clientData('webauthn.get', options.challenge, originOverride);
      const sig = crypto.sign('sha256', Buffer.concat([authData, crypto.createHash('sha256').update(cd).digest()]), privateKey);
      return {
        id: b64u(credId),
        rawId: b64u(credId),
        type: 'public-key',
        response: { clientDataJSON: b64u(cd), authenticatorData: b64u(authData), signature: b64u(sig) },
        clientExtensionResults: {},
        authenticatorAttachment: 'platform',
      };
    },
  };
}
