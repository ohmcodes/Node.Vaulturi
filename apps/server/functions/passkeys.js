// Passkeys (WebAuthn) as a second factor: an alternative to the TOTP code at login, step-up and
// quick unlock. They never replace the master password + Secret Key (zero-knowledge stays intact:
// the vault key is still only derivable from those). TOTP stays enrolled as the fallback.
//
// - Registration needs an authenticated session inside a step-up window, and is audited.
// - Every ceremony uses a one-time server challenge bound to its purpose (login: the device id,
//   step_up: the session id), valid for 2 minutes, consumed on first use (success or not).
// - userVerification is required: the authenticator must check a PIN or biometric itself.
// - RP ID / origin come from PUBLIC_ORIGIN, or else from the request's own host (same rule as the
//   WebSocket origin check), so a passkey only works on the address it was registered on.
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import { conflict, notFound, badRequest, unauthorized } from '../libs/errors.js';
import { getOwner, assertNotLocked, checkOwnerTotp, recordFailure, resetFailures } from './owner.js';
import { audit } from './audit.js';

const CHALLENGE_TTL = 2 * 60_000;
export const MAX_PASSKEYS = 10;
// EdDSA, ES256, RS256: what platform authenticators and security keys use. Listing them also skips
// the library's probe for experimental post-quantum algorithms (and Node's warning about it).
const ALGS = [-8, -7, -257];

/** Relying party for this request: { rpID, origin }. */
export function rpFor(ctx, req) {
  if (ctx.cfg.publicOriginSet) {
    const u = new URL(ctx.cfg.publicOrigin);
    return { rpID: u.hostname, origin: u.origin };
  }
  // Express applies TRUST_PROXY to req.protocol / req.host (X-Forwarded-Proto / -Host).
  return { rpID: req.hostname, origin: `${req.protocol}://${req.host}` };
}

const userIdBytes = (ctx) => Buffer.from(ctx.keys.mac('webauthn-user-id'), 'base64url').subarray(0, 16);

function storeChallenge(ctx, challenge, purpose, bind) {
  const now = Date.now();
  ctx.db.prepare('DELETE FROM webauthn_challenges WHERE expires_at < ?').run(now);
  ctx.db
    .prepare('INSERT INTO webauthn_challenges (challenge, purpose, bind, expires_at) VALUES (?, ?, ?, ?)')
    .run(challenge, purpose, bind, now + CHALLENGE_TTL);
}

/** One-time use: deletes the row whatever the outcome. */
function consumeChallenge(ctx, challenge, purpose, bind) {
  const row = ctx.db.prepare('DELETE FROM webauthn_challenges WHERE challenge = ? RETURNING purpose, bind, expires_at').get(String(challenge));
  return !!row && row.purpose === purpose && row.bind === bind && row.expires_at >= Date.now();
}

const rowsFor = (ctx, rpID) => ctx.db.prepare('SELECT * FROM passkeys WHERE rp_id = ? ORDER BY created_at').all(rpID);
const transportsOf = (r) => {
  try {
    return JSON.parse(r.transports || '[]');
  } catch {
    return [];
  }
};

export function listPasskeys(ctx) {
  return ctx.db
    .prepare('SELECT id, name, rp_id, created_at, last_used_at FROM passkeys ORDER BY created_at')
    .all()
    .map((r) => ({ id: r.id, name: r.name, rpId: r.rp_id, createdAt: r.created_at, lastUsedAt: r.last_used_at }));
}

export const passkeyCount = (ctx, rpID) =>
  rpID ? ctx.db.prepare('SELECT COUNT(*) AS n FROM passkeys WHERE rp_id = ?').get(rpID).n : ctx.db.prepare('SELECT COUNT(*) AS n FROM passkeys').get().n;

export async function registrationOptions(ctx, auth, rp) {
  if (passkeyCount(ctx) >= MAX_PASSKEYS) throw conflict('too_many_passkeys', `You can register up to ${MAX_PASSKEYS} passkeys.`);
  const o = getOwner(ctx);
  const options = await generateRegistrationOptions({
    rpName: ctx.cfg.appName,
    rpID: rp.rpID,
    userName: o.username,
    userID: userIdBytes(ctx),
    attestationType: 'none',
    excludeCredentials: rowsFor(ctx, rp.rpID).map((r) => ({ id: r.id, transports: transportsOf(r) })),
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
    timeout: CHALLENGE_TTL,
    supportedAlgorithmIDs: ALGS,
  });
  storeChallenge(ctx, options.challenge, 'register', auth.sid);
  return options;
}

export async function verifyRegistration(ctx, auth, { response, name, otp }, rp, ip) {
  if (passkeyCount(ctx) >= MAX_PASSKEYS) throw conflict('too_many_passkeys');
  // A new lasting factor needs a fresh TOTP, not just an open reveal window (stolen-session case).
  assertNotLocked(ctx);
  if (!checkOwnerTotp(ctx, otp)) {
    recordFailure(ctx);
    audit(ctx, 'passkey_add_failed', { deviceId: auth.deviceId, ip, detail: { stage: 'otp' } });
    throw unauthorized('bad_otp', 'That 2FA code did not match.');
  }
  resetFailures(ctx);
  let v;
  try {
    v = await verifyRegistrationResponse({
      response,
      expectedChallenge: (c) => consumeChallenge(ctx, c, 'register', auth.sid),
      expectedOrigin: rp.origin,
      expectedRPID: rp.rpID,
      requireUserVerification: true,
      supportedAlgorithmIDs: ALGS,
    });
  } catch {
    v = { verified: false };
  }
  if (!v.verified) {
    audit(ctx, 'passkey_add_failed', { deviceId: auth.deviceId, ip });
    throw badRequest('passkey_invalid', 'The passkey could not be verified. Try again.');
  }
  const c = v.registrationInfo.credential;
  if (ctx.db.prepare('SELECT 1 FROM passkeys WHERE id = ?').get(c.id)) throw conflict('passkey_exists', 'This passkey is already registered.');
  const now = Date.now();
  ctx.db
    .prepare('INSERT INTO passkeys (id, public_key, counter, transports, name, rp_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(c.id, Buffer.from(c.publicKey).toString('base64url'), c.counter, JSON.stringify(c.transports || []), name, rp.rpID, now);
  audit(ctx, 'passkey_added', { deviceId: auth.deviceId, ip, detail: { name } });
  ctx.events?.emit('passkey_added', { name, by: auth.deviceId });
  return { id: c.id, name, rpId: rp.rpID, createdAt: now };
}

export function removePasskey(ctx, id, auth, ip) {
  const r = ctx.db.prepare('DELETE FROM passkeys WHERE id = ? RETURNING name').get(id);
  if (!r) throw notFound('unknown_passkey');
  audit(ctx, 'passkey_removed', { deviceId: auth.deviceId, ip, detail: { name: r.name } });
  return { ok: true };
}

/**
 * Assertion options for login (bind = device id) or step-up / quick unlock (bind = session id).
 * Returns null when no passkey is registered for this address.
 */
export async function assertionOptions(ctx, purpose, bind, rp) {
  const rows = rowsFor(ctx, rp.rpID);
  if (!rows.length) return null;
  const options = await generateAuthenticationOptions({
    rpID: rp.rpID,
    allowCredentials: rows.map((r) => ({ id: r.id, transports: transportsOf(r) })),
    userVerification: 'required',
    timeout: CHALLENGE_TTL,
  });
  storeChallenge(ctx, options.challenge, purpose, bind);
  return options;
}

/** true only for a valid, user-verified assertion from a registered passkey with a fresh challenge. */
export async function verifyAssertion(ctx, purpose, bind, response, rp) {
  const row = ctx.db.prepare('SELECT * FROM passkeys WHERE id = ? AND rp_id = ?').get(String(response?.id), rp.rpID);
  if (!row) {
    // Still burn the challenge so it cannot be retried with another credential.
    try {
      const cd = JSON.parse(Buffer.from(response.response.clientDataJSON, 'base64url').toString('utf8'));
      consumeChallenge(ctx, cd.challenge, purpose, bind);
    } catch {
      /* malformed */
    }
    return false;
  }
  try {
    const v = await verifyAuthenticationResponse({
      response,
      expectedChallenge: (c) => consumeChallenge(ctx, c, purpose, bind),
      expectedOrigin: rp.origin,
      expectedRPID: rp.rpID,
      credential: { id: row.id, publicKey: Buffer.from(row.public_key, 'base64url'), counter: row.counter, transports: transportsOf(row) },
      requireUserVerification: true,
    });
    if (!v.verified) return false;
    ctx.db.prepare('UPDATE passkeys SET counter = ?, last_used_at = ? WHERE id = ?').run(v.authenticationInfo.newCounter, Date.now(), row.id);
    return true;
  } catch {
    return false;
  }
}
