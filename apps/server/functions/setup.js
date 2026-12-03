// First-run setup. Locked behind the DEPLOYMENT_TOKEN and permanently disabled once the owner exists.
//   1. begin(deploymentToken)  -> ticket + fresh TOTP secret (shown as QR)
//   2. complete(ticket, otp, username, authKey, kdf, wrappedVaultKey, device)
//        -> owner row, first device auto-approved, session, 10 recovery codes
import { randomToken, hashAuthKey, jwkFingerprint, uuid } from '../libs/serverCrypto.js';
import { newTotpSecret, otpauthUri, verifyTotp } from '../libs/totp.js';
import { isInitialized, tx } from '../libs/db.js';
import { conflict, forbidden, badRequest } from '../libs/errors.js';
import { checkDeploymentToken, generateRecoveryCodes } from './owner.js';
import { createSession } from './sessions.js';
import { audit } from './audit.js';

const TICKET_TTL = 15 * 60_000;

export function setupStatus(ctx) {
  return { initialized: isInitialized(ctx.db), appName: ctx.cfg.appName };
}

export function beginSetup(ctx, { deploymentToken }, ip) {
  if (isInitialized(ctx.db)) throw conflict('already_initialized', 'Setup has already been completed.');
  if (!checkDeploymentToken(ctx, deploymentToken)) {
    audit(ctx, 'setup_bad_token', { ip });
    throw forbidden('bad_deployment_token', 'Deployment token is not valid.');
  }
  const ticket = randomToken(32);
  const totpSecret = newTotpSecret();
  ctx.pending.set(ticket, { purpose: 'setup', totpSecret, expiresAt: Date.now() + TICKET_TTL });
  return {
    ticket,
    totpSecret,
    otpauthUri: otpauthUri({ secret: totpSecret, account: 'owner', issuer: ctx.cfg.appName }),
    expiresInSec: TICKET_TTL / 1000,
  };
}

export async function completeSetup(ctx, body, ip) {
  if (isInitialized(ctx.db)) throw conflict('already_initialized');
  const p = ctx.pending.get(body.ticket);
  if (!p || p.purpose !== 'setup' || p.expiresAt < Date.now()) throw forbidden('bad_ticket', 'Setup ticket expired. Start again.');
  const counter = verifyTotp(p.totpSecret, body.otp, 0);
  if (counter === null) throw badRequest('bad_otp', 'That code did not match. Check your authenticator clock and try again.');

  const authHash = await hashAuthKey(body.authKey);
  const now = Date.now();
  const deviceId = uuid();

  let recoveryCodes;
  tx(ctx.db, () => {
    if (isInitialized(ctx.db)) throw conflict('already_initialized');
    ctx.db
      .prepare(
        `INSERT INTO owner (id, username, auth_hash, kdf_salt, kdf_params, wrapped_vault_key, totp_secret_enc, totp_last_counter, created_at, updated_at)
         VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        body.username,
        authHash,
        body.kdf.salt,
        JSON.stringify(body.kdf.params),
        body.wrappedVaultKey,
        ctx.keys.encrypt(p.totpSecret, 'totp'),
        counter,
        now,
        now,
      );
    ctx.db
      .prepare(
        `INSERT INTO devices (id, name, platform, public_jwk, fingerprint, status, role, created_at, approved_at, last_seen_at, last_ip)
         VALUES (?, ?, ?, ?, ?, 'approved', 'master', ?, ?, ?, ?)`,
      )
      .run(deviceId, body.device.name, body.device.platform, JSON.stringify(body.device.publicJwk), jwkFingerprint(body.device.publicJwk), now, now, now, ip);
    recoveryCodes = generateRecoveryCodes(ctx);
    ctx.db.prepare("INSERT INTO meta (k, v) VALUES ('initialized', ?)").run(String(now));
  });
  ctx.pending.delete(body.ticket);
  audit(ctx, 'setup_completed', { deviceId, ip });

  const session = await createSession(ctx, deviceId, { stepUp: true });
  return { deviceId, recoveryCodes, session };
}
