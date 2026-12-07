// Request schemas (zod). Every route validates its input with one of these.
import { z } from 'zod';
import { validateKdfParams } from '@vaulturi/crypto';
import { LIMITS } from '@vaulturi/shared';

export const b64u = (min = 1, max = 4096) => z.string().min(min).max(max).regex(/^[A-Za-z0-9_-]+$/, 'must be base64url');
export const envelope = (max = LIMITS.maxItemBytes) =>
  z.string().max(max).regex(/^v1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{22,}$/, 'must be an encrypted envelope');
export const otp = z.string().regex(/^\d{6}$/, 'must be a 6-digit code');
export const recoveryCode = z.string().min(8).max(32);
export const uuid = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i, 'must be a uuid');
export const username = z.string().trim().min(1).max(64);
export const client = z.enum(['web', 'app']).default('web');

export const kdf = z.object({
  salt: b64u(22, 64),
  params: z
    .object({
      alg: z.literal('argon2id'),
      memoryKiB: z.number().int(),
      iterations: z.number().int(),
      parallelism: z.number().int(),
      v: z.number().int().default(1),
    })
    .refine((p) => {
      try {
        validateKdfParams(p);
        return true;
      } catch {
        return false;
      }
    }, 'kdf parameters are too weak or out of range'),
});

export const publicJwk = z.object({
  kty: z.literal('EC'),
  crv: z.literal('P-256'),
  x: b64u(43, 43),
  y: b64u(43, 43),
});

export const device = z.object({
  name: z.string().trim().min(1).max(64),
  platform: z.enum(['web', 'windows', 'macos', 'linux', 'android', 'ios', 'other']),
  publicJwk,
});

export const setupBegin = z.object({ deploymentToken: z.string().min(16).max(256) });

export const setupComplete = z.object({
  ticket: b64u(20, 128),
  otp,
  username,
  authKey: b64u(43, 43),
  kdf,
  wrappedVaultKey: envelope(512),
  device,
  client,
});

export const prelogin = z.object({ username });
export const challenge = z.object({ deviceId: uuid });

// WebAuthn responses (JSON form from @simplewebauthn/browser). Unknown keys are stripped.
const b64uAny = (max) => z.string().max(max).regex(/^[A-Za-z0-9_-]*$/, 'must be base64url');
export const passkeyAssertion = z.object({
  id: b64u(16, 1366),
  rawId: b64u(16, 1366),
  type: z.literal('public-key'),
  response: z.object({
    clientDataJSON: b64u(16, 4096),
    authenticatorData: b64u(48, 4096),
    signature: b64u(16, 1024),
    userHandle: b64uAny(128).optional(),
  }),
  clientExtensionResults: z.object({}).default({}),
  authenticatorAttachment: z.enum(['platform', 'cross-platform']).optional(),
});
export const passkeyRegistration = z.object({
  name: z.string().trim().min(1).max(64),
  otp, // a fresh code: an open reveal window alone cannot add a lasting factor
  response: z.object({
    id: b64u(16, 1366),
    rawId: b64u(16, 1366),
    type: z.literal('public-key'),
    response: z.object({
      clientDataJSON: b64u(16, 4096),
      attestationObject: b64u(64, 16384),
      transports: z.array(z.string().max(32)).max(8).optional(),
    }),
    clientExtensionResults: z.object({}).default({}),
    authenticatorAttachment: z.enum(['platform', 'cross-platform']).optional(),
  }),
});

const oneOf = (keys) => (v) => keys.filter((k) => !!v[k]).length === 1;

export const login = z
  .object({
    username,
    authKey: b64u(43, 43),
    otp: otp.optional(),
    recoveryCode: recoveryCode.optional(),
    passkey: passkeyAssertion.optional(),
    // Phones a master allowed: fingerprint proof over the SAME login nonce (own signature prefix).
    biometric: z.object({ signature: b64u(64, 200) }).optional(),
    deviceId: uuid,
    nonce: b64u(20, 128),
    signature: b64u(64, 200),
    client,
  })
  .refine(oneOf(['otp', 'recoveryCode', 'passkey', 'biometric']), 'provide one of otp, recoveryCode, passkey or biometric')
  .refine((v) => !v.biometric || v.client === 'app', 'fingerprint sign-in is for the phone app only');

export const refresh = z.object({ refreshToken: b64u(20, 128).optional(), sid: uuid.optional() });
export const logout = refresh;
export const biometricProof = z.object({
  nonce: z.string().regex(/^bio\.[A-Za-z0-9_-]{20,128}$/, 'must be a biometric challenge'),
  signature: b64u(64, 200),
});
export const stepUp = z
  .object({ otp: otp.optional(), passkey: passkeyAssertion.optional(), biometric: biometricProof.optional() })
  .refine(oneOf(['otp', 'passkey', 'biometric']), 'provide one of otp, passkey or biometric');

export const deviceStatus = z.object({ deviceId: uuid });
export const deviceRename = z.object({ name: z.string().trim().min(1).max(64) });
export const deviceRole = z.object({ role: z.enum(['view', 'edit', 'master']) });
export const deviceBiometric = z.object({ enabled: z.boolean() });
export const promoteSelf = z.object({ deploymentToken: z.string().min(16).max(256), otp });
export const deviceApprove = z.object({ role: z.enum(['view', 'edit', 'master']).default('edit') });
export const approveWithToken = z.object({ deploymentToken: z.string().min(16).max(256), otp, role: z.enum(['view', 'edit', 'master']).default('edit') });

export const itemCreate = z.object({ id: uuid, meta: envelope(), secret: envelope() });
export const itemUpdate = z.object({ meta: envelope(), secret: envelope().optional(), revision: z.number().int().min(1) });

export const settings = z.object({ settings: envelope(LIMITS.maxSettingsBytes) });

export const importItems = z.object({ items: z.array(itemCreate).max(LIMITS.maxItems) });

export const passwordChange = z.object({
  currentAuthKey: b64u(43, 43),
  newAuthKey: b64u(43, 43),
  kdf,
  wrappedVaultKey: envelope(512),
});

export const totpConfirm = z.object({ ticket: b64u(20, 128), otp });

export const clientEvent = z.object({
  event: z.enum(['copy', 'clip_send', 'export_plain', 'lock']),
  itemId: uuid.optional(),
  field: z.string().max(64).optional(),
});

export const passkeyId = z.object({ id: b64u(16, 1366) });
export const breachPrefixes = z.object({ prefixes: z.array(z.string().regex(/^[0-9A-Fa-f]{5}$/, 'must be 5 hex characters')).min(1).max(100) });
