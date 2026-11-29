// Passkeys (WebAuthn) as an alternative to the 2FA code. The browser / OS shows its own prompt
// (Windows Hello, Touch ID, a phone, a security key). The server checks the result.
import { startRegistration, startAuthentication, browserSupportsWebAuthn } from '@simplewebauthn/browser';
import { POST } from './api.js';

export const passkeySupported = () => {
  try {
    return browserSupportsWebAuthn();
  } catch {
    return false;
  }
};

/** Friendlier messages for the errors the browser prompt throws. */
export function passkeyError(e) {
  const n = e?.name || e?.cause?.name;
  if (n === 'NotAllowedError' || n === 'AbortError') return 'Passkey prompt was cancelled or timed out.';
  if (n === 'InvalidStateError') return 'This passkey is already registered.';
  if (n === 'SecurityError') return 'Passkeys need HTTPS and the address the server is configured for.';
  return null;
}

/** Register a new passkey. Needs a step-up (the API helper prompts) and a fresh 2FA code. */
export async function addPasskey(name, getOtp) {
  const optionsJSON = await POST('/api/passkeys/register/options');
  const response = await startRegistration({ optionsJSON });
  return POST('/api/passkeys/register/verify', { name, response, otp: await getOtp() }, { retry: false });
}

/** Sign a challenge the server already issued (login: returned by /api/auth/challenge). */
export const signWithPasskey = (optionsJSON) => startAuthentication({ optionsJSON });

/** Step-up / quick unlock on the current session. */
export async function sessionPasskey() {
  const optionsJSON = await POST('/api/auth/passkey/options', {});
  return startAuthentication({ optionsJSON });
}
