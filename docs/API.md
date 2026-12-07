# Vaulturi API Reference

This document describes the HTTP API and the WebSocket protocol of the Vaulturi server. The source of truth is the code in `apps/server/routes/`, `apps/server/functions/` and `apps/server/functions/schemas.js`.

Version: 0.1.0. The API is not yet stable and may change before 1.0.

## Conventions

### Base URL and format

- All endpoints live under `/api`. Requests and responses are JSON (`application/json`), except the WebSocket at `/ws`.
- Binary values are base64url strings without padding.
- Encrypted values are "envelopes" of the form `v1.<iv>.<ciphertext+tag>` (AES-256-GCM). The server stores them as opaque strings and checks only their shape.
- Timestamps are Unix epoch milliseconds, except `expiresIn` and `expiresInSec`, which are seconds.

### Authentication

- Protected endpoints require `Authorization: Bearer <accessToken>`. The access token is an EdDSA JWT that lives 10 minutes by default (`ACCESS_TTL_MINUTES`). Every request re-checks the session and the device, so revoking either takes effect immediately.
- Sessions use a rotating refresh token. Web clients receive it in an httpOnly, SameSite=Strict cookie named `vt_rt_<sid>` scoped to `/api/auth` (one cookie per session, so several tabs never overwrite each other's token); the login/setup response includes `sid`, which the web client sends back to select its cookie. The desktop app is the web app and uses the same cookie. Native mobile clients (`client: "app"`) receive the token in the response body and send it back in `POST /api/auth/refresh`.
- Replaying an old refresh token revokes the whole session (`refresh_reused`).

### Required header

Every non-`GET`, non-`HEAD`, non-`OPTIONS` request under `/api` must include the header `x-vaulturi-client` with any non-empty value (clients send `web`, `mobile`, or `test`). Without it the server returns `403 missing_client_header`. Browsers cannot send this header cross-site without a CORS preflight, and the server never enables CORS.

### Step-up (2FA reveal window)

Endpoints marked **step-up** need a fresh 2FA check. The session keeps a reveal window (`REVEAL_WINDOW_MINUTES`, default 5). Without one, the server returns:

```json
403 { "error": "step_up_required", "message": "Enter your 2FA code to continue." }
```

The client then calls `POST /api/auth/step-up` with a 6-digit code and retries the original request.

### Errors

Errors use one shape:

```json
{ "error": "<code>", "message": "<optional human text>" }
```

Some errors add fields (for example `retryAfterMs` for `locked`, or `revision` for `revision_conflict`).

| Status | Code | Meaning |
| --- | --- | --- |
| 400 | `validation_failed` | Body or parameter failed validation. `message` names the field, for example `kdf.salt: must be base64url` |
| 400 | `bad_json` | Body is not valid JSON |
| 400 | `bad_otp` | 2FA code did not match during setup or TOTP re-enrollment |
| 400 | `not_pending` | Device approval requested for a device that is not pending |
| 401 | `no_token`, `invalid_token` | Missing or invalid access token |
| 401 | `session_revoked` | Session ended, expired or device revoked |
| 401 | `device_not_approved` | The device is not approved |
| 401 | `invalid_credentials` | Wrong master password, Secret Key, 2FA or recovery code, or a bad device signature |
| 401 | `bad_challenge` | Login nonce unknown, already used or expired |
| 401 | `bad_otp` | 2FA code wrong on step-up |
| 401 | `no_refresh_token`, `invalid_refresh` | Refresh token missing, expired or unknown |
| 401 | `refresh_reused` | Refresh token replayed. The session was revoked |
| 403 | `missing_client_header` | `x-vaulturi-client` header missing |
| 403 | `step_up_required` | Fresh 2FA required |
| 403 | `device_pending` | Device is waiting for approval (returned with `status: "pending"`) |
| 403 | `device_not_approved` | Device is unknown or revoked |
| 403 | `cannot_revoke_self` | Attempt to revoke the current device |
| 403 | `bad_deployment_token` | Setup token wrong |
| 403 | `bad_ticket` | Setup or TOTP ticket unknown, expired, or belongs to another session |
| 403 | `ip_not_allowed` | Client IP not in `ALLOWED_IPS` |
| 404 | `not_found` | Unknown `/api` path |
| 404 | `unknown_item`, `unknown_device` | Item or device does not exist |
| 409 | `already_initialized` | Setup already completed |
| 409 | `not_initialized` | Server not set up yet |
| 409 | `item_exists` | Item ID already in use |
| 409 | `revision_conflict` | Item changed elsewhere. Response includes the current `revision` |
| 409 | `device_exists` | This public key is already registered |
| 409 | `not_in_trash` | Purge requested for an item that is not in trash |
| 413 | `payload_too_large` | Body larger than the route allows |
| 423 | `locked` | Too many failed attempts. Response includes `retryAfterMs` |
| 426 | `https_required` | Request was not HTTPS and `REQUIRE_HTTPS` is on |
| 429 | `rate_limited` | Rate limit hit |
| 429 | `too_many_pending` | More than 10 devices are waiting for approval |
| 500 | `internal_error` | Unexpected server error. Details are logged, not returned |
| 507 | `vault_full` | The vault reached 20,000 items |

### Rate limits

Limits apply per client IP. They are disabled with `RATE_LIMIT=false`.

| Endpoint group | Limit |
| --- | --- |
| `/api/setup/begin`, `/api/setup/complete` | 10 requests per 15 minutes (shared) |
| `/api/auth/prelogin`, `/challenge`, `/login`, `/step-up`, `/quick-unlock`, `/passkey/options` | 30 requests per 15 minutes (shared) |
| `/api/auth/refresh` | 30 requests per minute |
| `/api/passkeys/register/*` | 20 requests per 15 minutes |
| `/api/auth/passkey/options` | 60 requests per 15 minutes |
| `/api/vault/breach` | 300 requests per 15 minutes (100 prefixes each) |
| `/api/devices/enroll` | 10 requests per hour |
| `/api/devices/status` | 60 requests per minute |
| `/api/devices/:id/approve-with-token` | 10 requests per 15 minutes |

### Account lockout

Failed master password, Secret Key, 2FA or device-token checks count against the owner account, not the IP. After 5 consecutive failures the account locks for 1 minute, doubling with each further failure up to 60 minutes. While locked, login, step-up and token approval return `423 locked`. A successful check clears the counter.

## Setup

### `GET /api/setup/status`

Public.

Response `200`:

```json
{ "initialized": false, "appName": "Vaulturi" }
```

### `POST /api/setup/begin`

Public. Rate limited.

Starts first-run setup. Only valid before the owner exists.

Body:

| Field | Type | Rules |
| --- | --- | --- |
| `deploymentToken` | string | 16 to 256 characters. Must match `DEPLOYMENT_TOKEN` |

Response `200`:

```json
{
  "ticket": "b64url",
  "totpSecret": "BASE32SECRET",
  "otpauthUri": "otpauth://totp/Vaulturi:owner?secret=...",
  "expiresInSec": 900
}
```

The ticket lives 15 minutes and is kept in memory only. A server restart invalidates it. Errors: `409 already_initialized`, `403 bad_deployment_token`.

### `POST /api/setup/complete`

Public. Rate limited.

Creates the owner, approves the first device and returns a session plus 10 recovery codes. Setup is then disabled permanently.

Body:

| Field | Type | Rules |
| --- | --- | --- |
| `ticket` | string | base64url, 20 to 128 characters, from `setup/begin` |
| `otp` | string | 6 digits, must match the TOTP secret |
| `username` | string | 1 to 64 characters after trimming |
| `authKey` | string | exactly 43 base64url characters (HKDF output, see SECURITY.md) |
| `kdf` | object | `{ "salt": base64url 22 to 64 chars, "params": { "alg": "argon2id", "memoryKiB", "iterations", "parallelism", "v"? } }`. Parameters must be within the server's accepted range (memory at least 19456 KiB, iterations at least 2) |
| `wrappedVaultKey` | string | encrypted envelope, up to 512 characters |
| `device` | object | `{ "name": 1 to 64 chars, "platform": "web" | "windows" | "macos" | "linux" | "android" | "ios" | "other", "publicJwk": { "kty": "EC", "crv": "P-256", "x", "y" } }` |
| `client` | string | `web` (default) or `app` |

Response `200`:

```json
{
  "deviceId": "uuid",
  "recoveryCodes": ["XXXX-XXXX-XXXX-XXXX", "..."],
  "accessToken": "jwt",
  "expiresIn": 600,
  "revealUntil": 1764200000000,
  "refreshToken": "only when client is app"
}
```

For `client: web` the refresh token is set as the `vt_rt_<sid>` cookie instead. Every session response also contains `sid`. Errors: `403 bad_ticket`, `400 bad_otp`, `400 validation_failed` (weak KDF parameters are reported this way), `409 already_initialized`.

## Authentication

Login is a three-step exchange: `prelogin` (get the KDF salt), `challenge` (get a nonce for this device), and `login` (prove the password, the device, and the 2FA code at once).

### `POST /api/auth/prelogin`

Public. Rate limited (shared login group).

Body: `{ "username": "string" }`

Response `200`:

```json
{ "salt": "base64url", "params": { "alg": "argon2id", "memoryKiB": 65536, "iterations": 3, "parallelism": 1, "v": 1 } }
```

Unknown usernames receive a stable fake salt and the default parameters, so the response does not reveal whether the account exists. Error: `409 not_initialized`.

### `POST /api/auth/challenge`

Public. Rate limited (shared login group).

Body: `{ "deviceId": "uuid" }`

Response `200`: `{ "nonce": "base64url", "expiresInSec": 120, "passkey": { ...WebAuthn request options } }`

`passkey` is present only when passkeys are registered for this address. Its challenge is single use, bound to this device and valid 2 minutes. The nonce is single use. Errors: `403 device_not_approved` (unknown or revoked), `403 device_pending` with body `{ "status": "pending" }`.

### `POST /api/auth/login`

Public. Rate limited (shared login group).

Body:

| Field | Type | Rules |
| --- | --- | --- |
| `username` | string | 1 to 64 characters |
| `authKey` | string | 43 base64url characters |
| `otp` | string | 6 digits. Provide exactly one of `otp` or `recoveryCode` |
| `recoveryCode` | string | 8 to 32 characters. Single use. Dashes and case are ignored |
| `deviceId` | uuid | Device that obtained the nonce |
| `nonce` | string | Nonce from `challenge` |
| `signature` | string | base64url ECDSA P-256 signature (IEEE P1363, SHA-256) over the UTF-8 string `vaulturi-login/v1|<nonce>|<deviceId>` |
| `client` | string | `web` (default) or `app` |

Response `200`:

```json
{
  "accessToken": "jwt",
  "expiresIn": 600,
  "revealUntil": 1764200000000,
  "refreshToken": "only when client is app",
  "vault": { "wrappedVaultKey": "v1....", "kdf": { "salt": "...", "params": { } } },
  "usedRecovery": false,
  "recoveryCodesLeft": 10,
  "unlockShare": "43 base64url chars, only when client is web"
}
```

`unlockShare` is the server half of quick unlock (see `POST /api/auth/quick-unlock`). `/api/setup/complete` returns it too for web clients. `revealUntil` is `0` when no reveal window is active. A login starts with a reveal window. Errors: `423 locked`, `401 bad_challenge`, `403 device_not_approved`, `401 invalid_credentials`. The bad-signature case returns the same generic error. Each failed password or 2FA check counts toward lockout.

**Second factor:** send exactly one of `otp`, `recoveryCode`, or `passkey` (the JSON result of `navigator.credentials.get()` for the `passkey` options from `/challenge`, as produced by `@simplewebauthn/browser`). User verification (PIN or biometric) is required. A failed passkey counts toward the lockout like a wrong code.

A phone (`client: "app"`) that a master allowed may instead send `biometric: { "signature" }`: its device key's signature of `vaulturi-biometric/v1|<nonce>|<deviceId>` over the **login** nonce. `403 biometric_not_allowed` if no master allowed it; `authKey` is still required; audited as `login` with factor `biometric`.

### `POST /api/auth/refresh`

Public (requires `x-vaulturi-client`). Rate limited.

Body: `{ "refreshToken": "string" }` (native apps) or `{ "sid": "uuid" }` (web: selects the `vt_rt_<sid>` cookie). Sending `refreshToken` marks the client as native.

Response `200`:

```json
{ "sid": "uuid", "accessToken": "jwt", "expiresIn": 600, "revealUntil": 0, "deviceId": "uuid", "refreshToken": "only for native clients" }
```

The refresh token rotates on every call. Errors: `401 no_refresh_token`, `401 invalid_refresh`, `401 refresh_reused` (session revoked).

### `POST /api/auth/logout`

Public (requires `x-vaulturi-client`). Rate limited with the refresh group.

Body: `{ "sid": "uuid" }` (web) or `{ "refreshToken": "string" }` (native). An `Authorization` bearer is used when valid; when it has expired, the session is identified by the refresh token (cookie or body). This way locking always revokes the server session, even after the access token expired (for example after the laptop slept). Clears the refresh cookie. Locking the vault in every client calls this endpoint.

Response `200`: `{ "ok": true }`

### `POST /api/auth/step-up`

Auth required. Rate limited (shared login group).

Body: `{ "otp": "123456" }` or `{ "passkey": { ...assertion } }` (options from `POST /api/auth/passkey/options`)

Response `200`: `{ "revealUntil": 1764200000000 }`

Grants a new reveal window for the current session. Errors: `401 bad_otp`, `423 locked`.

### `POST /api/auth/quick-unlock`

Auth required (web: get an access token first with `POST /api/auth/refresh` and the tab's `sid`). Rate limited (shared login group).

Body: `{ "otp": "123456" }`

Response `200`:

```json
{ "share": "base64url", "revealUntil": 1764200000000, "vault": { "wrappedVaultKey": "v1....", "kdf": { "salt": "...", "params": { } } } }
```

2FA-only unlock of the **same** session after a lock or a page refresh (web, desktop and mobile). The share was issued at login and is stored encrypted with `SERVER_ENC_KEY`. It is useless alone: the client sealed the vault key with it and a non-extractable browser key (`sealVaultKeyForQuickUnlock` in `@vaulturi/crypto`). Same TOTP, replay and lockout rules as step-up, and it opens a reveal window. Audited as `quick_unlock` / `quick_unlock_failed`. The server refuses (and wipes the share) before checking the code when the session had no authenticated request for `QUICK_UNLOCK_IDLE_MINUTES` or the share is older than `QUICK_UNLOCK_MAX_HOURS` (audited as `quick_unlock_expired`). Every authenticated request refreshes the idle clock. Errors: `401 bad_otp`, `401 quick_unlock_unavailable` (revoked or expired: sign in with the master password), `423 locked`.

### `POST /api/auth/passkey/options`

Auth required (does not count as activity for the quick unlock idle limit). Rate limited (own group).

Response `200`: WebAuthn request options with a challenge bound to this session (2 minutes, single use), for `/step-up` and `/quick-unlock`. Errors: `404 no_passkeys`.

### Device levels

Each device has `role`: `master` (key holder), `edit` (default for new devices) or `view`.

- `view`: `403 read_only_device` on item create/update/delete/restore/purge, `PUT /api/vault/settings` and `POST /api/vault/import`. It can read, reveal (step-up), copy and relay clips.
- `master` only (`403 master_only` for everyone else): master password, TOTP and recovery-code changes, passkey add/remove, and device approve, revoke, rename, role, lock and unlock.
- The device set up first is a master. At least one unlocked master must remain (`409 last_master_device` on demote, lock or revoke). `GET /api/vault/account` returns the calling device's `role`, and `GET /api/devices` returns each device's.

- `POST /api/devices/:deviceId/approve` takes an optional body `{ "role": "view" | "edit" }` (default `edit`); so does `approve-with-token` (levels `view`, `edit`, `master`).
- `PUT /api/devices/:deviceId/role` body `{ "role": "view" | "edit" | "master" }`. Master + step-up. Audited as `device_role_changed`.
- `PUT /api/devices/:deviceId/biometric` body `{ "enabled": true | false }`. Master + step-up. Allows (or stops) fingerprint unlock for that device. Audited as `device_biometric_changed`. `GET /api/devices` and `GET /api/vault/account` return `biometric`.
- `POST /api/auth/biometric/challenge` (auth, own rate limit, no activity bump): `{ "nonce": "bio.<random>", "expiresInSec": 120 }`, only for a device a master allowed (`403 biometric_not_allowed` otherwise). The phone signs the message `vaulturi-biometric/v1|<nonce>|<deviceId>` with its device key (kept behind the fingerprint) and sends `{ "biometric": { "nonce", "signature" } }` to `POST /api/auth/step-up` or `POST /api/auth/quick-unlock` instead of `otp` or `passkey`. It never works for `/api/auth/login`.
- `POST /api/devices/me/promote` body `{ "deploymentToken", "otp" }`: the calling device becomes a master (recovery path; rate limited, audited as `device_role_changed` or `device_promote_failed`).
- `POST /api/devices/:deviceId/lock` and `/unlock`. Master + step-up. Lock ends that device's sessions at once and makes `/api/auth/challenge` and login answer `403 device_locked` until unlocked. A device cannot lock itself. Audited as `device_locked` / `device_unlocked`. `GET /api/devices` includes `locked`.
- `POST /api/auth/keepalive` (auth, no body): slides an OPEN reveal window forward to a full window from now, never past `REVEAL_MAX_MINUTES` after it opened, and never revives an ended one. Returns `{ "revealUntil": ms }` (`0` if there is no open window).

### `POST /api/auth/step-down`

Auth required.

Ends the reveal window immediately.

Response `200`: `{ "ok": true, "revealUntil": 0 }`

## Devices

A device is one browser, desktop app or phone, identified by its ECDSA P-256 public key. Its status is `pending`, `approved` or `revoked`.

Device view object:

```json
{
  "id": "uuid",
  "name": "Work laptop",
  "platform": "windows",
  "status": "approved",
  "fingerprint": "4F2A-9C1B-77DE",
  "createdAt": 1764200000000,
  "approvedAt": 1764200100000,
  "lastSeenAt": 1764200500000,
  "lastIp": "203.0.113.7",
  "current": true
}
```

### `POST /api/devices/enroll`

Public. Rate limited (10 per hour).

Body: `{ "name": "string", "platform": "web|windows|macos|linux|android|ios|other", "publicJwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." } }`

Creates a `pending` device.

Response `200`: `{ "deviceId": "uuid", "status": "pending", "fingerprint": "4F2A-9C1B-77DE" }`

Errors: `409 device_exists`, `429 too_many_pending` (10 pending at most). Emits a `device_pending` WebSocket event to connected devices.

### `POST /api/devices/status`

Public. Rate limited (60 per minute).

Body: `{ "deviceId": "uuid" }`

Response `200`: `{ "status": "pending|approved|revoked", "fingerprint": "..." }`

A pending device polls this endpoint until it is approved. Error: `404 unknown_device`.

### `POST /api/devices/:deviceId/approve-with-token`

Public. Rate limited (10 per 15 minutes). Recovery path for when no trusted device is available.

Body: `{ "deploymentToken": "string", "otp": "123456" }`

Response `200`: device view object, with `status: "approved"`.

Errors: `401 invalid_credentials` (wrong token or code; counts toward lockout), `423 locked`, `400 not_pending`, `404 unknown_device`.

### `GET /api/devices`

Auth required.

Response `200`: `{ "devices": [ DeviceView ] }`. Pending devices come first, then approved, then revoked.

### `POST /api/devices/:deviceId/approve`

Auth required. Step-up required.

Approves a pending device. The client must show both fingerprints before calling this.

Response `200`: device view object. Errors: `400 not_pending`, `404 unknown_device`.

### `POST /api/devices/:deviceId/revoke`

Auth required. Step-up required.

Revokes a device and ends all of its sessions. Revoking a pending device rejects it.

Response `200`: `{ "ok": true }`. Errors: `403 cannot_revoke_self`, `404 unknown_device`.

### `PATCH /api/devices/:deviceId`

Auth required.

Body: `{ "name": "1 to 64 characters" }`

Response `200`: device view object.

## Vault items

Items have two encrypted parts. `meta` is listable and includes category, title, username, tags and similar. `secret` holds passwords, keys, tokens and notes, and is returned only after step-up. All item endpoints require auth.

Item list entry:

```json
{ "id": "uuid", "meta": "v1....", "revision": 3, "createdAt": 1764200000000, "updatedAt": 1764200500000, "deletedAt": null }
```

### `GET /api/items`

Auth required.

Query: `trash=1` returns trashed items instead of active ones.

Response `200`: `{ "items": [ ItemListEntry ] }`. Active items are sorted by last update, newest first. Trashed items are sorted by deletion time, newest first. `secret` is never included.

### `POST /api/items`

Auth required.

Body: `{ "id": "uuid", "meta": "envelope (max 256 KB)", "secret": "envelope (max 256 KB)" }`

Response `201`: `{ "id": "uuid", "revision": 1, "updatedAt": 1764200000000 }`

Errors: `409 item_exists`, `507 vault_full`.

### `PUT /api/items/:id`

Auth required.

Body:

| Field | Type | Rules |
| --- | --- | --- |
| `meta` | envelope | Required |
| `secret` | envelope | Optional. Omit to keep the current secret |
| `revision` | integer | Required, the revision the client last saw |

Uses optimistic concurrency. If the stored revision differs, the request fails.

Response `200`: `{ "id": "uuid", "revision": 4, "updatedAt": 1764200600000 }`

Errors: `409 revision_conflict` (response includes `revision`, the current value), `404 unknown_item`.

### `DELETE /api/items/:id`

Auth required. Moves the item to trash. It does not delete it.

Response `200`: `{ "ok": true }`

### `POST /api/items/:id/restore`

Auth required. Restores an item from trash.

Response `200`: `{ "ok": true }`

### `GET /api/items/:id/secret`

Auth required. Step-up required. Audited on every call.

Response `200` (with `Cache-Control: no-store`):

```json
{ "id": "uuid", "secret": "envelope", "revision": 4 }
```

### `DELETE /api/items/:id/purge`

Auth required. Step-up required. Permanently deletes an item. The item must already be in trash.

Response `200`: `{ "ok": true }`. Error: `409 not_in_trash`.

## Vault, account and backup

### `GET /api/vault/settings`

Auth required.

Response `200`: `{ "settings": "envelope" | null }`. The settings blob holds client preferences and custom categories, encrypted.

### `PUT /api/vault/settings`

Auth required.

Body: `{ "settings": "envelope (max 128 KB)" }`

Response `200`: `{ "ok": true }`. Other devices receive a `settings_changed` WebSocket event.

### `GET /api/vault/export`

Auth required. Step-up required. Audited.

Produces an encrypted backup. It contains no plaintext, but it still needs the master password and Secret Key to use. Trashed items are excluded.

Response `200` (with `Cache-Control: no-store`):

```json
{
  "format": "vaulturi-encrypted-export",
  "version": 1,
  "exportedAt": "2026-11-27T10:00:00.000Z",
  "kdf": { "salt": "...", "params": { } },
  "wrappedVaultKey": "v1....",
  "settings": "envelope | null",
  "items": [ { "id": "uuid", "meta": "envelope", "secret": "envelope", "createdAt": 0, "updatedAt": 0 } ]
}
```

### `POST /api/vault/import`

Auth required. Step-up required. Accepts a JSON body up to 50 MB.

Body: `{ "items": [ { "id": "uuid", "meta": "envelope", "secret": "envelope" } ] }`, up to 20,000 items per request.

The client re-encrypts items under the current vault key before upload. Items whose ID already exists are skipped. Imported items get the time of import as `createdAt` and `updatedAt`.

Response `200`: `{ "created": 12, "skipped": 3 }`

Note: this endpoint checks the per-request limit only. It does not check the 20,000-item total limit that `POST /api/items` enforces. See the open items in [SECURITY.md](SECURITY.md) and FEATURES.md.

### `GET /api/vault/account`

Auth required.

Response `200`:

```json
{
  "username": "owner",
  "appName": "Vaulturi",
  "deviceId": "uuid",
  "revealUntil": 0,
  "recoveryCodesLeft": 10,
  "revealWindowMs": 300000,
  "passkeys": 0,
  "createdAt": 1764200000000
}
```

### `POST /api/vault/account/password`

Auth required. Step-up required.

Changes the master password. The client re-derives keys, wraps the same vault key under the new key, and sends the new values.

Body:

| Field | Type | Rules |
| --- | --- | --- |
| `currentAuthKey` | string | 43 base64url characters, the current auth key |
| `newAuthKey` | string | 43 base64url characters, the new auth key |
| `kdf` | object | As in `setup/complete` |
| `wrappedVaultKey` | envelope | The vault key wrapped under the new key |

Response `200`: `{ "ok": true }`

Every other session is revoked, so other devices must sign in again. Error: `401 invalid_credentials` if the current auth key is wrong.

### `POST /api/vault/account/totp/begin`

Auth required. Step-up required.

Starts moving 2FA to a new authenticator. The ticket is bound to this session and lasts 10 minutes.

Response `200`: `{ "ticket": "string", "totpSecret": "BASE32", "otpauthUri": "otpauth://..." }`

### `POST /api/vault/account/totp/confirm`

Auth required. No step-up needed: the ticket from `totp/begin` (which does require step-up) is bound to this session, so setting up a new authenticator may take longer than the reveal window.

Body: `{ "ticket": "string", "otp": "123456" }` (the code from the new authenticator)

Response `200`: `{ "ok": true }`. The old authenticator stops working. Errors: `403 bad_ticket`, `400 bad_otp`.

### `POST /api/vault/account/recovery-codes`

Auth required. Step-up required.

Generates 10 new recovery codes and invalidates all old ones.

Response `200`: `{ "recoveryCodes": ["XXXX-XXXX-XXXX-XXXX", "..."] }`

## Passkeys

All routes need auth. Adding and removing need a step-up and are audited (`passkey_added`, `passkey_add_failed`, `passkey_removed`). At most 10 passkeys.

### `GET /api/passkeys`

Response `200`: `{ "passkeys": [{ "id": "base64url", "name": "Laptop", "rpId": "vault.example.com", "createdAt": 0, "lastUsedAt": null }], "rpId": "vault.example.com" }`

### `POST /api/passkeys/register/options`

Step-up required. Rate limited. Response `200`: WebAuthn creation options (`userVerification: required`, attestation `none`, algorithms EdDSA, ES256, RS256). Errors: `409 too_many_passkeys`.

### `POST /api/passkeys/register/verify`

Step-up required, plus a fresh TOTP code in the body (an open reveal window alone cannot add a lasting factor). Rate limited. Body: `{ "name": "Laptop", "otp": "123456", "response": { ...result of navigator.credentials.create() } }`. Response `200`: `{ "id", "name", "rpId", "createdAt" }`. Other online devices get a `passkey_added` WebSocket message. Errors: `401 bad_otp`, `400 passkey_invalid`, `409 passkey_exists`, `423 locked`.

### `DELETE /api/passkeys/:id`

Step-up required. Response `200`: `{ "ok": true }`. Errors: `404 unknown_passkey`.

## Password health

### `GET /api/vault/secrets`

Step-up required. Audited as `health_check`. Response `200`: `{ "items": [{ "id": "uuid", "secret": "v1...." }] }` (every live item's encrypted secret part). The client decrypts and checks them in memory.

`GET /api/vault/secrets` also accepts `?for=offline` (the desktop or phone app refreshing its offline copy; audited as `offline_sync` instead of `health_check`).

### `POST /api/vault/breach`

Auth required. Rate limited. Body: `{ "prefixes": ["21BD1", ...] }` (1 to 100 prefixes, each the first 5 hex characters of a SHA-1 hash; the web client shuffles them and adds random decoys). Prefixes travel in the body so they never appear in URLs or proxy logs. For each, the server asks `api.pwnedpasswords.com/range/<prefix>` (with `Add-Padding`) and returns `{ "results": { "21BD1": [["35-char suffix", count], ...] } }`. Errors: `404 breach_check_disabled` (`BREACH_CHECK=false`), `502 breach_check_unavailable`.

## Audit log

### `GET /api/vault/audit`

Auth required.

Query: `before` (sequence number, for paging), `limit` (1 to 500, default 100).

Response `200`:

```json
{ "events": [ { "seq": 42, "ts": 1764200000000, "event": "item_revealed", "deviceId": "uuid", "deviceName": "Work laptop", "ip": "203.0.113.7", "detail": { "itemId": "uuid" } } ] }
```

Newest first. Event names include `login`, `login_failed`, `login_recovery_code`, `step_up`, `step_up_failed`, `logout`, `device_enrolled`, `device_approved`, `device_rejected`, `device_revoked`, `item_created`, `item_updated`, `item_trashed`, `item_restored`, `item_purged`, `item_revealed`, `vault_exported`, `vault_imported`, `master_password_changed`, `totp_reset`, `recovery_codes_regenerated`, `clip_relayed`, `refresh_reuse_detected`, `client_copy`, `client_clip_send`, `client_export_plain`, `client_lock`, and `setup_completed`.

### `GET /api/vault/audit/verify`

Auth required.

Recomputes the hash chain.

Response `200`: `{ "ok": true, "count": 120 }` or `{ "ok": false, "brokenAt": 57, "count": 56 }`

### `POST /api/vault/audit/event`

Auth required.

Lets clients log actions that happen only on the client, such as copying a value.

Body: `{ "event": "copy|clip_send|export_plain|lock", "itemId": "uuid (optional)", "field": "string up to 64 chars (optional)" }`

Response `200`: `{ "ok": true }`. Stored as `client_<event>`.

## Health and static files

- `GET /api/health` returns `{ "ok": true }`. Used by the Docker healthcheck.
- Any other path that does not start with `/api/` or `/ws` returns the built web client (`index.html` for unknown paths, to support the single-page app).
- Unknown `/api` paths return `404 not_found`.

## WebSocket: `/ws`

The WebSocket carries live sync hints and the Clip Relay. It never carries secrets in the clear: clips are encrypted end to end.

### Connecting

- URL: `wss://<host>/ws` (or `ws://` in local development).
- Browser clients must send an `Origin` header equal to `PUBLIC_ORIGIN` (when it is not set: an origin whose host equals the request's `Host`, or `X-Forwarded-Host` behind a trusted proxy). In non-production mode, `http://localhost` and `http://127.0.0.1` on any port are also accepted. Other origins receive HTTP `403`.
- Native clients may omit `Origin`.
- Tokens are never placed in the URL.

### Authentication

The first message must be:

```json
{ "type": "auth", "token": "<access token>" }
```

If it does not arrive within 5 seconds, the server closes with code `4001` ("auth timeout"). A non-auth first message closes with `4001` ("auth required"). An invalid token closes with `4001` ("invalid token"). A revoked session or an unapproved device closes with `4003` ("session revoked").

After a successful auth the server replies:

```json
{ "type": "ready", "online": ["Work laptop", "Phone"] }
```

If a clip is currently held and was not sent by this device, it is delivered immediately (see below).

### Server to client messages

| Message | Fields | When |
| --- | --- | --- |
| `ready` | `online` (device names) | After auth |
| `items_changed` | `id` (item id or null) | Another device created, updated, trashed, restored, purged or imported items |
| `settings_changed` | none | Another device saved settings |
| `device_pending` | `deviceId`, `name`, `fingerprint` | A new device requested access. Sent to all connected devices |
| `clip` | `id`, `ct`, `from`, `fromName`, `expiresAt` | A clip was sent by another device |
| `clip_sent` | `id`, `delivered` (number of other devices) | Acknowledges the sender's clip |
| `clip_clear` | none | A device cleared the held clip. Sent to all devices |
| `lock` | `reason: "session_revoked"` | This session was revoked. The server closes the socket with `4003` right after |

Server events are not sent back to the device that caused them, except `device_pending` and `clip_clear`.

### Client to server messages

| Message | Fields | Behavior |
| --- | --- | --- |
| `auth` | `token` | Must be the first message. See above |
| `clip` | `id` (8 to 64 characters, base64url), `ct` (envelope, max 16 KB) | Holds the clip for 60 seconds and relays it to the other devices. Replaces any previously held clip. Invalid messages are ignored silently |
| `clip_clear` | none | Removes the held clip and tells all devices |

Malformed JSON closes the connection with `4002` ("bad message").

### Clip Relay

- The clip is encrypted on the sending device with the vault key. The AAD is `vaulturi/clip/<id>`. The server cannot read it.
- Only one clip is held at a time. It is kept only in server memory for 60 seconds (`clipTtlMs`) and is never written to disk. Restarting the server drops it.
- The sender is not sent its own clip. It receives `clip_sent` with the number of other devices online.
- A device that connects while a clip is held receives it immediately, unless it sent the clip.
- The maximum frame size is 17 KB (16 KB clip plus overhead).
- Each relayed clip is recorded as `clip_relayed` in the audit log, with the device and IP. The clip content is not recorded.

### Keep-alive and session checks

The server pings each connection every 30 seconds. A connection that does not reply is closed. On each ping the server also re-checks that the session is still valid, so revoked sessions are dropped within 30 seconds at most, and immediately for the explicit revocation events.

### Example

```js
const ws = new WebSocket('wss://vault.example.com/ws');
ws.onopen = () => ws.send(JSON.stringify({ type: 'auth', token: accessToken }));
ws.onmessage = (e) => {
  const msg = JSON.parse(e.data);
  if (msg.type === 'items_changed') reloadItems();
  if (msg.type === 'lock') lockVault();
};
```
