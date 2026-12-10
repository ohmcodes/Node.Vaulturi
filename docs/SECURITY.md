# Security model

Vaulturi is a single-owner, self-hosted, **zero-knowledge** vault. The server stores and relays
ciphertext. It cannot read your items, your master password or your Secret Key. This document
describes what is protected, how, and what is *not* protected.

Design references: Bitwarden Security Whitepaper (client-side encryption, protected symmetric key),
1Password Security Design (Secret Key / two-secret key derivation), OWASP ASVS 4.0 (L2/L3),
OWASP Password Storage and Session Management cheat sheets, RFC 6238 (TOTP), RFC 5869 (HKDF).

---

## 1. Secrets and where they live

| Secret | Where it lives | Leaves the device? |
|---|---|---|
| Master password | Your head (and paper Emergency Kit if you choose) | Never |
| Secret Key (`VK1-…`, 128-bit) | Emergency Kit; optionally remembered on each trusted device (IndexedDB / OS keystore) | Never |
| `encKey` (AES-256) | Memory only, derived at unlock | Never |
| Vault key (AES-256, random) | Memory only (non-extractable `CryptoKey` on web) | Only wrapped by `encKey` |
| `authKey` (256-bit) | Derived at unlock, sent at login | Yes, server stores `Argon2id(authKey)` |
| Device private key (ECDSA P-256) | Web: non-extractable `CryptoKey` in IndexedDB. Mobile: SecureStore (Keystore/Keychain) | Never |
| TOTP seed | Your authenticator app; server copy encrypted with `SERVER_ENC_KEY` | — |
| `DEPLOYMENT_TOKEN`, `SERVER_ENC_KEY`, JWT keys | Server `.env` | Never to clients |

## 2. Key derivation

```
pwKey   = Argon2id(NFKC(password), salt_text, m=64 MiB, t=3, p=1, 32 bytes)
master  = HKDF-SHA256(ikm=pwKey, salt=SecretKey(16 bytes), info="vaulturi/master/v1")
encKey  = HKDF(master, info="vaulturi/enc/v1")    -> AES-256-GCM, wraps the vault key
authKey = HKDF(master, info="vaulturi/auth/v1")   -> login proof
```

* **Two secrets.** An attacker holding a full copy of the server database still needs the
  128-bit Secret Key before they can even start guessing your password. Offline cracking is
  infeasible without the Emergency Kit.
* **Server-side hash.** The server stores `Argon2id(authKey)` (m=19 MiB, t=2), so a database
  dump does not even yield `authKey`.
* KDF parameters are stored per account and validated with an OWASP floor
  (`m ≥ 19 MiB, t ≥ 2`). A malicious server cannot downgrade them below the floor, because
  clients refuse weaker parameters.
* A known-answer test (`packages/crypto/test`) locks the derivation. Every client (browser,
  Electron, React Native with native Argon2) must reproduce it.

## 3. Data encryption

* A random 256-bit **vault key** is created at setup and wrapped with `encKey` (AES-256-GCM, AAD
  `vaulturi/vault-key/v1`). Changing the master password re-wraps only this key, without
  re-encrypting items.
* Each item has two independent ciphertexts, each with a fresh 96-bit IV:
  * `meta` (AAD `vaulturi/item/<id>/meta`): title, username, host, URL, tags. It is decrypted after
    unlock so the client can search.
  * `secret` (AAD `vaulturi/item/<id>/secret`): passwords, keys, tokens, notes.
* AAD binds every blob to its item ID and part. Swapping blobs between items, or meta and secret,
  fails authentication.
* Encrypted settings (custom categories, preferences) and Clip Relay messages use the same
  envelope with their own AAD.
* Card and ID scans are cropped/resized into JPEG data on the client and stored only in the
  item's encrypted `secret` envelope. The server receives ciphertext only; card numbers, security
  codes, names and image contents are not put in `meta`.

## 4. Authentication: three factors

A sign-in needs all three:

1. **Knowledge:** master password + Secret Key give `authKey`.
2. **Possession, authenticator:** a TOTP code (RFC 6238, ±1 step). A code at or below the last
   accepted time step is rejected, so codes cannot be replayed. Ten single-use recovery codes can
   replace TOTP. They are stored as HMACs.
3. **Possession, device:** the device signs a single-use, 2-minute server nonce with its
   whitelisted ECDSA key.

Failures are counted. After 5 failures the account locks for 1, 2, 4… minutes (max 1 h). Failed
step-ups and token-based device approvals count too. Per-IP rate limits also apply.

### First-run setup gate
`/api/setup/*` requires the `DEPLOYMENT_TOKEN` (compared in constant time) and works **once**.
After the owner exists, it returns `409` forever. A freshly deployed server cannot be claimed by
whoever reaches it first.

### Device whitelist
* New devices enroll as **pending** and cannot get a login challenge.
* Approval happens either from an already-trusted device inside a step-up window (compare the
  12-hex fingerprint shown on both screens), or with `DEPLOYMENT_TOKEN` + current TOTP.
* Revoking a device ends its sessions immediately. Open WebSockets receive `lock` and are closed.

## 5. Sessions

* Access token: EdDSA JWT, 10 minutes, bound to a session ID and device ID. Each request also
  re-checks the session row, so revocation takes effect at once.
* Refresh token: 256-bit random, stored server-side as an HMAC, rotated on every use. Presenting
  an already-used refresh token is treated as theft and **kills the session**.
* Web: the refresh token lives in an `HttpOnly; SameSite=Strict; Secure` cookie scoped to
  `/api/auth`. The access token is kept in memory only, never in localStorage.
* Apps: the refresh token lives in OS secure storage.
* **Factory reset** (`bin/factory-reset.js`) is an operator action on the server's data directory: it needs shell access to the host or container, the server stopped, and a typed confirmation. It removes only the database files and `secrets.env`, and `--backup` keeps an encrypted copy. Browsers keep their stored device key; clear the site data there if a stale device causes confusion.
* **Lock keeps the session; Sign out ends it.** Lock, idle and OS lock wipe the keys and data from memory and leave the session and the sealed quick-unlock record, so unlocking needs a valid TOTP (or passkey). Sign out, a revoked or rejected session, `QUICK_UNLOCK_IDLE_MINUTES` (default 720) without activity, or `QUICK_UNLOCK_MAX_HOURS` (default 168) since the full login require the master password again. Trade-off: while a device is only locked, someone with that device's storage and a valid TOTP could unlock without the master password; lower the two limits if that is too long for you.
* **Passkeys (WebAuthn).** An alternative to the TOTP code, never to the master password. Each
  ceremony uses a server challenge that is single use, valid 2 minutes, and bound to its purpose
  (login: the device; step-up / quick unlock: the session). User verification is required, the
  signature counter is checked, and the RP ID / origin come from `PUBLIC_ORIGIN` (or the request
  host when unset; set `PUBLIC_ORIGIN` behind a proxy). Login options are only returned to
  whitelisted devices. Failures count toward the lockout. Removing one needs a step-up; adding one
  also needs a fresh TOTP code and warns other online devices. Passkeys survive a master password
  change and "sign out other devices": after a suspected compromise, review the list in Settings.
* **Password health.** `GET /api/vault/secrets` hands the client every encrypted secret after a
  step-up (audited). Analysis happens in browser memory and the results hold no passwords. The
  breach check uses HIBP k-anonymity: the client sends 5-hex SHA-1 prefixes in POST bodies (not
  URLs, so proxy logs never see them), shuffled and mixed with random decoys; the server forwards
  them with padding and logs nothing. Residual risk: a compromised server still sees 20 bits of
  SHA-1 per real password (not which item). `BREACH_CHECK=false` removes the outbound call.
* **Device levels.** Each device is `master` (key holder), `edit` or `view`, stored server-side and checked from the database on every request (not from the token, so a change applies at once). Viewers get `403 read_only_device` on item writes, import and settings; only masters can change the master password, 2FA, recovery codes and passkeys or approve, revoke, lock, unlock and re-level devices (`403 master_only`). Viewers still read, reveal with a step-up, copy and relay clips. At least one unlocked master always remains. **Lock** (master action) ends a device's sessions immediately and blocks its sign-in until a master unlocks it. Residual risk: a master device that is stolen and unlocked can manage everything; a stolen master is dealt with by revoking it from another master, so keep two.
* **Offline copy in the desktop and phone apps (on by default).** Kept in the app's private storage (IndexedDB in the desktop app; never in a plain browser): only ciphertext the server already keeps (item metas and, if the user allows, secret parts), the KDF salt and parameters and the wrapped vault key. No key, master password or Secret Key is stored by this feature. Offline unlock derives the key on the phone (Argon2id, master password + Secret Key) and opens the wrapped vault key; a wrong password just fails to decrypt. Guards: user-chosen maximum age (never above `OFFLINE_MAX_DAYS`), a delay after 5 wrong attempts and deletion after 10, deletion on sign-out, revoked or locked device and when the server address changes. Residual risk, stated plainly: offline there is no 2FA check, so someone who has the phone AND knows the master password and Secret Key can read the copy (and the secrets, if the user stored them). The owner chose availability during server outages, so the copy including secrets is on by default; switch it (or only the secrets) off per device on machines you trust less, and the copy stays short-lived. A mere access-token expiry or an unreachable server never deletes it. The desktop app also caches its own program files with a service worker (`sw.js`) that never handles `/api` or `/ws`. If the phone remembers the Secret Key (key holder mode) the attacker needs only the master password. A copy kept on a phone that is lost stays readable only to someone who knows those secrets; revoke or lock the device from a master to delete it the next time it connects, or lower `OFFLINE_MAX_DAYS`.
* **Fingerprint unlock (phones).** An alternative to the 2FA code for step-up and quick unlock and, with the sign-in key stored behind the fingerprint, to the master password and 2FA at sign-in (also after Sign out). This is a deliberate convenience trade-off: on an allowed phone, passing the fingerprint prompt is enough to open the vault. The master password and Secret Key are never stored by it. The phone stores a copy of its device private key behind the fingerprint (Android Keystore / iOS Keychain with user authentication) and signs a single-use server nonce (2 minutes, bound to the device, own message prefix so it cannot be confused with a login signature). The server accepts it only for an approved, unlocked device that a **master** switched on (`devices.biometric`), counts wrong proofs toward the same lockout as wrong 2FA codes, and a master can withdraw it at any time (effective on the next request). Trade-off, stated plainly: this makes the phone itself (something you have) plus your finger the factor, instead of a code from a separate authenticator app, so a stolen phone whose owner is forced to use the finger can reveal secrets; keep it off for phones you do not trust that much, and use Lock or revoke from a master if one is lost. If the phone's fingerprints change Android invalidates the stored key, and everything falls back to the 2FA code. The second use, opening the offline copy, stores only a random key behind the fingerprint plus the vault key encrypted with it; wiped when the device is revoked, locked or signed out from elsewhere, or the server address changes (the offline copy itself is still deleted on sign-out). The sign-in material is deleted in the same cases, when the switch is turned off, and after a master password change.
* **Reveal window.** It slides with activity (`/api/auth/keepalive`) so working in the app does not interrupt you, but never lasts longer than `REVEAL_MAX_MINUTES` after the 2FA that opened it, and an ended window is never revived by the keepalive.
* **Quick unlock (after a lock or refresh; web, desktop and mobile).** At login the server gives the web client a random
  32-byte share for that session (stored server-side encrypted with `SERVER_ENC_KEY`). The client
  encrypts the raw vault key under the share, then under a NON-EXTRACTABLE AES key it keeps in
  IndexedDB, and keeps the session id in `sessionStorage` (this tab only). After a refresh,
  `POST /api/auth/quick-unlock` releases the share only for a valid, non-replayed TOTP. So the
  server alone, or the browser profile alone, cannot open the vault key; both plus a TOTP can.
  Lock, idle timeout (tracked across refreshes), logout and revocation delete the browser record,
  and revoking the session wipes the share. A new tab needs the full login.
  The server enforces its own limits too, so editing browser storage does not extend them: the
  share is refused and wiped after `QUICK_UNLOCK_IDLE_MINUTES` (720) without an authenticated
  request and `QUICK_UNLOCK_MAX_HOURS` (168) after the full login.
  Trade-off: within those limits, someone with the computer's browser profile and your current
  TOTP could unlock without the master password (a restored browser session included). Auto-lock triggers after
  inactivity (default 5 min), when the OS locks or sleeps (desktop), or after 30 s in the
  background (mobile).

## 6. Reveal window (step-up)

The server releases an item's `secret` ciphertext only while the session has a valid **step-up**:
a TOTP code entered in the last *N* minutes (`REVEAL_WINDOW_MINUTES`, default 5). Login grants one
window. The same requirement covers approving or revoking devices, export/import, purging items,
password change, 2FA reset and recovery-code regeneration.

Every reveal is written to the audit log. The user can end the window early ("Hide").

> Note: once revealed, a secret is in client memory. Step-up limits *bulk* exfiltration through
> a stolen session, which needs a fresh TOTP. It is not DRM against the legitimate, unlocked user.

## 7. Transport and web hardening

* HTTPS only in production. Caddy terminates TLS. `REQUIRE_HTTPS=true` returns `426` to plain
  HTTP, and HSTS is 2 years.
* CSP: `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none';
  frame-ancestors 'none'; base-uri 'none'`. No inline scripts and no third-party origins.
  `wasm-unsafe-eval` exists only for Argon2 WebAssembly.
* CSRF: every state-changing `/api` call needs the custom `x-vaulturi-client` header, which
  forces a CORS preflight, and CORS is never enabled. Cookies are SameSite=Strict.
* `Cache-Control: no-store` on all API responses, `Referrer-Policy: no-referrer`, and a
  restrictive `Permissions-Policy`.
* The WebSocket checks `Origin` against `PUBLIC_ORIGIN`, or, when that is unset, against the
  host the request was sent to (a page on another site still fails). Auth is the first message, so tokens
  never go in URLs. Messages are size-limited, and clip payloads must be encrypted envelopes.
* Optional IP allowlist (`ALLOWED_IPS`, CIDR supported). It can also be enforced at Caddy.
* Inputs are validated with zod. Bodies are capped at 1 MB (50 MB for import).
* Logs (pino) record method, path, status, latency and IP. They never record bodies, query
  strings or credentials.

## 8. Audit log

An append-only table, enforced by SQLite triggers that abort `UPDATE`/`DELETE`, and
**hash-chained**: `hash = SHA-256(prev_hash | ts | event | device | ip | detail)`. The UI shows
whether the chain verifies. It records sign-ins, failures, step-ups, reveals, copies, clip sends,
device changes, exports, imports and account changes.

## 9. Desktop and mobile specifics

**Electron:** `sandbox`, `contextIsolation`, no `nodeIntegration`, a preload that exposes 3
functions, IPC sender-origin checks, navigation locked to the vault origin, all permissions
denied, downloads limited to vault-generated files (Save dialog), invalid TLS rejected, DevTools disabled in packaged builds, and
`setContentProtection(true)` so screen capture shows a black window. The clipboard is cleared by
the main process and again on quit.

**Mobile:** the OS keystore via `expo-secure-store` (`WHEN_UNLOCKED_THIS_DEVICE_ONLY`),
`allowBackup: false`, screenshot blocking (`FLAG_SECURE`), and a lock after 30 s in the
background.

## 10. Threat model

| Threat | Mitigation |
|---|---|
| Server database stolen | Only ciphertext + Argon2id(authKey). Brute force needs the Secret Key. |
| Server fully compromised (attacker modifies code) | **Not fully mitigated.** A malicious server can serve malicious web JS that steals your password on the next unlock. This is inherent to all web-delivered E2EE apps. Reduce the risk by keeping the server patched and private (IP allowlist / VPN). The desktop app still loads JS from your server, so the same applies. |
| Phished master password | Also needs the Secret Key, TOTP and a whitelisted device key. |
| Stolen laptop, vault locked | Device key alone is useless without password + Secret Key + TOTP. |
| Stolen laptop, vault unlocked | Auto-lock, OS-lock lock, and reveal still needs TOTP after the window. |
| Stolen session / XSS token theft | Access token in memory, 10-min lifetime, refresh token httpOnly, strict CSP. |
| Refresh token theft | Rotation + reuse detection kills the session. |
| TOTP brute force | Lockout with exponential backoff, rate limiting, replay protection. |
| First-come setup hijack | `DEPLOYMENT_TOKEN` gate, one-time only. |
| Rogue device enrollment | Pending by default, approval needs step-up + fingerprint comparison. |
| Clipboard snooping | Auto-clear (30 s default). Clip Relay is E2E encrypted with a 60 s TTL and never stored on disk. |
| Shoulder surfing / screenshots | Masked by default. Content protection on desktop, `FLAG_SECURE` on Android. |

### Known limitations (honest list)
* JavaScript cannot securely wipe memory. Keys and decrypted values may linger in the heap until
  garbage collected.
* Usernames and device names are stored in plaintext (needed for login and device management).
  Item counts and timestamps are visible to the server.
* The Docker image and the mobile app have **not** been build-tested yet (see the PR notes).
* Passkeys are a second factor only (an alternative to TOTP). They do not derive keys (no WebAuthn
  PRF yet), so the master password and Secret Key remain required. Untested in the Electron app.
* Offline mode is read-only, and a device cannot learn it was revoked until it reaches the server again.
* Losing the master password **or** the Secret Key means losing the vault. That is by design.

## 11. Operational checklist

- [ ] Secrets: either let Docker generate them (`secrets.env` in the data volume, mode 600) or run
      `npm run gen:secrets -- --write` and keep `.env` at mode 600, out of git. With generated
      secrets, anyone who can read the volume has the server keys (never the vault contents, which
      stay end-to-end encrypted). Keep a private copy of `secrets.env` with your backups.
- [ ] Serve it over HTTPS: your own reverse proxy, or `docker compose --profile caddy up -d` with
      `VAULT_DOMAIN`. Setting `PUBLIC_ORIGIN` to your `https://` domain is optional but stricter.
- [ ] Compose trusts one proxy hop (`TRUST_PROXY=1`) and publishes port 3016. Make sure only your
      proxy can reach that port (firewall, or `VAULTURI_PORT=127.0.0.1:3016` when the proxy runs on
      the host). Otherwise a direct client could fake `X-Forwarded-For` and dodge per-IP limits.
- [ ] Complete setup immediately after the first deploy.
- [ ] Print the Emergency Kit and recovery codes, and store them offline.
- [ ] Restrict access with `ALLOWED_IPS`, a Caddy `remote_ip` matcher, or a VPN such as Tailscale/WireGuard.
- [ ] Schedule `npm run backup` and keep backups encrypted and off-site. Back up `.env` separately,
      because without `SERVER_ENC_KEY` the TOTP seed is lost; recover with a recovery code.
- [ ] Review the Activity log for unexpected reveals or devices.

## Reporting vulnerabilities
This is a personal project. Open a private GitHub security advisory on the repository.
