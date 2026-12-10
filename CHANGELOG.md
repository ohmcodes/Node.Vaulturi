# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Cards & IDs screen:** add identity, payment, loyalty and membership cards; upload or capture front/back scans, crop them locally, save images and details encrypted, and copy text fields.
- Root `npm run build:apk` script for building the Android release APK.

### Changed (fingerprint sign-in)

- **Phone: with fingerprint on, the finger alone signs in**, also after Sign out or an ended session, on phones a master allowed. Sign in once with the master password to set it up. Needs the updated server.

### Fixed

- Phone: two requests refreshing the session at the same moment looked like token theft to the server, which ended the session and asked for the master password again.

### Added (offline during outages)

- **The desktop app now works when the server is down** (changed IP, outage, no internet): it caches its own program files and keeps an encrypted, read-only copy of the vault, opened with the master password + Secret Key. Settings, Offline access.
- **Offline copy is now on by default, including secrets** (7 days), on desktop and phone. A phone where you already saved offline settings keeps them.

### Fixed

- A server outage behind a proxy or tunnel (502, 521...) is no longer mistaken for a rejected session: it no longer signs you out, drops the phone's refresh token or deletes the offline copy.

### Added (fingerprint)

- **Fingerprint unlock on the phone** (Settings, Fingerprint), two separate switches:
  - **Instead of the 2FA code**, to unlock after Lock and to reveal secrets. The phone keeps a copy of its device key behind the fingerprint (OS keystore) and signs a fresh server nonce with it; the server accepts that signature in place of a 2FA code. It only works for phones a **master allows** (Devices, "Fingerprint unlock" on a phone's row; `PUT /api/devices/:id/biometric`), each challenge is single use and expires in 2 minutes, wrong proofs count toward the same lockout as wrong codes, and a new sign-in still always needs the master password + Secret Key + 2FA. Logged as `step_up` / `quick_unlock` with factor `biometric`.
  - **To open the offline copy** without typing the master password: at a full sign-in the vault key is sealed with a random key that lives behind the fingerprint. If you switch it on while only quick-unlocked, sign out and sign in once with the master password to finish. Deleted with the offline copy.
  New crypto functions `signBiometric` / `verifyBiometric` (own message prefix, a login signature is not a biometric proof) and `sealVaultKeyForDevice` / `openDeviceSealed`; existing outputs unchanged. New `devices.biometric` column, `POST /api/auth/biometric/challenge`, `biometric` on `/api/vault/account` and `/api/devices`.

### Added (offline, masters)

- **Offline mode on the phone (optional, read-only).** Settings, Offline access: keep an encrypted copy of your vault on the phone, choose how many days it may go without a sync (1, 3, 7, 14 or 30, never above the server's `OFFLINE_MAX_DAYS`, default 7; `0` turns offline copies off server-wide) and whether secrets are stored too. With no internet the sign-in screens offer "Open the offline copy": you type the master password (and Secret Key unless this phone remembers it) and the key is derived on the phone, so nothing needs the server. 10 wrong attempts delete the copy (a delay starts after 5), the copy expires after your chosen number of days, and sign-out, a revoked or locked device, and changing the server address delete it. Offline reveals need no 2FA code (it cannot be checked offline), so they are a separate opt-in that is off by default. The copy contains only ciphertext the server already stores, plus the KDF salt and the wrapped vault key. The secret parts are refreshed with `GET /api/vault/secrets?for=offline` (audited as `offline_sync`) while the reveal window opened by unlocking is still open.
- **Master recovery:** a device that is not a master can become one with the deployment token + a current 2FA code (Devices, "Make this device a master"; `POST /api/devices/me/promote`), or the server operator can run `docker compose exec vaulturi node apps/server/bin/devices.js set <name> master` (`npm run devices`; also `list` and `unlock`). Every device now shows a Master / Editor / Viewer label in Devices and Settings.

### Changed

- **Device levels are now Master (key holder), Can edit and Viewer.** Masters do everything, including approving, locking, revoking and re-levelling devices and changing the master password, 2FA, recovery codes and passkeys. Editors change items, import and preferences but not security or devices. Viewers read, reveal with 2FA and copy. Pick a level when approving a device and change it any time in Devices (masters only; at least one master must always remain). The device set up first becomes the master; on upgrade the oldest approved editing device is made master and the others stay editors (promote more in Devices).
- **Lock a device from a master:** Devices, Lock signs that device out immediately and blocks it from signing in until a master unlocks it (nothing is deleted; Revoke is still the way to remove a device). Logged as `device_locked` / `device_unlocked`.
- **The reveal countdown now follows your activity.** Mouse, keys and touch keep an open reveal window open (`POST /api/auth/keepalive`, at most every 20 s), up to `REVEAL_MAX_MINUTES` (default 60) after the 2FA that opened it. An ended window is never revived: that needs the 2FA code again.
- Mobile: a footer bar with the reveal countdown, Settings, Lock and Sign out (clear of Android's own buttons), "+ New" stays at the top, category icons in the list, and the phone's back button goes back a screen instead of quitting.
- Mobile Settings: change the server address, turn Secret Key holder mode on or off (remember the Secret Key like the web and desktop apps), and see this device's level.
- Weekly workflow to clean old Docker images from GitHub Packages (keeps the 5 newest and anything younger than 7 days). Needs a `GHCR_CLEANUP_TOKEN` secret; supports a dry run.
- **Lock now needs only your 2FA code to unlock** (web, desktop and mobile). Lock, the idle timeout and the desktop's OS lock wipe the keys and data from memory but keep the session and the sealed quick-unlock record; the next unlock asks for the 2FA code (or a passkey). The master password (+ Secret Key, if not remembered) is needed when you sign in, after **Sign out**, when the session is rejected or revoked, or after the quick-unlock limits: `QUICK_UNLOCK_IDLE_MINUTES` now defaults to 720 (12 hours without activity) and `QUICK_UNLOCK_MAX_HOURS` to 168 (7 days). The server now issues the unlock share to the mobile app too. New **Sign out** button next to Lock.
- The idle timer restarts on any activity (mouse, keys, touch, wheel, and scrolling inside panes, which used to count as idle).

### Added (devices and mobile)

- **Device permissions: can edit or view only.** Every approved device is either "can edit" (the old behaviour) or "view only" (read, reveal with 2FA, copy, clip relay; no adding, changing, deleting, importing, settings, password/2FA/passkey changes or device changes). Choose it when approving a device and change it any time in Devices (needs a device that can edit plus a 2FA step-up; the last editing device cannot be made view-only). Enforced by the server on every request (`403 read_only_device`), shown in the apps (edit buttons are hidden), logged as `device_role_changed`. New `devices.role` column, `PUT /api/devices/:id/role`, `role` on approve and on `/api/vault/account`.
- **Mobile: add, edit and delete items** (same categories, field groups, tags, notes and favorites as the web editor), and 2FA-only unlock after a lock (sealed key in the Android Keystore / iOS Keychain).

### Fixed

- `deploy/scripts/build-android.ps1` failed on the SDK path (a regular expression with a lone backslash).
- Mobile: layout no longer sits under the status bar and notifications (safe-area header with the logo and the app name); the Secret Key, 2FA and password inputs are readable (a passed style used to replace the dark theme, leaving black text); the Secret Key field is no longer shown or kept in state once it is remembered; notes and custom fields are shown.
- Packaging: Electron is pinned to an exact version (electron-builder could not resolve the range), and the mobile app's `*` Expo dependencies are pinned to the SDK 54 versions, `babel-preset-expo` is declared, and `hash-wasm` is stubbed for Hermes. Windows installer and Android APK now build (`deploy/scripts/build-android.ps1`).
- Setup: the 2FA QR code now names the entry after the username you chose (it always said "owner"). The label is cosmetic; the codes were never affected.

### Added

- Settings, About: shows the web client's build number (git commit), so you can tell which version a server is running. Docker images get it from the CI build (`GIT_SHA` build arg).
- Field groups in one entry: in the item editor, "Add a group of fields" adds the fields of any category to the same entry, any number of times, including the entry's own category (RustDesk and AnyDesk groups in one Remote Access entry, a token plus an API key, a server plus its database login). Each group can be named, keeps its own secret fields (2FA to reveal), shows under its own heading, and has a Remove button. The entry keeps its main category and is also listed under every other category it holds. Search and Password health cover every group. Stored in the same encrypted meta/secret blobs (`meta.groups`, fields under `<group key>.<field>`), so no server or schema change; entries without groups are unchanged. The mobile app shows each group as its own section (view and copy; editing stays in the web and desktop apps).
- Recovery Codes category: store backup / recovery codes (paste or import the `.txt` file) and recovery keys for any service, including a place for Vaulturi's own codes. Codes are in the secret part, so they need a 2FA step-up to reveal.
- Factory reset script: `docker compose run --rm vaulturi node apps/server/bin/factory-reset.js` (or `npm run factory-reset`) wipes the database and generated secrets so the next start is a brand-new deployment. Asks for a typed `RESET`; `--backup`, `--keep-secrets`, `--yes`.
- Sign-in screen: "Remember the Secret Key on this device" (ticked by default) so a device asks for it only once, and a Forget button. Before, only the setup wizard could remember it, so other computers asked every time.
- Passkeys (WebAuthn): use Windows Hello, Touch ID, a phone or a security key instead of the 2FA code at sign-in, when revealing secrets, and for the 2FA-only unlock after a refresh. The master password and Secret Key are still required to sign in, and the authenticator app keeps working. Manage them in Settings, Passkeys. Adding one needs a fresh 2FA code and warns your other devices; adding and removing are logged. New `/api/passkeys` routes, `POST /api/auth/passkey/options`, and `passkeys` / `webauthn_challenges` tables.
- Password health (Tools, Password health): finds weak, reused, old and breached passwords. Passwords are decrypted and checked only in the browser. The optional breach check sends just the first 5 characters of each password's SHA-1 hash to Have I Been Pwned, through your server, batched, shuffled and mixed with decoys (`POST /api/vault/breach`, turn off with `BREACH_CHECK=false`). New `GET /api/vault/secrets` (step-up, audited as `health_check`).
- Quick unlock: refreshing the page in the same tab only asks for your 2FA code. A new tab, Lock, the idle timeout (also across refreshes) and sign-out still need the master password + 2FA. The vault key is sealed with a server share released only for a valid TOTP and a non-extractable browser key (new `POST /api/auth/quick-unlock`, `sessions.unlock_share` column).
- 2FA auto-paste: focusing a 2FA field fills in a 6-digit code from the clipboard (desktop app: through a main-process helper that only ever returns a 6-digit code).
- Back button on every screen when the list is hidden (phones and narrow windows): generator, devices, activity log, trash, settings, item and editor.
- Remote Access category for RustDesk, AnyDesk, TeamViewer, RDP and VNC: app, remote ID or address, user, ID/relay server, password, unattended password and server key.
- Backup codes field on Logins (and on Social Media, now labelled "Backup / recovery codes"). Paste the codes or import the `.txt` file a site gives you. When revealed, the codes can be copied or downloaded again.
- "+ New category..." in the item editor's category menu creates a custom category without leaving the editor.
- Website and profile URL fields have an **Open** button (opens in your browser; in the desktop app, in the system browser).
- Generator: PIN, alphanumeric, hex key, Base64/Base64url key, JWT HMAC secret (HS256/384/512), API key with prefix, UUID v4, username, Wi-Fi key and backup-code sets, alongside passwords and passphrases.
- Character counter in the strength meter (item editor, setup, password change) and in the generator.
- Plain `docker compose up -d` now works with no `.env` and no Node on the host. The Docker image sets `AUTO_SECRETS=true`: missing secrets are generated once in `/var/lib/vaulturi/secrets.env` (mode 600) and reused. Secrets set in a `.env` next to `docker-compose.yaml` win, and then no `secrets.env` is created. Get the setup token, wherever it lives, with `docker compose exec vaulturi node apps/server/bin/setup-token.js`.
- Emergency Kit: **Copy kit** and **Copy Secret Key** during setup (clipboard clears after 60 s), plus **Copy codes** for recovery codes. Settings > This device can download or copy the Emergency Kit again when the Secret Key is remembered on that device.

### Changed

- `docker compose up -d` pulls the prebuilt image from `ghcr.io/ohmcodes/vaulturi` instead of building, so servers whose CPU can't run the web build (no Wasm SIMD) work out of the box. Build locally with `-f docker-compose.build.yaml`. Every `docker compose up -d` checks for a newer image (`VAULTURI_PULL=missing` turns that off), so git-based deploy tools that never run `docker compose pull` stay up to date.
- `docker-compose.yaml` publishes Vaulturi on port 3016 (`VAULTURI_PORT`) for your own reverse proxy. Caddy is now optional: `docker compose --profile caddy up -d`.
- `PUBLIC_ORIGIN` is optional. When unset, the WebSocket accepts pages served from the host the request was sent to.

- Default storage folder is now `vaulturi-data/` instead of the generic `data/` (and `/var/lib/vaulturi` in Docker), so it no longer clashes with other projects. An existing `data/` folder with a Vaulturi database is moved automatically the next time the server starts, unless `DATA_DIR` points somewhere custom.

### Fixed

- Docker build now works on CPUs with SSSE3 but no SSE4.1: Vite runs under `node --wasm-simd-ssse3-codegen`, so Wasm SIMD falls back to SSSE3 instead of failing with `Wasm SIMD unsupported`.
- Docker build on hosts whose CPU lacks WebAssembly SIMD (no SSE4.1, e.g. Proxmox/KVM VMs with the generic `kvm64` CPU type) now stops at once with an explanation instead of a Vite `Wasm SIMD unsupported` stack trace. A new workflow (`.github/workflows/docker.yml`) publishes a prebuilt amd64/arm64 image to `ghcr.io`, and `docker-compose.yaml` can pull it (`docker compose pull`), so such hosts don't need to build at all.
- Copy buttons now work on non-HTTPS origins (for example `http://192.168.x.x` on a LAN) and in embedded browsers that deny the Clipboard API, through an `execCommand('copy')` fallback. Automatic clipboard clearing is best effort there.
- Item details stay readable in narrow windows: labels move above values and action buttons wrap.

## [0.1.0] - 2026-11-27

First release of Vaulturi: a self-hosted, single-owner, zero-knowledge credential vault with web and Windows desktop clients, and a mobile client that is code complete but not yet tested on a device.

### Added

- Server: Express 5 API with built-in `node:sqlite` storage, WebSocket hub at `/ws`, and a hash-chained append-only audit log.
- Server: first-run setup gated by `DEPLOYMENT_TOKEN`, disabled permanently after the owner is created. Setup creates the owner, approves the first device and issues 10 recovery codes.
- Authentication: prelogin, device challenge and login. Login requires the master password, the Secret Key, a 2FA code or recovery code, and a signature from an approved device.
- Sessions: 10-minute EdDSA access tokens, rotating refresh tokens with reuse detection, and logout that revokes the session.
- Device whitelist: each device has an ECDSA P-256 key. New devices are pending until approved from a trusted device (fingerprint comparison, 2FA step-up) or with the deployment token and a 2FA code.
- Items: encrypted meta and secret parts, create, update with revision checks, trash, restore, and purge.
- 2FA reveal window (default 5 minutes): secrets are returned only after a TOTP step-up, and each reveal is audited.
- Categories: Logins, Social Media, Servers, API Keys and Secrets, Tokens and JWT, Databases, Wi-Fi, Secure Notes, and custom categories built on them.
- Tags, favorites, client-side search (Ctrl+K), password and passphrase generator with strength meter, and live TOTP codes for stored 2FA secrets.
- Clip Relay: end-to-end encrypted "send to my devices" over WebSocket, held in server memory for 60 seconds.
- Clipboard auto-clear (default 30 seconds). The desktop app clears it from the main process.
- Auto-lock after idle time (default 5 minutes). Locking signs out.
- Encrypted backup export and restore.
- Import from Bitwarden JSON, Bitwarden CSV, and generic CSV. Plaintext imports are encrypted in the browser before upload.
- Master password change with re-wrapping of the vault key, which signs out other sessions.
- 2FA re-enrollment to a new authenticator, and recovery code regeneration.
- Device management: rename, approve, revoke, and forget this device.
- Activity log view with on-demand chain verification.
- Web client (React and Vite) served by the API.
- Windows desktop app: hardened Electron shell with sandbox, context isolation, navigation locked to the vault origin, content protection, locking on Windows lock, sleep and long minimize, and an NSIS installer build.
- Mobile app (Expo, React Native): server setup, enrollment, sign-in, item list and reveal, copy, clip send and receive, background lock. Code complete, not yet built or tested on a device.
- Deployment: root `Dockerfile` (multi-stage, non-root, healthcheck), `docker-compose.yaml` with Caddy for automatic HTTPS, read-only container with dropped capabilities, `deploy/Caddyfile`.
- Scripts: `deploy/scripts/gen-secrets.js` (`npm run gen:secrets`) and `deploy/scripts/backup.js` (`npm run backup`).
- Test suite: 37 tests (`npm test`) across `packages/crypto`, `packages/shared`, and the server API and WebSocket, including regression tests for the review findings below.
- CI workflow (`.github/workflows/ci.yml`): tests and web build on push and pull request.

### Security

- Zero-knowledge design: items are encrypted in the client with AES-256-GCM. The server stores only ciphertext and an Argon2id hash of the auth key.
- Key derivation: Argon2id (64 MiB, 3 iterations) on the master password, combined with a 128-bit Secret Key via HKDF. The server never receives either value.
- Vault key is random and wrapped under the derived encryption key. AAD binds each ciphertext to its item and part.
- Login proof: possession of an approved device key (ECDSA signature over a fresh single-use nonce), plus the auth key and a TOTP or recovery code.
- TOTP secret encrypted at rest with a server key (`SERVER_ENC_KEY`). TOTP codes are single use (replay protection).
- Refresh token reuse detection revokes the session.
- Account lockout with exponential backoff after repeated failed checks (up to 60 minutes).
- helmet with a strict Content Security Policy, HSTS when HTTPS is required, and `Permissions-Policy` that denies camera, microphone, geolocation, payment and USB.
- Rate limits on setup, login, step-up, refresh, device enrollment and token approval.
- CSRF defense: state-changing API calls require the `x-vaulturi-client` header. CORS is not enabled.
- Optional IP allowlist (`ALLOWED_IPS`) and HTTPS enforcement (`REQUIRE_HTTPS`).
- `Cache-Control: no-store` on all API responses.
- Input validation on every route with zod schemas.
- Logs record method, path, status, duration and IP. Request bodies, query strings and headers are not logged.
- Clip Relay: relayed clips are never written to disk and expire after 60 seconds.
- Audit log is append-only (database triggers) and hash-chained, so tampering is detectable.
- Desktop: sandboxed renderer, no Node integration in the page, all permission requests denied except clipboard write, downloads limited to files the vault page generates (with a Save dialog), webview disabled.
- Container: read-only root filesystem, non-root user, `cap_drop: ALL`, `no-new-privileges`.

### Fixed (pre-release security review)

- A wrong deployment token on `approve-with-token` no longer counts toward the owner lockout. Before, anyone on the internet could keep the owner locked out. Unknown or non-pending devices now return 404/400 before the 2FA code is checked.
- Logout works with an expired access token (identified by the refresh token), so "Lock" always revokes the server session.
- Refresh tokens: per-session cookie names (`vt_rt_<sid>`), a single de-duplicated refresh path in the web client, and a cross-tab Web Lock. Concurrent refreshes or several tabs no longer trigger false theft detection.
- `/api/health` is registered before the HTTPS and IP gates, so the Docker healthcheck works with `REQUIRE_HTTPS=true`.
- The WebSocket upgrade now applies the IP allowlist and HTTPS requirement, logs the real client IP behind the proxy, and checks the session on `clip_clear`.
- Desktop: files generated by the vault page (Emergency Kit, recovery codes, encrypted backup) can be saved through a Save dialog. All other downloads stay blocked.
- 2FA re-enrollment confirm no longer needs a second step-up, which avoided a dead end after a recovery-code login.
- `.env.example` defaults to `TRUST_PROXY=0`, so a directly exposed server can't be fooled by a spoofed `X-Forwarded-For`. docker-compose sets `1` for Caddy.
- Vault import respects the total item cap. Master password change honours the lockout.
