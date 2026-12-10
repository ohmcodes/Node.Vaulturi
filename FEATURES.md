# Features

Status key: `[x]` done, `[ ]` planned or not yet done. Mobile items are marked "(code complete, untested on device)" because they have been written but not built or run on a phone.

## Vault and items

- [x] Encrypted items with separate listable (meta) and secret parts
- [x] Field groups: one entry can hold several groups of fields from any category (even the same one twice, e.g. RustDesk + AnyDesk), listed under each category, searchable and health-checked
- [x] Categories: Logins, Social Media, Servers, Remote Access (RustDesk, AnyDesk, TeamViewer, RDP, VNC), API Keys and Secrets, Tokens and JWT, Databases, Wi-Fi, Recovery Codes, Secure Notes, Cards & IDs
- [x] Cards & IDs screen: capture or upload front/back scans, crop and resize locally, store encrypted images and details, copy text fields
- [x] Custom categories built on the base categories, created in Settings or straight from the item editor
- [x] Backup codes field (paste or import a .txt file; copy or download when revealed)
- [x] Open button on website fields
- [x] Custom fields per item (secret custom fields are encrypted)
- [x] Create, edit (with revision conflict detection), and view items
- [x] Trash with restore and permanent purge (2FA required)
- [x] Tags and favorites
- [x] Client-side search (Ctrl+K), searching decrypted data in the browser
- [x] Live TOTP codes for stored 2FA secrets
- [x] Generators: password, passphrase, PIN, alphanumeric, hex key, Base64 key, JWT secret, API key, UUID, username, Wi-Fi key, backup codes
- [x] Strength meter with character counter
- [x] Copy buttons on sensitive fields with automatic clipboard clear
- [x] Vault item limit of 20,000 per vault (enforced on create)

## Security and access

- [x] Zero-knowledge encryption (AES-256-GCM, client-side only)
- [x] Argon2id plus Secret Key key derivation (Emergency Kit)
- [x] Master password change with vault key re-wrap and sign-out of other sessions
- [x] 2FA (TOTP) with replay protection
- [x] 2FA reveal window (default 5 minutes) for passwords and keys, with every reveal audited
- [x] 10 single-use recovery codes, regenerable
- [x] Move 2FA to a new authenticator
- [x] Device whitelist with per-device ECDSA keys and fingerprint approval
- [x] Approve a new device with deployment token plus 2FA (no trusted device available)
- [x] Revoke and rename devices, forget this device
- [x] Short-lived access tokens (10 minutes) and rotating refresh tokens with reuse detection
- [x] Auto-lock after idle time (default 5 minutes); locking signs out
- [x] Account lockout with exponential backoff
- [x] Rate limits on sensitive routes
- [x] IP allowlist (optional)
- [x] HTTPS enforcement and HSTS (optional, on in production)
- [x] Hash-chained append-only activity log with on-demand verification
- [x] Server logs without request bodies
- [x] Enforce the 20,000-item total limit on encrypted vault import
- [x] Passkeys (WebAuthn) as an alternative to the 2FA code (sign-in, step-up, quick unlock)
- [ ] Passkeys in the desktop app (code complete, untested) and the mobile app
- [x] Password health: weak, reused, old and breached passwords (checked in the browser; breach check via k-anonymity)

## Clip Relay

- [x] End-to-end encrypted "send to my devices" over WebSocket
- [x] Clips held in server memory only, expire after 60 seconds
- [x] Live sync hints between devices (items and settings)

## Backup and import

- [x] Encrypted backup export (2FA required)
- [x] Encrypted backup restore (skips items whose IDs already exist)
- [x] Import from Bitwarden JSON (unencrypted export)
- [x] Import from Bitwarden CSV
- [x] Import from generic CSV (name, url, username, password, notes)
- [x] Plaintext imports are encrypted in the browser before upload
- [x] Backup script (`npm run backup`), consistent online copy of the database

## Web client

- [x] First-run setup wizard (token, account, Emergency Kit, 2FA, recovery codes), with download, copy and print for the kit and codes
- [x] Sign-in with Secret Key remembered on this device (optional)
- [x] Device enrollment screen with fingerprint and token approval
- [x] Devices, Trash, Audit, Generator and Settings screens
- [x] Settings: preferences (auto-lock, clipboard clear), custom categories, master password, 2FA, backup and import

## Desktop (Windows)

- [x] Hardened Electron shell (sandbox, context isolation, navigation locked to the vault origin, webview disabled)
- [x] Content protection (blocks screenshots and screen sharing)
- [x] Clipboard clear handled by the main process, including when the window is not focused, and on quit
- [x] Auto-lock on Windows lock, sleep, and after 10 minutes minimized
- [x] Menu: Lock now (Ctrl+L), Change server...
- [x] Global shortcut to bring the window forward (Ctrl+Shift+Alt+V)
- [x] NSIS installer build (`npm run desktop:dist`)
- [ ] Tray icon
- [ ] Code signing of the installer

## Mobile (Expo)

- [x] Server address setup with HTTPS requirement (code complete, untested on device)
- [x] Device enrollment and approval polling (code complete, untested on device)
- [x] Sign-in with Secret Key, master password and 2FA (code complete, untested on device)
- [x] Native Argon2id via react-native-argon2 (code complete, untested on device)
- [x] Item list and detail with 2FA reveal (code complete, untested on device)
- [x] Copy with clipboard auto-clear (code complete, untested on device)
- [x] Send and receive Clip Relay (code complete, untested on device)
- [x] Screen capture blocked (code complete, untested on device)
- [x] Lock after 30 seconds in the background (code complete, untested on device)
- [x] Item create, edit and delete on mobile (code complete, untested on a device)
- [x] 2FA-only unlock after Lock on web, desktop and mobile; Sign out requires the master password
- [x] Device levels: Master (key holder), Can edit, Viewer, enforced by the server; masters can lock, unlock, revoke and re-level other devices
- [x] Reveal countdown slides with activity (capped)
- [x] Mobile settings: server address, Secret Key holder mode
- [x] Offline read-only mode on the phone: encrypted copy, offline unlock with master password + Secret Key, preferences in Settings (code complete, untested on a device)
- [x] Fingerprint unlock on the phone: instead of master password and 2FA, also at sign-in (per phone, allowed by a master), and to open the offline copy (code complete, untested on a device)
- [x] Become a master with the deployment token + 2FA, or from the server with `npm run devices`
- [x] Master / Editor / Viewer label on every device
- [ ] Biometric quick unlock (phase 2)
- [x] Android release APK builds (arm64, `deploy/scripts/build-android.ps1`; untested on a device)
- [ ] iOS build and a run on a real Android device

## Server and operations

- [x] Express 5 API with zod validation on every route
- [x] Serves the built web client from the same origin
- [x] WebSocket hub with origin check, auth timeout and session re-validation
- [x] Health endpoint (`/api/health`)
- [x] Docker image (multi-stage, non-root, read-only container, healthcheck)
- [x] Quick unlock: 2FA only after a page refresh in the same tab; master password after lock, idle or a new tab
- [x] 2FA auto-paste from the clipboard
- [x] Back button on every screen on phones
- [x] Factory reset script for Docker and local (typed confirmation, optional backup)
- [x] One-command Docker start (`docker compose up -d`): secrets generated in the data volume, no `.env` needed
- [x] Optional bundled Caddy for automatic HTTPS (`--profile caddy`)
- [x] Secret generator script (`npm run gen:secrets`)
- [ ] Docker image built and run end to end (not yet tested on a Docker host)
- [x] Offline read-only cache of the vault in the desktop and phone apps (desktop checked in a browser against a stopped local server, not yet in the installed app)
- [ ] Browser autofill extension

## Testing

- [x] 37 automated tests across crypto, shared and server (including the WebSocket relay)
- [ ] End-to-end browser tests of the web client
- [ ] Mobile tests on a physical device
