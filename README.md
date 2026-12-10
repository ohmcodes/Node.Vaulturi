# Vaulturi

Vaulturi is a self-hosted, single-owner, zero-knowledge credential vault. You run the server on your own machine or VPS, and the web app, Windows desktop app and mobile app all talk to it. The server stores only ciphertext. Your master password and Secret Key never leave your devices.

It stores passwords, API keys and secrets, JWT and other tokens, server IPs with passwords and SSH keys, database connections, Wi-Fi passwords, social-network logins, secure notes, and scanned IDs and cards.

## Highlights

- **Zero-knowledge:** items are encrypted in the browser or app before upload. The server holds two opaque ciphertexts per item.
- **Two-secret key derivation:** Argon2id(master password) plus a 128-bit Secret Key (the "Emergency Kit").
- **Passkeys:** Windows Hello, Touch ID, a phone or a security key can stand in for the 2FA code. The master password is still required.
- **Password health:** weak, reused, old and breached passwords, checked in the browser (breach check by k-anonymity, only 5 hash characters leave).
- **2FA-gated secrets:** the list shows titles and usernames. Passwords and keys are released only inside a TOTP "reveal window" (default 5 minutes), and every reveal is audited.
- **Device whitelist:** each device has its own ECDSA P-256 key. New devices wait for approval from a trusted device.
- **Clip Relay:** send a value to your other online devices. It is end-to-end encrypted, relayed over WebSocket, and kept in server memory for 60 seconds only.
- **Categories:** Logins, Social Media, Servers, API Keys and Secrets, Tokens and JWT, Databases, Wi-Fi, Recovery Codes, Secure Notes, Cards & IDs, plus custom categories. Card scans are cropped and encrypted on your device; text details have clipboard buttons.
- **Everyday tools:** tags, favorites, search (Ctrl+K), password and passphrase generator, live TOTP codes for stored 2FA secrets, trash with restore.
- **Audit:** a hash-chained, append-only activity log that can be verified in the app.
- **Portability:** encrypted backup export and restore, plus import from Bitwarden JSON/CSV and generic CSV.
- **Hardened server:** helmet CSP and HSTS, rate limits, lockout with exponential backoff, zod validation on every route, a CSRF header requirement, optional IP allowlist, HTTPS enforcement, no-store caching, and logs without request bodies.

## Security model

The short version: the server verifies you with an auth key derived on your device, and it never sees your password or your plaintext data. Access tokens last 10 minutes, refresh tokens rotate and detect reuse, and locking the vault signs you out.

Full details, threat model and known limits are in [docs/SECURITY.md](docs/SECURITY.md).

## Quick start (local)

Requirements: Node.js 22.13 or newer (Node 24 recommended) and npm.

```bash
npm install
npm run gen:secrets -- --write --dev   # creates .env (mode 600) with fresh secrets
npm run build:web
npm start
```

Open http://localhost:3016 and follow the first-run setup. You need the `DEPLOYMENT_TOKEN` value, which is in your `.env` file. Setup is disabled for good after the owner account exists.

Development mode with hot reload:

```bash
npm run dev:server     # API on http://127.0.0.1:3016
npm run dev:web        # web app on http://localhost:5173 (proxies /api and /ws)
```

Run the test suite (40 tests across crypto, shared and server, including the WebSocket relay and security regressions):

```bash
npm test
```

Never commit `.env`, the `vaulturi-data/` folder or any file that contains real secrets. Losing `SERVER_ENC_KEY` breaks 2FA for the owner, so back up `.env` somewhere private.

## Production deployment (Docker)

```bash
git clone https://github.com/ohmcodes/Node.Vaulturi.git && cd Node.Vaulturi
docker compose up -d
docker compose exec vaulturi node apps/server/bin/setup-token.js   # one-time setup token
# Start over from factory defaults: see docs/USER_GUIDE.md, "Factory reset"
```

That's all. Compose pulls the prebuilt image from `ghcr.io/ohmcodes/vaulturi` (built for amd64 and arm64 by `.github/workflows/docker.yml` on every push to `main`), so the server builds nothing. The token command prints the setup token whether it came from the generated `secrets.env`, from a `.env` next to `docker-compose.yaml` (secrets set there win, and then no `secrets.env` is created), or from the environment. No `.env` and no Node on the host either: on first start the server generates its secrets in `/var/lib/vaulturi/secrets.env` inside the `vaulturi-data` volume and reuses them on every restart. Vaulturi listens on port 3016 (`VAULTURI_PORT` changes it). The container runs as a non-root user with a read-only filesystem and all capabilities dropped.

**HTTPS is required.** Browsers only allow the vault's encryption on HTTPS (or `localhost`), so put it behind HTTPS:

- **Your own reverse proxy** (Nginx Proxy Manager, Traefik, Caddy...): proxy your domain to `http://<host>:3016` with WebSockets enabled. Only the proxy should reach port 3016 (see [SECURITY.md](docs/SECURITY.md)).
- **Bundled Caddy** with automatic certificates: `VAULT_DOMAIN=vault.example.com docker compose --profile caddy up -d`. Point DNS at the host and open ports 80 and 443. See [deploy/Caddyfile](deploy/Caddyfile).

Optional settings (`PUBLIC_ORIGIN`, `ALLOWED_IPS`, your own secrets...) go in a `.env` next to `docker-compose.yaml`; see [.env.example](.env.example). Update with `docker compose up -d`: compose checks ghcr.io for a newer image on every start (`pull_policy: always`; set `VAULTURI_PULL=missing` in `.env` to turn that off). To build the image on your own machine instead: `docker compose -f docker-compose.yaml -f docker-compose.build.yaml up -d --build`.

Backups: `npm run backup` writes a consistent copy of the database to `vaulturi-data/backups/`. The backup contains the encrypted 2FA seed, so store it privately. In Docker, also keep a private copy of `secrets.env` (`docker compose cp vaulturi:/var/lib/vaulturi/secrets.env .`): losing `SERVER_ENC_KEY` breaks 2FA.

Old CPU? The prebuilt image runs on any x86-64 or arm64 CPU. Only *building* the image needs WebAssembly SIMD (SSE4.1, or SSSE3 via a fallback the Dockerfile enables), so a build on an old CPU or a Proxmox `kvm64` VM can fail with `Wasm SIMD unsupported`. The default `docker compose up -d` doesn't build, so it isn't affected. See [DEVELOPER.md](docs/DEVELOPER.md#docker-build-fails-with-wasm-simd-unsupported).

## Desktop (Windows)

The desktop app is a hardened Electron shell around your own server URL. It uses the same web code, with an OS-level layer on top: sandboxed renderer, navigation locked to your vault origin, screenshots blocked (content protection), clipboard cleared by the main process, and auto-lock on Windows lock, sleep or a long minimize.

```bash
npm run desktop          # run from source
npm run desktop:dist     # build the NSIS installer into apps/desktop/release/
```

On first launch, enter your server's `https://` address. Plain `http://` is accepted only for localhost.

**Works during outages.** After one online sign-in, the desktop and phone apps keep an encrypted, read-only copy of the vault. If your server is down, its IP changed or the internet is out, open the app and unlock the copy with your master password and Secret Key. See [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

## Mobile (Expo, experimental)

`apps/mobile` is an Expo React Native app. It is written, but it has not been built or tested on a device yet. It is intentionally outside the npm workspaces. It needs a development build (not Expo Go) because it uses native crypto modules. Setup steps are in [docs/DEVELOPER.md](docs/DEVELOPER.md#mobile-setup).

Build a sideloadable arm64 release APK on Windows with `npm run build:apk`. The script needs JDK 17 and the Android SDK; see [docs/DEVELOPER.md](docs/DEVELOPER.md#building-an-apk) for custom paths and other ABIs.

## Repository layout

```
Node.Vaulturi/
├── apps/
│   ├── server/        Express 5 API, WebSocket hub, SQLite (node:sqlite)
│   │   ├── index.js   entry point (thin)
│   │   ├── routes/    HTTP routes (validation and wiring only)
│   │   ├── functions/ business logic (auth, devices, items, sessions, audit)
│   │   ├── libs/      config, db, middleware, tokens, ws, crypto helpers
│   │   └── test/      node:test + supertest
│   ├── web/           React + Vite client (screens/, libs/, assets/, public/)
│   ├── desktop/       Electron shell (main.js, preload.js, libs/, screens/)
│   └── mobile/        Expo React Native client (not in npm workspaces)
├── packages/
│   ├── crypto/        Argon2id/HKDF key derivation, AES-GCM, device keys
│   └── shared/        categories, generator, TOTP, search, constants
├── deploy/
│   ├── Caddyfile
│   └── scripts/       gen-secrets.js, backup.js
├── docs/              SECURITY, USER_GUIDE, DEVELOPER, API, GUIDELINE
├── Dockerfile
├── docker-compose.yaml
├── .env.example
├── CHANGELOG.md
└── FEATURES.md
```

## Documentation

| Document | Audience |
| --- | --- |
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | Owners using the web, desktop or mobile app |
| [docs/DEVELOPER.md](docs/DEVELOPER.md) | Developers: architecture, conventions, config, builds, release |
| [docs/API.md](docs/API.md) | HTTP endpoints and the WebSocket protocol |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, key hierarchy, hardening, known limits |
| [docs/GUIDELINE.md](docs/GUIDELINE.md) | Guided tour of the code and the reasoning behind decisions |
| [CHANGELOG.md](CHANGELOG.md) | Version history |
| [FEATURES.md](FEATURES.md) | Feature checklist: done and planned |

## Testing

```bash
npm test                                  # all workspaces
npm test -w @vaulturi/server              # server only (API and WebSocket)
npm test -w @vaulturi/crypto              # key derivation and envelopes
npm test -w @vaulturi/shared              # generator, TOTP, search, categories
```

## Status and roadmap

Version 0.1.0 is the first feature-complete release for the web and desktop clients. Not yet done: a browser autofill extension, offline editing, mobile item editing, mobile biometric quick-unlock, and a tray icon. See [FEATURES.md](FEATURES.md).

## Name

The display name comes from one constant (`APP_NAME` in `packages/shared/src/constants.js`), which the server can override with the `APP_NAME` environment variable. The name also appears in the web `index.html` and `manifest.webmanifest`, and the desktop `productName` in `apps/desktop/package.json`, so update those when you rename. Name ideas under consideration: Keyward, Arcvault, Cryptlock, Lockwell.

## License

MIT. See [LICENSE](LICENSE).
