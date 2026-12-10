# Vaulturi Developer Guide

This guide covers how the code is organized, how a request moves through the server, how to extend categories and endpoints, how to configure and test the project, and how to build the desktop and mobile apps. The reasoning behind the security design is in [SECURITY.md](SECURITY.md). For the HTTP and WebSocket contract, see [API.md](API.md).

## 1. Architecture

```
  Web app (React/Vite)  ─┐
  Desktop (Electron)    ─┼── HTTPS ──> Caddy (TLS) ──> Express API   /api/*  ──> SQLite (node:sqlite)
  Mobile (Expo, WIP)    ─┘                         └─> WebSocket hub /ws     ──> in-memory clip relay
```

Key properties:

- **The server is a dumb ciphertext store.** It keeps two opaque envelopes per item (`meta_ct`, `secret_ct`), an encrypted settings blob, and the wrapped vault key. It never receives passwords or the Secret Key.
- **All encryption happens in the client.** The shared crypto package (`packages/crypto`) runs in the browser, in Electron's renderer, and in React Native (with a native Argon2 implementation injected).
- **Two factors are checked on the server.** Sign-in needs the auth key (knowledge) and a TOTP or recovery code (possession), bound to an approved device through an ECDSA signature over a fresh nonce.
- **Secrets are gated.** `GET /api/items/:id/secret` requires a session whose reveal window has not expired. Each reveal is audited.

### Packages and apps

| Path | Role |
| --- | --- |
| `packages/crypto` | Argon2id + HKDF key derivation, AES-256-GCM envelopes, device keys, base32/base64url helpers |
| `packages/shared` | Categories and field schemas, password and passphrase generator, TOTP, search, constants |
| `apps/server` | Express 5 API, WebSocket hub, SQLite persistence, audit log |
| `apps/web` | React 18 + Vite client, built into `apps/web/dist` and served by the server |
| `apps/desktop` | Electron shell (CommonJS), loads the vault origin with a hardened sandbox |
| `apps/mobile` | Expo React Native client, outside the npm workspaces |
| `deploy/` | Caddyfile, `gen-secrets.js`, `backup.js` |

The npm workspaces are `packages/crypto`, `packages/shared`, `apps/server`, `apps/web` and `apps/desktop`. Consumers import them by package name (`@vaulturi/crypto`, `@vaulturi/shared`, `@vaulturi/server`, `@vaulturi/web`, `@vaulturi/desktop`).

## 2. Folder conventions

The project follows one layout everywhere:

| Folder | Holds | Rule of thumb |
| --- | --- | --- |
| `routes/` | Express routers | Wiring only: method, path, middleware, call a function, send the result |
| `functions/` | Business logic | Pure-ish functions that take `ctx` and plain data; they call `libs/` and the database |
| `libs/` | Infrastructure | Config, DB, middleware, token service, logger, TOTP, crypto helpers |
| `screens/` | UI screens and components | One file per screen (web: `.jsx`, desktop: `.html`/`.js`) |
| `assets/` | Stylesheets and static resources used by the build | |
| `public/` | Files copied as-is to the web root (icons, manifest) | |
| `test/` | `node:test` suites with supertest | |
| `deploy/` | Operations: Caddy, scripts, compose helpers | |
| `docs/` | Documentation | |

Keep `apps/server/index.js` thin. It only loads config, builds the app and attaches the WebSocket hub. Anything larger than a few lines belongs in `functions/` or `libs/`.

The web client follows the same idea: `libs/` holds non-UI modules (API wrapper, vault state, crypto setup, clipboard, socket), and `screens/` holds the UI.

## 3. Request flow (server)

Every HTTP request passes through the same chain, built in `apps/server/libs/app.js`:

1. **helmet**: CSP, HSTS (when HTTPS is required), referrer policy. Permissions-Policy is set explicitly.
2. **ipAllowlist**: optional CIDR allowlist (`ALLOWED_IPS`).
3. **requireHttps**: returns 426 for non-HTTPS requests when `REQUIRE_HTTPS` is on. It relies on `TRUST_PROXY` to read `X-Forwarded-Proto`.
4. **access log**: method, path, status, duration, IP. Never bodies, query strings or headers.
5. **no-store**: every `/api` response gets `Cache-Control: no-store`.
6. **CSRF header**: state-changing `/api` requests must carry `x-vaulturi-client`. Browsers cannot send this header cross-site without a CORS preflight, and CORS is never enabled.
7. **JSON parser**: 1 MB limit, except `/api/vault/import` (50 MB).
8. **Router** (`routes/*.js`), where each route adds its own middleware:
   - `limiter(...)`: rate limit per route group.
   - `requireAuth(ctx)`: verifies the access JWT, loads the session row and the device row, and sets `req.auth`.
   - `requireStepUp(ctx)`: requires `req.auth.stepUpUntil` to be in the future, otherwise returns 403 `step_up_required`.
   - `validate(schema, part)`: zod parse of `body` (replaces `req.body`) or `params` (sets `req.valid`).
9. **Function** (`functions/*.js`): business logic, database writes, `audit(...)`, and `ctx.events.emit(...)` for WebSocket hints.
10. **errorHandler**: `HttpError` becomes `{ error, message }` with its status. Unknown errors become a 500 with `internal_error` and a logged stack trace.

Example, a request to update an item:

```
PUT /api/items/:id  ->  routes/items.js
  auth (requireAuth) -> id (validate params) -> validate(S.itemUpdate)
  -> functions/items.js updateItem(): revision check, UPDATE ... WHERE revision = ?
  -> audit('item_updated') -> events.emit('items_changed') -> JSON response
```

Database access uses prepared statements from `ctx.db` (the `node:sqlite` `DatabaseSync` instance). Multi-step writes use `tx(db, fn)` from `libs/db.js`, which runs `BEGIN IMMEDIATE`.

## 4. Adding a category

Categories are data. Add an entry to `CATEGORIES` in `packages/shared/src/categories.js`:

```js
{
  id: 'cloud',
  label: 'Cloud Accounts',
  icon: 'server',            // a key the UI knows; see ICONS in apps/web/screens/ui.jsx
  fields: [
    { key: 'provider', label: 'Provider', type: 'text' },
    { key: 'accountId', label: 'Account ID', type: 'text', copy: true },
    { key: 'secretKey', label: 'Secret key', type: 'password', secret: true, copy: true },
  ],
},
```

Rules that matter:

- Any field with `secret: true` goes into the encrypted **secret** part and is released only after step-up. Everything else goes into the listable **meta** part. Be deliberate: a value in meta can be seen by anyone with an unlocked session without a 2FA check.
- `copy: true` adds a copy button. The clipboard is auto-cleared.
- `type` decides the input control (`text`, `password`, `url`, `textarea`, `number`, `totp`, `email`, `image`). `totp` fields feed the live code display; image values are client-side cropped JPEG data and must be marked secret.
- Existing items keep their category id, so do not rename an `id` after release. Change the `label` instead.
- Users can also create custom categories in the app (Settings, or "+ New category..." in the item editor). Those reuse a base category's fields. Nothing server-side needs to change.
- Field types: `text`, `url` (gets an Open button), `number`, `password` (generator + strength meter with character count), `textarea`, `codes` (multi-line secret with "Import from file" and a Download button when revealed) and `totp` (live code).
- The **Cards & IDs** screen saves images and card details through the regular encrypted item flow. Image crops are client-side and each image is size-limited so the combined secret envelope remains within the existing item limit; do not add an upload endpoint or put scans in `meta`.

### Adding a generator

Generators live in `packages/shared/src/generator.js`. Add a function that uses `randomInt` or `crypto.getRandomValues` (never `Math.random`), then an entry in `GENERATORS` with `id`, `label`, `options` (`range`, `check`, `text` or `select`, each with a `default`) and `make(opts)`. The web Generator screen renders the options from that entry, and the shared test checks that every entry produces output with its defaults.

Then add a test to `packages/shared/test/shared.test.js` if the field split logic changes, and note the change in CHANGELOG.md.

### Field groups (multi-category entries)

An item has one primary `meta.category` and optional `meta.groups`: `[{ key, category, label? }]`. `fieldSections()` in `packages/shared/src/categories.js` returns the primary fields unchanged and each group's category fields with the prefix `<key>.` (`g3f9.password`), so groups never collide, even when the same category appears several times or repeats the primary. Each field keeps its `secret` flag (meta vs secret blob). `meta.extraCategories` (distinct category ids other than the primary) is derived on save for the sidebar filter and counts; entries written by the first version (only `extraCategories`, key = category id) still read through `itemGroups()`. `splitFields`, `searchItems` (filter, group labels and fields), `passwordFields` (health) and the web editor/view all go through these helpers. Groups whose category no longer exists are skipped; at most 20 groups per entry. The server never sees any of this: it is inside the encrypted blobs.

## 5. Adding an endpoint

Follow the same chain as the existing routes.

1. **Schema:** add a zod schema to `apps/server/functions/schemas.js`. Reuse `b64u`, `envelope`, `uuid`, `otp` and friends. Encrypted fields must use `envelope(maxBytes)`, which checks the `v1.<iv>.<ct>` shape.
2. **Function:** add the logic to the right file in `apps/server/functions/` (for example `items.js` for item operations). Take `(ctx, body, auth, ip)`. Throw `HttpError` helpers from `libs/errors.js` (`badRequest`, `forbidden`, `conflict`, and so on). Call `audit(ctx, 'event_name', { deviceId, ip, detail })` for anything that changes data or reveals a secret.
3. **Route:** add the route to the matching file in `apps/server/routes/`. Put `auth` first, then `stepUp` if the operation is sensitive, then the limiter, then `validate`. Set `Cache-Control: no-store` on any response that contains a secret, as `items/:id/secret` does.
4. **New router:** if the endpoint belongs to a new area, create `routes/<area>.js` and mount it in `libs/app.js` under `/api/<area>`.
5. **Tests:** add a case to `apps/server/test/api.test.js` using the helpers in `test/helpers.js` (`makeServer`, `setupOwner`, `loginAs`, `totpNow`, `advance`).
6. **Docs:** update `docs/API.md` (method, path, auth, step-up, body, response, errors) and CHANGELOG.md.

Choosing auth requirements:

| Situation | Middleware |
| --- | --- |
| Public (before sign-in) | none, but add a limiter |
| Any signed-in device | `requireAuth` |
| Reads or writes a secret, or a sensitive setting | `requireAuth` + `requireStepUp` |

Database changes go in a new migration appended to the `MIGRATIONS` array in `apps/server/libs/db.js`. Never edit an existing migration, because deployed databases have already run it.

## 6. Configuration

Configuration is read from environment variables, and from a `.env` file at the repo root, in `apps/server`, or at the path in `ENV_FILE`. Variables already set in the environment win over the file. The loader is `apps/server/libs/config.js`.

| Variable | Default in code | Purpose |
| --- | --- | --- |
| `NODE_ENV` | `development` | `production` enables fail-closed secret checks and HTTPS by default |
| `APP_NAME` | `Vaulturi` | Display name, used in TOTP labels and the UI |
| `PORT` | `3016` | Listen port |
| `HOST` | `127.0.0.1` | Listen address. Use `0.0.0.0` in containers |
| `PUBLIC_ORIGIN` | unset (`http://localhost:<PORT>`) | Public origin. Used for WebSocket origin checks, cookie security and the passkey RP ID / origin (a passkey only works on the address it was registered on). When unset, the WebSocket accepts an `Origin` whose host equals the request's `Host` (or `X-Forwarded-Host` behind a trusted proxy) |
| `AUTO_SECRETS` | `false` (`true` in the Docker image) | Generate missing secrets once in `<DATA_DIR>/secrets.env` (mode 600) and reuse them. Values from the environment win |
| `DATA_DIR` | `./vaulturi-data` (relative to repo root; `/var/lib/vaulturi` in Docker) | Directory for `vaulturi.db`. Created with mode 700. A pre-0.2.0 `./data` folder is moved here automatically on start when this folder does not exist yet |
| `DB_FILE` | unset | Overrides the database file path. Tests use `:memory:` |
| `DEPLOYMENT_TOKEN` | required in production | First-run setup token and TOTP-based device approval. At least 32 base64url characters |
| `JWT_PRIVATE_KEY_B64` / `JWT_PUBLIC_KEY_B64` | required in production | Ed25519 PKCS8 and SPKI PEM keys, base64 encoded, for access tokens |
| `SERVER_ENC_KEY` | required in production | 32-byte base64url key that encrypts the TOTP seed at rest. Losing it breaks 2FA |
| `TRUST_PROXY` | `0` (`1` in compose) | Number of reverse-proxy hops to trust for client IP and protocol |
| `REQUIRE_HTTPS` | `true` in production, else `false` | Reject non-HTTPS requests with 426 and send HSTS |
| `ALLOWED_IPS` | empty (allow all) | Comma-separated IPs or CIDRs |
| `REVEAL_WINDOW_MINUTES` | `5` | How long a 2FA step-up keeps secrets revealable |
| `OFFLINE_MAX_DAYS` | `7` | Longest age of the desktop/phone offline copy (the user can choose less); `0` disables offline copies. Reported as `offlineMaxDays` by `GET /api/vault/account` |
| `REVEAL_MAX_MINUTES` | `60` | The reveal window slides with activity (`POST /api/auth/keepalive`) but ends this long after the 2FA that opened it |
| `QUICK_UNLOCK_IDLE_MINUTES` | `720` | Server-side idle limit for the 2FA-only unlock after a lock or refresh (no authenticated request for this long: master password again) |
| `QUICK_UNLOCK_MAX_HOURS` | `168` | Hard maximum age of a session's quick-unlock share after the full login |
| `BREACH_CHECK` | `true` | Password health: proxy Have I Been Pwned range lookups. `false` disables it and all outbound requests |
| `ACCESS_TTL_MINUTES` | `10` | Access token lifetime |
| `REFRESH_TTL_DAYS` | `14` | Refresh token and session lifetime |
| `LOG_LEVEL` | `info` in production, `debug` otherwise | `fatal`, `error`, `warn`, `info`, `debug` |
| `RATE_LIMIT` | `true` | Set `false` to disable rate limits (local testing only) |
| `WEB_DIST` | `apps/web/dist` | Built web client to serve |
| `ENV_FILE` | unset | Alternative `.env` path |
| `VAULT_DOMAIN` | `localhost` (compose) | Domain Caddy requests a certificate for (`--profile caddy`) |
| `VAULTURI_PORT` | `3016` (compose) | Host port docker-compose publishes |
| `VAULTURI_API` | `http://127.0.0.1:3016` | Vite dev proxy target for `npm run dev:web` |

In production, a missing or invalid secret stops the server with a message that points to `npm run gen:secrets`, unless `AUTO_SECRETS` is on (Docker), in which case `libs/autoSecrets.js` fills it from `secrets.env`, creating that file on first start. The values are never logged, only the file path. `apps/server/bin/setup-token.js` (`npm run setup-token`) prints the resolved `DEPLOYMENT_TOKEN` to stdout on request, using the same resolution. `apps/server/bin/devices.js` (`npm run devices -- list`, `set <id-or-name> master|edit|view`, `unlock <id-or-name>`) edits the device whitelist directly in the database, for when no master device is at hand; it refuses to demote the last unlocked master. `apps/server/bin/factory-reset.js` (`npm run factory-reset`) deletes the database files and, unless `--keep-secrets`, `secrets.env` from the data directory; it needs the server stopped, a typed `RESET` (or `--yes`), and never prints secret values. In development, the server generates ephemeral secrets with a warning. Data encrypted with ephemeral secrets is lost on restart, so use `npm run gen:secrets -- --write --dev` for a persistent local setup.

## 7. Running locally

```bash
npm install
npm run gen:secrets -- --write --dev   # .env with dev settings (HTTP on localhost, HTTPS off)
npm run build:web                      # produces apps/web/dist, served by the API
npm start                              # http://localhost:3016
```

Hot reload:

```bash
npm run dev:server    # node --watch apps/server/index.js
npm run dev:web       # Vite on http://localhost:5173, proxies /api and /ws to the API
```

The WebSocket hub accepts `http://localhost` and `http://127.0.0.1` origins when `NODE_ENV` is not `production`. In production it accepts only `PUBLIC_ORIGIN` when that is set, or otherwise an origin on the same host the request was sent to.

## 8. Tests

```bash
npm test                      # all workspaces: crypto, shared, server
npm test -w @vaulturi/server  # 13 server tests (API and WebSocket)
```

The suite has 40 tests in total: 19 in `packages/crypto` and `packages/shared`, and 21 in `apps/server`. The server suite uses `node:test` with `--test-concurrency=1` and supertest. `test/helpers.js` builds an in-memory server (`DB_FILE=:memory:`), creates an owner with a real TOTP secret and provides helpers for signing in with an ECDSA device key.

The WebSocket tests in `apps/server/test/ws.test.js` cover origin rejection, auth, and clip relay.

Before a change is merged, run `npm test` and `npm run build:web`. The web build fails on import errors that the tests do not catch.

## 9. Building the desktop app

```bash
npm run desktop          # runs Electron from source (electron .)
npm run desktop:dist     # builds the NSIS installer into apps/desktop/release/
```

The desktop shell has these properties, which must stay true when you change it:

- `sandbox: true`, `contextIsolation: true`, `nodeIntegration: false`, `webviewTag: false`.
- Navigation is restricted to the saved vault origin. The only exception is the local setup screen.
- All permission requests are denied, except clipboard write.
- Downloads are blocked.
- `setContentProtection(true)` is set on the window.
- The clipboard is cleared by the main process after the configured delay. The clear only happens if the clipboard still holds the copied value.
- The app is locked on `lock-screen`, `suspend`, and restore after more than 10 minutes hidden.
- The server URL must be `https://`, except plain `http://` for localhost.

The electron-builder configuration in `apps/desktop/package.json` has no code-signing settings, so the installer is not signed yet (Windows SmartScreen will warn on first run). Electron must be pinned to an exact version (`electron` and `build.electronVersion`), because electron-builder cannot resolve a range in this workspace layout.

## 9b. The Docker image on GitHub (Packages)

`.github/workflows/docker.yml` builds the server image on GitHub's runners on every push to `main` (and version tags) and publishes it to the GitHub Container Registry as `ghcr.io/ohmcodes/vaulturi`: that is what shows under the repository's **Packages**. It exists so `docker compose up` on a small server can **pull** a ready image instead of building it (building the web client needs a CPU with WebAssembly SIMD, which some NAS/VPS machines lack). Tags: `latest` (newest main), `sha-<commit>`, and `<version>` for tags like `v1.2.3`. The image contains no secrets.

Old images pile up, so `.github/workflows/cleanup-images.yml` deletes versions older than 7 days weekly while always keeping the 5 newest. It needs a secret `GHCR_CLEANUP_TOKEN` (classic token with `delete:packages`); run it once manually with *dry run* ticked to see what it would delete. By default it only removes versions older than 7 days; to clear a backlog at once, run it by hand with `cut_off` set to `1h`. Untagged entries are the per-platform parts of multi-arch images (and, before `provenance: false`, attestations): they are removed together with their image.

## 10. Mobile setup

The mobile app (`apps/mobile`) is not part of the npm workspaces. An arm64 release APK builds, but the app has not been tested on a device.

It needs a development build, not Expo Go, because it uses native modules (`react-native-argon2`, `react-native-quick-crypto`, `expo-secure-store`, `expo-screen-capture`).

```bash
cd apps/mobile
npm install
npx expo install --fix       # align Expo SDK package versions
npx expo prebuild            # generate the android/ and ios/ native projects
npx expo run:android         # build and install the dev client on a connected device
```

Then `npm start` (`expo start --dev-client`) for the Metro bundler.

### Building an APK

```powershell
npm run build:apk -- -JavaHome C:\Java\jdk-17.0.21+9
```

Or run `npm run build:apk` to use the default paths. It runs `expo prebuild --clean` and `gradlew assembleRelease` for arm64 (add `-- -AllAbis` for 32-bit and emulators) and prints the path: `apps/mobile/android/app/build/outputs/apk/release/app-release.apk`. Needs **JDK 17** (Gradle rejects Java 25, which Android Studio bundles) and the Android SDK; Gradle installs the CMake it needs. The APK is signed with the debug key: fine for installing on your own phone ("install unknown apps"), not for the Play Store. Notes: keep Expo package versions at the SDK's (`npx expo install --fix`, no `*` ranges: they pulled Expo 58 modules into an SDK 54 app), and `metro.config.js` maps `hash-wasm` to a stub because Hermes has no WebAssembly (the native Argon2 replaces it).

The mobile app sends `x-vaulturi-client: mobile` on every request and uses `Argon2` from the native module via `setArgon2Impl` in `packages/crypto`. Native projects are generated and should not be committed. The `.gitignore` already excludes `apps/mobile/android/`, `apps/mobile/ios/` and `apps/mobile/.expo/`.

## Docker build fails with "Wasm SIMD unsupported"

`npm run build -w @vaulturi/web` inside `docker build` stops with
`CompileError: WebAssembly.compile(): ... Wasm SIMD unsupported`.

**Cause:** Vite's import scanner (es-module-lexer, bundled inside Vite) is WebAssembly that uses SIMD instructions. V8 enables Wasm SIMD only when the CPU has SSE4.1 (x86) or NEON (ARM). Very old CPUs, and VMs that expose a generic CPU model (Proxmox/KVM `kvm64` or `qemu64`, some VPS plans, old QEMU emulation), don't have it. Check on the Docker host:

```bash
grep -c sse4_1 /proc/cpuinfo    # 0 means no SSE4.1
grep -c ssse3 /proc/cpuinfo     # 0 means no SSSE3 either
```

Only the **build** needs SIMD. The running server does not: its Argon2id (hash-wasm) works without SIMD.

**Built-in fallback:** the Dockerfile runs Vite as `node --wasm-simd-ssse3-codegen .../vite.js build`. That V8 flag lets Wasm SIMD fall back to SSSE3, so CPUs with SSSE3 but no SSE4.1 build normally. The flag is rejected in `NODE_OPTIONS`, which is why the Dockerfile calls `node` directly instead of `npm run build`. To build locally on such a CPU, run the same from `apps/web`: `node --wasm-simd-ssse3-codegen ../../node_modules/vite/bin/vite.js build`.

If the CPU has no SSSE3 either (Proxmox `kvm64`/`qemu64`), `deploy/scripts/check-wasm-simd.cjs` stops the build with these options:

1. **Use the prebuilt image (the default).** `.github/workflows/docker.yml` builds `ghcr.io/<owner>/vaulturi` for amd64 and arm64 on GitHub's runners (on pushes to `main`, `v*` tags, or a manual run). `docker-compose.yaml` has no `build:`, so `docker compose up -d` pulls it; building is opt-in with `-f docker-compose.build.yaml`. Don't add `--build` to the plain command. If the package is private, run `docker login ghcr.io` first with a token that has `read:packages`, or make the package public in GitHub. `VAULTURI_IMAGE` in `.env` overrides the image name.
2. **Build elsewhere and copy:** `docker build -t ghcr.io/ohmcodes/vaulturi:latest .` on your PC, then `docker save ghcr.io/ohmcodes/vaulturi:latest | ssh server docker load`.
3. **Fix the VM:** in Proxmox, set the VM's CPU type to `host` (or `x86-64-v2` or newer) and restart the VM.

You can reproduce this on any machine: `node --no-enable-sse4-1 --wasm-simd-ssse3-codegen deploy/scripts/check-wasm-simd.cjs` passes (SSSE3 fallback), and adding `--no-enable-ssse3` makes it fail.

## 11. Release checklist

1. **Version:** bump `version` in the root `package.json` and in every workspace package (`packages/*`, `apps/server`, `apps/web`, `apps/desktop`, `apps/mobile`). Keep them identical.
2. **Docs:** update `CHANGELOG.md` (new section with Added, Changed, Security, Fixed), `FEATURES.md` and any affected pages in `docs/`.
3. **Tests:** `npm test` passes, and `npm run build:web` succeeds.
4. **Secrets:** `git status` shows no `.env`, `vaulturi-data/`, `data/`, backups or `*.db` files. `apps/web/dist` and `release/` are build output and are ignored.
5. **Container:** `docker compose -f docker-compose.yaml -f docker-compose.build.yaml up -d --build` on a machine with Docker, and `docker compose up -d` with the published image. Check the healthcheck (`/api/health`) and log in through Caddy. This step has not been run yet.
6. **Desktop:** `npm run desktop:dist` on Windows. Install, sign in, reveal, copy and lock.
7. **Mobile:** run a development build on a real Android device (and iOS if relevant). Complete enrollment, sign-in, reveal and clip receipt. This step has not been run yet.
8. **Backup:** run `npm run backup` against a test vault and restore it into a fresh database to confirm the file is valid.
9. **Security review:** check the items in [SECURITY.md](SECURITY.md) that changed in this release.
10. **Tag:** create a tag for the version and push it.

## 12. Useful references

- [API.md](API.md): endpoints and the WebSocket protocol.
- [SECURITY.md](SECURITY.md): key hierarchy, threat model, and hardening.
- [GUIDELINE.md](GUIDELINE.md): a guided tour of the code and the reasoning behind decisions.
