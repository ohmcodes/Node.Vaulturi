# CLAUDE.md: Vaulturi project rules

Self-hosted, zero-knowledge credential vault. Node 24, npm workspaces, ESM JavaScript.
Read `docs/GUIDELINE.md` before changing crypto, auth, sessions or vault state.

## Layout (Node app structure, no bulky server.js)
- `apps/server`: Express 5 + `node:sqlite`. `index.js` stays thin. Logic goes in `/functions`, infrastructure in `/libs`, HTTP wiring in `/routes`, tests in `/test`.
- `apps/web`: React + Vite. Views in `/screens`, client logic in `/libs`, CSS in `/assets`, static files in `/public`.
- `apps/desktop`: hardened Electron shell (CommonJS). `apps/mobile`: Expo app, **outside** the workspaces.
- `packages/crypto` (KDF, AES-GCM, device keys) and `packages/shared` (categories, generator, TOTP, search).
- `docs/`, `deploy/` (Caddyfile, scripts). `Dockerfile`, `docker-compose.yaml` (pulls the ghcr.io image) and `docker-compose.build.yaml` (opt-in local build) sit at the root.

## Commands
- `npm test`: all unit and API tests (must pass before any commit)
- `npm run gen:secrets -- --write --dev`: local `.env`
- `npm run build:web && npm start`: serve on http://localhost:3016
- `npm run dev:server` + `npm run dev:web`: Vite on :5173 proxying the API
- `npm run desktop`: Electron against `VAULTURI_URL` or its saved config

## Security rules (non-negotiable)
- The server never receives plaintext vault data, master passwords or Secret Keys.
- Any change to `packages/crypto` output needs a new versioned scheme. The known-answer test must keep passing.
- Build AAD only through `aad.*` helpers.
- New routes need a zod schema, the right `requireAuth`/`requireStepUp`, a rate limiter where public, `audit()` for secret/trust actions, and a test.
- Never log bodies, tokens or query strings. Never commit `.env`, `vaulturi-data/` (or the old `data/`) or real secrets (this repo is public).
- Don't weaken CSP, CSRF header checks, cookie flags, Electron sandbox or contextIsolation.

## Docs to keep current with every change
`README.md`, `docs/DEVELOPER.md`, `docs/USER_GUIDE.md`, `docs/API.md`, `docs/SECURITY.md`,
`docs/GUIDELINE.md`, `CHANGELOG.md`, `FEATURES.md`, `.env.example`.

## Git
- Author `ohmcodes <ohmcodes@gmail.com>`, trailer `Co-authored-by: Mark-Oasan <markoasan@gmail.com>`, no Claude co-author.
- Work on feature branches. Open PRs into `main`.
