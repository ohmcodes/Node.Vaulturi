# Developer guideline: why the code is the way it is

This is the "copilot" document. It explains the reasoning behind the non-obvious decisions, so
future changes don't quietly undo a security property or add technical debt. Read it before
touching `packages/crypto`, `apps/server/functions/auth.js`, `sessions.js`, or the web
`libs/vault.jsx`.

---

## Golden rules

1. **The server must never need plaintext.** If a feature seems to require the server to read
   item content (server-side search, sharing, "breach check" on passwords), it has to run on the
   client, or the design changes. Never send decrypted data to the server "just for this one thing".
2. **Crypto changes need a test vector.** `packages/crypto/test/crypto.test.js` has a
   known-answer test. If your change alters its output, every existing vault becomes unreadable.
   Version the scheme instead (`v2` envelope prefix, `/v2` HKDF info strings) and keep v1 decrypt.
3. **AAD strings come from `aad.*` only** (`packages/crypto/src/aead.js`). Building them by hand in
   a client means one typo gives you "decryption failed" for some items.
4. **Every route validates with a zod schema from `functions/schemas.js`.** Routes stay thin.
   Logic goes in `/functions`, infrastructure in `/libs`.
5. **Sensitive endpoints sit behind `requireStepUp`.** If you add something that exposes secret
   ciphertext or changes trust (devices, keys, export), add step-up and an `audit()` call.
6. **Never log request bodies, tokens or query strings.** The access log captures the path
   before routing on purpose.

## Decisions and their reasons

### Why a Secret Key in addition to the master password?
Users pick weak passwords. With the Secret Key mixed in through HKDF, a stolen database is useless
without the 128-bit key that never leaves the user's devices. This is the property that matters
most for a self-hosted server you can't watch 24/7. The cost is UX, since you need the Emergency
Kit for a new device. We soften that by optionally remembering the key on trusted devices.

### Why split items into `meta` and `secret`?
* Search needs titles and usernames decrypted on the client. Decrypting every password at unlock
  would put all secrets in memory at once.
* It lets the **server enforce** the 2FA reveal window. The secret ciphertext is simply not
  handed out without a recent TOTP, so a stolen session token can list your vault but cannot bulk
  download secrets.
* `meta.secretFields` (names only) lets the UI show masked rows without fetching secrets.

### Why does Argon2 get the salt as text?
`react-native-argon2` only accepts string salts. To produce identical keys on every platform, the
salt is 16 random bytes encoded as base64url, and Argon2 receives the ASCII bytes of that string.
The entropy is unchanged.

### Why is lock the same as logout?
A "soft lock" that keeps the session would need the vault key cached somewhere (memory or storage)
or a password-only unlock without 2FA. Both weaken the model. Signing out on lock keeps it simple
and strong. Unlock costs about one second of Argon2 plus a TOTP code. If this becomes annoying,
the right next step is **passkeys** (WebAuthn PRF), not caching keys.

### Why are passkeys only a second factor?
A passkey replacing the TOTP code is safe and simple: the server checks a signature, nothing about
the encryption changes, and the master password + Secret Key still derive the keys. Replacing the
*master password* would need WebAuthn PRF to derive (or wrap) a key on the client, which not every
authenticator supports and which needs a new versioned key scheme. Rules for passkey code
(`functions/passkeys.js`): every challenge goes through `storeChallenge` / `consumeChallenge` with
a purpose and a binding, `userVerification` stays `required`, never call `verifyAssertion` with a
challenge from another purpose, and the options endpoint uses `requireAuth(ctx, { touch: false })`
so it cannot keep quick unlock alive.

### Why do field groups use their own key prefix instead of merging fields?
Categories share key names (`username`, `password`, `url`, `secret`...), and one entry may hold the
same category twice (RustDesk and AnyDesk). Merging would make two different passwords overwrite
each other. A stable per-group key (`g3f9.password`, not a position, so removing a group never shifts
another group's values) keeps every field distinct,
leaves existing entries byte-for-byte unchanged, and needs no schema or server change. Always read
fields through `fieldSections()` / `itemGroups()`, never by iterating one category's `fields`.

### Why are card scans treated as secret item fields?
Images and card details are sensitive and must stay in the encrypted `secret` envelope, never
`meta`. The Cards & IDs screen crops and resizes images locally, with a bounded data size so the
normal item envelope limit still applies. Keep this on the existing client-side item path; do not
add plaintext upload storage or a server image route.

### Why does Lock now keep the session?
Lock used to be a full sign-out, which meant the master password on every unlock. That is the right
default for a shared machine but a poor one for a phone or personal PC you lock all day. Quick unlock
already gave us a way to open the vault key that needs both a server-held share (released only for a
valid TOTP) and a key that never leaves the device, so Lock can reuse it. Hard lock paths (Sign out,
revoked/rejected session, limits exceeded) still wipe the sealed record. Keep it that way: never keep
the raw vault key or the share on disk in the clear, and wipe the record in every hard path.

### Offline use (phone: `apps/mobile/libs/offline.js`, desktop: `apps/web/libs/offline.js`)
Everything is encrypted on the server, so offline there is nothing to show unless the device keeps a
copy. Shared policy (age, lockout, what counts as "server down") lives in `packages/shared/src/offline.js`. The design: (1) cache only the **ciphertext** the server already returns, never plaintext;
(2) unlock offline by deriving the key on the phone from the master password + Secret Key (Argon2id) and
opening the wrapped vault key; (3) read-only; (4) revealing secrets offline has no 2FA check (the TOTP
secret is not on the phone), so storing secrets offline is a separate preference (on by default, because the
point is to survive a server outage), the copy has
a maximum age (user's choice, capped by the server's `OFFLINE_MAX_DAYS`), 10 wrong attempts delete it,
and every hard lock deletes it; (5) it never stores the vault key, the Secret Key or the master password
(the Secret Key may already be remembered by *key holder* mode, which is a separate setting). Rules for
changes: keep `writeCache` ciphertext-only, keep the wipe on every hard path (`lock({ hard: true })`),
and keep the age check (`offlineIsFresh`) on every unlock. An outage (no answer or 5xx) must never sign a
device out or delete the copy: check `isServerDown` before treating a failure as a rejection.

The desktop app needs one more thing: its UI comes from the server. `apps/web/libs/swPlugin.js` writes
`sw.js` at build time with the list of built files, so the page still loads with the server gone. It is
registered only in the desktop app and must never cache `/api` or `/ws`.

### Fingerprint unlock (built: `apps/mobile/libs/biometric.js`, `apps/server/functions/biometric.js`)
Two uses, kept separate on purpose. (1) *Instead of the 2FA code*: a device-key signature over a server
nonce, with the key behind the fingerprint. It reuses the device identity we already have, so the server
needs no new secret; a master decides per phone because it lowers the bar from "a code from another app"
to "this phone + a finger". It is accepted for step-up, quick unlock and (owner's decision, for
convenience) as sign-in: the phone keeps the `authKey` and a vault-key seal behind the fingerprint, never
the master password or Secret Key, and the server still needs the `authKey`. The encryption at rest on
the server is unchanged. A user's own Sign out keeps this material; anything taken away from outside
(revoke, lock, session revoked, server change, switch off, changed password) deletes it. All refresh
calls on the phone must go through the single-flight `refresh()`. (2) *Instead of the master password for the offline copy*: a random key lives behind the
fingerprint and the vault key is sealed with it at a full sign-in (the only time we have the derived key).
Rules: a biometric message must keep its own prefix (`vaulturi-biometric/v1`), challenges are single use,
and every revoking path wipes the fingerprint material.

### Why are device levels enforced in `requireEdit` / `requireMaster` and not in the token?
A role change must apply immediately, including to sessions that already exist. The middleware reads
the role from the database on each write. A viewer can still reveal secrets, because viewing is
its purpose; the 2FA step-up still applies. Security settings and device management are master-only
because they change who can get in.

### Why does the server proxy the breach check?
Calling HIBP from the browser would mean opening the CSP's `connect-src` to a third-party host.
Proxying keeps the CSP closed, and the server learns nothing HIBP would not. Prefixes go in POST
bodies (a reverse proxy like Caddy logs full URLs), shuffled with decoys so request order and count
do not map back to items. The browser does the hashing and the matching.

### Then why does a page refresh only ask for 2FA (quick unlock)?
Losing the vault on every refresh was the most common complaint, so the web client does cache the
vault key, but never in a form anything can open alone: sealed under a server share (released
only for a TOTP) and a non-extractable browser key. It is limited to the *same tab and session*
and to the idle limit, so Lock and auto-lock still mean "master password next time". Rules: the
share is per session and wiped on revoke; the browser record is wiped on every `lock()`
(`libs/vault.jsx`), on idle at boot (`App.jsx`), and when switching to the full login; never put
the raw vault key or the share in `sessionStorage`/`localStorage`. Passkeys (WebAuthn PRF) remain
the better long-term answer.

### Why `node:sqlite` instead of better-sqlite3 or Postgres?
Single owner, small data, and no native build step on Windows or Alpine. The DB file is the whole
state, which makes backups a single `VACUUM INTO`. Migrations are an append-only array in
`libs/db.js`. Never edit an old migration; add a new one.

### Why a custom TOTP implementation on the server?
It is about 40 lines on `node:crypto`, with explicit ±1 window and replay protection (we store
the last accepted time step). A library would add API churn for no gain. The RFC 6238 test vectors
in `packages/shared/test` cover the client copy.

### Why EdDSA JWT + DB session check?
A JWT alone can't be revoked. A DB session alone means a lookup anyway. We do both: the JWT gives
cheap signature validation and claims, and the session row gives instant revocation (device
revoked, password changed, refresh reuse). With one user, the lookup costs nothing.

### Why refresh tokens in cookies for web but in the body for apps?
An httpOnly cookie keeps the long-lived token away from JavaScript (and XSS). Native apps have
real secure storage and no cookie jar we trust, so they get it in the body. The server picks the
mode via `client: 'web' | 'app'`.

### Why the `x-vaulturi-client` header?
It is cheap CSRF protection. Browsers cannot add custom headers to cross-site requests without a
preflight, and we never answer preflights with CORS headers.

### Why does the desktop app load the vault from the server instead of bundling the UI?
It keeps one origin, so no CORS, the same cookies and the same CSP, and you deploy updates once.
The trade-off is that a compromised server can serve malicious JS, which is the same as the web
app (documented in SECURITY.md). A future hardening step is to bundle `apps/web/dist` into the
Electron app and talk to the API cross-origin with a pinned origin.

### Why is the audit log hash-chained?
Triggers already block `UPDATE`/`DELETE`, but someone with file access could still edit the
SQLite file. The chain makes such edits detectable (`/api/vault/audit/verify`).

### Why the 60-second, memory-only Clip Relay?
Cross-device copy is a feature, and a store of clipboard history would be a liability. The
payload is encrypted with the vault key, so the server only forwards ciphertext. The last clip is
held for 60 s so a phone that reconnects slightly late still gets it.

### Why may Docker generate its own secrets (`AUTO_SECRETS`)?
A self-hoster should be able to run `docker compose up -d` like any other app, without Node on the
host to run `gen:secrets`. The server secrets only protect the 2FA seed, sessions and the setup
gate; vault contents stay end-to-end encrypted with keys the server never has. Keeping them in the
data volume (mode 600, `wx` so they are never overwritten) is a fair trade for that. Rules: values
from the environment always win, values are never logged (only the file path), and outside Docker
production still fails closed when a secret is missing.

### Why is `PUBLIC_ORIGIN` optional?
It only feeds the WebSocket `Origin` check and the cookie `secure` flag. When unset, the check
compares the `Origin` host with the request's own `Host`, which still refuses pages from other
sites. Setting it pins one origin and is stricter.

## Folder conventions

```
apps/server/index.js        thin entry: config -> context -> app -> listen
apps/server/libs/           infrastructure (db, config, crypto, tokens, middleware, ws, logger)
apps/server/functions/      business logic, pure-ish, takes ctx
apps/server/routes/         HTTP wiring only: limiter -> auth -> stepUp -> validate -> function
apps/web/screens/           React screens (one per view) + ui.jsx primitives
apps/web/libs/              api client, vault state, device store, importers, socket
packages/crypto|shared      code shared by all clients and the server
```

`ctx` = `{ cfg, log, db, keys, tokens, events, pending }` is passed everywhere instead of
singletons, which is why tests can build isolated in-memory servers in a few lines
(`apps/server/test/helpers.js`).

## Adding things safely

**A new category:** add it to `CATEGORIES` in `packages/shared/src/categories.js` with
`secret: true` on sensitive fields. The web, desktop and mobile UIs render it automatically.

**A new endpoint:**
1. Schema in `functions/schemas.js`.
2. Logic in `functions/<area>.js`, plus `audit()` if it touches secrets or trust.
3. Route in `routes/<area>.js` with the right `requireAuth` / `requireStepUp` / limiter.
4. A test in `apps/server/test/`.
5. Document it in `docs/API.md`.

**A new client feature that needs secrets:** use `vault.reveal(id)`. It handles step-up
automatically through the API handler, and it does not cache revealed values beyond the reveal
window.

## Things that look like bugs but aren't

* Login with the same TOTP code twice fails, even within 30 s. That is replay protection.
* `prelogin` returns a salt for unknown usernames. That decoy prevents username enumeration.
* You can't revoke the device you're using. Use Lock or sign out, or revoke it from another device.
* Changing the master password signs out every other device. That is intentional.
