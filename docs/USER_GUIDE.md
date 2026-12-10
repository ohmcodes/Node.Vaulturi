# Vaulturi User Guide

This guide is for the owner of a Vaulturi server. It covers first-time setup, everyday use on the web, desktop and mobile apps, and what to do when something goes wrong.

Vaulturi is a single-owner vault. One account, one master password, one Secret Key and one 2FA authenticator protect everything. Your devices must be approved before they can sign in.

## Words you will see

| Term | What it is |
| --- | --- |
| Master password | The password you choose during setup. It never leaves your device. |
| Secret Key | A 128-bit key shown once in the Emergency Kit, starting with `VK1-`. It is required with your master password on every new device. |
| Emergency Kit | A document holding your Secret Key and server address. Download it and keep it offline. |
| 2FA code | A 6-digit code from an authenticator app (TOTP). |
| Recovery code | One of 10 single-use codes that can replace a 2FA code. |
| Reveal window | The period (default 5 minutes) after a 2FA check during which passwords and keys can be shown. |
| Device | A browser, desktop app or phone that you have approved to access the vault. |
| Fingerprint | A short code, such as `4F2A-9C1B-77DE`, that identifies a device's key. Compare it before approving a device. |
| Clip | A short value you send from one device to your other online devices. |

## 1. First-time setup

You need the server running and its `DEPLOYMENT_TOKEN`. With Docker, get it on the server with `docker compose exec vaulturi node apps/server/bin/setup-token.js`. Without Docker, it is in the `.env` file created by `npm run gen:secrets`.

1. Open your vault address in a browser (for example `https://vault.example.com`).
2. **Token:** paste the deployment token. Setup then shows a 2FA QR code.
3. **Account:** choose a username and a master password. Choose a strong passphrase you can remember and will never store in the vault.
4. **Emergency Kit:** the app shows your Secret Key. Click **Download Emergency Kit**, **Copy kit** (the clipboard clears after 60 seconds) or **Print**, store it in a safe place, then tick "I saved my Emergency Kit somewhere safe" to continue.
5. **2FA:** scan the QR code with an authenticator app (Google Authenticator, Microsoft Authenticator, Aegis, 1Password and similar). Enter the 6-digit code to confirm.
6. **Recovery codes:** save all 10 codes. They are shown once. Store them offline. Each works only once.

After setup, the browser you used is the first approved device. Setup cannot be run again, even with the same token.

### The Emergency Kit

The Secret Key is the second half of your encryption key. The server never has it.

- Keep the Emergency Kit somewhere offline and separate from your master password (for example a printed copy in a safe).
- On a device that remembers your Secret Key, **Settings > This device** can download or copy the Emergency Kit again.
- You need the Secret Key with your master password to sign in on a new device. Settings can also remember it on one device (see "This device" below).
- Without the Secret Key and the master password, the vault cannot be decrypted. There is no reset.

## 2. Signing in

1. Enter your username and master password, the Secret Key if the app asks for it, and your current 2FA code. The Secret Key is asked once per device: leave **Remember the Secret Key on this device** ticked on the sign-in screen and it will not be asked again there. Untick it on a shared computer, or press **Forget** later.
2. Each browser or app sign-in is bound to an approved device. If the device is new, see section 8, "Approving a new device."
3. Signing in does not replay any past 2FA code. Each code works once.

**Refreshing the page** keeps you signed in: the same tab asks only for your 2FA code ("Still signed in on this tab"). The full sign-in with your master password comes back when you:

- open the vault in a new tab or after closing the browser,
- press **Lock**, or the vault locks itself after inactivity (also counted across refreshes),
- refresh more than 15 minutes after the tab was last used, or 12 hours after signing in,
- sign out, or the session is revoked from another device.

**Use master password instead** on the 2FA screen ends that session and shows the full sign-in.

**2FA auto-paste:** when you click a 2FA field and your clipboard holds a 6-digit code (copied from your authenticator app), it is filled in for you, and on the unlock and step-up screens submitted (a code is submitted automatically only once, so a stale one can't lock you out). The browser may ask once for permission to read the clipboard. Typing still works.

**Back button:** on a phone or a narrow window, every screen (generator, devices, activity log, trash, settings, item, editor) has a ← button at the top left to go back to the list.

## 3. Your vault

The main screen lists items, newest first, with their category icon, title and username. Items are encrypted, so only the list fields (title, username, website, tags) are shown until you reveal a secret.

### Categories

| Category | Typical fields |
| --- | --- |
| Logins | Username or email, website, password, 2FA secret, backup codes |
| Social Media | Platform, handle or email, profile URL, password, 2FA secret, backup / recovery codes |
| Servers | Host or IP, port, user, provider, password, SSH private key, root or sudo password |
| Remote Access | App (RustDesk, AnyDesk, TeamViewer, RDP, VNC), remote ID or address, user, ID / relay server, password, unattended password, server key |
| API Keys & Secrets | Service, key ID, environment, secret |
| Tokens & JWT | Issuer, expiry, scopes, token, refresh token |
| Databases | Engine, host, port, database, user, password, connection string |
| Wi-Fi | SSID, security type, password |
| Recovery Codes | Service, account, website, recovery / backup codes (paste them or import the `.txt` file), recovery key |
| Secure Notes | Free text |
| Cards & IDs | Identity, payment, loyalty and membership cards; front/back scans and encrypted text details |

**One entry, several groups of fields.** To keep everything about one thing in a single entry, use **Add a group of fields** in the editor and pick any category, even the entry's own. For example:

- RustDesk and AnyDesk in one Remote Access entry: add a second Remote Access group, name it "AnyDesk", and fill in its own ID and passwords.
- A token that also has an API key: a Tokens & JWT entry with an API Keys & Secrets group.
- A server with its database login: a Servers entry with a Databases group.

Each group has a name box, its own fields, its own secret fields (revealed with 2FA like any other), and a Remove button. The entry keeps its main category, is also listed under every other category it holds, and everything in it is searchable. Password health checks the passwords in every group. You can still make separate entries instead; nothing forces you to combine them. The mobile app shows each group as its own section (view and copy only).

You can also create custom categories. In the item editor, open the category menu and pick **+ New category...**, type a name, choose which built-in category's fields it uses, and click **Create**. The new item goes straight into it. Settings also lists your custom categories, where you can add or remove them.

**Backup codes:** Logins and Social Media items have a backup codes field. Paste the codes (one per line) or click **Import from file...** to read the `.txt` file the site gave you. The codes are encrypted like a password. When revealed, you can copy them or download them again as a `.txt` file.

**Websites:** a website or profile URL shows an **Open** button that opens it in your browser.

Any item can carry extra custom fields. Secret custom fields are encrypted like the built-in secret fields.

### Cards and IDs

Open **Cards & IDs** in Tools to add a driver license, passport, credit/debit card, points card or membership card. Choose **Upload / scan with camera** for each side, drag on the preview to crop it, then use the text fields for details read from the card. Text details have copy buttons. Images and sensitive fields are resized and encrypted on your device in the item's secret data; they are not sent as plaintext. Revealing details uses the normal 2FA step-up window. Keep scans tightly cropped, and do not store images you do not need.

### Adding an item

1. Click **+ New** (or press Ctrl+Alt+N).
2. Choose a category.
3. Fill in the fields. Fields marked secret (passwords, keys, tokens, notes) are encrypted into a separate part of the item.
4. Add tags if you like, and mark it as a favorite.
5. Save.

Use the generator (below) to create a password directly in a field.

### Searching, tags and favorites

- **Search:** press Ctrl+K (Cmd+K on Mac) and type. Search runs in your browser on decrypted titles and fields, so the server never sees the query.
- **Tags:** add free-text tags to group items across categories, then filter the list by tag.
- **Favorites:** click the star on an item (or tick **Favorite** in the editor), then use the **Favorites** filter in the list.

### Password generator

Open **Generator** and pick a type:

| Type | What you get |
| --- | --- |
| Password | Length 8 to 128 and character sets. Look-alike characters (`l`, `I`, `O`, `0`, `1`) are excluded unless you opt in. |
| Passphrase | 4 to 16 random words with a separator, optional capitals and an optional digit. |
| PIN | 4 to 16 digits. Avoids repeated digits (`0000`) and runs (`1234`, `9876`). |
| Alphanumeric | Letters and digits only, for systems that reject symbols. |
| Hex key | 8 to 128 random bytes as hex, e.g. 32 bytes for a 256-bit key. |
| Base64 key | Random bytes as Base64 or URL-safe Base64url. |
| JWT secret | HMAC key sized for HS256, HS384 or HS512, Base64url encoded. |
| API key | An optional prefix (such as `sk_`) followed by random letters and digits. |
| UUID v4 | A random UUID. |
| Username | Two random words and digits, e.g. `amber-falcon-4821`. |
| Wi-Fi key | 8 to 63 easy-to-type characters for WPA2/WPA3. |
| Backup codes | A list of one-time codes like `8JFT-39GS`. |

The strength meter estimates entropy in bits and counts characters. Every generator uses the cryptographic random source of your device.

## 4. Revealing and copying secrets

Passwords, keys, tokens and notes are hidden until you reveal them.

1. Open an item and click **Reveal**.
2. If you have not checked 2FA recently, Vaulturi asks for a current 6-digit code from your authenticator. Recovery codes cannot be used for this step.
3. The secret appears and a countdown shows the reveal window (default 5 minutes). Every reveal is logged in the activity log.
4. Click **Hide** to end the window early.

Copy buttons next to fields copy the value to the clipboard. The clipboard is cleared automatically after 30 seconds by default (set your own value in Settings, "Clear clipboard after"). The clear happens only if the clipboard still holds the value Vaulturi copied, so it will not wipe something you copied later.

Copies of secrets are also logged.

### Live 2FA codes

If you store a TOTP secret in a Login or Social Media item, Vaulturi shows the current 6-digit code and a countdown. Copy it when a site asks for a code. The TOTP secret itself is a secret field, so it is revealed like a password.

## 5. Sending to your other devices (Clip Relay)

Use this to move a value (for example a password or a token) from one device to another without typing it.

1. On the sending device, reveal the item and click **Send to devices** next to the field. The Generator screen also has a "Send to devices" button.
2. Every other device you are signed in on and that is online receives the value. A notice appears on the receiving device with **Copy** and **Dismiss**.
3. The value is encrypted on the sending device and decrypted only on the receiving device. The server relays ciphertext.
4. The relayed value is held in the server's memory for 60 seconds and then forgotten. It is never written to disk. If no other device is online, nothing is delivered.

Clip Relay requires that the other device is signed in and unlocked. Devices that are offline never receive it.

## 6. Devices

**Levels.** Every approved device has a level:

- **Master (key holder):** everything. Only masters can approve, lock, unlock, revoke and re-level devices, and change the master password, 2FA, recovery codes and passkeys. Keep at least two, so losing one does not lock you out of managing devices.
- **Can edit:** add, change and delete items, import, preferences and categories. Cannot touch security or devices.
- **Viewer:** read items, reveal secrets with 2FA, copy and use Clip Relay. Nothing else.

Choose the level when you approve a new device and change it later in the Devices list (masters only). The first device you set up is a master. **Lock** (in the Devices list) signs another device out immediately and stops it signing in until you press **Unlock**; nothing is deleted. **Revoke** removes a device completely.

Every browser or app you sign in on is a device with its own key. Open **Devices** to see them.

| Status | Meaning |
| --- | --- |
| Approved | Can sign in and sync. |
| Pending | Has asked to join and waits for approval. |
| Revoked | Cannot sign in. Its sessions have been ended. |

From the Devices screen you can rename a device, approve a pending one, or revoke any device except the one you are using. To sign out of the current device, use **Lock**.

Revoking a device ends its sessions immediately. The device is then removed from the whitelist and must be approved again to sign in.

**Forget this device** (Settings, "This device") deletes the key stored in that browser or app. The device must be approved again. It does not affect other devices.

## 7. Approving a new device

When you open Vaulturi on a new browser, desktop or phone:

1. Enter your server address, if asked, and choose **Request access**. Give the device a name.
2. The new device shows its **fingerprint** and waits.
3. On a device you already trust, open **Devices**. A pending device shows up at the top with the same fingerprint.
4. **Compare the fingerprint.** Approve the device only if the code on your trusted device matches the code on the new device exactly. If it does not match, or you did not start this request, click Revoke or Reject.
5. Once approved, the new device continues automatically and asks you to sign in.

Approvals from a trusted device require a fresh 2FA code (step-up).

If you have no trusted device available, the new device can ask for approval with your **deployment token** and a current **2FA code**. Use this only if you control the server and have that token. The server limits attempts.

Pending devices are capped at 10 at a time.

## 8. Recovery

### Lost your authenticator

1. On the sign-in screen, click **Lost your authenticator?** instead of entering the 6-digit code.
2. Enter one unused recovery code. Each code works once.
3. After signing in, go to **Settings**, then **Two-factor authentication**, and use **Move 2FA to a new authenticator**. Scan the new QR code, enter the code and confirm. The old authenticator stops working.
4. If you are running low, click **Generate new recovery codes**. The old codes stop working immediately.

### Lost a device

- From a device you still have, open **Devices** and revoke the lost one. Its sessions end at once.
- Change your master password if you think the lost device could have been unlocked by someone else (see below). Changing the master password signs out all other devices.

### Lost all trusted devices

Use the deployment token and a current 2FA code on a new device, as described in section 7. You still need the master password and Secret Key to sign in.

### Lost your master password or Secret Key

The vault cannot be decrypted without them. There is no password reset and no recovery by the server operator, and the encrypted backup (section 9) is still encrypted with the same key, so it does not help on its own. Keep your Emergency Kit and master password in safe places before you need them.

## 9. Backup, export and import

### Encrypted backup

1. Open **Settings**, then **Backup & import**.
2. Click **Download encrypted backup**. Confirm with a 2FA code if asked.
3. The file is a JSON document containing your encrypted items, your wrapped vault key and your encrypted settings. It contains no plaintext.

Keep the backup private. It is encrypted, but its size and item count reveal some information, and it still needs your master password and Secret Key to decrypt. Trashed items are not included.

### Restoring a backup

Restore uses the same screen. Pick the backup file with **Import file**. Vaulturi checks that the file belongs to your vault key, shows how many items it contains, and then imports them. Items whose IDs already exist are skipped.

### Importing from other managers

Vaulturi imports:

- Bitwarden JSON (unencrypted export only).
- Bitwarden CSV.
- Generic CSV with the columns `name, url, username, password, notes`. This matches exports from Chrome, Edge, Firefox, 1Password and LastPass.

Plaintext exports are encrypted in your browser before upload. Afterwards, delete the plaintext export file from your disk. Vaulturi reminds you to do so.

## 10. Changing your master password

1. Open **Settings**, then **Master password**.
2. Enter your current master password, your Secret Key, and the new master password twice.
3. Confirm with a 2FA code.

Vaulturi re-encrypts your vault key under the new password. Every other device is signed out, so each one must sign in again with the new password and Secret Key.

## 11. Two-factor authentication

- **Move to a new authenticator:** Settings, Two-factor authentication, "Move 2FA to a new authenticator". The old code stops working once you confirm the new one.
- **Recovery codes:** Settings shows how many recovery codes you have left. Generate new codes at any time. Old codes stop working.

- **Passkeys:** Settings, Passkeys. Give it a name and press **Add passkey**, then confirm with Windows Hello, Touch ID, your phone or a security key (you will be asked for a 2FA code, and then a fresh code to confirm). Your other devices get a warning when a passkey is added. After that:
  - **Sign in:** press **🔑 Use passkey** under the 2FA field, then **Unlock**. Your master password and Secret Key are still needed. The choice is remembered on that device.
  - **Reveal secrets and the unlock after a refresh:** press **🔑 Use passkey instead**.
  - A passkey only works on the address you added it on (for example `https://vault.example.com`). Your authenticator app keeps working as a fallback, and recovery codes are unchanged.
  - Remove a passkey you no longer use from the same list.

**Password health** (Tools, 🩺 Password health): press **Scan passwords** and confirm with 2FA. It lists passwords that were found in data breaches, are used on more than one item, are weak, or have not changed in over a year. Click an entry to open the item. Your passwords are decrypted and checked only in your browser. The breach check (on by default, untick it to skip) sends only the first 5 characters of each password's SHA-1 hash to Have I Been Pwned, through your server, so nobody can tell which password it was.

Vaulturi uses standard TOTP: SHA-1, 6 digits, 30-second period. Codes are accepted for the current step plus or minus one step, and each code works only once.

## 12. Locking and auto-lock

- The vault locks after the idle time you set (default 5 minutes, in Settings, "Auto-lock after"). Any activity restarts the timer, including scrolling and typing.
- **Lock** (button or Ctrl+L), the idle timeout, Windows locking, and the mobile app going to the background all lock the vault. **Unlocking again needs only your 2FA code** (or a passkey on the web).
- **Sign out** (next to Lock) ends the session. The next sign-in needs your master password and 2FA (and the Secret Key if this device does not remember it). The same happens when the session was revoked from another device, or after 12 hours without any activity, or 7 days after the last full sign-in (both can be changed by the server's owner with `QUICK_UNLOCK_IDLE_MINUTES` and `QUICK_UNLOCK_MAX_HOURS`).
- The desktop app also locks when Windows locks or sleeps, or when the window has been minimized for more than 10 minutes.
- The mobile app locks after 30 seconds in the background or after the auto-lock time without a touch. The countdown for revealed secrets (sidebar on the computer, footer on the phone) restarts while you use the app, up to an hour after your last 2FA.

## 13. Activity log

Open **Audit** to see the append-only activity log. It records sign-ins, failed attempts, device changes, reveals, copies, exports, imports and recovery code events, with the device name and IP address.

Each entry is linked to the one before it by a hash. The Audit screen checks the chain when it opens and shows "Hash chain intact" or "Chain broken at #N". A broken chain means an entry was altered, which should not happen.

## 14. Trash

Deleted items go to **Trash**. You can restore an item from there or delete it permanently (purge). Purging needs a 2FA check. Trashed items are not included in backups.

## 15. Desktop app (Windows)

- Install with the Vaulturi installer, or run the app from a development build.
- On first launch, enter your server's address (`https://` required, plain `http://` only for localhost).
- **Vault > Lock now** (Ctrl+L) locks the vault. **Vault > Change server...** lets you point the app at another server.
- Press Ctrl+Shift+Alt+V anywhere to bring the window forward.
- Screenshots and screen sharing show a black window (content protection).
- Copied secrets are cleared from the clipboard by the app itself, even when the window is not focused, and cleared again when you quit.
- The app locks when Windows locks, when the PC sleeps, and after a long minimize.

## 16. Mobile app (experimental)

The bar at the bottom shows the reveal countdown and has **Settings** (⚙), **Lock** and **Sign out**; **+ New** is at the top. The phone's back button goes back one screen. In **Settings** you can change the server address, switch **Secret Key holder** mode on (the phone remembers your Secret Key, so a full sign-in needs only the master password and 2FA) or off (you type it each time), and see this phone's level.

To install on Android without the Play Store: copy `app-release.apk` (built with `deploy/scripts/build-android.ps1`, see the developer guide) to your phone, open it, and allow "install unknown apps" for your file manager when asked. The Windows installer is `Vaulturi Setup <version>.exe` from `npm run desktop:dist`; Windows SmartScreen warns because it is not code-signed (More info, Run anyway).

The mobile app is code complete but has not yet been tested on a device, so treat it as a preview.

- Enter your server's `https://` address, then enroll the device and approve it as in section 7.
- View and search items and reveal and copy secrets, with the same 2FA reveal window.
- Screen capture is blocked on Android.
- The app locks after 30 seconds in the background.
- Item editing is not available in this version. Create and edit items from the web or desktop app.
- Biometric quick unlock is planned for a later version.

## 17. Frequently asked questions

**Can the server operator read my passwords?**
No. The server stores ciphertext and an Argon2id hash of a derived key. The server operator could see metadata such as item count, timing, IP addresses and the activity log, but not the contents of items.

**Why do I need 2FA to see a password I already unlocked?**
Passwords are released by the server only inside a 2FA reveal window, so a stolen session token alone cannot dump your secrets. The window is short by default and every reveal is logged.

**What happens if the server is compromised?**
An attacker gets ciphertext and cannot decrypt it without your master password and Secret Key. Their next step would be to guess the master password offline against the derived key, which is hard because of Argon2id and the Secret Key. Change your master password after any server incident. See docs/SECURITY.md for details.

**Can I use Vaulturi offline?**
Yes, read-only, in the **desktop app** and the **phone app** (not in a normal browser tab). It is on by default: sign in once while your server is reachable and the app saves an encrypted copy, including passwords. When the server is down, its address changed or you have no internet, open the app and unlock the copy with your master password (and Secret Key, unless the device remembers it). A new password is stored the next time you are online with secrets unlocked.

- Turn it off, keep only titles and usernames, or change how long it lasts (default 7 days without a sync, limited by the server's `OFFLINE_MAX_DAYS`) in Settings, **Offline access**.
- 10 wrong attempts delete the copy, and so do Sign out and a master locking or revoking the device. Lock keeps it.
- Offline there is no 2FA check. You cannot add or edit items until the server is back; press **Go online** then.

**Can I share items with other people?**
No. Vaulturi is single-owner. Use Clip Relay only between your own devices.

**Does it work with browser autofill?**
No browser extension yet. Copy and paste, or use Clip Relay. An autofill extension is planned.

**Which version is my server running?**
Settings, About shows the build number. Compare it with the latest commit on GitHub. If it is older, the server has not pulled the newest image: run `docker compose pull` and `docker compose up -d`, then hard-refresh the page (Ctrl+F5).

**Can I unlock the phone with my fingerprint?**
Yes, in the phone's Settings, **Fingerprint**, with two separate switches:

- **Use fingerprint instead of master password and 2FA:** your finger alone signs in, unlocks and reveals secrets, also after Sign out. Setup: (1) turn the switch on, (2) on a master device open Devices and tick **Fingerprint unlock** on the phone's row (2FA needed), (3) on the phone sign out and sign in once with your master password. Anyone who can pass the phone's fingerprint prompt can then open your vault. Turning the switch off, or a master revoking, locking or signing out the phone, brings the password back.
- **Use fingerprint to open the offline copy:** replaces typing the master password. With Offline access on, sign out and sign in once with your master password to finish.

If you add or remove fingerprints in the phone's settings, Android may disable the stored key: the app then asks for the 2FA code or master password, and you can switch the option on again.

**Which device is the master, and how do I become one?**
Every device shows a label (Master, Editor or Viewer) in Devices and in Settings. If none of the devices you can use is a master, open Devices on the device you want and press **Make this device a master...**: it asks for your deployment token and a 2FA code. On the server you can also run `docker compose exec vaulturi node apps/server/bin/devices.js list` and then `... set <device name> master`.

**Does the phone work without internet?**
Yes, read-only: see **Can I use Vaulturi offline?** above.

**Why does my phone only show items, and how do I let it edit?**
It is a *Viewer*. On a master device, open Devices and change the phone to *Can edit* or *Master* (2FA needed).

**How do I wipe everything and start over?**
Factory reset (start over like a brand-new deployment): stop the server, run the reset in a one-off container, start again.

```
docker compose down
docker compose run --rm vaulturi node apps/server/bin/factory-reset.js --backup
docker compose up -d
docker compose exec vaulturi node apps/server/bin/setup-token.js
```

It asks you to type `RESET`. It deletes the database (owner, items, devices, passkeys, sessions) and `secrets.env`, so the next start generates a new setup token and shows first-run setup. `--backup` first copies the encrypted database to `backups/pre-reset-<time>/` in the data volume, `--keep-secrets` keeps the same setup token and server keys, `--yes` skips the question. Without Docker: stop the server and run `npm run factory-reset`.
Browsers and the desktop app keep their old device key and remembered Secret Key. They are harmless but stale: choose Forget on the sign-in screen, or clear the site data for the address.

**Can I use passkeys?**
Yes, in place of the 2FA code (see section 11). You still need your master password and Secret Key to sign in.

**Where is my data stored?**
In the server's database file (`vaulturi-data/vaulturi.db` by default). It is encrypted at the item level. Back it up with the server operator's backup command.

**What if I forget which device is which?**
Open Devices. Each device shows its name, platform, last seen time and IP address. Rename devices to keep them clear.
