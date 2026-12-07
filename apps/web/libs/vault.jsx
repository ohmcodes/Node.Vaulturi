// Client-side vault state. The vault key and decrypted data live only in memory (React state + refs)
// and are dropped on lock. Nothing decrypted is ever written to storage.
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { encryptJSON, decryptJSON, aad, randomBytes, b64u } from '@vaulturi/crypto';
import { splitFields, CLIENT_DEFAULTS } from '@vaulturi/shared';
import { GET, POST, PUT, DEL, setAccessToken, setSessionId, setApiHandlers, refreshSession, logoutSession } from './api.js';
import { connectSocket } from './socket.js';
import { copyText } from './clipboard.js';
import { forgetSession, touch } from './quickUnlock.js';
import { saveProfile } from './deviceStore.js';
import { writeCache, wipeCache } from './offline.js';

const VaultCtx = createContext(null);
export const useVault = () => useContext(VaultCtx);

const DEFAULT_SETTINGS = { customCategories: [], autoLockMinutes: CLIENT_DEFAULTS.autoLockMinutes, clipboardClearSeconds: CLIENT_DEFAULTS.clipboardClearSeconds };

export function VaultProvider({ children, onLocked }) {
  const vaultKey = useRef(null);
  const socket = useRef(null);
  const tokenRef = useRef(null);
  const keyMaterial = useRef(null); // { wrappedVaultKey, kdf } needed to change the master password
  const [unlocked, setUnlocked] = useState(false);
  const [items, setItems] = useState([]);
  const [settings, setSettings] = useState(DEFAULT_SETTINGS);
  const [revealUntil, setRevealUntil] = useState(0);
  const [stepUpReq, setStepUpReq] = useState(null); // { resolve, reject }
  const [toasts, setToasts] = useState([]);
  const [incomingClip, setIncomingClip] = useState(null);
  const [account, setAccount] = useState(null);
  const [pendingDevices, setPendingDevices] = useState([]);
  const revealRef = useRef(0); // latest reveal deadline, for the activity handler
  const lastKeep = useRef(0);
  const [offline, setOffline] = useState(null); // { savedAt, secrets } when running from the offline copy
  const offlineRef = useRef(null);
  offlineRef.current = offline;
  const rowsRef = useRef(null); // item rows as the server sent them (ciphertext), for the offline copy
  const settingsCtRef = useRef(null);

  const toast = useCallback((text, kind = 'info', ms = 3500) => {
    const id = Math.random().toString(36).slice(2);
    setToasts((t) => [...t, { id, text, kind }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), ms);
  }, []);

  // ---------- items ----------
  const decryptList = useCallback(async (rows) => {
    const out = [];
    for (const r of rows) {
      try {
        out.push({ ...r, meta: await decryptJSON(vaultKey.current, r.meta, aad.itemMeta(r.id)) });
      } catch {
        out.push({ ...r, meta: { title: '⚠ Unreadable item', category: 'note', tags: [] }, broken: true });
      }
    }
    return out;
  }, []);

  const refreshItems = useCallback(async () => {
    if (!vaultKey.current) return;
    const { items: rows } = await GET('/api/items');
    rowsRef.current = rows;
    setItems(await decryptList(rows));
  }, [decryptList]);

  const loadTrash = useCallback(async () => {
    const { items: rows } = await GET('/api/items?trash=1');
    return decryptList(rows);
  }, [decryptList]);

  const loadSettings = useCallback(async () => {
    const { settings: ct } = await GET('/api/vault/settings');
    settingsCtRef.current = ct || null;
    if (!ct) return setSettings(DEFAULT_SETTINGS);
    try {
      setSettings({ ...DEFAULT_SETTINGS, ...(await decryptJSON(vaultKey.current, ct, aad.settings())) });
    } catch {
      setSettings(DEFAULT_SETTINGS);
    }
  }, []);

  const saveSettings = useCallback(async (next) => {
    const merged = { ...settings, ...next };
    const ct = await encryptJSON(vaultKey.current, merged, aad.settings());
    await PUT('/api/vault/settings', { settings: ct });
    settingsCtRef.current = ct;
    setSettings(merged);
  }, [settings]);

  const reveal = useCallback(async (id) => {
    if (offlineRef.current) {
      const ct = offlineRef.current.secrets?.[id];
      if (!ct) throw new Error('This secret is not in the offline copy. Connect to your server to reveal it.');
      return decryptJSON(vaultKey.current, ct, aad.itemSecret(id));
    }
    const { secret } = await GET(`/api/items/${id}/secret`);
    return decryptJSON(vaultKey.current, secret, aad.itemSecret(id));
  }, []);

  /** values = flat form object; existing = { id, revision } when editing */
  const saveItem = useCallback(async (values, existing) => {
    const id = existing?.id || crypto.randomUUID();
    const { meta, secret } = splitFields(values.category, values, settings.customCategories);
    const metaCt = await encryptJSON(vaultKey.current, meta, aad.itemMeta(id));
    const secretCt = await encryptJSON(vaultKey.current, secret, aad.itemSecret(id));
    if (existing) await PUT(`/api/items/${id}`, { meta: metaCt, secret: secretCt, revision: existing.revision });
    else await POST('/api/items', { id, meta: metaCt, secret: secretCt });
    await refreshItems();
    return id;
  }, [settings.customCategories, refreshItems]);

  const toggleFavorite = useCallback(async (item) => {
    const meta = { ...item.meta, favorite: !item.meta.favorite };
    await PUT(`/api/items/${item.id}`, { meta: await encryptJSON(vaultKey.current, meta, aad.itemMeta(item.id)), revision: item.revision });
    await refreshItems();
  }, [refreshItems]);

  const trashItem = useCallback(async (id) => { await DEL(`/api/items/${id}`); await refreshItems(); }, [refreshItems]);
  const restoreItem = useCallback(async (id) => { await POST(`/api/items/${id}/restore`); await refreshItems(); }, [refreshItems]);
  const purgeItem = useCallback(async (id) => { await DEL(`/api/items/${id}/purge`); }, []);

  /** Encrypt items client-side and bulk import (used by importers). */
  const importPlainItems = useCallback(async (list) => {
    const payload = [];
    for (const values of list) {
      const id = crypto.randomUUID();
      const { meta, secret } = splitFields(values.category, values, settings.customCategories);
      payload.push({ id, meta: await encryptJSON(vaultKey.current, meta, aad.itemMeta(id)), secret: await encryptJSON(vaultKey.current, secret, aad.itemSecret(id)) });
    }
    const r = await POST('/api/vault/import', { items: payload });
    await refreshItems();
    return r;
  }, [settings.customCategories, refreshItems]);

  // ---------- step-up ----------
  const requestStepUp = useCallback(() => new Promise((resolve, reject) => setStepUpReq({ resolve, reject })), []);
  /** factor: a 6-digit code, or { passkey } (a WebAuthn assertion). */
  const submitStepUp = useCallback(async (factor) => {
    const r = await POST('/api/auth/step-up', typeof factor === 'string' ? { otp: factor } : factor, { retry: false });
    setRevealUntil(r.revealUntil);
    stepUpReq?.resolve();
    setStepUpReq(null);
  }, [stepUpReq]);
  const cancelStepUp = useCallback(() => {
    stepUpReq?.reject(new Error('cancelled'));
    setStepUpReq(null);
  }, [stepUpReq]);
  const hideSecrets = useCallback(async () => {
    await POST('/api/auth/step-down').catch(() => {});
    setRevealUntil(0);
  }, []);

  // ---------- copy + clip relay ----------
  const copy = useCallback(async (text, { itemId, field, sensitive = true } = {}) => {
    await copyText(text, { clearAfterSec: settings.clipboardClearSeconds, sensitive });
    toast(sensitive ? `Copied. Clipboard clears in ${settings.clipboardClearSeconds}s.` : 'Copied.');
    if (itemId && sensitive && !offlineRef.current) POST('/api/vault/audit/event', { event: 'copy', itemId, field }).catch(() => {});
  }, [settings.clipboardClearSeconds, toast]);

  const sendClip = useCallback(async (text) => {
    if (!socket.current) throw new Error('not connected');
    const id = b64u(randomBytes(12));
    const ct = await encryptJSON(vaultKey.current, { text: String(text), sentAt: Date.now() }, aad.clip(id));
    socket.current.send({ type: 'clip', id, ct });
  }, []);

  const acceptClip = useCallback(async () => {
    if (!incomingClip) return;
    await copy(incomingClip.text, { sensitive: true });
    setIncomingClip(null);
  }, [incomingClip, copy]);

  /** Account info; also remembers on this device whether passkeys exist (for the sign-in screens). */
  const reloadAccount = useCallback(async () => {
    const a = await GET('/api/vault/account');
    setAccount(a);
    saveProfile({ passkeys: a.passkeys || 0 }).catch(() => {});
    return a;
  }, []);

  // ---------- lock / unlock ----------
  // Soft lock (manual, idle, OS lock): drop the keys and data from memory but keep the session and the
  // sealed quick-unlock record, so the next unlock needs only 2FA. Hard lock (sign out, session
  // expired or revoked): end the session, the next unlock needs the master password + 2FA.
  const lock = useCallback(async (reason = 'manual', { wipe = false } = {}) => {
    if (!vaultKey.current) return; // already locked (e.g. our own logout echoed back over the socket)
    const soft = ['manual', 'idle', 'os_lock'].includes(reason);
    vaultKey.current = null;
    // Close the socket first so the server's "session revoked" echo doesn't trigger a second lock.
    socket.current?.close();
    socket.current = null;
    if (!soft && !offlineRef.current) {
      // The offline copy goes with a sign-out or a revoked/locked device, not with a mere token expiry.
      if (wipe || reason === 'signout' || reason === 'revoked') await wipeCache().catch(() => {});
      await forgetSession();
      await logoutSession();
    }
    setOffline(null);
    offlineRef.current = null;
    rowsRef.current = null;
    settingsCtRef.current = null;
    setSessionId(null);
    keyMaterial.current = null;
    tokenRef.current = null;
    setAccessToken(null);
    setItems([]);
    setSettings(DEFAULT_SETTINGS);
    setRevealUntil(0);
    setIncomingClip(null);
    setAccount(null);
    setUnlocked(false);
    stepUpReq?.reject(new Error('locked'));
    setStepUpReq(null);
    onLocked?.(reason);
  }, [onLocked, stepUpReq]);

  const unlock = useCallback(async ({ accessToken, sid, revealUntil: ru, key, wrappedVaultKey, kdf }) => {
    setSessionId(sid);
    vaultKey.current = key;
    keyMaterial.current = { wrappedVaultKey, kdf };
    tokenRef.current = accessToken;
    setAccessToken(accessToken);
    setRevealUntil(ru || 0);
    setUnlocked(true);
    await Promise.all([refreshItems(), loadSettings(), reloadAccount()]);
    socket.current = connectSocket(() => tokenRef.current, async (msg) => {
      if (msg.type === 'items_changed') refreshItems().catch(() => {});
      else if (msg.type === 'settings_changed') loadSettings().catch(() => {});
      else if (msg.type === 'passkey_added') {
        toast(`A passkey "${msg.name}" was added from another device. If that was not you, remove it in Settings and sign out other devices.`, 'warn', 12000);
        reloadAccount().catch(() => {});
      }
      else if (msg.type === 'lock') lock('revoked');
      else if (msg.type === 'device_pending') {
        setPendingDevices((p) => [...p.filter((d) => d.deviceId !== msg.deviceId), msg]);
        toast(`New device "${msg.name}" is asking to join. Check Devices.`, 'warn', 8000);
      } else if (msg.type === 'clip') {
        try {
          const { text } = await decryptJSON(vaultKey.current, msg.ct, aad.clip(msg.id));
          if (window.vaulturiDesktop?.copySecret) {
            await copyText(text, { clearAfterSec: 30 });
            toast(`Clip from ${msg.fromName} copied to clipboard.`);
          } else setIncomingClip({ text, from: msg.fromName, expiresAt: msg.expiresAt });
        } catch {
          /* not decryptable with our key: ignore */
        }
      } else if (msg.type === 'clip_sent') {
        toast(msg.delivered ? `Sent to ${msg.delivered} device(s). Expires in 60s.` : 'Queued for 60s (no other device online).');
      }
    });
  }, [refreshItems, loadSettings, reloadAccount, lock, toast]);

  /** Open the offline copy: everything comes from the saved ciphertext, nothing from the network. */
  const unlockFromCache = useCallback(async ({ key, cache }) => {
    vaultKey.current = key;
    const next = { savedAt: cache.savedAt, secrets: cache.secrets };
    offlineRef.current = next;
    setItems(await decryptList(cache.items));
    if (cache.settingsCt) {
      try {
        setSettings({ ...DEFAULT_SETTINGS, ...(await decryptJSON(key, cache.settingsCt, aad.settings())) });
      } catch {
        /* defaults */
      }
    }
    setAccount({ role: 'view', offline: true });
    setRevealUntil(0);
    setOffline(next);
    setUnlocked(true);
  }, [decryptList]);

  // ---------- offline copy: refresh it from what the server sent ----------
  const syncOffline = useCallback(async () => {
    const km = keyMaterial.current;
    if (offlineRef.current || !vaultKey.current || !km || !rowsRef.current || !account) return;
    await writeCache({
      appName: document.title,
      role: account.role,
      offlineMaxDays: account.offlineMaxDays,
      kdf: km.kdf,
      wrappedVaultKey: km.wrappedVaultKey,
      rows: rowsRef.current,
      settingsCt: settingsCtRef.current,
      // Needs an open reveal window (there is one right after signing in); never prompts for 2FA.
      fetchSecrets: async () => {
        if (revealRef.current <= Date.now()) return null;
        const r = await GET('/api/vault/secrets?for=offline', { retry: false }).catch(() => null);
        return r && Object.fromEntries(r.items.map((i) => [i.id, i.secret]));
      },
    }).catch(() => {}); // best effort
  }, [account]);
  const syncRef = useRef(syncOffline);
  syncRef.current = syncOffline;
  const revealOpen = revealUntil > Date.now();
  useEffect(() => {
    if (!unlocked || offline) return undefined;
    const t = setTimeout(() => syncRef.current(), 800);
    return () => clearTimeout(t);
  }, [unlocked, offline, items, account, revealOpen]);

  useEffect(() => {
    setApiHandlers({
      stepUp: requestStepUp,
      unauthorized: (code) => lock('expired', { wipe: code !== 'invalid_token' }),
      revealChanged: setRevealUntil,
      tokenChanged: (t) => {
        tokenRef.current = t;
      },
    });
  }, [requestStepUp, lock]);

  // Keep the access token fresh for the socket after silent refreshes.
  useEffect(() => {
    if (!unlocked || offline) return undefined;
    const t = setInterval(async () => {
      let ok;
      try {
        ok = await refreshSession();
      } catch {
        return; // server unreachable: stay unlocked, try again next time
      }
      if (!ok) return lock('expired');
      // authenticated request: keeps quick unlock's server idle clock fresh
      GET('/api/vault/account').then(() => syncRef.current()).catch(() => {});
    }, 8 * 60_000);
    return () => clearInterval(t);
  }, [unlocked, offline, lock]);

  // ---------- auto-lock ----------
  useEffect(() => {
    if (!unlocked) return undefined;
    let timer;
    const ms = Math.max(1, settings.autoLockMinutes) * 60_000;
    const reset = () => {
      clearTimeout(timer);
      timer = setTimeout(() => lock('idle'), ms);
      touch(); // keeps the quick-unlock idle clock moving too
      // Activity also keeps an OPEN reveal window open (the countdown in the sidebar), server-side,
      // at most every 20 s. An ended window is never revived: that needs the 2FA code again.
      const t = Date.now();
      if (revealRef.current > t && t - lastKeep.current > 20_000) {
        lastKeep.current = t;
        POST('/api/auth/keepalive').then((r) => setRevealUntil(r.revealUntil || 0)).catch(() => {});
      }
    };
    // Any activity restarts the timer. Capture phase, because scroll does not bubble: scrolling the
    // item list or a detail pane (not the window) used to count as idle.
    const events = ['mousemove', 'mousedown', 'keydown', 'pointerdown', 'touchstart', 'touchmove', 'wheel', 'scroll', 'focusin', 'input'];
    events.forEach((e) => window.addEventListener(e, reset, { passive: true, capture: true }));
    const off = window.vaulturiDesktop?.onLockRequest?.(() => lock('os_lock'));
    reset();
    return () => {
      clearTimeout(timer);
      events.forEach((e) => window.removeEventListener(e, reset, { capture: true }));
      off?.();
    };
  }, [unlocked, settings.autoLockMinutes, lock]);

  revealRef.current = revealUntil;

  const value = useMemo(() => ({
    unlocked, role: account?.role || 'edit', canEdit: account?.role !== 'view', isMaster: account?.role === 'master', offline, unlockFromCache, syncOffline, items, settings, revealUntil, account, toasts, incomingClip, pendingDevices, stepUpReq,
    unlock, lock, refreshItems, loadTrash, saveItem, toggleFavorite, trashItem, restoreItem, purgeItem, reveal,
    saveSettings, importPlainItems, submitStepUp, cancelStepUp, requestStepUp, hideSecrets, copy, sendClip,
    acceptClip, dismissClip: () => setIncomingClip(null), toast, setRevealUntil, setPendingDevices, reloadAccount,
    getVaultKey: () => vaultKey.current,
    getKeyMaterial: () => keyMaterial.current,
    setKeyMaterial: (km) => { keyMaterial.current = km; },
  }), [offline, unlockFromCache, syncOffline, unlocked, items, settings, revealUntil, account, toasts, incomingClip, pendingDevices, stepUpReq, unlock, lock,
    refreshItems, loadTrash, saveItem, toggleFavorite, trashItem, restoreItem, purgeItem, reveal, saveSettings,
    importPlainItems, submitStepUp, cancelStepUp, requestStepUp, hideSecrets, copy, sendClip, acceptClip, toast, reloadAccount]);

  return <VaultCtx.Provider value={value}>{children}</VaultCtx.Provider>;
}
