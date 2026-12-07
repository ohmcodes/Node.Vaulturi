// Mobile app state machine: server -> enroll -> (login | quick unlock | offline) -> vault.
// Decrypted data lives only in memory. Locking (button, inactivity, background) wipes memory but keeps
// the session, so the next unlock needs only the 2FA code. Sign-out or a rejected session wipes the
// sealed record (and the offline copy) too, and then the master password is needed again.
// Optional offline mode: an encrypted, read-only copy opened with master password + Secret Key
// (see libs/offline.js). Screenshots are blocked.
import { useCallback, useEffect, useRef, useState } from 'react';
import { AppState, BackHandler, Text, View } from 'react-native';
import { SafeAreaProvider, SafeAreaView, useSafeAreaInsets } from 'react-native-safe-area-context';
import { StatusBar } from 'expo-status-bar';
import * as ScreenCapture from 'expo-screen-capture';
import { decryptJSON, encryptJSON, aad, b64u, randomBytes } from '@vaulturi/crypto';
import { splitFields, OFFLINE_DEFAULT_PREFS } from '@vaulturi/shared';
import { GET, POST, PUT, DEL, setBaseUrl, setAccessToken, getAccessToken, getBaseUrl, setApiHandlers, isNetworkError } from './libs/api';
import { getServer, saveServer, getDevice, saveRefreshToken, getRefreshToken, getBioPrefs, saveBioPrefs } from './libs/storage';
import { fingerprintAvailable, confirmFingerprint, storeUnlockKey, removeUnlockKey, signWithFingerprint, hasFingerprintSeal, wipeFingerprintOffline, hasSignin, wipeSignin } from './libs/biometric';
import { getQuick, clearQuick } from './libs/quick';
import { getPrefs, savePrefs, readCache, writeCache, wipeCache, offlineAvailable } from './libs/offline';
import { ServerScreen, EnrollScreen, LoginScreen, QuickScreen } from './screens/Auth';
import { VaultList, ItemDetail, copySecret } from './screens/Vault';
import OfflineScreen from './screens/Offline';
import Editor from './screens/Editor';
import Settings from './screens/Settings';
import { s, C, Btn, Header, StepUpModal } from './screens/common';

const BACKGROUND_LOCK_MS = 30_000;
const DEFAULT_AUTO_LOCK_MIN = 5;

const uuid = () => {
  const b = randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
};

const mmss = (ms) => {
  const t = Math.max(0, Math.ceil(ms / 1000));
  return `${Math.floor(t / 60)}:${String(t % 60).padStart(2, '0')}`;
};

/** Bottom bar: reveal countdown (or offline state), settings, Lock, Sign out. Extra bottom padding keeps it clear of Android's own buttons. */
function Footer({ offline, revealLeft, onHide, onGoOnline, onSettings, onLock, onSignOut }) {
  const insets = useSafeAreaInsets();
  return (
    <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8, paddingHorizontal: 16, paddingTop: 12, paddingBottom: 28 + insets.bottom, backgroundColor: C.panel, borderTopColor: C.line, borderTopWidth: 1 }}>
      <Text style={[s.muted, { flex: 1 }]} numberOfLines={1}>{offline ? '📴 Offline' : revealLeft > 0 ? `👁 ${mmss(revealLeft)}` : '🔒 Secrets hidden'}</Text>
      {offline && <Btn small title="Go online" onPress={onGoOnline} />}
      {!offline && revealLeft > 0 && <Btn small title="Hide" onPress={onHide} />}
      <Btn small title="⚙" onPress={onSettings} />
      <Btn small title="Lock" onPress={onLock} />
      <Btn small title="Sign out" onPress={onSignOut} />
    </View>
  );
}

export default function App() {
  return (
    <SafeAreaProvider>
      <Main />
    </SafeAreaProvider>
  );
}

function Main() {
  const [phase, setPhase] = useState('boot'); // boot | server | enroll | login | quick | offline | vault
  const [appName, setAppName] = useState('Vaulturi');
  const [device, setDevice] = useState(null);
  const [items, setItems] = useState([]);
  const [settings, setSettings] = useState({ customCategories: [], clipboardClearSeconds: 30, autoLockMinutes: DEFAULT_AUTO_LOCK_MIN });
  const [role, setRole] = useState('edit');
  const [open, setOpen] = useState(null);
  const [editing, setEditing] = useState(null); // { item?, secret? }
  const [showSettings, setShowSettings] = useState(false);
  const [revealUntil, setRevealUntil] = useState(0);
  const [now, setNow] = useState(Date.now());
  const [stepUp, setStepUp] = useState(null);
  const [clip, setClip] = useState(null);
  const [lockReason, setLockReason] = useState('');
  // offline mode
  const [offlineMode, setOfflineMode] = useState(false); // this session runs from the offline copy
  const [offlineSecrets, setOfflineSecrets] = useState(null);
  const [offlineSavedAt, setOfflineSavedAt] = useState(0);
  const [offlineReady, setOfflineReady] = useState(false); // a usable offline copy exists
  const [prefs, setPrefs] = useState(OFFLINE_DEFAULT_PREFS);
  const [serverMaxDays, setServerMaxDays] = useState(7);
  const [cacheInfo, setCacheInfo] = useState(null);
  // fingerprint
  const [bioSupported, setBioSupported] = useState(false);
  const [bioPrefs, setBioPrefs] = useState({ unlock: false, offline: false });
  const [bioAllowed, setBioAllowed] = useState(false); // a master allowed fingerprint unlock for this phone
  const [bioSeal, setBioSeal] = useState(false);
  const [bioNote, setBioNote] = useState('');
  const [signinReady, setSigninReady] = useState(false); // fingerprint sign-in is set up

  const key = useRef(null);
  const ws = useRef(null);
  const bgAt = useRef(0);
  const lastActive = useRef(Date.now());
  const revealRef = useRef(0);
  const lastKeep = useRef(0);
  const rowsRef = useRef([]); // item rows as the server sent them (ciphertext), for the offline copy
  const vaultRef = useRef(null); // { kdf, wrappedVaultKey }
  const settingsCtRef = useRef(null);
  const maxDaysRef = useRef(7);
  const roleRef = useRef('edit');
  const offlineModeRef = useRef(false);
  offlineModeRef.current = offlineMode;
  const canEdit = !offlineMode && role !== 'view';

  useEffect(() => {
    ScreenCapture.preventScreenCaptureAsync().catch(() => {});
    getPrefs().then(setPrefs);
    Promise.all([getBioPrefs(), fingerprintAvailable(), hasFingerprintSeal()]).then(([p, ok, seal]) => { setBioPrefs(p); setBioSupported(ok); setBioSeal(seal); });
  }, []);

  const afterAuthPhase = useCallback(async () => {
    // Fingerprint sign-in set up: the sign-in screen needs only the finger, whatever the session's state.
    if ((await getBioPrefs()).unlock && (await hasSignin()) && (await fingerprintAvailable())) return 'login';
    const [q, rt] = await Promise.all([getQuick(), getRefreshToken()]);
    return q && rt ? 'quick' : 'login'; // a live session with a sealed key: 2FA only
  }, []);

  const refreshCacheInfo = useCallback(async () => {
    const c = await readCache();
    setCacheInfo(c ? { savedAt: c.savedAt, count: c.items.length } : null);
  }, []);

  const boot = useCallback(async () => {
    const srv = await getServer();
    if (!srv?.serverUrl) return setPhase('server');
    setBaseUrl(srv.serverUrl);
    const d = await getDevice();
    setDevice(d);
    let reachable = true;
    try {
      const st = await GET('/api/setup/status');
      if (!st) reachable = false; // e.g. a captive portal page instead of the vault
      if (st?.appName) setAppName(st.appName);
    } catch (e) {
      reachable = !isNetworkError(e);
    }
    if (!d || d.status !== 'approved') return setPhase('enroll');
    if (!reachable) {
      const o = await offlineAvailable();
      if (o.ok) {
        setLockReason('No connection to your vault.');
        return setPhase('offline');
      }
    }
    setPhase(await afterAuthPhase());
  }, [afterAuthPhase]);
  useEffect(() => { boot(); }, [boot]);

  useEffect(() => { if (phase === 'vault') hasSignin().then(setSigninReady); }, [phase, showSettings]);

  // Is there a usable offline copy to offer on the sign-in screens?
  useEffect(() => {
    if (['login', 'quick', 'offline'].includes(phase)) offlineAvailable().then((o) => setOfflineReady(o.ok));
  }, [phase]);

  // hard = end the session (sign out / rejected / revoked / locked by a master): master password needed
  // next time and the offline copy is deleted. soft = lock: forget everything in memory, keep the session.
  // revoked = taken away from outside: the fingerprint material goes too (a user's own Sign out keeps it).
  const lock = useCallback(async (reason = '', { hard = false, keepCopy = false, revoked = false } = {}) => {
    ws.current?.close();
    ws.current = null;
    key.current = null;
    if (hard) {
      const rt = await getRefreshToken();
      if (rt || getAccessToken()) await POST('/api/auth/logout', rt ? { refreshToken: rt } : {}, { retry: false }).catch(() => {});
      await saveRefreshToken(null);
      await clearQuick().catch(() => {});
      // A mere token expiry keeps the offline copy; sign-out and a revoked or locked device delete it.
      if (!keepCopy) {
        await wipeCache();
        setCacheInfo(null);
      }
      if (revoked) {
        await Promise.all([wipeFingerprintOffline(), wipeSignin()]);
        setBioSeal(false);
      }
    }
    setAccessToken(null);
    setItems([]);
    setOpen(null);
    setEditing(null);
    setShowSettings(false);
    setRevealUntil(0);
    setClip(null);
    setLockReason(reason);
    setOfflineSecrets(null);
    const wasOffline = offlineModeRef.current;
    setOfflineMode(false);
    const next = wasOffline && !hard ? 'offline' : hard ? 'login' : await afterAuthPhase();
    setPhase((p) => (p === 'vault' ? next : p));
  }, [afterAuthPhase]);

  // Lock after being in the background too long.
  useEffect(() => {
    const sub = AppState.addEventListener('change', (st) => {
      if (st !== 'active') bgAt.current = Date.now();
      else if (bgAt.current && Date.now() - bgAt.current > BACKGROUND_LOCK_MS && key.current) lock('Locked while the app was in the background.');
    });
    return () => sub.remove();
  }, [lock]);

  // Lock after inactivity. Every touch (including scrolling and typing) restarts the timer.
  useEffect(() => {
    const t = setInterval(() => {
      setNow(Date.now());
      const ms = Math.max(1, settings.autoLockMinutes || DEFAULT_AUTO_LOCK_MIN) * 60_000;
      if (key.current && Date.now() - lastActive.current > ms) lock('Locked after inactivity.');
    }, 1000);
    return () => clearInterval(t);
  }, [lock, settings.autoLockMinutes]);

  revealRef.current = revealUntil;
  const markActive = () => {
    const t = Date.now();
    lastActive.current = t;
    // Activity also keeps an OPEN reveal window open (the countdown), server-side, at most every 20 s.
    if (!offlineModeRef.current && revealRef.current > t && t - lastKeep.current > 20_000) {
      lastKeep.current = t;
      POST('/api/auth/keepalive').then((r) => setRevealUntil(r.revealUntil || 0)).catch(() => {});
    }
    return false; // observe only: never take over the touch
  };

  // The phone's back button goes back one screen instead of quitting the app. At the top level it
  // keeps its normal behaviour (leave the app).
  useEffect(() => {
    const sub = BackHandler.addEventListener('hardwareBackPress', () => {
      if (showSettings) { setShowSettings(false); return true; }
      if (editing) { setEditing(null); return true; }
      if (open) { setOpen(null); return true; }
      return false;
    });
    return () => sub.remove();
  }, [showSettings, editing, open]);

  const requestStepUp = useCallback(() => new Promise((resolve, reject) => setStepUp({ resolve, reject })), []);
  useEffect(() => {
    setApiHandlers({ stepUp: requestStepUp, unauthorized: (code) => lock('Session ended. Sign in again.', { hard: true, keepCopy: code === 'invalid_token', revoked: code !== 'invalid_token' }) });
  }, [requestStepUp, lock]);

  // ---- offline copy: refresh it from what the server just sent ----
  const syncOffline = useCallback(async (p) => {
    const pr = p || prefs;
    if (!pr.enabled || !maxDaysRef.current || !vaultRef.current || offlineModeRef.current) return;
    try {
      let secrets = null;
      if (pr.allowReveal && revealRef.current > Date.now()) {
        // Needs an open reveal window (right after unlocking there is one); never prompts for 2FA here.
        const r = await GET('/api/vault/secrets?for=offline', { retry: false }).catch(() => null);
        if (r) secrets = Object.fromEntries(r.items.map((i) => [i.id, i.secret]));
      }
      await writeCache({
        serverUrl: getBaseUrl(), appName, role: roleRef.current, offlineMaxDays: maxDaysRef.current,
        vault: vaultRef.current, rows: rowsRef.current, settingsCt: settingsCtRef.current, secrets,
      });
      await refreshCacheInfo();
    } catch { /* the offline copy is best effort */ }
  }, [prefs, appName, refreshCacheInfo]);

  // A new reveal window (2FA just entered) is the chance to store the latest secrets.
  const revealOpen = revealUntil > now;
  useEffect(() => {
    if (revealOpen && phase === 'vault' && rowsRef.current.length) syncOffline();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [revealOpen]);

  const loadItems = useCallback(async () => {
    const { items: rows } = await GET('/api/items');
    rowsRef.current = rows;
    const out = [];
    for (const r of rows) {
      try { out.push({ ...r, meta: await decryptJSON(key.current, r.meta, aad.itemMeta(r.id)) }); } catch { /* skip unreadable */ }
    }
    setItems(out);
    syncOffline();
  }, [syncOffline]);

  const connectSocket = useCallback(() => {
    const url = getBaseUrl().replace(/^http/, 'ws') + '/ws';
    const sock = new WebSocket(url);
    sock.onopen = () => sock.send(JSON.stringify({ type: 'auth', token: getAccessToken() }));
    sock.onmessage = async (e) => {
      const msg = JSON.parse(e.data);
      if (msg.type === 'items_changed') loadItems().catch(() => {});
      else if (msg.type === 'lock') lock('Session revoked from another device.', { hard: true, revoked: true });
      else if (msg.type === 'clip') {
        try {
          const { text } = await decryptJSON(key.current, msg.ct, aad.clip(msg.id));
          setClip({ text, from: msg.fromName, expiresAt: msg.expiresAt });
        } catch { /* ignore */ }
      }
    };
    sock.onclose = (e) => { if (key.current && e.code !== 4003 && !offlineModeRef.current) setTimeout(() => key.current && connectSocket(), 3000); };
    ws.current = sock;
  }, [loadItems, lock]);

  const onUnlocked = async ({ key: k, revealUntil: ru, vault }) => {
    key.current = k;
    lastActive.current = Date.now();
    setOfflineMode(false);
    setRevealUntil(ru);
    revealRef.current = ru;
    if (vault) vaultRef.current = vault;
    try {
      const a = await GET('/api/vault/account');
      setRole(a.role || 'edit');
      roleRef.current = a.role || 'edit';
      if (a.appName) setAppName(a.appName);
      setBioAllowed(!!a.biometric);
      maxDaysRef.current = a.offlineMaxDays ?? 7;
      setServerMaxDays(maxDaysRef.current);
    } catch { /* keep defaults */ }
    try {
      const { settings: ct } = await GET('/api/vault/settings');
      settingsCtRef.current = ct || null;
      if (ct) {
        const v = await decryptJSON(k, ct, aad.settings());
        setSettings((cur) => ({ ...cur, ...v }));
      }
    } catch { /* defaults */ }
    await loadItems();
    refreshCacheInfo();
    connectSocket();
    setPhase('vault');
  };

  // Open the offline copy: items come from the saved ciphertext, nothing from the network.
  const onOfflineUnlocked = async ({ key: k, cache }) => {
    key.current = k;
    lastActive.current = Date.now();
    const out = [];
    for (const r of cache.items) {
      try { out.push({ ...r, meta: await decryptJSON(k, r.meta, aad.itemMeta(r.id)) }); } catch { /* skip */ }
    }
    if (cache.settingsCt) {
      try {
        const st = await decryptJSON(k, cache.settingsCt, aad.settings());
        setSettings((cur) => ({ ...cur, ...st }));
      } catch { /* defaults */ }
    }
    setItems(out);
    setRole(cache.role || 'edit');
    if (cache.appName) setAppName(cache.appName);
    setOfflineSecrets(cache.secrets || null);
    setOfflineSavedAt(cache.savedAt);
    setRevealUntil(0);
    setOfflineMode(true);
    setPhase('vault');
  };

  const goOnline = async () => {
    key.current = null;
    setItems([]);
    setOpen(null);
    setShowSettings(false);
    setOfflineMode(false);
    setOfflineSecrets(null);
    setLockReason('');
    await boot();
  };

  const changeServer = async (raw) => {
    let u;
    try { u = new URL(raw); } catch { throw new Error('That is not a valid address.'); }
    if (u.protocol !== 'https:') throw new Error('The server address must start with https://');
    const old = getBaseUrl();
    setBaseUrl(u.origin);
    let st;
    try { st = await GET('/api/setup/status'); } catch { setBaseUrl(old); throw new Error('Cannot reach that server.'); }
    if (!st?.initialized) { setBaseUrl(old); throw new Error('That server has not been set up yet. Finish setup in a browser first.'); }
    setBaseUrl(old); // end the session on the OLD server first (this also deletes the offline copy)
    await lock('Server address changed. Sign in again.', { hard: true, revoked: true });
    setBaseUrl(u.origin);
    await saveServer({ serverUrl: u.origin });
    if (st.appName) setAppName(st.appName);
    setShowSettings(false);
    boot();
  };

  const reveal = async (id) => {
    if (offlineModeRef.current) {
      const ct = offlineSecrets?.[id];
      if (!ct) throw new Error('Secrets are not stored offline. Connect to the internet to reveal them.');
      return decryptJSON(key.current, ct, aad.itemSecret(id));
    }
    const { secret } = await GET(`/api/items/${id}/secret`);
    return decryptJSON(key.current, secret, aad.itemSecret(id));
  };

  const sendClip = async (text) => {
    if (offlineModeRef.current) return;
    const id = b64u(randomBytes(12));
    const ct = await encryptJSON(key.current, { text: String(text), sentAt: Date.now() }, aad.clip(id));
    ws.current?.send(JSON.stringify({ type: 'clip', id, ct }));
  };

  const saveItem = async (values) => {
    const existing = editing?.item;
    const id = existing?.id || uuid();
    const { meta, secret } = splitFields(values.category, values, settings.customCategories);
    // Keep custom fields made in the web app untouched.
    const cf = values.customFields || [];
    if (cf.length) {
      meta.customFields = cf.filter((f) => !f.secret).map(({ label, value }) => ({ label, value }));
      secret.customFields = cf.filter((f) => f.secret).map(({ label, value }) => ({ label, value }));
      if (secret.customFields.length) meta.secretFields = [...(meta.secretFields || []), 'customFields'];
      if (!meta.customFields.length) delete meta.customFields;
      if (!secret.customFields.length) delete secret.customFields;
    }
    const metaCt = await encryptJSON(key.current, meta, aad.itemMeta(id));
    const secretCt = await encryptJSON(key.current, secret, aad.itemSecret(id));
    if (existing) await PUT(`/api/items/${id}`, { meta: metaCt, secret: secretCt, revision: existing.revision });
    else await POST('/api/items', { id, meta: metaCt, secret: secretCt });
    await loadItems();
    setEditing(null);
    setOpen(null);
  };

  const openEditor = async (item, secretAlready) => {
    try {
      const secret = secretAlready || (await reveal(item.id)); // asks for 2FA when needed
      setEditing({ item, secret });
    } catch (e) {
      if (e.message !== 'cancelled') setLockReason(e.message);
    }
  };

  const deleteItem = async (id) => {
    await DEL(`/api/items/${id}`);
    await loadItems();
    setOpen(null);
  };

  // ---- offline preferences (Settings) ----
  const onOfflinePrefs = async (p) => {
    await savePrefs(p);
    setPrefs(p);
    if (!p.enabled) {
      await wipeCache();
      setCacheInfo(null);
    } else if (!offlineModeRef.current) {
      await syncOffline(p); // online: make (or trim) the copy right away
    }
  };

  // ---- fingerprint (Settings, step-up) ----
  const onBioUnlock = async (on) => {
    setBioNote('');
    if (on) {
      if (!(await confirmFingerprint('Turn on fingerprint unlock'))) return setBioNote('The fingerprint was not confirmed.');
      try {
        await storeUnlockKey(device.privateJwk);
      } catch (e) {
        return setBioNote(`Could not store the key behind your fingerprint: ${e.message}`);
      }
    } else {
      await removeUnlockKey();
      await wipeSignin();
      setSigninReady(false);
    }
    const p = { ...bioPrefs, unlock: on };
    await saveBioPrefs(p);
    setBioPrefs(p);
  };
  const onBioOffline = async (on) => {
    setBioNote('');
    if (on && !(await confirmFingerprint('Open the offline copy with your fingerprint'))) return setBioNote('The fingerprint was not confirmed.');
    if (!on) { await wipeFingerprintOffline(); setBioSeal(false); }
    const p = { ...bioPrefs, offline: on };
    await saveBioPrefs(p);
    setBioPrefs(p);
    if (on) setBioNote('Sign out and sign in once with your master password to finish.');
  };
  // Step-up (reveal) with the fingerprint instead of a 2FA code.
  const stepUpWithFingerprint = async () => {
    const ch = await POST('/api/auth/biometric/challenge', {}, { retry: false });
    const signature = await signWithFingerprint(ch.nonce, device.deviceId);
    const r = await POST('/api/auth/step-up', { biometric: { nonce: ch.nonce, signature } }, { retry: false });
    setRevealUntil(r.revealUntil);
    stepUp?.resolve();
    setStepUp(null);
  };

  let body = null;
  let header = null;
  if (phase === 'boot') body = <Text style={[s.muted, { padding: 24 }]}>Loading...</Text>;
  else if (phase === 'server') body = <ServerScreen onSaved={boot} />;
  else if (phase === 'enroll') body = <EnrollScreen device={device} onChanged={boot} />;
  else if (phase === 'login') body = <LoginScreen device={device} reason={lockReason} autoFingerprint={lockReason !== 'Signed out.'} onQuick={() => setPhase('quick')}onUnlocked={onUnlocked} offlineReady={offlineReady} onOffline={() => setPhase('offline')} />;
  else if (phase === 'quick') body = <QuickScreen device={device} reason={lockReason} onUnlocked={onUnlocked} onFullLogin={(r) => { setLockReason(r); setPhase('login'); }} offlineReady={offlineReady} onOffline={() => setPhase('offline')} />;
  else if (phase === 'offline') body = <OfflineScreen device={device} reason={lockReason} onUnlocked={onOfflineUnlocked} onTryOnline={goOnline} />;
  else if (showSettings) {
    body = (
      <Settings
        serverUrl={getBaseUrl()}
        appName={appName}
        device={device}
        role={role}
        online={!offlineMode}
        onChangeServer={changeServer}
        onBack={() => setShowSettings(false)}
        onSignOut={() => lock('Signed out.', { hard: true })}
        fingerprint={{ supported: bioSupported, prefs: bioPrefs, allowedByMaster: bioAllowed, offlineOn: prefs.enabled, hasSeal: bioSeal, signinReady, note: bioNote, onUnlock: onBioUnlock, onOffline: onBioOffline }}
        offline={{ prefs, serverMaxDays, info: cacheInfo, onPrefs: onOfflinePrefs, onSyncNow: () => syncOffline(), onWipe: async () => { await wipeCache(); setCacheInfo(null); } }}
      />
    );
  } else if (editing) {
    body = (
      <Editor
        item={editing.item}
        secret={editing.secret}
        customCategories={settings.customCategories}
        onCancel={() => setEditing(null)}
        onSave={saveItem}
      />
    );
  } else if (open) {
    const current = items.find((i) => i.id === open.id) || open;
    body = (
      <ItemDetail
        key={current.id}
        item={current}
        customCategories={settings.customCategories}
        reveal={reveal}
        onBack={() => setOpen(null)}
        clipboardSeconds={settings.clipboardClearSeconds}
        sendClip={sendClip}
        canEdit={canEdit}
        onEdit={(secret) => openEditor(current, secret)}
        onDelete={() => deleteItem(current.id)}
        onCopied={(itemId, field) => !offlineMode && POST('/api/vault/audit/event', { event: 'copy', itemId, field }).catch(() => {})}
      />
    );
  } else {
    header = (
      <Header title={appName}>
        {canEdit && <Btn small primary title="+ New" onPress={() => setEditing({})} />}
      </Header>
    );
    body = (
      <View style={{ flex: 1 }}>
        {offlineMode && (
          <View style={{ backgroundColor: C.panel2, paddingHorizontal: 16, paddingVertical: 8, borderBottomColor: C.line, borderBottomWidth: 1 }}>
            <Text style={[s.muted, { color: C.warn }]}>📴 Offline, read-only. Copy from {new Date(offlineSavedAt).toLocaleString()}.{offlineSecrets ? '' : ' Secrets are not stored offline.'}</Text>
          </View>
        )}
        <VaultList items={items} customCategories={settings.customCategories} onOpen={setOpen} />
      </View>
    );
  }
  if (!header && ['boot', 'server', 'enroll', 'login', 'quick', 'offline'].includes(phase)) header = <Header title={appName} />;

  return (
    <SafeAreaView style={s.screen} edges={['top', 'left', 'right', 'bottom']}>
      <StatusBar style="light" backgroundColor={C.panel} />
      <View style={{ flex: 1 }} onStartShouldSetResponderCapture={markActive} onMoveShouldSetResponderCapture={markActive}>
        {header}
        <View style={{ flex: 1 }}>{body}</View>
        {phase === 'vault' && !editing && !showSettings && (
          <Footer
            offline={offlineMode}
            revealLeft={revealUntil - now}
            onHide={async () => { await POST('/api/auth/step-down').catch(() => {}); setRevealUntil(0); }}
            onGoOnline={goOnline}
            onSettings={() => setShowSettings(true)}
            onLock={() => lock('')}
            onSignOut={() => lock('Signed out.', { hard: true })}
          />
        )}
      </View>
      {clip && clip.expiresAt > now && (
        <View style={[s.card, { position: 'absolute', left: 12, right: 12, bottom: 24, borderColor: C.accent }]}>
          <Text style={s.h2}>📲 Clip from {clip.from}</Text>
          <View style={s.row}>
            <Btn primary title="Copy" onPress={async () => { await copySecret(clip.text, settings.clipboardClearSeconds); setClip(null); }} />
            <Btn title="Dismiss" onPress={() => setClip(null)} />
          </View>
        </View>
      )}
      <StepUpModal
        visible={!!stepUp}
        onFingerprint={bioPrefs.unlock && bioSupported && bioAllowed && !offlineMode ? stepUpWithFingerprint : null}
        onCancel={() => { stepUp?.reject(new Error('cancelled')); setStepUp(null); }}
        onSubmit={async (otp) => {
          const r = await POST('/api/auth/step-up', { otp }, { retry: false });
          setRevealUntil(r.revealUntil);
          stepUp?.resolve();
          setStepUp(null);
        }}
      />
    </SafeAreaView>
  );
}
