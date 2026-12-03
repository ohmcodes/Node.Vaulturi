// Mobile app state machine: server -> enroll -> (login | quick unlock) -> vault.
// Decrypted data lives only in memory. Locking (button, inactivity, background) wipes memory but keeps
// the session, so the next unlock needs only the 2FA code. Sign-out or a rejected session wipes the
// sealed record too, and then the master password is needed again. Screenshots are blocked.
import { useCallback, useEffect, useRef, useState } from 'react';
import { AppState, BackHandler, Text, View } from 'react-native';
import { SafeAreaProvider, SafeAreaView, useSafeAreaInsets } from 'react-native-safe-area-context';
import { StatusBar } from 'expo-status-bar';
import * as ScreenCapture from 'expo-screen-capture';
import { decryptJSON, encryptJSON, aad, b64u, randomBytes } from '@vaulturi/crypto';
import { splitFields } from '@vaulturi/shared';
import { GET, POST, PUT, DEL, setBaseUrl, setAccessToken, getAccessToken, getBaseUrl, setApiHandlers } from './libs/api';
import { getServer, saveServer, getDevice, saveRefreshToken, getRefreshToken } from './libs/storage';
import { getQuick, clearQuick } from './libs/quick';
import { ServerScreen, EnrollScreen, LoginScreen, QuickScreen } from './screens/Auth';
import { VaultList, ItemDetail, copySecret } from './screens/Vault';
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

/** Bottom bar: reveal countdown, settings, Lock, Sign out. Extra bottom padding keeps it clear of Android's own buttons. */
function Footer({ revealLeft, onHide, onSettings, onLock, onSignOut }) {
  const insets = useSafeAreaInsets();
  return (
    <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8, paddingHorizontal: 16, paddingTop: 12, paddingBottom: 28 + insets.bottom, backgroundColor: C.panel, borderTopColor: C.line, borderTopWidth: 1 }}>
      <Text style={[s.muted, { flex: 1 }]} numberOfLines={1}>{revealLeft > 0 ? `👁 ${mmss(revealLeft)}` : '🔒 Secrets hidden'}</Text>
      {revealLeft > 0 && <Btn small title="Hide" onPress={onHide} />}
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
  const [phase, setPhase] = useState('boot'); // boot | server | enroll | login | quick | vault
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
  const key = useRef(null);
  const ws = useRef(null);
  const bgAt = useRef(0);
  const lastActive = useRef(Date.now());
  const revealRef = useRef(0);
  const lastKeep = useRef(0);
  const canEdit = role !== 'view';

  useEffect(() => {
    ScreenCapture.preventScreenCaptureAsync().catch(() => {});
  }, []);

  const afterAuthPhase = useCallback(async () => {
    const [q, rt] = await Promise.all([getQuick(), getRefreshToken()]);
    return q && rt ? 'quick' : 'login'; // a live session with a sealed key: 2FA only
  }, []);

  const boot = useCallback(async () => {
    const srv = await getServer();
    if (!srv?.serverUrl) return setPhase('server');
    setBaseUrl(srv.serverUrl);
    GET('/api/setup/status').then((st) => st?.appName && setAppName(st.appName)).catch(() => {});
    const d = await getDevice();
    setDevice(d);
    if (!d || d.status !== 'approved') return setPhase('enroll');
    setPhase(await afterAuthPhase());
  }, [afterAuthPhase]);
  useEffect(() => { boot(); }, [boot]);

  // hard = end the session (sign out / rejected / revoked): master password needed next time.
  // soft = lock: forget everything in memory, keep the session, 2FA only next time.
  const lock = useCallback(async (reason = '', { hard = false } = {}) => {
    ws.current?.close();
    ws.current = null;
    key.current = null;
    if (hard) {
      const rt = await getRefreshToken();
      if (rt || getAccessToken()) await POST('/api/auth/logout', rt ? { refreshToken: rt } : {}, { retry: false }).catch(() => {});
      await saveRefreshToken(null);
      await clearQuick().catch(() => {});
    }
    setAccessToken(null);
    setItems([]);
    setOpen(null);
    setEditing(null);
    setShowSettings(false);
    setRevealUntil(0);
    setClip(null);
    setLockReason(reason);
    const next = hard ? 'login' : await afterAuthPhase();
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
    if (revealRef.current > t && t - lastKeep.current > 20_000) {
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
    setApiHandlers({ stepUp: requestStepUp, unauthorized: () => lock('Session ended. Sign in again.', { hard: true }) });
  }, [requestStepUp, lock]);

  const loadItems = useCallback(async () => {
    const { items: rows } = await GET('/api/items');
    const out = [];
    for (const r of rows) {
      try { out.push({ ...r, meta: await decryptJSON(key.current, r.meta, aad.itemMeta(r.id)) }); } catch { /* skip unreadable */ }
    }
    setItems(out);
  }, []);

  const connectSocket = useCallback(() => {
    const url = getBaseUrl().replace(/^http/, 'ws') + '/ws';
    const sock = new WebSocket(url);
    sock.onopen = () => sock.send(JSON.stringify({ type: 'auth', token: getAccessToken() }));
    sock.onmessage = async (e) => {
      const msg = JSON.parse(e.data);
      if (msg.type === 'items_changed') loadItems().catch(() => {});
      else if (msg.type === 'lock') lock('Session revoked from another device.', { hard: true });
      else if (msg.type === 'clip') {
        try {
          const { text } = await decryptJSON(key.current, msg.ct, aad.clip(msg.id));
          setClip({ text, from: msg.fromName, expiresAt: msg.expiresAt });
        } catch { /* ignore */ }
      }
    };
    sock.onclose = (e) => { if (key.current && e.code !== 4003) setTimeout(() => key.current && connectSocket(), 3000); };
    ws.current = sock;
  }, [loadItems, lock]);

  const changeServer = async (raw) => {
    let u;
    try { u = new URL(raw); } catch { throw new Error('That is not a valid address.'); }
    if (u.protocol !== 'https:') throw new Error('The server address must start with https://');
    const old = getBaseUrl();
    setBaseUrl(u.origin);
    let st;
    try { st = await GET('/api/setup/status'); } catch { setBaseUrl(old); throw new Error('Cannot reach that server.'); }
    if (!st?.initialized) { setBaseUrl(old); throw new Error('That server has not been set up yet. Finish setup in a browser first.'); }
    setBaseUrl(old); // end the session on the OLD server first
    await lock('Server address changed. Sign in again.', { hard: true });
    setBaseUrl(u.origin);
    await saveServer({ serverUrl: u.origin });
    if (st.appName) setAppName(st.appName);
    setShowSettings(false);
    boot();
  };

  const onUnlocked = async ({ key: k, revealUntil: ru }) => {
    key.current = k;
    lastActive.current = Date.now();
    setRevealUntil(ru);
    await loadItems();
    try {
      const { settings: ct } = await GET('/api/vault/settings');
      if (ct) {
        const v = await decryptJSON(k, ct, aad.settings());
        setSettings((cur) => ({ ...cur, ...v }));
      }
    } catch { /* defaults */ }
    GET('/api/vault/account').then((a) => { setRole(a.role || 'edit'); if (a.appName) setAppName(a.appName); }).catch(() => {});
    connectSocket();
    setPhase('vault');
  };

  const reveal = async (id) => {
    const { secret } = await GET(`/api/items/${id}/secret`);
    return decryptJSON(key.current, secret, aad.itemSecret(id));
  };

  const sendClip = async (text) => {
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

  let body = null;
  let header = null;
  if (phase === 'boot') body = <Text style={[s.muted, { padding: 24 }]}>Loading...</Text>;
  else if (phase === 'server') body = <ServerScreen onSaved={boot} />;
  else if (phase === 'enroll') body = <EnrollScreen device={device} onChanged={boot} />;
  else if (phase === 'login') body = <LoginScreen device={device} reason={lockReason} onUnlocked={onUnlocked} />;
  else if (phase === 'quick') body = <QuickScreen device={device} reason={lockReason} onUnlocked={onUnlocked} onFullLogin={(r) => { setLockReason(r); setPhase('login'); }} />;
  else if (showSettings) {
    body = (
      <Settings
        serverUrl={getBaseUrl()}
        appName={appName}
        device={device}
        role={role}
        onChangeServer={changeServer}
        onBack={() => setShowSettings(false)}
        onSignOut={() => lock('Signed out.', { hard: true })}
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
        onCopied={(itemId, field) => POST('/api/vault/audit/event', { event: 'copy', itemId, field }).catch(() => {})}
      />
    );
  } else {
    header = (
      <Header title={appName}>
        {canEdit && <Btn small primary title="+ New" onPress={() => setEditing({})} />}
      </Header>
    );
    body = <VaultList items={items} customCategories={settings.customCategories} onOpen={setOpen} />;
  }
  if (!header && ['boot', 'server', 'enroll', 'login', 'quick'].includes(phase)) header = <Header title={appName} />;

  return (
    <SafeAreaView style={s.screen} edges={['top', 'left', 'right', 'bottom']}>
      <StatusBar style="light" backgroundColor={C.panel} />
      <View style={{ flex: 1 }} onStartShouldSetResponderCapture={markActive} onMoveShouldSetResponderCapture={markActive}>
        {header}
        <View style={{ flex: 1 }}>{body}</View>
        {phase === 'vault' && !editing && !showSettings && (
          <Footer
            revealLeft={revealUntil - now}
            onHide={async () => { await POST('/api/auth/step-down').catch(() => {}); setRevealUntil(0); }}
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
