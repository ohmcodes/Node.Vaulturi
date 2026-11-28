// Mobile app state machine: server -> enroll -> login -> vault. Decrypted data lives only in memory;
// the app locks when it goes to the background and blocks screenshots (Android FLAG_SECURE).
import { useCallback, useEffect, useRef, useState } from 'react';
import { AppState, SafeAreaView, Text, View, Pressable } from 'react-native';
import { StatusBar } from 'expo-status-bar';
import * as ScreenCapture from 'expo-screen-capture';
import { decryptJSON, encryptJSON, aad, b64u, randomBytes } from '@vaulturi/crypto';
import { GET, POST, setBaseUrl, setAccessToken, getAccessToken, getBaseUrl, setApiHandlers } from './libs/api';
import { getServer, getDevice, saveRefreshToken, getRefreshToken } from './libs/storage';
import { ServerScreen, EnrollScreen, LoginScreen } from './screens/Auth';
import { VaultList, ItemDetail, copySecret } from './screens/Vault';
import { s, C, Btn, StepUpModal } from './screens/common';

const BACKGROUND_LOCK_MS = 30_000;

export default function App() {
  const [phase, setPhase] = useState('boot');
  const [device, setDevice] = useState(null);
  const [items, setItems] = useState([]);
  const [settings, setSettings] = useState({ customCategories: [], clipboardClearSeconds: 30 });
  const [open, setOpen] = useState(null);
  const [revealUntil, setRevealUntil] = useState(0);
  const [now, setNow] = useState(Date.now());
  const [stepUp, setStepUp] = useState(null);
  const [clip, setClip] = useState(null);
  const [lockReason, setLockReason] = useState('');
  const key = useRef(null);
  const ws = useRef(null);
  const bgAt = useRef(0);

  useEffect(() => {
    ScreenCapture.preventScreenCaptureAsync().catch(() => {});
  }, []);

  const boot = useCallback(async () => {
    const srv = await getServer();
    if (!srv?.serverUrl) return setPhase('server');
    setBaseUrl(srv.serverUrl);
    const d = await getDevice();
    setDevice(d);
    if (!d || d.status !== 'approved') return setPhase('enroll');
    setPhase('login');
  }, []);
  useEffect(() => { boot(); }, [boot]);

  const lock = useCallback(async (reason = '') => {
    const rt = await getRefreshToken();
    if (rt || getAccessToken()) await POST('/api/auth/logout', rt ? { refreshToken: rt } : {}, { retry: false }).catch(() => {});
    await saveRefreshToken(null);
    ws.current?.close();
    ws.current = null;
    key.current = null;
    setAccessToken(null);
    setItems([]);
    setOpen(null);
    setRevealUntil(0);
    setClip(null);
    setLockReason(reason);
    setPhase((p) => (p === 'vault' ? 'login' : p));
  }, []);

  // Lock after being in the background too long.
  useEffect(() => {
    const sub = AppState.addEventListener('change', (st) => {
      if (st !== 'active') bgAt.current = Date.now();
      else if (bgAt.current && Date.now() - bgAt.current > BACKGROUND_LOCK_MS && key.current) lock('Locked while the app was in the background.');
    });
    return () => sub.remove();
  }, [lock]);

  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  const requestStepUp = useCallback(() => new Promise((resolve, reject) => setStepUp({ resolve, reject })), []);
  useEffect(() => {
    setApiHandlers({ stepUp: requestStepUp, unauthorized: () => lock('Session ended.') });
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
      else if (msg.type === 'lock') lock('Session revoked from another device.');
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

  const onUnlocked = async ({ key: k, revealUntil: ru }) => {
    key.current = k;
    setRevealUntil(ru);
    await loadItems();
    try {
      const { settings: ct } = await GET('/api/vault/settings');
      if (ct) {
        const v = await decryptJSON(k, ct, aad.settings());
        setSettings((cur) => ({ ...cur, ...v }));
      }
    } catch { /* defaults */ }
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

  let body = null;
  if (phase === 'boot') body = <Text style={[s.muted, { padding: 24 }]}>Loading...</Text>;
  else if (phase === 'server') body = <ServerScreen onSaved={boot} />;
  else if (phase === 'enroll') body = <EnrollScreen device={device} onChanged={boot} />;
  else if (phase === 'login') body = <LoginScreen device={device} reason={lockReason} onUnlocked={onUnlocked} />;
  else if (open) {
    body = (
      <ItemDetail
        item={open}
        customCategories={settings.customCategories}
        reveal={reveal}
        onBack={() => setOpen(null)}
        clipboardSeconds={settings.clipboardClearSeconds}
        sendClip={sendClip}
        onCopied={(itemId, field) => POST('/api/vault/audit/event', { event: 'copy', itemId, field }).catch(() => {})}
      />
    );
  } else {
    body = (
      <VaultList
        items={items}
        customCategories={settings.customCategories}
        onOpen={setOpen}
        onLock={() => lock('')}
        revealLeft={Math.max(0, revealUntil - now)}
        onHide={async () => { await POST('/api/auth/step-down').catch(() => {}); setRevealUntil(0); }}
      />
    );
  }

  return (
    <SafeAreaView style={s.screen}>
      <StatusBar style="light" />
      <View style={{ flex: 1 }}>{body}</View>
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
