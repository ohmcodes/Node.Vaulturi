// Top-level state machine: boot -> setup | enroll | login -> vault.
import { useCallback, useEffect, useRef, useState } from 'react';
import { isServerDown } from '@vaulturi/shared';
import { GET, setSessionId, logoutSession } from './libs/api.js';
import { pendingQuickUnlock, forgetSession } from './libs/quickUnlock.js';
import { getDevice } from './libs/deviceStore.js';
import { availableCache } from './libs/offline.js';
import { VaultProvider, useVault } from './libs/vault.jsx';
import Offline from './screens/Offline.jsx';
import Setup from './screens/Setup.jsx';
import Enroll from './screens/Enroll.jsx';
import Login from './screens/Login.jsx';
import QuickUnlock from './screens/QuickUnlock.jsx';
import Vault from './screens/Vault.jsx';
import Overlays from './screens/Overlays.jsx';

function Router({ lockReason }) {
  const v = useVault();
  const [phase, setPhase] = useState('boot');
  const [appName, setAppName] = useState('Vaulturi');
  const [device, setDevice] = useState(null);
  const [err, setErr] = useState('');
  const [quickSid, setQuickSid] = useState(null);
  const [bootReason, setBootReason] = useState(null);
  const [offlineReady, setOfflineReady] = useState(false); // a usable offline copy exists (desktop app)
  const wasOffline = useRef(false);

  const boot = useCallback(async () => {
    setErr('');
    try {
      const st = await GET('/api/setup/status', { auth: false });
      if (!st) throw new TypeError('network: no answer from the vault'); // e.g. a captive portal page
      setAppName(st.appName);
      document.title = st.appName;
      if (!st.initialized) return setPhase('setup');
      const d = await getDevice();
      setDevice(d || null);
      if (!d || d.status !== 'approved') return setPhase('enroll');
      // Same tab after a refresh: 2FA only. Past the idle limit: end that session, full login.
      const q = await pendingQuickUnlock();
      if (q?.sid) {
        setQuickSid(q.sid);
        return setPhase('quick');
      }
      if (q?.expiredSid) {
        setSessionId(q.expiredSid);
        await logoutSession();
        setSessionId(null);
        await forgetSession(q.expiredSid);
        setBootReason('idle');
      }
      setPhase('login');
    } catch (e) {
      const cache = await availableCache().catch(() => null);
      const d = cache && (await getDevice());
      if (d?.status === 'approved') {
        setOfflineReady(true);
        setDevice(d);
        setAppName(cache.appName);
        if (isServerDown(e)) return setPhase('offline');
      }
      setErr(e.status === 403 ? 'This network is not allowed to reach the vault.' : `Cannot reach the vault server (${e.message}).`);
    }
  }, []);

  useEffect(() => {
    boot();
  }, [boot]);

  // Locked while using the app: 2FA only if the session is still good, otherwise the full login.
  useEffect(() => {
    if (v.unlocked || phase !== 'vault') return;
    if (wasOffline.current) return setPhase('offline');
    pendingQuickUnlock().then((q) => {
      if (q?.sid) {
        setQuickSid(q.sid);
        setPhase('quick');
      } else setPhase('login');
    });
  }, [v.unlocked, phase]);

  // Offer the copy on the sign-in screens too: the server may go down while the app is open.
  useEffect(() => {
    if (phase === 'login' || phase === 'quick') availableCache().then((c) => setOfflineReady(!!c)).catch(() => {});
  }, [phase]);

  const onOfflineUnlocked = async (session) => {
    await v.unlockFromCache(session);
    wasOffline.current = true;
    setPhase('vault');
  };
  const goOnline = () => {
    wasOffline.current = false;
    setPhase('boot');
    v.lock('manual');
    boot();
  };
  const openOffline = offlineReady ? () => { setErr(''); setPhase('offline'); } : undefined;

  const onUnlocked = async (session) => {
    wasOffline.current = false;
    await v.unlock(session);
    setPhase('vault');
    if (session.usedRecovery) v.toast(`Signed in with a recovery code. ${session.recoveryCodesLeft} left. Move 2FA to a new authenticator in Settings.`, 'warn', 12000);
  };

  if (err) {
    return (
      <div className="center">
        <div className="card stack">
          <div className="error">{err}</div>
          <button className="btn" onClick={boot}>Retry</button>
          {openOffline && <button className="btn" onClick={openOffline}>📴 Open the offline copy</button>}
        </div>
      </div>
    );
  }
  if (phase === 'boot') return <div className="center muted">Loading...</div>;
  if (phase === 'offline' && !v.unlocked) return <Offline appName={appName} onUnlocked={onOfflineUnlocked} onRetry={() => { wasOffline.current = false; setPhase('boot'); boot(); }} />;
  if (phase === 'setup') return <Setup appName={appName} onDone={async (s) => { await getDevice().then(setDevice); onUnlocked(s); }} />;
  if (phase === 'enroll') return <Enroll appName={appName} device={device} onApproved={() => boot()} />;
  if (phase === 'quick' && !v.unlocked) {
    return <QuickUnlock appName={appName} device={device} sid={quickSid} onUnlocked={onUnlocked} onOffline={openOffline} onFullLogin={(r) => { setBootReason(r); setPhase('login'); }} />;
  }
  if (phase === 'login' || !v.unlocked) return <Login appName={appName} device={device} reason={lockReason || bootReason} onUnlocked={onUnlocked} onOffline={openOffline} />;
  return <Vault appName={appName} onGoOnline={goOnline} />;
}

export default function App() {
  const [reason, setReason] = useState(null);
  return (
    <VaultProvider onLocked={setReason}>
      <Router lockReason={reason} />
      <Overlays />
    </VaultProvider>
  );
}
