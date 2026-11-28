// Top-level state machine: boot -> setup | enroll | login -> vault.
import { useCallback, useEffect, useState } from 'react';
import { GET } from './libs/api.js';
import { getDevice } from './libs/deviceStore.js';
import { VaultProvider, useVault } from './libs/vault.jsx';
import Setup from './screens/Setup.jsx';
import Enroll from './screens/Enroll.jsx';
import Login from './screens/Login.jsx';
import Vault from './screens/Vault.jsx';
import Overlays from './screens/Overlays.jsx';

function Router({ lockReason }) {
  const v = useVault();
  const [phase, setPhase] = useState('boot');
  const [appName, setAppName] = useState('Vaulturi');
  const [device, setDevice] = useState(null);
  const [err, setErr] = useState('');

  const boot = useCallback(async () => {
    setErr('');
    try {
      const st = await GET('/api/setup/status', { auth: false });
      setAppName(st.appName);
      document.title = st.appName;
      if (!st.initialized) return setPhase('setup');
      const d = await getDevice();
      setDevice(d || null);
      if (!d || d.status !== 'approved') return setPhase('enroll');
      setPhase('login');
    } catch (e) {
      setErr(e.status === 403 ? 'This network is not allowed to reach the vault.' : `Cannot reach the vault server (${e.message}).`);
    }
  }, []);

  useEffect(() => {
    boot();
  }, [boot]);

  useEffect(() => {
    if (!v.unlocked && phase === 'vault') setPhase('login');
  }, [v.unlocked, phase]);

  const onUnlocked = async (session) => {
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
        </div>
      </div>
    );
  }
  if (phase === 'boot') return <div className="center muted">Loading...</div>;
  if (phase === 'setup') return <Setup appName={appName} onDone={async (s) => { await getDevice().then(setDevice); onUnlocked(s); }} />;
  if (phase === 'enroll') return <Enroll appName={appName} device={device} onApproved={() => boot()} />;
  if (phase === 'login' || !v.unlocked) return <Login appName={appName} device={device} reason={lockReason} onUnlocked={onUnlocked} />;
  return <Vault appName={appName} />;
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
