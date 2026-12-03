// Unlock the offline copy: master password + Secret Key, derived on this phone. No internet needed.
import { useEffect, useState } from 'react';
import { ScrollView, Text } from 'react-native';
import { s, Btn, Field, Input, Busy } from './common';
import { getProfile } from '../libs/storage';
import { unlockOffline, unlockOfflineWithKey, readCache } from '../libs/offline';
import { openWithFingerprint, hasFingerprintSeal, fingerprintAvailable } from '../libs/biometric';
import { getBioPrefs } from '../libs/storage';

export default function OfflineScreen({ device, reason, onUnlocked, onTryOnline }) {
  const [pw, setPw] = useState('');
  const [sk, setSk] = useState('');
  const [holder, setHolder] = useState(false);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [info, setInfo] = useState(null);
  const [fp, setFp] = useState(false);

  useEffect(() => {
    getProfile().then((p) => { setSk(p.secretKey || ''); setHolder(!!p.secretKey); });
    readCache().then((c) => c && setInfo({ savedAt: c.savedAt, count: c.items.length, reveal: !!c.secrets }));
    Promise.all([getBioPrefs(), hasFingerprintSeal(), fingerprintAvailable()]).then(([p, sealed, ok]) => setFp(p.offline && sealed && ok));
    return () => { setPw(''); setSk(''); };
  }, []);

  const submit = async () => {
    setErr('');
    setBusy(true);
    try {
      onUnlocked(await unlockOffline({ password: pw, secretKey: sk }));
      setPw('');
    } catch (e) {
      setErr(e.message);
      if (!holder) setSk('');
    } finally {
      setBusy(false);
    }
  };

  const withFingerprint = async () => {
    setErr('');
    setBusy(true);
    try {
      onUnlocked(await unlockOfflineWithKey(await openWithFingerprint(device.deviceId)));
    } catch (e) {
      setErr(e.message || 'Fingerprint was not accepted.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <ScrollView contentContainerStyle={s.pad} keyboardShouldPersistTaps="handled">
      <Text style={s.h1}>📴 Offline</Text>
      {!!reason && <Text style={s.muted}>{reason}</Text>}
      <Text style={s.muted}>
        No connection to your vault. Open the encrypted copy kept on this phone with your master password{holder ? '' : ' and Secret Key'}. It is read-only.
        {info ? ` Last synced ${new Date(info.savedAt).toLocaleString()}, ${info.count} items${info.reveal ? '' : ', secrets are not stored offline'}.` : ''}
      </Text>
      {fp && <Btn primary title="👆 Open with fingerprint" onPress={withFingerprint} disabled={busy} />}
      <Field label="Master password"><Input value={pw} onChangeText={setPw} secureTextEntry textContentType="password" /></Field>
      {!holder && <Field label="Secret Key (VK1-...)"><Input value={sk} onChangeText={(t) => setSk(t.toUpperCase())} style={{ fontFamily: 'monospace' }} /></Field>}
      {!!err && <Text style={s.error}>{err}</Text>}
      {busy ? <Busy label="Deriving the key (Argon2id)..." /> : <Btn primary title="Open offline copy" onPress={submit} disabled={!pw || !sk} />}
      <Btn title="Try again online" onPress={onTryOnline} disabled={busy} />
      <Text style={s.muted}>Device: {device?.name}</Text>
    </ScrollView>
  );
}
