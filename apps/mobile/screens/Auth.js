// Server address -> device enrollment (pending approval) -> login.
import { useEffect, useState } from 'react';
import { Platform, ScrollView, Text, View, Switch } from 'react-native';
import { generateDeviceKeyPair, exportPublicJwk, deriveMasterKeys, unwrapVaultKey, signLogin } from '@vaulturi/crypto';
import { POST, GET, setBaseUrl, setAccessToken } from '../libs/api';
import { saveServer, saveDevice, forgetDevice, getProfile, saveProfile, saveRefreshToken } from '../libs/storage';
import { s, Btn, Field, Input, OtpField, Busy, C } from './common';

const subtle = () => globalThis.crypto.subtle;
const ALG = { name: 'ECDSA', namedCurve: 'P-256' };

export function ServerScreen({ onSaved }) {
  const [url, setUrl] = useState('https://');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const save = async () => {
    setErr('');
    setBusy(true);
    try {
      const u = new URL(url.trim());
      if (u.protocol !== 'https:') throw new Error('The server address must start with https://');
      setBaseUrl(u.origin);
      const st = await GET('/api/setup/status');
      if (!st.initialized) throw new Error('This vault has not been set up yet. Finish setup in a browser first.');
      await saveServer({ serverUrl: u.origin });
      onSaved(u.origin);
    } catch (e) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <ScrollView contentContainerStyle={s.pad}>
      <Text style={s.h1}>Connect to your vault</Text>
      <Text style={s.muted}>Enter your self-hosted server address.</Text>
      <Field label="Server address"><Input value={url} onChangeText={setUrl} keyboardType="url" /></Field>
      {!!err && <Text style={s.error}>{err}</Text>}
      {busy ? <Busy label="Checking..." /> : <Btn title="Continue" primary onPress={save} />}
    </ScrollView>
  );
}

export function EnrollScreen({ device, onChanged }) {
  const [name, setName] = useState(`${Platform.OS === 'ios' ? 'iPhone' : 'Android phone'}`);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const pending = device?.status === 'pending';

  useEffect(() => {
    if (!pending) return undefined;
    const t = setInterval(async () => {
      try {
        const r = await POST('/api/devices/status', { deviceId: device.deviceId });
        if (r.status === 'approved') {
          await saveDevice({ ...device, status: 'approved' });
          onChanged();
        }
      } catch (e) {
        if (e.status === 404) { await forgetDevice(); onChanged(); }
      }
    }, 4000);
    return () => clearInterval(t);
  }, [pending, device, onChanged]);

  const enroll = async () => {
    setErr('');
    setBusy(true);
    try {
      // Extractable so we can store it in the OS keystore (SecureStore); it never leaves the phone.
      const kp = await generateDeviceKeyPair(true);
      const publicJwk = await exportPublicJwk(kp.publicKey);
      const privateJwk = await subtle().exportKey('jwk', kp.privateKey);
      const r = await POST('/api/devices/enroll', { name, platform: Platform.OS === 'ios' ? 'ios' : 'android', publicJwk });
      await saveDevice({ deviceId: r.deviceId, name, status: 'pending', fingerprint: r.fingerprint, privateJwk, publicJwk });
      onChanged();
    } catch (e) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <ScrollView contentContainerStyle={s.pad}>
      {!pending ? (
        <>
          <Text style={s.h1}>New device</Text>
          <Text style={s.muted}>Only whitelisted devices can open the vault. This phone creates its own key and asks to join.</Text>
          <Field label="Device name"><Input value={name} onChangeText={setName} maxLength={64} /></Field>
          {!!err && <Text style={s.error}>{err}</Text>}
          {busy ? <Busy label="Creating device key..." /> : <Btn title="Request access" primary onPress={enroll} disabled={!name} />}
        </>
      ) : (
        <>
          <Text style={s.h1}>Waiting for approval</Text>
          <Text style={s.muted}>On a trusted device open Devices and approve "{device.name}". The fingerprint must match:</Text>
          <Text style={[s.mono, { fontSize: 24, color: C.accent, letterSpacing: 2 }]}>{device.fingerprint}</Text>
          <Busy label="This screen continues on its own once approved." />
          <Btn title="Cancel request" onPress={async () => { await forgetDevice(); onChanged(); }} />
        </>
      )}
    </ScrollView>
  );
}

export function LoginScreen({ device, reason, onUnlocked }) {
  const [username, setUsername] = useState('');
  const [pw, setPw] = useState('');
  const [sk, setSk] = useState('');
  const [rememberSk, setRememberSk] = useState(true);
  const [otp, setOtp] = useState('');
  const [err, setErr] = useState('');
  const [stage, setStage] = useState('');

  useEffect(() => {
    getProfile().then((p) => {
      setUsername(p.username || '');
      setSk(p.secretKey || '');
    });
  }, []);

  const submit = async () => {
    setErr('');
    try {
      setStage('Fetching parameters...');
      const pre = await POST('/api/auth/prelogin', { username });
      setStage('Deriving keys (Argon2id, 64 MiB)...');
      const { encKey, authKey } = await deriveMasterKeys({ password: pw, secretKey: sk, salt: pre.salt, params: pre.params });
      setStage('Signing device challenge...');
      const ch = await POST('/api/auth/challenge', { deviceId: device.deviceId });
      const priv = await subtle().importKey('jwk', device.privateJwk, ALG, false, ['sign']);
      const signature = await signLogin(priv, ch.nonce, device.deviceId);
      setStage('Signing in...');
      const r = await POST('/api/auth/login', { username, authKey, otp, deviceId: device.deviceId, nonce: ch.nonce, signature, client: 'app' });
      const key = await unwrapVaultKey(encKey, r.vault.wrappedVaultKey);
      setAccessToken(r.accessToken);
      await saveRefreshToken(r.refreshToken);
      await saveProfile({ username, secretKey: rememberSk ? sk : undefined });
      setPw('');
      onUnlocked({ key, revealUntil: r.revealUntil });
    } catch (e) {
      if (e.code === 'device_not_approved') { await forgetDevice(); setErr('This device was removed from the whitelist.'); }
      else setErr(e.message);
      setOtp('');
    } finally {
      setStage('');
    }
  };

  return (
    <ScrollView contentContainerStyle={s.pad} keyboardShouldPersistTaps="handled">
      <Text style={s.h1}>Unlock vault</Text>
      {!!reason && <Text style={s.muted}>{reason}</Text>}
      <Field label="Username"><Input value={username} onChangeText={setUsername} textContentType="username" /></Field>
      <Field label="Master password"><Input value={pw} onChangeText={setPw} secureTextEntry textContentType="password" /></Field>
      <Field label="Secret Key (VK1-...)"><Input value={sk} onChangeText={(t) => setSk(t.toUpperCase())} style={{ fontFamily: 'monospace' }} /></Field>
      <View style={s.row}>
        <Switch value={rememberSk} onValueChange={setRememberSk} />
        <Text style={s.muted}>Remember Secret Key in this phone's secure storage</Text>
      </View>
      <Field label="2FA code"><OtpField value={otp} onChange={setOtp} /></Field>
      {!!err && <Text style={s.error}>{err}</Text>}
      {stage ? <Busy label={stage} /> : <Btn title="Unlock" primary onPress={submit} disabled={!pw || !sk || !username || otp.length !== 6} />}
      <Text style={s.muted}>Device: {device.name}</Text>
    </ScrollView>
  );
}
