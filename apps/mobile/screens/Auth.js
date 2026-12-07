// Server address -> device enrollment (pending approval) -> login.
import { useEffect, useRef, useState } from 'react';
import { Platform, ScrollView, Text, View, Switch } from 'react-native';
import { generateDeviceKeyPair, exportPublicJwk, deriveMasterKeys, unwrapVaultKey, signLogin, signBiometric } from '@vaulturi/crypto';
import { POST, GET, setBaseUrl, setAccessToken, refresh, isNetworkError } from '../libs/api';
import { saveServer, saveDevice, forgetDevice, getProfile, saveProfile, saveRefreshToken, getRefreshToken } from '../libs/storage';
import { rememberQuick, openQuick, getQuick, clearQuick } from '../libs/quick';
import { getBioPrefs } from '../libs/storage';
import { fingerprintAvailable, signWithFingerprint, sealForFingerprint, storeSignin, hasSignin, readSignin, wipeSignin, wipeFingerprintOffline } from '../libs/biometric';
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

export function LoginScreen({ device, reason, onUnlocked, offlineReady, onOffline, autoFingerprint, onQuick }) {
  const [fp, setFp] = useState(false); // fingerprint sign-in is set up on this phone
  const tried = useRef(false);
  const [username, setUsername] = useState('');
  const [pw, setPw] = useState('');
  const [sk, setSk] = useState('');
  const [rememberSk, setRememberSk] = useState(true);
  const [remembered, setRemembered] = useState(false); // Secret Key already stored on this phone
  const [otp, setOtp] = useState('');
  const [err, setErr] = useState('');
  const [stage, setStage] = useState('');

  useEffect(() => {
    getProfile().then((p) => {
      setUsername(p.username || '');
      setSk(p.secretKey || '');
      setRemembered(!!p.secretKey);
    });
    return () => { setPw(''); setSk(''); }; // nothing sensitive lingers in this screen's state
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
      await saveProfile({ username, secretKey: remembered || rememberSk ? sk : undefined });
      await rememberQuick({ sid: r.sid, share: r.unlockShare, encKey, wrappedVaultKey: r.vault.wrappedVaultKey }); // next unlock: 2FA only
      // If the user chose fingerprint for the offline copy, seal the vault key behind the fingerprint now
      // (only a full sign-in has the key material for it). Never blocks the sign-in.
      const bio = await getBioPrefs();
      if (bio.offline) await sealForFingerprint({ encKey, wrappedVaultKey: r.vault.wrappedVaultKey, deviceId: device.deviceId }).catch(() => {});
      // Fingerprint ticked: from now on the fingerprint alone signs in, also after Sign out.
      if (bio.unlock) await storeSignin({ username, authKey, encKey, wrappedVaultKey: r.vault.wrappedVaultKey, deviceId: device.deviceId }).catch(() => {});
      setPw('');
      onUnlocked({ key, revealUntil: r.revealUntil, vault: r.vault });
    } catch (e) {
      if (e.code === 'device_not_approved') await removed();
      else setErr(isNetworkError(e) ? 'No connection to your vault.' : e.message);
      setOtp('');
    } finally {
      setStage('');
    }
  };

  const removed = async () => {
    await Promise.all([wipeSignin(), wipeFingerprintOffline()]);
    await forgetDevice();
    setErr('This device was removed from the whitelist.');
  };

  // Fingerprint alone: no master password, no 2FA code.
  const fingerprint = async () => {
    setErr('');
    try {
      setStage('Waiting for your fingerprint...');
      const { username: user, authKey, key } = await readSignin(device.deviceId);
      setStage('Signing in...');
      const ch = await POST('/api/auth/challenge', { deviceId: device.deviceId });
      const priv = await subtle().importKey('jwk', device.privateJwk, ALG, false, ['sign']);
      const signature = await signLogin(priv, ch.nonce, device.deviceId);
      const biometric = { signature: await signBiometric(priv, ch.nonce, device.deviceId) };
      const old = await getRefreshToken();
      const r = await POST('/api/auth/login', { username: user, authKey, biometric, deviceId: device.deviceId, nonce: ch.nonce, signature, client: 'app' });
      // End the session this one replaces, then keep the new one.
      if (old) await POST('/api/auth/logout', { refreshToken: old }, { retry: false }).catch(() => {});
      await clearQuick().catch(() => {});
      setAccessToken(r.accessToken);
      await saveRefreshToken(r.refreshToken);
      onUnlocked({ key, revealUntil: r.revealUntil, vault: r.vault });
    } catch (e) {
      if (e.code === 'device_not_approved') await removed();
      else if (e.code === 'biometric_not_allowed') {
        await wipeSignin();
        setFp(false);
        setErr(e.message);
        if ((await getQuick()) && (await getRefreshToken())) onQuick?.();
      } else if (e.code === 'invalid_credentials') {
        await wipeSignin(); // the master password was changed elsewhere
        setFp(false);
        setErr('Your sign-in details changed. Sign in with your master password once.');
      } else setErr(isNetworkError(e) ? 'No connection to your vault.' : e.message || 'Fingerprint was not accepted.');
    } finally {
      setStage('');
    }
  };

  useEffect(() => {
    (async () => {
      const [prefs, ok, sealed] = await Promise.all([getBioPrefs(), fingerprintAvailable(), hasSignin()]);
      const on = prefs.unlock && ok && sealed;
      setFp(on);
      if (on && autoFingerprint && !tried.current) { tried.current = true; fingerprint(); }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <ScrollView contentContainerStyle={s.pad} keyboardShouldPersistTaps="handled">
      <Text style={s.h1}>Sign in</Text>
      {!!reason && <Text style={s.muted}>{reason}</Text>}
      {fp && <Btn primary title="👆 Sign in with fingerprint" onPress={fingerprint} disabled={!!stage} />}
      {fp && <Text style={s.muted}>Or use your master password:</Text>}
      <Field label="Username"><Input value={username} onChangeText={setUsername} textContentType="username" /></Field>
      <Field label="Master password"><Input value={pw} onChangeText={setPw} secureTextEntry textContentType="password" /></Field>
      {remembered ? (
        <View style={s.row}>
          <Text style={[s.muted, { flex: 1 }]}>Secret Key remembered on this phone ({sk.slice(0, 10)}...)</Text>
          <Btn small title="Forget" onPress={async () => { await saveProfile({ secretKey: undefined }); setSk(''); setRemembered(false); }} />
        </View>
      ) : (
        <>
          <Field label="Secret Key (VK1-...). Needed once per device."><Input value={sk} onChangeText={(t) => setSk(t.toUpperCase())} style={{ fontFamily: 'monospace' }} /></Field>
          <View style={s.row}>
            <Switch value={rememberSk} onValueChange={setRememberSk} />
            <Text style={[s.muted, { flex: 1 }]}>Remember the Secret Key in this phone's secure storage, so I only type it once</Text>
          </View>
        </>
      )}
      <Field label="2FA code"><OtpField value={otp} onChange={setOtp} /></Field>
      {!!err && <Text style={s.error}>{err}</Text>}
      {stage ? <Busy label={stage} /> : <Btn title="Unlock" primary onPress={submit} disabled={!pw || !sk || !username || otp.length !== 6} />}
      {offlineReady && <Btn title="📴 No internet? Open the offline copy" onPress={onOffline} disabled={!!stage} />}
      <Text style={s.muted}>Device: {device.name}</Text>
    </ScrollView>
  );
}

/**
 * After a lock: 2FA code only. The server releases this session's share for a valid code and the
 * phone opens its sealed vault key. If the session ended or went idle too long, fall back to the full
 * sign-in (master password + 2FA).
 */
export function QuickScreen({ device, reason, onUnlocked, onFullLogin, offlineReady, onOffline }) {
  const [otp, setOtp] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [fp, setFp] = useState(false); // fingerprint unlock is switched on here and the phone can do it
  const tried = useRef(false);

  const fullLogin = async (msg) => {
    await clearQuick().catch(() => {});
    await saveRefreshToken(null);
    setAccessToken(null);
    onFullLogin(msg);
  };

  // factor: () => Promise<body for POST /api/auth/quick-unlock>
  const run = async (factor) => {
    if (busy) return;
    setErr('');
    setBusy(true);
    try {
      if (!(await refresh())) return await fullLogin('Your session ended. Sign in again.');
      const r = await POST('/api/auth/quick-unlock', await factor(), { retry: false });
      const key = await openQuick(r.share);
      onUnlocked({ key, revealUntil: r.revealUntil, vault: r.vault });
    } catch (e) {
      if (['quick_unlock_unavailable', 'session_revoked', 'device_not_approved', 'invalid_token', 'device_locked'].includes(e.code) || e.message === 'quick unlock data missing') {
        await fullLogin('Sign in again with your master password.');
      } else if (e.code === 'biometric_not_allowed') {
        setErr('A master device has not allowed fingerprint unlock for this phone. Use your 2FA code.');
      } else {
        setErr(isNetworkError(e) ? 'No connection to your vault.' : e.message);
        setOtp('');
      }
    } finally {
      setBusy(false);
    }
  };

  const submit = (code) => code.length === 6 && run(async () => ({ otp: code }));
  const fingerprint = () => run(async () => {
    const ch = await POST('/api/auth/biometric/challenge', {}, { retry: false });
    return { biometric: { nonce: ch.nonce, signature: await signWithFingerprint(ch.nonce, device.deviceId) } };
  });

  useEffect(() => {
    (async () => {
      const [prefs, ok] = await Promise.all([getBioPrefs(), fingerprintAvailable()]);
      const on = prefs.unlock && ok;
      setFp(on);
      if (on && !tried.current) { tried.current = true; fingerprint(); } // offer it straight away
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (otp.length === 6) submit(otp);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [otp]);

  return (
    <ScrollView contentContainerStyle={s.pad} keyboardShouldPersistTaps="handled">
      <Text style={s.h1}>Locked</Text>
      {!!reason && <Text style={s.muted}>{reason}</Text>}
      <Text style={s.muted}>Enter your 2FA code to unlock. Your master password is only needed when you sign in on a new session.</Text>
      <Field label="2FA code"><OtpField value={otp} onChange={setOtp} /></Field>
      {!!err && <Text style={s.error}>{err}</Text>}
      {busy ? <Busy label="Unlocking..." /> : <Btn title="Unlock" primary onPress={() => submit(otp)} disabled={otp.length !== 6} />}
      {fp && <Btn title="👆 Unlock with fingerprint" onPress={fingerprint} disabled={busy} />}
      {offlineReady && <Btn title="📴 No internet? Open the offline copy" onPress={onOffline} disabled={busy} />}
      <Btn title="Use master password instead" onPress={() => fullLogin('')} disabled={busy} />
      <Text style={s.muted}>Device: {device.name}</Text>
    </ScrollView>
  );
}
