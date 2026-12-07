// Phone settings: server address, Secret Key holder mode, and this device's level.
import { useEffect, useState } from 'react';
import { ScrollView, Switch, Text, View } from 'react-native';
import { Pressable } from 'react-native';
import { s, C, Btn, Field, Input, Header } from './common';
import { DAY_CHOICES } from '../libs/offline';
import { getProfile, saveProfile } from '../libs/storage';

const LEVEL = { master: '🔑 Master (key holder)', edit: '✏️ Can edit', view: '👁 Viewer' };
const SK = /^VK1-[A-Z0-9-]{20,}$/;

export default function Settings({ serverUrl, appName, device, role, onChangeServer, onBack, onSignOut, online, offline, fingerprint }) {
  const [url, setUrl] = useState(serverUrl);
  const [urlErr, setUrlErr] = useState('');
  const [urlBusy, setUrlBusy] = useState(false);
  const [holder, setHolder] = useState(false); // Secret Key remembered on this phone
  const [sk, setSk] = useState('');
  const [skErr, setSkErr] = useState('');
  const [note, setNote] = useState('');

  useEffect(() => {
    getProfile().then((p) => setHolder(!!p.secretKey));
  }, []);

  const saveUrl = async () => {
    setUrlErr('');
    setUrlBusy(true);
    try {
      await onChangeServer(url.trim());
    } catch (e) {
      setUrlErr(e.message);
    } finally {
      setUrlBusy(false);
    }
  };

  const toggleHolder = async (on) => {
    setSkErr('');
    setNote('');
    if (!on) {
      await saveProfile({ secretKey: undefined });
      setHolder(false);
      setNote('Secret Key forgotten. You will type it at the next full sign-in.');
    } else {
      setHolder(true); // shows the field; it is stored once a valid key is saved
    }
  };

  const saveKey = async () => {
    const k = sk.trim().toUpperCase();
    if (!SK.test(k)) return setSkErr('That does not look like a Secret Key (VK1-...).');
    await saveProfile({ secretKey: k });
    setSk('');
    setNote('Secret Key saved in this phone\'s secure storage.');
  };

  return (
    <View style={{ flex: 1 }}>
      <Header title="Settings" onBack={onBack} />
      <ScrollView contentContainerStyle={[s.pad, { paddingBottom: 48 }]} keyboardShouldPersistTaps="handled">
        <View style={s.card}>
          <Text style={s.h2}>Server address</Text>
          <Text style={s.muted}>Where your vault runs. Changing it signs you out of this phone; you sign in again with your master password. If the new server does not know this phone, it asks to be approved again.</Text>
          <Field label="Address (https://...)"><Input value={url} onChangeText={setUrl} keyboardType="url" /></Field>
          {!!urlErr && <Text style={s.error}>{urlErr}</Text>}
          <Btn primary title={urlBusy ? 'Checking...' : 'Save address'} disabled={urlBusy || url.trim() === serverUrl || url.trim().length < 9} onPress={saveUrl} />
        </View>

        <View style={s.card}>
          <Text style={s.h2}>Secret Key holder</Text>
          <Text style={s.muted}>
            On: this phone keeps your Secret Key in its secure storage, so a full sign-in needs only your master password and 2FA (like the web and desktop apps when they remember it).
            Off: you type the Secret Key at every full sign-in. It never leaves the phone either way.
          </Text>
          <View style={s.row}>
            <Switch value={holder} onValueChange={toggleHolder} />
            <Text style={s.text}>{holder ? 'This phone is a key holder' : 'Ask for the Secret Key every time'}</Text>
          </View>
          {holder && (
            <>
              <Field label="Secret Key (VK1-...). Saved once; leave empty to keep the current one."><Input value={sk} onChangeText={(t) => setSk(t.toUpperCase())} style={{ fontFamily: 'monospace' }} /></Field>
              {!!skErr && <Text style={s.error}>{skErr}</Text>}
              <Btn title="Save Secret Key" disabled={!sk} onPress={saveKey} />
            </>
          )}
          {!!note && <Text style={[s.muted, { color: C.accent }]}>{note}</Text>}
        </View>

        {fingerprint && <FingerprintCard {...fingerprint} />}

        {offline && <OfflineCard {...offline} online={online} />}

        <View style={s.card}>
          <Text style={s.h2}>This device</Text>
          <Text style={s.muted}>Name: {device?.name}</Text>
          <Text style={s.text}>Level: {LEVEL[role] || role}</Text>
          <Text style={s.muted}>A master device sets this in Devices.</Text>
          <Text style={s.muted}>Server: {appName} at {serverUrl}</Text>
        </View>

        <Btn title="Sign out" onPress={onSignOut} />
      </ScrollView>
    </View>
  );
}

function Chip({ label, on, onPress }) {
  return (
    <Pressable onPress={onPress} style={{ paddingHorizontal: 12, paddingVertical: 6, borderRadius: 999, borderWidth: 1, borderColor: on ? C.accent : C.line, backgroundColor: on ? C.panel2 : 'transparent' }}>
      <Text style={{ color: on ? C.accent : C.text, fontSize: 13 }}>{label}</Text>
    </Pressable>
  );
}

/** Preferences for the optional offline copy. */
function OfflineCard({ prefs, serverMaxDays, info, online, onPrefs, onSyncNow, onWipe }) {
  const [busy, setBusy] = useState(false);
  const off = serverMaxDays === 0;
  const days = DAY_CHOICES.filter((d) => d <= (serverMaxDays || 7));
  const run = async (fn) => { setBusy(true); try { await fn(); } finally { setBusy(false); } };
  return (
    <View style={s.card}>
      <Text style={s.h2}>📴 Offline access</Text>
      <Text style={s.muted}>
        Keeps an encrypted, read-only copy of your vault on this phone for when there is no internet or your server is unreachable. It holds only data your server already keeps encrypted.
        To open it offline you type your master password{' '}and Secret Key (the 2FA code cannot be checked without internet). 10 wrong tries delete it, signing out deletes it, and so does a master device locking or revoking this phone.
      </Text>
      {off ? (
        <Text style={s.error}>Your server turned offline copies off.</Text>
      ) : (
        <>
          <View style={s.row}>
            <Switch value={prefs.enabled} onValueChange={(v) => run(() => onPrefs({ ...prefs, enabled: v }))} disabled={busy} />
            <Text style={[s.text, { flex: 1 }]}>{prefs.enabled ? 'Offline copy is on' : 'Offline copy is off'}</Text>
          </View>
          {prefs.enabled && (
            <>
              <Field label="Delete the copy after this many days without syncing">
                <View style={[s.row, { flexWrap: 'wrap' }]}>
                  {days.map((d) => <Chip key={d} label={`${d} ${d === 1 ? 'day' : 'days'}`} on={Math.min(prefs.maxAgeDays, serverMaxDays || 7) === d} onPress={() => onPrefs({ ...prefs, maxAgeDays: d })} />)}
                </View>
                <Text style={s.muted}>Your server allows at most {serverMaxDays || 7} days.</Text>
              </Field>
              <View style={s.row}>
                <Switch value={prefs.allowReveal} onValueChange={(v) => run(() => onPrefs({ ...prefs, allowReveal: v }))} disabled={busy} />
                <Text style={[s.text, { flex: 1 }]}>Also store secrets, so I can reveal them offline</Text>
              </View>
              <Text style={s.muted}>
                {prefs.allowReveal
                  ? 'Secrets are stored encrypted too. Offline reveals need no 2FA code (it cannot be checked offline), so anyone who knows your master password and Secret Key and holds this phone could read them. Switch this off to keep titles and usernames only.'
                  : 'Off: offline you see titles, usernames and other non-secret fields. Passwords and keys need a connection.'}
              </Text>
              <Text style={s.muted}>{info ? `Last synced ${new Date(info.savedAt).toLocaleString()} · ${info.count} items` : 'Not synced yet. It is created the next time you sign in online.'}</Text>
              <View style={s.row}>
                <Btn small title={busy ? 'Syncing...' : 'Sync now'} disabled={busy || !online} onPress={() => run(onSyncNow)} />
                <Btn small danger title="Delete offline copy" disabled={busy || !info} onPress={() => run(onWipe)} />
              </View>
            </>
          )}
        </>
      )}
    </View>
  );
}

/** Fingerprint: to unlock and sign in, and for the offline copy. */
function FingerprintCard({ supported, prefs, allowedByMaster, offlineOn, hasSeal, signinReady, note, onUnlock, onOffline }) {
  const [busy, setBusy] = useState(false);
  const run = async (fn, v) => { setBusy(true); try { await fn(v); } finally { setBusy(false); } };
  return (
    <View style={s.card}>
      <Text style={s.h2}>👆 Fingerprint</Text>
      {!supported ? (
        <Text style={s.muted}>This phone has no fingerprint or face unlock set up. Add one in the phone's own settings first.</Text>
      ) : (
        <>
          <Text style={s.muted}>With fingerprint on, your finger alone opens the vault, also after Sign out. Anyone who can pass this phone's fingerprint prompt gets in.</Text>

          <View style={s.row}>
            <Switch value={prefs.unlock} onValueChange={(v) => run(onUnlock, v)} disabled={busy} />
            <Text style={[s.text, { flex: 1 }]}>Use fingerprint instead of master password and 2FA</Text>
          </View>
          <Text style={s.muted}>
            To sign in, unlock and reveal secrets.
            {prefs.unlock && !allowedByMaster ? ' A master device must allow it for this phone first (Devices, Fingerprint unlock). Until then the password and 2FA code are used.' : ''}
            {prefs.unlock && allowedByMaster ? ' Allowed by a master.' : ''}
            {prefs.unlock && !signinReady ? ' To finish, sign out and sign in once with your master password.' : ''}
          </Text>

          <View style={s.row}>
            <Switch value={prefs.offline} onValueChange={(v) => run(onOffline, v)} disabled={busy || !offlineOn} />
            <Text style={[s.text, { flex: 1 }]}>Use fingerprint to open the offline copy</Text>
          </View>
          <Text style={s.muted}>
            {!offlineOn ? 'Turn on Offline access below first. ' : ''}
            Replaces typing the master password and Secret Key when you open the offline copy. {prefs.offline && !hasSeal ? 'To finish, sign out and sign in once with your master password.' : prefs.offline ? 'Ready.' : ''}
          </Text>
        </>
      )}
      {!!note && <Text style={[s.muted, { color: C.accent }]}>{note}</Text>}
    </View>
  );
}
