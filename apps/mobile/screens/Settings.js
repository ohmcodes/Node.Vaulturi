// Phone settings: server address, Secret Key holder mode, and this device's level.
import { useEffect, useState } from 'react';
import { ScrollView, Switch, Text, View } from 'react-native';
import { s, C, Btn, Field, Input, Header } from './common';
import { getProfile, saveProfile } from '../libs/storage';

const LEVEL = { master: 'Master (key holder)', edit: 'Can edit', view: 'Viewer' };
const SK = /^VK1-[A-Z0-9-]{20,}$/;

export default function Settings({ serverUrl, appName, device, role, onChangeServer, onBack, onSignOut }) {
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

        <View style={s.card}>
          <Text style={s.h2}>This device</Text>
          <Text style={s.muted}>Name: {device?.name}</Text>
          <Text style={s.muted}>Level: {LEVEL[role] || role}. A master device sets this in Devices.</Text>
          <Text style={s.muted}>Server: {appName} at {serverUrl}</Text>
        </View>

        <Btn title="Sign out" onPress={onSignOut} />
      </ScrollView>
    </View>
  );
}
