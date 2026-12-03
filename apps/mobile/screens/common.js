import { useState } from 'react';
import { Image, Modal, Pressable, StyleSheet, Text, TextInput, View, ActivityIndicator } from 'react-native';

export const C = {
  bg: '#0b1120', panel: '#111a2e', panel2: '#16213a', line: '#22304d', text: '#e5ecf6', muted: '#8ea0bf',
  accent: '#14b8a6', ink: '#04231f', danger: '#f87171', warn: '#fbbf24',
};

export const s = StyleSheet.create({
  screen: { flex: 1, backgroundColor: C.bg },
  pad: { padding: 16, gap: 12 },
  card: { backgroundColor: C.panel, borderColor: C.line, borderWidth: 1, borderRadius: 14, padding: 16, gap: 12 },
  h1: { color: C.text, fontSize: 22, fontWeight: '700' },
  h2: { color: C.text, fontSize: 17, fontWeight: '600' },
  text: { color: C.text, fontSize: 15 },
  muted: { color: C.muted, fontSize: 13 },
  mono: { color: C.text, fontFamily: 'monospace', fontSize: 15 },
  label: { color: C.muted, fontSize: 12, marginBottom: 4 },
  input: { borderColor: C.line, borderWidth: 1, borderRadius: 8, padding: 10, color: C.text, backgroundColor: C.bg, fontSize: 15 },
  otp: { textAlign: 'center', letterSpacing: 8, fontSize: 24, fontFamily: 'monospace' },
  btn: { borderColor: C.line, borderWidth: 1, backgroundColor: C.panel2, borderRadius: 8, paddingVertical: 10, paddingHorizontal: 14, alignItems: 'center' },
  btnPrimary: { backgroundColor: C.accent, borderColor: C.accent },
  btnText: { color: C.text, fontWeight: '600' },
  btnTextPrimary: { color: C.ink },
  row: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  error: { color: C.danger },
});

export function Btn({ title, onPress, primary, disabled, small, danger }) {
  return (
    <Pressable
      onPress={onPress}
      disabled={disabled}
      style={({ pressed }) => [s.btn, primary && s.btnPrimary, small && { paddingVertical: 5, paddingHorizontal: 9 }, { opacity: disabled ? 0.5 : pressed ? 0.8 : 1 }]}
    >
      <Text style={[s.btnText, primary && s.btnTextPrimary, danger && { color: C.danger }, small && { fontSize: 12 }]}>{title}</Text>
    </Pressable>
  );
}

export function Field({ label, children }) {
  return (
    <View>
      <Text style={s.label}>{label}</Text>
      {children}
    </View>
  );
}

// A style passed in props is MERGED with the base look. (It used to replace it, which left the Secret
// Key and 2FA fields with Android's default black text on the dark background.)
export function Input(props) {
  return (
    <TextInput
      placeholderTextColor={C.muted}
      selectionColor={C.accent}
      cursorColor={C.accent}
      keyboardAppearance="dark"
      autoCapitalize="none"
      autoCorrect={false}
      {...props}
      style={[s.input, props.multiline && { minHeight: 90, textAlignVertical: 'top' }, props.style]}
    />
  );
}

export function Logo({ size = 28 }) {
  return <Image source={require('../assets/icon.png')} style={{ width: size, height: size, borderRadius: size / 4 }} />;
}

/** Top bar: logo + name (or a title), optional back button, actions on the right. Sits below the status bar. */
export function Header({ title, onBack, children }) {
  return (
    <View style={{ flexDirection: 'row', alignItems: 'center', gap: 10, paddingHorizontal: 16, paddingVertical: 10, backgroundColor: C.panel, borderBottomColor: C.line, borderBottomWidth: 1 }}>
      {onBack ? <Btn small title="←" onPress={onBack} /> : <Logo />}
      <Text style={[s.h1, { flex: 1, fontSize: 19 }]} numberOfLines={1}>{title}</Text>
      {children}
    </View>
  );
}

export function OtpField({ value, onChange }) {
  return <Input value={value} onChangeText={(t) => onChange(t.replace(/\D/g, '').slice(0, 6))} keyboardType="number-pad" maxLength={6} placeholder="000000" style={s.otp} textContentType="oneTimeCode" autoComplete="one-time-code" />;
}

export function Busy({ label }) {
  return (
    <View style={s.row}>
      <ActivityIndicator color={C.accent} />
      <Text style={s.muted}>{label}</Text>
    </View>
  );
}

export function StepUpModal({ visible, onSubmit, onCancel, onFingerprint }) {
  const [otp, setOtp] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const submit = async () => {
    setBusy(true);
    setErr('');
    try {
      await onSubmit(otp);
      setOtp('');
    } catch (e) {
      setErr(e.message);
      setOtp('');
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal visible={visible} transparent animationType="fade" onRequestClose={onCancel}>
      <View style={{ flex: 1, backgroundColor: 'rgba(0,0,0,0.6)', justifyContent: 'center', padding: 24 }}>
        <View style={s.card}>
          <Text style={s.h2}>Confirm with 2FA</Text>
          <Text style={s.muted}>Enter your authenticator code to unlock secrets for a few minutes.</Text>
          <OtpField value={otp} onChange={setOtp} />
          {!!err && <Text style={s.error}>{err}</Text>}
          <View style={s.row}>
            <Btn title="Cancel" onPress={onCancel} />
            <View style={{ flex: 1 }} />
            <Btn title={busy ? '...' : 'Unlock'} primary disabled={busy || otp.length !== 6} onPress={submit} />
          </View>
          {onFingerprint && (
            <Btn
              title="👆 Use fingerprint"
              disabled={busy}
              onPress={async () => {
                setBusy(true);
                setErr('');
                try { await onFingerprint(); } catch (e) { setErr(e.code === 'biometric_not_allowed' ? 'A master device has not allowed fingerprint for this phone.' : e.message); } finally { setBusy(false); }
              }}
            />
          )}
        </View>
      </View>
    </Modal>
  );
}
