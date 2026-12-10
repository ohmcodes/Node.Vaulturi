// Vault list (search + category chips) and item detail with step-up reveal, copy and clip relay.
import { useEffect, useMemo, useState } from 'react';
import { FlatList, Image, Pressable, ScrollView, Text, View } from 'react-native';
import * as Clipboard from 'expo-clipboard';
import { CATEGORIES, CATEGORY_EMOJI, getCategory, fieldSections, itemGroups, searchItems, totpCode } from '@vaulturi/shared';
import { s, C, Btn, Input, Header } from './common';

let clipTimer = null;
export async function copySecret(text, seconds = 30) {
  await Clipboard.setStringAsync(String(text));
  clearTimeout(clipTimer);
  clipTimer = setTimeout(async () => {
    if ((await Clipboard.getStringAsync()) === String(text)) await Clipboard.setStringAsync('');
  }, seconds * 1000);
}

function subtitle(m) {
  return m.username || m.host || m.url || m.service || m.issuer || m.ssid || m.platform || '';
}

export function VaultList({ items, customCategories, onOpen }) {
  const [q, setQ] = useState('');
  const [cat, setCat] = useState(null);
  const visible = useMemo(() => searchItems(items, q, cat ? { category: cat } : {}), [items, q, cat]);
  const cats = CATEGORIES.filter((c) => items.some((i) => i.meta.category === c.id || (i.meta.extraCategories || []).includes(c.id)));

  return (
    <View style={{ flex: 1 }}>
      <View style={[s.pad, { paddingBottom: 8 }]}>
        <Input placeholder="Search" value={q} onChangeText={setQ} />
        <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={{ gap: 6 }}>
          <Chip label="All" on={!cat} onPress={() => setCat(null)} />
          {cats.map((c) => <Chip key={c.id} label={c.label} on={cat === c.id} onPress={() => setCat(c.id)} />)}
        </ScrollView>
      </View>
      <FlatList
        data={visible}
        keyExtractor={(i) => i.id}
        ListEmptyComponent={<Text style={[s.muted, { padding: 24, textAlign: 'center' }]}>No items.</Text>}
        renderItem={({ item }) => {
          const c = getCategory(item.meta.category, customCategories);
          return (
            <Pressable onPress={() => onOpen(item)} style={({ pressed }) => ({ flexDirection: 'row', alignItems: 'center', gap: 12, padding: 14, borderBottomColor: C.line, borderBottomWidth: 1, backgroundColor: pressed ? C.panel : 'transparent' })}>
              <View style={{ width: 38, height: 38, borderRadius: 10, backgroundColor: C.panel2, alignItems: 'center', justifyContent: 'center' }}>
                <Text style={{ fontSize: 19 }}>{CATEGORY_EMOJI[c.icon] || '🔑'}</Text>
              </View>
              <View style={{ flex: 1 }}>
                <Text style={[s.text, { fontWeight: '600' }]} numberOfLines={1}>{item.meta.favorite ? '⭐ ' : ''}{item.meta.title}</Text>
                <Text style={s.muted} numberOfLines={1}>{subtitle(item.meta) || c.label}</Text>
              </View>
            </Pressable>
          );
        }}
      />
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

function TotpRow({ secret, onCopy }) {
  const [st, setSt] = useState(null);
  useEffect(() => {
    let alive = true;
    const tick = () => totpCode(secret).then((r) => alive && setSt(r)).catch(() => {});
    tick();
    const t = setInterval(tick, 1000);
    return () => { alive = false; clearInterval(t); };
  }, [secret]);
  if (!st) return null;
  return (
    <View style={s.row}>
      <Text style={[s.mono, { fontSize: 22 }]}>{st.code}</Text>
      <Text style={s.muted}>{st.remaining}s</Text>
      <Btn small title="Copy" onPress={() => onCopy(st.code)} />
    </View>
  );
}

export function ItemDetail({ item, customCategories, reveal, onBack, onCopied, sendClip, clipboardSeconds, canEdit, onEdit, onDelete }) {
  const [confirmDel, setConfirmDel] = useState(false);
  const cat = getCategory(item.meta.category, customCategories);
  // The entry's own fields plus any extra field groups (same category twice, other categories...).
  const sections = fieldSections(item.meta.category, itemGroups(item.meta), customCategories);
  const m = item.meta;
  const [secret, setSecret] = useState(null);
  const [shown, setShown] = useState({});
  const [err, setErr] = useState('');

  const load = async () => {
    if (secret) return secret;
    try {
      const sec = await reveal(item.id);
      setSecret(sec);
      return sec;
    } catch (e) {
      if (e.message !== 'cancelled') setErr(e.message);
      return null;
    }
  };
  const copy = async (val, field) => {
    await copySecret(val, clipboardSeconds);
    onCopied(item.id, field);
  };

  return (
    <View style={{ flex: 1 }}>
    <Header title={m.title} onBack={onBack}>
      {canEdit && <Btn small title="Edit" onPress={() => onEdit(secret)} />}
      {canEdit && <Btn small danger title={confirmDel ? 'Tap to delete' : 'Delete'} onPress={() => (confirmDel ? onDelete() : setConfirmDel(true))} />}
    </Header>
    <ScrollView contentContainerStyle={s.pad}>
      <Text style={s.muted}>{[...new Set(sections.map((x) => x.category.label))].join(' + ')}</Text>
      {!!err && <Text style={s.error}>{err}</Text>}
      {sections.map((sec) => (
        <View key={sec.prefix || 'main'}>
          {sec.prefix ? <Text style={[s.h1, { fontSize: 16, marginTop: 12 }]}>{sec.label}</Text> : null}
      {sec.fields.map((f) => {
        if (!f.secret) {
          if (m[f.key] == null || m[f.key] === '') return null;
          return (
            <View key={f.key} style={s.card}>
              <Text style={s.label}>{f.label}</Text>
              <Text style={s.mono} selectable>{String(m[f.key])}</Text>
              <Btn small title="Copy" onPress={() => Clipboard.setStringAsync(String(m[f.key]))} />
            </View>
          );
        }
        if (!secret && Array.isArray(m.secretFields) && !m.secretFields.includes(f.key)) return null;
        if (secret && !secret[f.key]) return null;
        if (f.type === 'totp') {
          return (
            <View key={f.key} style={s.card}>
              <Text style={s.label}>One-time code</Text>
              {secret ? <TotpRow secret={secret[f.key]} onCopy={(c) => copy(c, 'totp')} /> : <Btn small title="Show" onPress={load} />}
            </View>
          );
        }
        if (f.type === 'image') {
          return (
            <View key={f.key} style={s.card}>
              <Text style={s.label}>{f.label} 🔒</Text>
              {secret && shown[f.key] && secret[f.key]
                ? <Image source={{ uri: secret[f.key] }} resizeMode="contain" style={{ width: '100%', height: 220 }} />
                : <Text style={s.mono}>{shown[f.key] ? 'No image saved' : '••••••••••••'}</Text>}
              <Btn small title={shown[f.key] ? 'Hide' : 'Reveal'} onPress={async () => { if (shown[f.key]) return setShown((x) => ({ ...x, [f.key]: false })); if (await load()) setShown((x) => ({ ...x, [f.key]: true })); }} />
            </View>
          );
        }
        return (
          <View key={f.key} style={s.card}>
            <Text style={s.label}>{f.label} 🔒</Text>
            <Text style={s.mono}>{shown[f.key] && secret ? secret[f.key] : '••••••••••••'}</Text>
            <View style={s.row}>
              <Btn small title={shown[f.key] ? 'Hide' : 'Reveal'} onPress={async () => { if (shown[f.key]) return setShown((x) => ({ ...x, [f.key]: false })); if (await load()) setShown((x) => ({ ...x, [f.key]: true })); }} />
              <Btn small title="Copy" onPress={async () => { const sec = await load(); if (sec?.[f.key]) copy(sec[f.key], f.label); }} />
              <Btn small title="📲 Send" onPress={async () => { const sec = await load(); if (sec?.[f.key]) sendClip(sec[f.key]); }} />
            </View>
          </View>
        );
      })}
        </View>
      ))}
      {(m.customFields || []).map((cf, i) => (
        <View key={`cfm${i}`} style={s.card}>
          <Text style={s.label}>{cf.label}</Text>
          <Text style={s.mono} selectable>{cf.value}</Text>
          <Btn small title="Copy" onPress={() => Clipboard.setStringAsync(String(cf.value))} />
        </View>
      ))}
      {(secret ? (secret.customFields || []).length > 0 : (m.secretFields || []).includes('customFields')) ? (
        <View style={s.card}>
          <Text style={s.label}>Custom secret fields 🔒</Text>
          {secret ? (secret.customFields || []).map((cf, i) => (
            <View key={i} style={{ gap: 4 }}>
              <Text style={s.muted}>{cf.label}</Text>
              <Text style={s.mono} selectable>{shown.customFields ? cf.value : '••••••••'}</Text>
              <Btn small title="Copy" onPress={() => copy(cf.value, cf.label)} />
            </View>
          )) : <Btn small title="Show" onPress={load} />}
          {secret ? <Btn small title={shown.customFields ? 'Hide' : 'Reveal'} onPress={() => setShown((x) => ({ ...x, customFields: !x.customFields }))} /> : null}
        </View>
      ) : null}
      {(secret ? !!secret.notes : (m.secretFields || []).includes('notes')) ? (
        <View style={s.card}>
          <Text style={s.label}>Notes 🔒</Text>
          <Text style={s.mono} selectable>{secret && shown.notes ? secret.notes : '••••••••'}</Text>
          <View style={s.row}>
            <Btn small title={shown.notes ? 'Hide' : 'Reveal'} onPress={async () => { if (shown.notes) return setShown((x) => ({ ...x, notes: false })); if (await load()) setShown((x) => ({ ...x, notes: true })); }} />
            <Btn small title="Copy" onPress={async () => { const sec = await load(); if (sec?.notes) copy(sec.notes, 'notes'); }} />
          </View>
        </View>
      ) : null}
      {!canEdit ? <Text style={s.muted}>This device is view only. A device that can edit can change that in Devices.</Text> : null}
    </ScrollView>
    </View>
  );
}
