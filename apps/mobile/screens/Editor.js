// Add or edit an item on the phone. Same data model as the web editor: the entry's own category plus
// optional groups of fields from any category (even the same one twice), split into the encrypted
// meta and secret parts by @vaulturi/shared.
import { useState } from 'react';
import { Image, Pressable, ScrollView, Switch, Text, View } from 'react-native';
import { CATEGORIES, getCategory, fieldSections, itemGroups, generatePassword } from '@vaulturi/shared';
import { s, C, Btn, Field, Input, Header } from './common';

function Chip({ label, on, onPress }) {
  return (
    <Pressable onPress={onPress} style={{ paddingHorizontal: 12, paddingVertical: 6, borderRadius: 999, borderWidth: 1, borderColor: on ? C.accent : C.line, backgroundColor: on ? C.panel2 : 'transparent' }}>
      <Text style={{ color: on ? C.accent : C.text, fontSize: 13 }}>{label}</Text>
    </Pressable>
  );
}

function FieldInput({ f, value, onChange }) {
  const [show, setShow] = useState(false);
  if (f.type === 'image') {
    return (
      <View style={{ gap: 6 }}>
        {value ? <Image source={{ uri: value }} resizeMode="contain" style={{ width: '100%', height: 180 }} /> : null}
        <Text style={s.muted}>Add or crop card scans in the web Cards & IDs screen.</Text>
      </View>
    );
  }
  if (f.type === 'password') {
    return (
      <View style={{ gap: 6 }}>
        <Input value={value || ''} onChangeText={onChange} secureTextEntry={!show} autoComplete="off" />
        <View style={s.row}>
          <Btn small title={show ? 'Hide' : 'Show'} onPress={() => setShow((x) => !x)} />
          <Btn small title="Generate" onPress={() => { onChange(generatePassword({ length: 24 })); setShow(true); }} />
        </View>
      </View>
    );
  }
  if (f.type === 'textarea' || f.type === 'codes') {
    return <Input value={value || ''} onChangeText={onChange} multiline numberOfLines={f.type === 'codes' ? 5 : 3} style={{ fontFamily: 'monospace' }} placeholder={f.type === 'codes' ? 'One code per line' : ''} />;
  }
  return (
    <Input
      value={value == null ? '' : String(value)}
      onChangeText={onChange}
      keyboardType={f.type === 'number' ? 'numeric' : f.type === 'url' ? 'url' : f.type === 'email' ? 'email-address' : 'default'}
      style={f.type === 'totp' ? { fontFamily: 'monospace' } : undefined}
      placeholder={f.type === 'totp' ? 'Base32 secret or otpauth:// URI' : ''}
    />
  );
}

/**
 * @param {{ item?:object, secret?:object, customCategories:Array, defaultCategory?:string, onCancel:()=>void, onSave:(values:object)=>Promise<void> }} p
 */
export default function Editor({ item, secret, customCategories, defaultCategory = 'login', onCancel, onSave }) {
  const [values, setValues] = useState(() => {
    if (!item) return { category: defaultCategory, title: '', tagsText: '', groups: [] };
    // Custom fields made in the web app are kept as they are (shown read-only here).
    const customFields = [
      ...(item.meta.customFields || []).map((f) => ({ ...f, secret: false })),
      ...((secret || {}).customFields || []).map((f) => ({ ...f, secret: true })),
    ];
    const { customFields: _m, ...meta } = item.meta;
    const { customFields: _s, ...sec } = secret || {};
    return { ...meta, ...sec, tagsText: (item.meta.tags || []).join(', '), groups: itemGroups(item.meta), customFields };
  });
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const set = (k, v) => setValues((x) => ({ ...x, [k]: v }));

  const cats = [...CATEGORIES, ...(customCategories || []).map((c) => getCategory(c.id, customCategories))];
  const groups = values.groups || [];
  const sections = fieldSections(values.category, groups, customCategories);
  const addGroup = (id) => {
    let key;
    do key = `g${Math.random().toString(36).slice(2, 6)}`; while (groups.some((g) => g.key === key));
    set('groups', [...groups, { key, category: id, label: '' }]);
  };

  const save = async () => {
    setErr('');
    setBusy(true);
    try {
      const tags = (values.tagsText || '').split(',').map((t) => t.trim().toLowerCase()).filter(Boolean).slice(0, 20);
      await onSave({ ...values, tags });
    } catch (e) {
      setErr(e.code === 'revision_conflict' ? 'Changed on another device meanwhile. Go back and open the item again.' : e.code === 'read_only_device' ? 'This device is view only.' : e.message);
      setBusy(false);
    }
  };

  return (
    <View style={{ flex: 1 }}>
      <Header title={item ? 'Edit item' : 'New item'} onBack={onCancel}>
        <Btn small primary title={busy ? '...' : 'Save'} disabled={busy || !(values.title || '').trim()} onPress={save} />
      </Header>
      <ScrollView contentContainerStyle={s.pad} keyboardShouldPersistTaps="handled">
        <Field label="Category">
          <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={{ gap: 6 }} keyboardShouldPersistTaps="handled">
            {cats.map((c) => <Chip key={c.id} label={c.label} on={values.category === c.id} onPress={() => set('category', c.id)} />)}
          </ScrollView>
        </Field>
        <Field label="Title"><Input value={values.title || ''} onChangeText={(t) => set('title', t)} maxLength={200} autoCapitalize="sentences" /></Field>

        {sections.map((sec) => (
          <View key={sec.prefix || 'main'} style={sec.prefix ? [s.card, { gap: 10 }] : { gap: 12 }}>
            {sec.prefix ? (
              <View style={s.row}>
                <View style={{ flex: 1 }}>
                  <Input placeholder={`Group name, e.g. ${sec.category.label}`} value={sec.group.label || ''} maxLength={40} autoCapitalize="sentences"
                    onChangeText={(t) => set('groups', groups.map((g) => (g.key === sec.group.key ? { ...g, label: t } : g)))} />
                </View>
                <Btn small title="Remove" onPress={() => set('groups', groups.filter((g) => g.key !== sec.group.key))} />
              </View>
            ) : null}
            {sec.prefix ? <Text style={s.muted}>{sec.category.label} fields</Text> : null}
            {sec.fields.map((f) => (
              <Field key={f.key} label={`${f.label}${f.secret ? ' 🔒' : ''}`}>
                <FieldInput f={f} value={values[f.key]} onChange={(v) => set(f.key, v)} />
              </Field>
            ))}
          </View>
        ))}

        <Field label="Add a group of fields (any category, even this one again)">
          <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={{ gap: 6 }} keyboardShouldPersistTaps="handled">
            {cats.map((c) => <Chip key={c.id} label={`+ ${c.label}`} on={false} onPress={() => addGroup(c.id)} />)}
          </ScrollView>
        </Field>

        {(values.customFields || []).length > 0 && (
          <View style={s.card}>
            <Text style={s.h2}>Custom fields (edit them in the web app)</Text>
            {values.customFields.map((cf, i) => <Text key={i} style={s.muted}>{cf.label}: {cf.secret ? '••••••' : cf.value}</Text>)}
          </View>
        )}

        <Field label="Tags (comma separated)"><Input value={values.tagsText || ''} onChangeText={(t) => set('tagsText', t)} /></Field>
        <Field label="Notes 🔒"><Input value={values.notes || ''} onChangeText={(t) => set('notes', t)} multiline numberOfLines={4} autoCapitalize="sentences" /></Field>
        <View style={s.row}>
          <Switch value={!!values.favorite} onValueChange={(v) => set('favorite', v)} />
          <Text style={s.muted}>Favorite</Text>
        </View>
        {!!err && <Text style={s.error}>{err}</Text>}
        <Btn primary title={busy ? 'Encrypting...' : 'Save'} disabled={busy || !(values.title || '').trim()} onPress={save} />
      </ScrollView>
    </View>
  );
}
