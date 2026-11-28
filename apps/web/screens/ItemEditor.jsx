// Create / edit an item. Editing an existing item first reveals its secret part (needs step-up),
// because both parts are re-encrypted on save.
import { useEffect, useState } from 'react';
import { CATEGORIES, getCategory, generatePassword } from '@vaulturi/shared';
import { useVault } from '../libs/vault.jsx';
import { Field, PasswordInput, StrengthMeter, errMsg } from './ui.jsx';

export default function ItemEditor({ item, defaultCategory = 'login', onCancel, onSaved }) {
  const v = useVault();
  const [values, setValues] = useState(() => (item ? { ...item.meta, tagsText: (item.meta.tags || []).join(', ') } : { category: defaultCategory, title: '', tagsText: '' }));
  const [customFields, setCustomFields] = useState(() => (item?.meta.customFields || []).map((f) => ({ ...f, secret: false })));
  const [loaded, setLoaded] = useState(!item);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!item) return;
    v.reveal(item.id)
      .then((s) => {
        setValues((cur) => ({ ...cur, ...s }));
        setCustomFields((cur) => [...cur, ...(s.customFields || []).map((f) => ({ ...f, secret: true }))]);
        setLoaded(true);
      })
      .catch((e) => {
        if (e.message === 'cancelled') onCancel();
        else setErr(errMsg(e));
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [item?.id]);

  const cats = [...CATEGORIES, ...(v.settings.customCategories || []).map((c) => getCategory(c.id, v.settings.customCategories))];
  const cat = getCategory(values.category, v.settings.customCategories);
  const set = (k, val) => setValues((s) => ({ ...s, [k]: val }));

  const save = async (e) => {
    e.preventDefault();
    setErr('');
    setBusy(true);
    try {
      const tags = (values.tagsText || '').split(',').map((t) => t.trim().toLowerCase()).filter(Boolean).slice(0, 20);
      const id = await v.saveItem({ ...values, tags, customFields: customFields.filter((f) => f.label) }, item ? { id: item.id, revision: item.revision } : null);
      v.toast(item ? 'Saved.' : 'Item created.');
      onSaved(id);
    } catch (e2) {
      setErr(e2.code === 'revision_conflict' ? 'Changed on another device meanwhile. Close and reopen the item, then edit again.' : errMsg(e2));
    } finally {
      setBusy(false);
    }
  };

  if (!loaded) return <div className="empty">{err || 'Unlocking item for editing...'}</div>;

  return (
    <>
      <div className="head">
        <h2 style={{ margin: 0, fontSize: 18 }}>{item ? 'Edit item' : 'New item'}</h2>
      </div>
      <form className="body stack" onSubmit={save}>
        <div className="row wrap">
          <Field label="Category">
            <select className="select" value={values.category} onChange={(e) => set('category', e.target.value)}>
              {cats.map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}
            </select>
          </Field>
          <div style={{ flex: 1, minWidth: 220 }}>
            <Field label="Title">
              <input className="input" value={values.title || ''} onChange={(e) => set('title', e.target.value)} required maxLength={200} autoFocus />
            </Field>
          </div>
        </div>

        {cat.fields.map((f) => (
          <Field key={f.key} label={`${f.label}${f.secret ? ' 🔒' : ''}`}>
            {f.type === 'textarea' ? (
              <textarea className="textarea" value={values[f.key] || ''} onChange={(e) => set(f.key, e.target.value)} spellCheck={false} />
            ) : f.type === 'password' ? (
              <>
                <div className="row">
                  <div style={{ flex: 1 }}><PasswordInput value={values[f.key] || ''} onChange={(val) => set(f.key, val)} autoComplete="new-password" /></div>
                  <button type="button" className="btn sm" onClick={() => set(f.key, generatePassword({ length: 24 }))}>Generate</button>
                </div>
                <StrengthMeter value={values[f.key] || ''} />
              </>
            ) : (
              <input
                className={`input${f.type === 'totp' ? ' mono' : ''}`}
                type={f.type === 'number' ? 'number' : 'text'}
                value={values[f.key] || ''}
                onChange={(e) => set(f.key, e.target.value)}
                placeholder={f.type === 'totp' ? 'Base32 secret or otpauth:// URI' : ''}
                spellCheck={false}
                autoComplete="off"
              />
            )}
          </Field>
        ))}

        <div className="section">
          <h3>Custom fields</h3>
          <div className="stack">
            {customFields.map((cf, i) => (
              <div key={i} className="row wrap">
                <input className="input" style={{ flex: 1, minWidth: 120 }} placeholder="Label" value={cf.label} onChange={(e) => setCustomFields((l) => l.map((x, j) => (j === i ? { ...x, label: e.target.value } : x)))} />
                <input className="input mono" style={{ flex: 2, minWidth: 160 }} placeholder="Value" type={cf.secret ? 'password' : 'text'} value={cf.value} onChange={(e) => setCustomFields((l) => l.map((x, j) => (j === i ? { ...x, value: e.target.value } : x)))} />
                <label className="check small"><input type="checkbox" checked={cf.secret} onChange={(e) => setCustomFields((l) => l.map((x, j) => (j === i ? { ...x, secret: e.target.checked } : x)))} /> secret</label>
                <button type="button" className="btn sm" onClick={() => setCustomFields((l) => l.filter((_, j) => j !== i))}>✕</button>
              </div>
            ))}
            <button type="button" className="btn sm" style={{ alignSelf: 'flex-start' }} onClick={() => setCustomFields((l) => [...l, { label: '', value: '', secret: true }])}>+ Add field</button>
          </div>
        </div>

        <Field label="Tags" hint="Comma separated, e.g. work, prod, aws">
          <input className="input" value={values.tagsText || ''} onChange={(e) => set('tagsText', e.target.value)} />
        </Field>
        <Field label="Notes 🔒">
          <textarea className="textarea" value={values.notes || ''} onChange={(e) => set('notes', e.target.value)} />
        </Field>
        <label className="check"><input type="checkbox" checked={!!values.favorite} onChange={(e) => set('favorite', e.target.checked)} /> Favorite</label>

        {err && <div className="error">{err}</div>}
        <div className="row">
          <button type="button" className="btn" onClick={onCancel}>Cancel</button>
          <span className="spacer" />
          <button className="btn primary" disabled={busy}>{busy ? 'Encrypting...' : 'Save'}</button>
        </div>
      </form>
    </>
  );
}
