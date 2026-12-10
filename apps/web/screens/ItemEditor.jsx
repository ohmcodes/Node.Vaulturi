// Create / edit an item. Editing an existing item first reveals its secret part (needs step-up),
// because both parts are re-encrypted on save.
import { useEffect, useState } from 'react';
import { CATEGORIES, getCategory, fieldSections, itemGroups, generatePassword } from '@vaulturi/shared';
import { useVault } from '../libs/vault.jsx';
import { BackButton, Field, PasswordInput, StrengthMeter, errMsg, readTextFile } from './ui.jsx';
import CardImageInput from './CardImageInput.jsx';

const NEW_CATEGORY = '__new__';

export default function ItemEditor({ item, defaultCategory = 'login', onCancel, onSaved }) {
  const v = useVault();
  const [values, setValues] = useState(() => (item ? { ...item.meta, tagsText: (item.meta.tags || []).join(', ') } : { category: defaultCategory, title: '', tagsText: '' }));
  const [customFields, setCustomFields] = useState(() => (item?.meta.customFields || []).map((f) => ({ ...f, secret: false })));
  const [loaded, setLoaded] = useState(!item);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [newCat, setNewCat] = useState(null); // { label, base } while creating a category inline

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
  // The entry's own category plus extra field groups. Any category can be added, any number of times
  // (two Remote Access groups, a Logins group on a Server entry...). Each group has a stable key.
  const groups = values.groups ?? itemGroups(values);
  const sections = fieldSections(values.category, groups, v.settings.customCategories);
  const addGroup = (id) => {
    if (!id) return;
    let key;
    do key = `g${Math.random().toString(36).slice(2, 6)}`; while (groups.some((g) => g.key === key));
    set('groups', [...groups, { key, category: id, label: '' }]);
  };
  const removeGroup = (key) => set('groups', groups.filter((g) => g.key !== key));
  const renameGroup = (key, label) => set('groups', groups.map((g) => (g.key === key ? { ...g, label } : g)));

  const pickCategory = (id) => {
    if (id === NEW_CATEGORY) return setNewCat({ label: '', base: CATEGORIES.some((c) => c.id === values.category) ? values.category : 'login' });
    setNewCat(null);
    set('category', id);
  };

  const createCategory = async () => {
    const label = newCat.label.trim();
    if (!label) return;
    const list = v.settings.customCategories || [];
    const existing = list.find((c) => c.label.toLowerCase() === label.toLowerCase());
    try {
      let id = existing?.id;
      if (!id) {
        id = `c_${label.toLowerCase().replace(/[^a-z0-9]+/g, '_').slice(0, 24)}_${Math.random().toString(36).slice(2, 6)}`;
        await v.saveSettings({ customCategories: [...list, { id, label, base: newCat.base }] });
      }
      set('category', id);
      setNewCat(null);
    } catch (e2) {
      setErr(errMsg(e2));
    }
  };

  const importCodes = async (key, file) => {
    try {
      const text = (await readTextFile(file)).replace(/\r\n/g, '\n').trim();
      set(key, values[key] ? `${values[key].trimEnd()}\n${text}` : text);
    } catch (e2) {
      setErr(errMsg(e2));
    }
  };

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
        <BackButton onClick={onCancel} />
        <h2 style={{ margin: 0, fontSize: 18 }}>{item ? 'Edit item' : 'New item'}</h2>
      </div>
      <form className="body stack" onSubmit={save}>
        <div className="row wrap">
          <Field label="Category">
            <select className="select" value={newCat ? NEW_CATEGORY : values.category} onChange={(e) => pickCategory(e.target.value)}>
              {cats.map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}
              <option value={NEW_CATEGORY}>+ New category...</option>
            </select>
          </Field>
          <div style={{ flex: 1, minWidth: 220 }}>
            <Field label="Title">
              <input className="input" value={values.title || ''} onChange={(e) => set('title', e.target.value)} required maxLength={200} autoFocus />
            </Field>
          </div>
        </div>

        {newCat && (
          <div className="section stack">
            <h3>New category</h3>
            <div className="row wrap">
              <input className="input" style={{ flex: 1, minWidth: 160 }} placeholder="Category name, e.g. Crypto wallets" value={newCat.label} maxLength={40} autoFocus
                onChange={(e) => setNewCat((c) => ({ ...c, label: e.target.value }))}
                onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); createCategory(); } }} />
              <select className="select" style={{ width: 'auto' }} value={newCat.base} onChange={(e) => setNewCat((c) => ({ ...c, base: e.target.value }))}>
                {CATEGORIES.map((c) => <option key={c.id} value={c.id}>{c.label} fields</option>)}
              </select>
              <button type="button" className="btn primary" disabled={!newCat.label.trim()} onClick={createCategory}>Create</button>
              <button type="button" className="btn" onClick={() => setNewCat(null)}>Cancel</button>
            </div>
            <p className="muted small">The new category uses the fields of the one you pick. Add anything else with Custom fields below. Manage categories in Settings.</p>
          </div>
        )}

        {sections.map((s) => (
          <div key={s.prefix || 'main'} className={s.prefix ? 'section stack' : 'stack'}>
            {s.prefix && (
              <div className="row wrap">
                <input className="input" style={{ flex: 1, minWidth: 140 }} placeholder={`Group name, e.g. ${s.category.label}`} value={s.group.label || ''} maxLength={40} onChange={(e) => renameGroup(s.group.key, e.target.value)} />
                <span className="muted small">{s.category.label} fields</span>
                <button type="button" className="btn sm" onClick={() => removeGroup(s.group.key)} title="Remove this group from the entry">Remove</button>
              </div>
            )}
        {s.fields.map((f) => (
          <Field key={f.key} label={`${f.label}${f.secret ? ' 🔒' : ''}`}>
            {f.type === 'image' ? (
              <CardImageInput value={values[f.key] || ''} onChange={(value) => set(f.key, value)} />
            ) : f.type === 'textarea' ? (
              <textarea className="textarea" value={values[f.key] || ''} onChange={(e) => set(f.key, e.target.value)} spellCheck={false} />
            ) : f.type === 'codes' ? (
              <div className="stack">
                <textarea className="textarea mono" rows={5} value={values[f.key] || ''} onChange={(e) => set(f.key, e.target.value)} spellCheck={false}
                  placeholder="Paste backup codes, one per line, or import the .txt file the site gave you" />
                <button type="button" className="btn sm" style={{ alignSelf: 'flex-start' }} onClick={(e) => e.currentTarget.nextElementSibling.click()}>
                  Import from file...
                </button>
                <input type="file" accept=".txt,.csv,text/plain" hidden onChange={(e) => { importCodes(f.key, e.target.files?.[0]); e.target.value = ''; }} />
              </div>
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
          </div>
        ))}

        <Field label="Add a group of fields" hint={`Keep everything about one thing in a single entry. Pick any category, including ${cat.label} again, and give the group a name (for example RustDesk and AnyDesk in one Remote Access entry). The entry is also listed under each category you add.`}>
          <select className="select" value="" onChange={(e) => addGroup(e.target.value)}>
            <option value="">+ Add fields from a category...</option>
            {cats.map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}
          </select>
        </Field>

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
