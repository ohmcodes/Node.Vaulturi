import { useEffect, useMemo, useRef, useState } from 'react';
import { BackButton, Field } from './ui.jsx';
import { useVault } from '../libs/vault.jsx';
import CardImageInput from './CardImageInput.jsx';

const EMPTY_CARD = {
  category: 'card',
  title: '',
  cardKind: 'Identity document',
  issuer: '',
  cardholder: '',
  number: '',
  memberId: '',
  expiry: '',
  securityCode: '',
  frontImage: '',
  backImage: '',
  notes: '',
};

const DETAIL_FIELDS = [
  ['issuer', 'Issuer'],
  ['cardholder', 'Name on card'],
  ['number', 'Card / document number'],
  ['memberId', 'Member / points number'],
  ['expiry', 'Expiry date'],
  ['securityCode', 'Security code'],
  ['notes', 'Notes'],
];

export default function Cards({ onBack, onOpenItem }) {
  const v = useVault();
  const cards = useMemo(() => v.items.filter((item) => item.meta.category === 'card'), [v.items]);
  const [mode, setMode] = useState('list');
  const [selectedId, setSelectedId] = useState(null);
  const [values, setValues] = useState(EMPTY_CARD);
  const [secret, setSecret] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const revealRequest = useRef(0);

  const selected = cards.find((item) => item.id === selectedId);
  const set = (key, value) => setValues((current) => ({ ...current, [key]: value }));

  useEffect(() => {
    if (!secret || v.offline) return undefined;
    const remaining = v.revealUntil - Date.now();
    if (remaining <= 0) {
      setSecret(null);
      return undefined;
    }
    const timer = setTimeout(() => setSecret(null), remaining);
    return () => clearTimeout(timer);
  }, [secret, v.revealUntil, v.offline]);

  const startNew = () => {
    revealRequest.current++;
    setBusy(false);
    setValues({ ...EMPTY_CARD });
    setSelectedId(null);
    setSecret(null);
    setError('');
    setMode('edit');
  };

  const openCard = async (item) => {
    const request = ++revealRequest.current;
    setBusy(true);
    setSelectedId(item.id);
    setSecret(null);
    setError('');
    setMode('view');
    try {
      const details = await v.reveal(item.id);
      if (request === revealRequest.current) setSecret(details);
    } catch (e) {
      if (request === revealRequest.current && e.message !== 'cancelled') setError(e.message);
    } finally {
      if (request === revealRequest.current) setBusy(false);
    }
  };

  const unlockCard = async () => {
    if (!selected) return;
    const request = ++revealRequest.current;
    const itemId = selected.id;
    setError('');
    setBusy(true);
    try {
      const details = await v.reveal(itemId);
      if (request === revealRequest.current) setSecret(details);
    } catch (e) {
      if (request === revealRequest.current && e.message !== 'cancelled') setError(e.message);
    } finally {
      if (request === revealRequest.current) setBusy(false);
    }
  };

  const editCard = async () => {
    if (!selected) return;
    const request = ++revealRequest.current;
    setError('');
    setBusy(true);
    try {
      const details = secret || await v.reveal(selected.id);
      if (request !== revealRequest.current) return;
      setValues({ ...EMPTY_CARD, ...selected.meta, ...details });
      setMode('edit');
    } catch (e) {
      if (request === revealRequest.current && e.message !== 'cancelled') setError(e.message);
    } finally {
      if (request === revealRequest.current) setBusy(false);
    }
  };

  const save = async (event) => {
    event.preventDefault();
    setError('');
    setBusy(true);
    try {
      const id = await v.saveItem(values, selected ? { id: selected.id, revision: selected.revision } : null);
      setSelectedId(id);
      setSecret(null);
      setMode('view');
      v.toast(selected ? 'Card updated.' : 'Card saved.');
    } catch (e) {
      setError(e.code === 'revision_conflict' ? 'This card changed on another device. Reopen it and try again.' : e.message);
    } finally {
      setBusy(false);
    }
  };

  const goList = () => {
    revealRequest.current++;
    setMode('list');
    setSecret(null);
    setError('');
    setBusy(false);
  };

  const goBack = () => {
    if (mode === 'list') return onBack();
    revealRequest.current++;
    setSecret(null);
    setError('');
    setBusy(false);
    setMode(mode === 'edit' ? (selectedId ? 'view' : 'list') : 'list');
  };

  const removeCard = async () => {
    if (!selected) return;
    setError('');
    setBusy(true);
    try {
      await v.trashItem(selected.id);
      setSelectedId(null);
      setMode('list');
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const copy = async (key, label) => {
    if (!secret || !secret[key]) return;
    await v.copy(secret[key], { itemId: selectedId, field: label });
  };

  return (
    <>
      <div className="head">
        <BackButton onClick={goBack} />
        <h2 style={{ margin: 0, fontSize: 18 }}>Cards & IDs</h2>
        <span className="spacer" />
        {mode !== 'list' && <button className="btn sm" onClick={goList}>All cards</button>}
        {v.canEdit && mode === 'list' && <button className="btn primary" onClick={startNew}>+ Add card</button>}
        {v.canEdit && mode === 'view' && selected && <button className="btn sm" disabled={busy} onClick={editCard}>Edit</button>}
      </div>
      <div className="body stack">
        {mode === 'list' && (
          <>
            <p className="muted">Store identity documents, payment cards, membership and points cards. Scan or upload each side, crop it on this device, and keep the text details encrypted in your vault.</p>
            {cards.length === 0
              ? <div className="empty">{v.canEdit ? 'No cards yet. Add an ID, payment card, or loyalty card.' : 'No cards saved.'}</div>
              : <div className="cards-grid">{cards.map((item) => (
                <button key={item.id} className="section card-tile" disabled={busy} onClick={() => openCard(item)}>
                  <strong>{item.meta.title}</strong>
                  <span className="muted small">{item.meta.cardKind || 'Card or ID'}</span>
                  <span className="muted small">{item.meta.issuer || ''}</span>
                </button>
              ))}</div>}
          </>
        )}

        {mode === 'edit' && (
          <form className="stack" onSubmit={save}>
            <Field label="Type">
              <select className="select" value={values.cardKind} onChange={(event) => set('cardKind', event.target.value)}>
                {['Identity document', 'Credit / debit card', 'Points / loyalty card', 'Membership card', 'Other'].map((kind) => <option key={kind}>{kind}</option>)}
              </select>
            </Field>
            <Field label="Title"><input className="input" value={values.title} onChange={(event) => set('title', event.target.value)} required maxLength={200} autoFocus placeholder="e.g. Driver license, Travel card" /></Field>
            <div className="row wrap">
              <div style={{ flex: 1, minWidth: 200 }}><Field label="Issuer"><input className="input" value={values.issuer} onChange={(event) => set('issuer', event.target.value)} /></Field></div>
              <div style={{ flex: 1, minWidth: 200 }}><Field label="Name on card"><input className="input" value={values.cardholder} onChange={(event) => set('cardholder', event.target.value)} /></Field></div>
            </div>
            <div className="row wrap">
              <div style={{ flex: 1, minWidth: 200 }}><Field label="Card / document number"><input className="input mono" value={values.number} onChange={(event) => set('number', event.target.value)} autoComplete="off" /></Field></div>
              <div style={{ flex: 1, minWidth: 200 }}><Field label="Member / points number"><input className="input mono" value={values.memberId} onChange={(event) => set('memberId', event.target.value)} autoComplete="off" /></Field></div>
            </div>
            <div className="row wrap">
              <div style={{ flex: 1, minWidth: 160 }}><Field label="Expiry date"><input className="input" value={values.expiry} onChange={(event) => set('expiry', event.target.value)} placeholder="MM/YY or date" /></Field></div>
              <div style={{ flex: 1, minWidth: 160 }}><Field label="Security code"><input className="input mono" value={values.securityCode} onChange={(event) => set('securityCode', event.target.value)} autoComplete="off" /></Field></div>
            </div>
            <div className="row wrap card-images">
              <div><Field label="Front side 🔒"><CardImageInput value={values.frontImage} onChange={(value) => set('frontImage', value)} /></Field></div>
              <div><Field label="Back side 🔒"><CardImageInput value={values.backImage} onChange={(value) => set('backImage', value)} /></Field></div>
            </div>
            <Field label="Notes 🔒"><textarea className="textarea" value={values.notes} onChange={(event) => set('notes', event.target.value)} /></Field>
            {error && <div className="error">{error}</div>}
            <div className="row">
              <button type="button" className="btn" onClick={() => setMode(selected ? 'view' : 'list')}>Cancel</button>
              <span className="spacer" />
              <button className="btn primary" disabled={busy || !values.title.trim()}>{busy ? 'Encrypting...' : 'Save card'}</button>
            </div>
          </form>
        )}

        {mode === 'view' && selected && (
          <>
            <div className="row wrap">
              <h3 style={{ margin: 0 }}>{selected.meta.title}</h3>
              <span className="badge">{selected.meta.cardKind || 'Card or ID'}</span>
              {v.canEdit && <span className="spacer" />}
              {v.canEdit && <button className="btn sm danger" disabled={busy} onClick={removeCard}>Move to trash</button>}
            </div>
            {error && <div className="error">{error}</div>}
            {secret ? (
              <>
                <div className="kv">
                  {DETAIL_FIELDS.map(([key, label]) => secret[key] ? (
                    <div className="card-detail" key={key}>
                      <span className="muted small">{label}</span>
                      <span className="card-detail-value">{secret[key]}</span>
                      <button className="btn sm" onClick={() => copy(key, label)}>Copy</button>
                    </div>
                  ) : null)}
                </div>
                <div className="row wrap card-images">
                  {secret.frontImage && <div><div className="muted small">Front</div><img className="card-scan" src={secret.frontImage} alt="Front of card" /></div>}
                  {secret.backImage && <div><div className="muted small">Back</div><img className="card-scan" src={secret.backImage} alt="Back of card" /></div>}
                </div>
              </>
            ) : (
              <div className="row wrap">
                <span className="muted">{error || 'Card details are hidden.'}</span>
                <button className="btn sm" disabled={busy} onClick={unlockCard}>{busy ? 'Unlocking...' : 'Unlock details'}</button>
              </div>
            )}
            {onOpenItem && <button className="btn sm" onClick={() => onOpenItem(selected.id)}>Open in vault item view</button>}
          </>
        )}
      </div>
    </>
  );
}
