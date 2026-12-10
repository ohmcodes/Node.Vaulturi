// Main unlocked layout: categories sidebar | searchable list | detail / tools.
import { useEffect, useMemo, useRef, useState } from 'react';
import { CATEGORIES, getCategory, searchItems, collectTags } from '@vaulturi/shared';
import { useVault } from '../libs/vault.jsx';
import { Logo, Icon, useCountdown } from './ui.jsx';
import ItemView from './ItemView.jsx';
import ItemEditor from './ItemEditor.jsx';
import Generator from './Generator.jsx';
import Devices from './Devices.jsx';
import Audit from './Audit.jsx';
import Settings from './Settings.jsx';
import Trash from './Trash.jsx';
import Health from './Health.jsx';
import Cards from './Cards.jsx';

function subtitle(meta) {
  return meta.username || meta.host || meta.url || meta.service || meta.issuer || meta.ssid || meta.platform || meta.database || '';
}

export default function Vault({ appName, onGoOnline }) {
  const v = useVault();
  const [filter, setFilter] = useState({ type: 'all' });
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState(null);
  const [view, setView] = useState('item'); // item | new | edit | generator | health | devices | audit | settings | trash | cards
  const [navOpen, setNavOpen] = useState(false);
  const searchRef = useRef(null);
  const reveal = useCountdown(v.revealUntil);

  const cats = useMemo(() => [...CATEGORIES, ...(v.settings.customCategories || []).map((c) => getCategory(c.id, v.settings.customCategories))], [v.settings.customCategories]);
  const counts = useMemo(() => {
    const m = {};
    for (const it of v.items) for (const id of new Set([it.meta.category, ...(it.meta.extraCategories || [])])) m[id] = (m[id] || 0) + 1;
    return m;
  }, [v.items]);
  const tags = useMemo(() => collectTags(v.items), [v.items]);

  const visible = useMemo(() => {
    const f = {};
    if (filter.type === 'category') f.category = filter.id;
    if (filter.type === 'tag') f.tag = filter.id;
    if (filter.type === 'favorites') f.favorites = true;
    return searchItems(v.items, query, f);
  }, [v.items, query, filter]);

  const current = v.items.find((i) => i.id === selected);

  // Keyboard: Ctrl/Cmd+K or "/" focuses search; Ctrl+N new item; Ctrl+L lock.
  useEffect(() => {
    const k = (e) => {
      const mod = e.ctrlKey || e.metaKey;
      if ((mod && e.key.toLowerCase() === 'k') || (e.key === '/' && !/input|textarea|select/i.test(e.target.tagName))) {
        e.preventDefault();
        searchRef.current?.focus();
      } else if (mod && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        v.lock('manual');
      } else if (mod && e.altKey && e.key.toLowerCase() === 'n' && v.canEdit) {
        e.preventDefault();
        setView('new');
      }
    };
    window.addEventListener('keydown', k);
    return () => window.removeEventListener('keydown', k);
  }, [v]);

  const pick = (f) => {
    setFilter(f);
    setNavOpen(false);
    if (['item', 'new', 'edit'].indexOf(view) < 0) setView('item');
  };
  const tool = (name) => {
    setView(name);
    setSelected(null);
    setNavOpen(false);
  };

  const showDetail = view !== 'item' || !!current;

  return (
    <div className={`shell${showDetail ? ' detail' : ''}${navOpen ? ' nav-open' : ''}`}>
      <aside className="side">
        <Logo name={appName} />
        <nav className="nav">
          <button className={filter.type === 'all' ? 'on' : ''} onClick={() => pick({ type: 'all' })}><Icon name="all" /> All items <span className="count">{v.items.length}</span></button>
          <button className={filter.type === 'favorites' ? 'on' : ''} onClick={() => pick({ type: 'favorites' })}><Icon name="star" /> Favorites <span className="count">{v.items.filter((i) => i.meta.favorite).length}</span></button>
          <h6>Categories</h6>
          {cats.map((c) => (
            <button key={c.id} className={filter.type === 'category' && filter.id === c.id ? 'on' : ''} onClick={() => pick({ type: 'category', id: c.id })}>
              <Icon name={c.icon} /> {c.label} <span className="count">{counts[c.id] || ''}</span>
            </button>
          ))}
          {tags.length > 0 && <h6>Tags</h6>}
          {tags.map((t) => (
            <button key={t} className={filter.type === 'tag' && filter.id === t ? 'on' : ''} onClick={() => pick({ type: 'tag', id: t })}><Icon name="tag" /> {t}</button>
          ))}
          <h6>Tools</h6>
          <button className={view === 'cards' ? 'on' : ''} onClick={() => tool('cards')}>💳 Cards & IDs</button>
          <button className={view === 'generator' ? 'on' : ''} onClick={() => tool('generator')}>⚙️ Generator</button>
          {!v.offline && (<>
          <button className={view === 'health' ? 'on' : ''} onClick={() => tool('health')}>🩺 Password health</button>
          <button className={view === 'devices' ? 'on' : ''} onClick={() => tool('devices')}>
            📱 Devices {v.pendingDevices.length > 0 && <span className="badge warn">{v.pendingDevices.length}</span>}
          </button>
          <button className={view === 'audit' ? 'on' : ''} onClick={() => tool('audit')}>📜 Activity log</button>
          <button className={view === 'trash' ? 'on' : ''} onClick={() => tool('trash')}><Icon name="trash" /> Trash</button>
          <button className={view === 'settings' ? 'on' : ''} onClick={() => tool('settings')}>🔧 Settings</button>
          </>)}
        </nav>
        <div className="lockbar">
          {v.offline ? (
            <span className="muted small">📴 Offline</span>
          ) : reveal.active ? (
            <button className="btn sm" onClick={v.hideSecrets} title="End the reveal window now">👁 {reveal.label} · Hide</button>
          ) : (
            <span className="muted small">🔒 Secrets hidden</span>
          )}
          <span className="spacer" />
          <button className="btn sm" onClick={() => v.lock('manual')} title="Lock (Ctrl+L). Unlock again with your 2FA code only.">Lock</button>
          {v.offline
            ? <button className="btn sm" onClick={onGoOnline} title="Try the server again">Go online</button>
            : <button className="btn sm" onClick={() => v.lock('signout')} title="Sign out. The next unlock needs your master password and 2FA.">Sign out</button>}
        </div>
      </aside>

      <section className="list">
        <div className="top">
          <button className="btn mobile-only" onClick={() => setNavOpen((o) => !o)} aria-label="Menu">☰</button>
          <input ref={searchRef} className="input" placeholder="Search (Ctrl+K)" value={query} onChange={(e) => setQuery(e.target.value)} type="search" />
          {v.canEdit && <button className="btn primary" onClick={() => { setView('new'); setSelected(null); }} title="New item (Ctrl+Alt+N)">+ New</button>}
        </div>
        {v.offline && <div className="muted small" style={{ padding: '8px 12px' }}>📴 Offline, read-only. Copy from {new Date(v.offline.savedAt).toLocaleString()}.{v.offline.secrets ? '' : ' Passwords are not stored offline.'}</div>}
        <div className="items">
          {visible.length === 0 && <div className="empty">{v.items.length ? 'No matches.' : 'Your vault is empty. Add your first item.'}</div>}
          {visible.map((it) => {
            const c = getCategory(it.meta.category, v.settings.customCategories);
            return (
              <div key={it.id} className={`it${it.id === selected ? ' on' : ''}`} onClick={() => { setSelected(it.id); setView('item'); }}>
                <div className="avatar"><Icon name={c.icon} /></div>
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="t">{it.meta.favorite ? '⭐ ' : ''}{it.meta.title}</div>
                  <div className="s">{subtitle(it.meta) || c.label}</div>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      <main className="main">
        {view === 'item' && current && <ItemView key={current.id} item={current} onEdit={() => setView('edit')} onClose={() => setSelected(null)} />}
        {view === 'item' && !current && <div className="empty">{v.canEdit ? <>Select an item, or press <b>+ New</b>.</> : v.offline ? 'Select an item.' : 'Select an item. This device is view only.'}</div>}
        {view === 'new' && (
          <ItemEditor
            defaultCategory={filter.type === 'category' ? filter.id : 'login'}
            onCancel={() => setView('item')}
            onSaved={(id) => { setSelected(id); setView('item'); }}
          />
        )}
        {view === 'edit' && current && <ItemEditor item={current} onCancel={() => setView('item')} onSaved={() => setView('item')} />}
        {view === 'generator' && <Generator onBack={() => setView('item')} />}
        {view === 'health' && <Health onBack={() => setView('item')} onOpen={(id) => { setSelected(id); setView('item'); }} />}
        {view === 'devices' && <Devices onBack={() => setView('item')} />}
        {view === 'audit' && <Audit onBack={() => setView('item')} />}
        {view === 'trash' && <Trash onBack={() => setView('item')} />}
        {view === 'settings' && <Settings onBack={() => setView('item')} />}
        {view === 'cards' && <Cards onBack={() => setView('item')} onOpenItem={(id) => { setSelected(id); setView('item'); }} />}
      </main>
    </div>
  );
}
