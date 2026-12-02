// Client-side search over decrypted metadata. The server never sees titles, so search must run
// on the device after unlock. Scoring: exact > prefix > word-prefix > substring > subsequence.

import { itemGroups } from './categories.js';

const FIELDS = [
  ['title', 10],
  ['username', 6],
  ['host', 6],
  ['url', 4],
  ['platform', 4],
  ['service', 4],
  ['issuer', 3],
  ['ssid', 4],
  ['keyId', 3],
  ['database', 3],
  ['provider', 2],
];

function scoreText(text, q) {
  if (!text) return 0;
  const t = String(text).toLowerCase();
  if (t === q) return 100;
  if (t.startsWith(q)) return 70;
  if (t.split(/[\s@._\-/:]+/).some((w) => w.startsWith(q))) return 50;
  if (t.includes(q)) return 30;
  // subsequence (fuzzy) match
  let i = 0;
  for (const ch of t) if (ch === q[i]) i++;
  return i === q.length ? 8 : 0;
}

/**
 * @param {Array<{ id:string, meta:object }>} items decrypted list
 * @param {string} query
 * @param {{ category?:string, tag?:string, favorites?:boolean }} filters
 */
export function searchItems(items, query = '', filters = {}) {
  const terms = String(query).toLowerCase().trim().split(/\s+/).filter(Boolean);
  const out = [];
  for (const it of items) {
    const m = it.meta || {};
    if (filters.category && m.category !== filters.category && !(m.extraCategories || []).includes(filters.category)) continue;
    if (filters.tag && !(m.tags || []).includes(filters.tag)) continue;
    if (filters.favorites && !m.favorite) continue;
    let total = 0;
    let all = true;
    for (const q of terms) {
      let best = 0;
      for (const [f, w] of FIELDS) best = Math.max(best, scoreText(m[f], q) * w);
      for (const g of itemGroups(m)) {
        best = Math.max(best, scoreText(g.label, q) * 4);
        for (const [f, w] of FIELDS) best = Math.max(best, scoreText(m[`${g.key}.${f}`], q) * w);
      }
      for (const tag of m.tags || []) best = Math.max(best, scoreText(tag, q) * 5);
      if (!best) { all = false; break; }
      total += best;
    }
    if (!all) continue;
    out.push({ item: it, score: total + (m.favorite ? 1 : 0) });
  }
  out.sort((a, b) => b.score - a.score || String(a.item.meta?.title).localeCompare(String(b.item.meta?.title)));
  return out.map((r) => r.item);
}

export function collectTags(items) {
  const s = new Set();
  for (const it of items) for (const t of it.meta?.tags || []) s.add(t);
  return [...s].sort();
}
