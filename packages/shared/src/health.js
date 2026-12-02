// Password health: pure checks run in the browser on decrypted secrets, never on the server.
// Input entries come from items' password-type fields; plaintext stays in the caller's memory.
import { fieldSections } from './categories.js';
import { estimateEntropy } from './generator.js';

export const HEALTH = { weakBits: 60, oldDays: 365 };

/**
 * The password-type fields of a decrypted item, including those of extra categories on the entry.
 * @returns {Array<{ field:string, label:string, value:string }>}
 */
export function passwordFields(categoryId, secret, customCategories = [], extraCategories = []) {
  return fieldSections(categoryId, extraCategories, customCategories)
    .flatMap((s) => s.fields.map((f) => ({ ...f, label: s.prefix ? `${s.category.label}: ${f.label}` : f.label })))
    .filter((f) => f.type === 'password' && typeof secret?.[f.key] === 'string' && secret[f.key].length > 0)
    .map((f) => ({ field: f.key, label: f.label, value: secret[f.key] }));
}

/**
 * @param {Array<{ itemId:string, title:string, field:string, label:string, value:string, updatedAt:number }>} entries
 * @param {{ now?:number, breached?:Map<string, number> }} [o] breached: value -> times seen in breaches
 * @returns {{ total:number, weak:object[], reused:object[][], old:object[], breached:object[], score:number }}
 *   Result entries carry no password values.
 */
export function analyzePasswords(entries, { now = Date.now(), breached } = {}) {
  const strip = ({ value, ...rest }) => rest;
  const weak = [];
  const old = [];
  const pwned = [];
  const groups = new Map();
  for (const e of entries) {
    const bits = estimateEntropy(e.value);
    if (bits < HEALTH.weakBits) weak.push({ ...strip(e), bits });
    if (e.updatedAt && now - e.updatedAt > HEALTH.oldDays * 86_400_000) old.push(strip(e));
    if (breached?.get(e.value)) pwned.push({ ...strip(e), count: breached.get(e.value) });
    if (!groups.has(e.value)) groups.set(e.value, []);
    groups.get(e.value).push(strip(e));
  }
  const reused = [...groups.values()].filter((g) => g.length > 1);
  const bad = new Set([...weak, ...old, ...pwned, ...reused.flat()].map((e) => `${e.itemId}/${e.field}`));
  const score = entries.length ? Math.round(100 * (1 - bad.size / entries.length)) : 100;
  return { total: entries.length, weak, reused, old, breached: pwned, score };
}
