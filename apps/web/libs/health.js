// Password health scan: fetch every encrypted secret (one 2FA step-up, audited as health_check),
// decrypt in memory, run the checks from @vaulturi/shared, and keep only the findings.
// Breach check: SHA-1 each password here, send only the first 5 hex characters to our server
// (batched POST, shuffled, with decoys), which asks Have I Been Pwned for all hashes with each prefix.
import { decryptJSON, aad } from '@vaulturi/crypto';
import { analyzePasswords, passwordFields, itemGroups } from '@vaulturi/shared';
import { GET, POST } from './api.js';

async function sha1Hex(text) {
  const d = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

const BATCH = 100;

function shuffle(a) {
  for (let i = a.length - 1; i > 0; i--) {
    const j = crypto.getRandomValues(new Uint32Array(1))[0] % (i + 1);
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}
const randomPrefix = () => [...crypto.getRandomValues(new Uint8Array(3))].map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 5).toUpperCase();

/** @returns {Promise<Map<string, number> | null>} value -> breach count; null when the server has it off */
async function breachCounts(values, onProgress) {
  const byPrefix = new Map();
  for (const v of values) {
    const h = await sha1Hex(v);
    const p = h.slice(0, 5);
    if (!byPrefix.has(p)) byPrefix.set(p, []);
    byPrefix.get(p).push({ v, suffix: h.slice(5) });
  }
  // Shuffled, with about 50% random decoys, so neither the order nor the count of prefixes maps
  // back to items or reveals how many passwords are reused.
  const decoys = Array.from({ length: Math.ceil(byPrefix.size / 2) + 2 }, randomPrefix);
  const all = shuffle([...new Set([...byPrefix.keys(), ...decoys])]);
  const out = new Map();
  try {
    for (let i = 0; i < all.length; i += BATCH) {
      const { results } = await POST('/api/vault/breach', { prefixes: all.slice(i, i + BATCH) });
      for (const [p, matches] of Object.entries(results)) {
        const entries = byPrefix.get(p);
        if (!entries) continue; // decoy
        const m = new Map(matches);
        for (const { v, suffix } of entries) if (m.get(suffix)) out.set(v, m.get(suffix));
      }
      onProgress?.(Math.min(i + BATCH, all.length), all.length);
    }
  } catch (e) {
    if (e.code === 'breach_check_disabled') return null;
    throw e;
  }
  return out;
}

/**
 * @param {{ items:Array, vaultKey:CryptoKey, customCategories:Array, checkBreaches:boolean, onProgress?:(s:string)=>void }} o
 */
export async function scanHealth({ items, vaultKey, customCategories, checkBreaches, onProgress }) {
  onProgress?.('Fetching encrypted secrets...');
  const { items: secrets } = await GET('/api/vault/secrets');
  const byId = new Map(items.map((i) => [i.id, i]));
  let entries = [];
  onProgress?.('Decrypting in this browser...');
  for (const s of secrets) {
    const it = byId.get(s.id);
    if (!it || it.broken) continue;
    let secret;
    try {
      secret = await decryptJSON(vaultKey, s.secret, aad.itemSecret(s.id));
    } catch {
      continue;
    }
    for (const f of passwordFields(it.meta.category, secret, customCategories, itemGroups(it.meta))) {
      entries.push({ itemId: s.id, title: it.meta.title, field: f.field, label: f.label, value: f.value, updatedAt: it.updatedAt });
    }
  }
  let breached;
  let breachChecked = false;
  if (checkBreaches && entries.length) {
    const unique = [...new Set(entries.map((e) => e.value))];
    breached = await breachCounts(unique, (d, n) => onProgress?.(`Checking breaches ${d}/${n}...`));
    breachChecked = breached !== null;
  }
  const result = analyzePasswords(entries, { breached: breached || undefined });
  entries = null; // drop plaintext references
  return { ...result, breachChecked, scannedAt: Date.now() };
}
