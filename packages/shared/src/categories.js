// Built-in categories and their field schemas.
//
// Every item is split into two encrypted parts:
//   meta   - safe-to-list fields (title, username, url, host...). Decrypted after unlock for search.
//   secret - sensitive fields (passwords, keys, tokens, notes). Only delivered by the server after a
//            fresh TOTP step-up, and decrypted on demand.
// A field's `secret: true` decides which part it lands in.
// type 'codes' is a multi-line secret (2FA backup codes) that can also be filled from a .txt file.

/** Emoji for the category `icon` names, for clients without an icon font (the phone). */
export const CATEGORY_EMOJI = { key: '🔑', users: '👥', server: '🖥️', code: '🧩', ticket: '🎫', database: '🗄️', wifi: '📶', remote: '🖧', lifebuoy: '🛟', note: '📝', card: '💳' };

/** @typedef {{ key:string, label:string, type:'text'|'password'|'url'|'textarea'|'codes'|'number'|'totp'|'email'|'image', secret?:boolean, copy?:boolean }} Field */

/** @type {Array<{ id:string, label:string, icon:string, fields:Field[] }>} */
export const CATEGORIES = [
  {
    id: 'login',
    label: 'Logins',
    icon: 'key',
    fields: [
      { key: 'username', label: 'Username / email', type: 'text', copy: true },
      { key: 'url', label: 'Website', type: 'url' },
      { key: 'password', label: 'Password', type: 'password', secret: true, copy: true },
      { key: 'totp', label: '2FA secret (TOTP)', type: 'totp', secret: true },
      { key: 'backupCodes', label: 'Backup codes', type: 'codes', secret: true, copy: true },
    ],
  },
  {
    id: 'social',
    label: 'Social Media',
    icon: 'users',
    fields: [
      { key: 'platform', label: 'Platform', type: 'text' },
      { key: 'username', label: 'Handle / email', type: 'text', copy: true },
      { key: 'url', label: 'Profile URL', type: 'url' },
      { key: 'password', label: 'Password', type: 'password', secret: true, copy: true },
      { key: 'totp', label: '2FA secret (TOTP)', type: 'totp', secret: true },
      { key: 'recoveryCodes', label: 'Backup / recovery codes', type: 'codes', secret: true, copy: true },
    ],
  },
  {
    id: 'server',
    label: 'Servers',
    icon: 'server',
    fields: [
      { key: 'host', label: 'Host / IP', type: 'text', copy: true },
      { key: 'port', label: 'Port', type: 'number' },
      { key: 'username', label: 'User', type: 'text', copy: true },
      { key: 'provider', label: 'Provider', type: 'text' },
      { key: 'password', label: 'Password', type: 'password', secret: true, copy: true },
      { key: 'sshKey', label: 'SSH private key', type: 'textarea', secret: true, copy: true },
      { key: 'rootPassword', label: 'Root / sudo password', type: 'password', secret: true, copy: true },
    ],
  },
  {
    id: 'remote',
    label: 'Remote Access',
    icon: 'remote',
    fields: [
      { key: 'app', label: 'App (RustDesk, AnyDesk, TeamViewer, RDP, VNC...)', type: 'text' },
      { key: 'remoteId', label: 'Remote ID / address', type: 'text', copy: true },
      { key: 'username', label: 'User', type: 'text', copy: true },
      { key: 'idServer', label: 'ID / relay server', type: 'text', copy: true },
      { key: 'password', label: 'Password', type: 'password', secret: true, copy: true },
      { key: 'unattendedPassword', label: 'Unattended / permanent password', type: 'password', secret: true, copy: true },
      { key: 'serverKey', label: 'Server key', type: 'textarea', secret: true, copy: true },
    ],
  },
  {
    id: 'apikey',
    label: 'API Keys & Secrets',
    icon: 'code',
    fields: [
      { key: 'service', label: 'Service', type: 'text' },
      { key: 'keyId', label: 'Key ID / client ID', type: 'text', copy: true },
      { key: 'environment', label: 'Environment', type: 'text' },
      { key: 'secret', label: 'Secret', type: 'password', secret: true, copy: true },
    ],
  },
  {
    id: 'token',
    label: 'Tokens & JWT',
    icon: 'ticket',
    fields: [
      { key: 'issuer', label: 'Issuer / service', type: 'text' },
      { key: 'expires', label: 'Expires', type: 'text' },
      { key: 'scopes', label: 'Scopes', type: 'text' },
      { key: 'token', label: 'Token', type: 'textarea', secret: true, copy: true },
      { key: 'refreshToken', label: 'Refresh token', type: 'textarea', secret: true, copy: true },
    ],
  },
  {
    id: 'database',
    label: 'Databases',
    icon: 'database',
    fields: [
      { key: 'engine', label: 'Engine', type: 'text' },
      { key: 'host', label: 'Host', type: 'text', copy: true },
      { key: 'port', label: 'Port', type: 'number' },
      { key: 'database', label: 'Database', type: 'text', copy: true },
      { key: 'username', label: 'User', type: 'text', copy: true },
      { key: 'password', label: 'Password', type: 'password', secret: true, copy: true },
      { key: 'connectionString', label: 'Connection string', type: 'textarea', secret: true, copy: true },
    ],
  },
  {
    id: 'wifi',
    label: 'Wi-Fi',
    icon: 'wifi',
    fields: [
      { key: 'ssid', label: 'SSID', type: 'text', copy: true },
      { key: 'security', label: 'Security', type: 'text' },
      { key: 'password', label: 'Password', type: 'password', secret: true, copy: true },
    ],
  },
  {
    id: 'recovery',
    label: 'Recovery Codes',
    icon: 'lifebuoy',
    fields: [
      { key: 'service', label: 'Service / account it protects', type: 'text' },
      { key: 'account', label: 'Account / email', type: 'text', copy: true },
      { key: 'url', label: 'Website', type: 'url' },
      { key: 'codes', label: 'Recovery / backup codes', type: 'codes', secret: true, copy: true },
      { key: 'recoveryKey', label: 'Recovery key (disk encryption, Apple ID, ...)', type: 'textarea', secret: true, copy: true },
    ],
  },
  {
    id: 'note',
    label: 'Secure Notes',
    icon: 'note',
    fields: [{ key: 'body', label: 'Note', type: 'textarea', secret: true, copy: true }],
  },
  {
    id: 'card',
    label: 'Cards & IDs',
    icon: 'card',
    fields: [
      { key: 'cardKind', label: 'Type', type: 'text' },
      { key: 'issuer', label: 'Issuer', type: 'text', secret: true, copy: true },
      { key: 'cardholder', label: 'Name on card', type: 'text', secret: true, copy: true },
      { key: 'number', label: 'Card / document number', type: 'text', secret: true, copy: true },
      { key: 'memberId', label: 'Member / points number', type: 'text', secret: true, copy: true },
      { key: 'expiry', label: 'Expiry date', type: 'text', secret: true, copy: true },
      { key: 'securityCode', label: 'Security code', type: 'text', secret: true, copy: true },
      { key: 'frontImage', label: 'Front side', type: 'image', secret: true, copy: false },
      { key: 'backImage', label: 'Back side', type: 'image', secret: true, copy: false },
    ],
  },
];

const BY_ID = new Map(CATEGORIES.map((c) => [c.id, c]));

/**
 * Resolve a category by id, including user-defined custom categories (stored in the encrypted
 * settings blob). Custom categories reuse a base category's fields.
 */
export function getCategory(id, customCategories = []) {
  if (BY_ID.has(id)) return BY_ID.get(id);
  const custom = customCategories.find((c) => c.id === id);
  if (custom) {
    const base = BY_ID.get(custom.base) || BY_ID.get('login');
    return { ...base, id: custom.id, label: custom.label, icon: custom.icon || base.icon, custom: true };
  }
  return BY_ID.get('login');
}

/**
 * Extra field groups on an entry. Each group has a stable `key` (its field prefix), a `category`
 * whose fields it holds, and an optional `label` ("RustDesk"). The same category can appear many
 * times, and can repeat the entry's own category. Reads the current shape (`meta.groups`) and the
 * earlier one (`meta.extraCategories`: category ids, key = category id).
 * @returns {Array<{ key:string, category:string, label?:string }>}
 */
export function itemGroups(source) {
  const list = Array.isArray(source) ? source : source?.groups || source?.extraCategories || [];
  const out = [];
  const keys = new Set();
  for (const g of list) {
    const grp = typeof g === 'string' ? { key: g, category: g } : g;
    if (!grp || typeof grp.category !== 'string' || !/^[a-z0-9_]{1,32}$/i.test(String(grp.key))) continue;
    if (keys.has(grp.key) || out.length >= 20) continue;
    keys.add(grp.key);
    out.push({ key: String(grp.key), category: grp.category, ...(grp.label ? { label: String(grp.label).slice(0, 40) } : {}) });
  }
  return out;
}

/**
 * The field groups of an item: its own category first (plain keys), then each extra group (keys
 * prefixed `<group key>.`, e.g. `apikey.secret`), so fields from different groups never collide.
 * A category can appear in several groups. An item with no groups behaves exactly as before.
 * @returns {Array<{ category:object, prefix:string, label:string, group?:object, fields:Field[] }>}
 */
export function fieldSections(categoryId, groups = [], customCategories = []) {
  const primary = getCategory(categoryId, customCategories);
  const sections = [{ category: primary, prefix: '', label: primary.label, fields: primary.fields }];
  for (const g of itemGroups(groups)) {
    const cat = getCategory(g.category, customCategories);
    if (cat.id !== g.category) continue; // unknown / deleted custom category: skip
    sections.push({
      category: cat,
      prefix: `${g.key}.`,
      label: g.label ? `${g.label} (${cat.label})` : cat.label,
      group: g,
      fields: cat.fields.map((f) => ({ ...f, key: `${g.key}.${f.key}` })),
    });
  }
  return sections;
}

/** Split a flat form object into { meta, secret } according to the category schema. */
export function splitFields(categoryId, values, customCategories = []) {
  const sections = fieldSections(categoryId, values.groups ?? values.extraCategories ?? [], customCategories);
  const cat = { fields: sections.flatMap((s) => s.fields) };
  const meta = { category: categoryId, title: values.title || 'Untitled', tags: values.tags || [], favorite: !!values.favorite };
  if (sections.length > 1) {
    meta.groups = sections.slice(1).map((s) => s.group);
    // Category ids present on the entry besides its own: what the sidebar filter and counts use.
    meta.extraCategories = [...new Set(meta.groups.map((g) => g.category))].filter((id) => id !== categoryId);
  }
  const secret = { notes: values.notes || '' };
  for (const f of cat.fields) {
    const v = values[f.key];
    if (v === undefined || v === '') continue;
    (f.secret ? secret : meta)[f.key] = v;
  }
  // Names (not values) of the secret fields that are filled, so the UI can show masked rows
  // without fetching the secret part. Lives inside the encrypted meta blob.
  meta.secretFields = Object.keys(secret).filter((k) => k !== 'notes' || secret.notes);
  if (Array.isArray(values.customFields)) {
    // Extra user fields: [{ label, value, secret }]
    meta.customFields = values.customFields.filter((f) => !f.secret).map(({ label, value }) => ({ label, value }));
    secret.customFields = values.customFields.filter((f) => f.secret).map(({ label, value }) => ({ label, value }));
    if (secret.customFields.length) meta.secretFields.push('customFields');
  }
  return { meta, secret };
}
