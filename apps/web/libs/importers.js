// Importers for plaintext exports from other managers. Parsing happens in the browser; the parsed
// items are encrypted client-side before upload. Remind the user to securely delete the source file.

/** RFC 4180-ish CSV parser (quoted fields, escaped quotes, CRLF). */
export function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"' && text[i + 1] === '"') { field += '"'; i++; }
      else if (c === '"') q = false;
      else field += c;
    } else if (c === '"') q = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(field); rows.push(row); row = []; field = '';
    } else field += c;
  }
  if (field || row.length) { row.push(field); rows.push(row); }
  const [head, ...body] = rows.filter((r) => r.some((x) => x.trim()));
  if (!head) return [];
  const keys = head.map((h) => h.trim().toLowerCase());
  return body.map((r) => Object.fromEntries(keys.map((k, i) => [k, r[i] ?? ''])));
}

const host = (u) => {
  try { return new URL(/^[a-z]+:\/\//i.test(u) ? u : `https://${u}`).hostname; } catch { return ''; }
};
const SOCIAL = /facebook|instagram|twitter|x\.com|tiktok|linkedin|reddit|discord|snapchat|threads|youtube|twitch|pinterest|telegram|whatsapp/i;

function guessCategory(name, url) {
  return SOCIAL.test(`${name} ${url}`) ? 'social' : 'login';
}

/** Bitwarden CSV: folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp */
export function fromBitwardenCsv(text) {
  return parseCsv(text).map((r) => {
    const isNote = r.type === 'note';
    const url = (r.login_uri || '').split(',')[0];
    return {
      category: isNote ? 'note' : guessCategory(r.name, url),
      title: r.name || host(url) || 'Imported',
      username: r.login_username,
      url,
      password: r.login_password,
      totp: r.login_totp,
      body: isNote ? r.notes : undefined,
      notes: isNote ? '' : r.notes,
      favorite: r.favorite === '1',
      tags: r.folder ? [r.folder.toLowerCase()] : ['imported'],
    };
  });
}

/** Generic CSV (Chrome / Edge / Firefox / 1Password / LastPass): name,url,username,password,note(s),totp */
export function fromGenericCsv(text) {
  return parseCsv(text).map((r) => {
    const url = r.url || r.login_uri || r.website || r.uri || '';
    const title = r.name || r.title || host(url) || 'Imported';
    return {
      category: guessCategory(title, url),
      title,
      url,
      username: r.username || r.login || r.login_username || r.email || '',
      password: r.password || r.login_password || '',
      totp: r.totp || r.otpauth || r.login_totp || '',
      notes: r.note || r.notes || r.extra || '',
      tags: ['imported'],
    };
  });
}

/** Bitwarden unencrypted JSON export. */
export function fromBitwardenJson(text) {
  const data = JSON.parse(text);
  if (data.encrypted) throw new Error('This is an encrypted Bitwarden export. Export it unencrypted, import it, then delete the file.');
  const folders = Object.fromEntries((data.folders || []).map((f) => [f.id, f.name]));
  return (data.items || []).map((it) => {
    const tags = it.folderId && folders[it.folderId] ? [folders[it.folderId].toLowerCase()] : ['imported'];
    const customFields = (it.fields || []).map((f) => ({ label: f.name || 'field', value: String(f.value ?? ''), secret: f.type === 1 }));
    if (it.type === 2) return { category: 'note', title: it.name, body: it.notes || '', tags, favorite: !!it.favorite, customFields };
    const url = it.login?.uris?.[0]?.uri || '';
    return {
      category: guessCategory(it.name, url),
      title: it.name || host(url) || 'Imported',
      url,
      username: it.login?.username || '',
      password: it.login?.password || '',
      totp: it.login?.totp || '',
      notes: it.notes || '',
      favorite: !!it.favorite,
      tags,
      customFields,
    };
  });
}

export function detectAndParse(filename, text) {
  if (/\.json$/i.test(filename)) {
    const j = JSON.parse(text);
    if (j.format === 'vaulturi-encrypted-export') return { kind: 'vaulturi', data: j };
    return { kind: 'plain', items: fromBitwardenJson(text) };
  }
  const head = text.slice(0, 300).toLowerCase();
  if (head.includes('login_password') && head.includes('reprompt')) return { kind: 'plain', items: fromBitwardenCsv(text) };
  return { kind: 'plain', items: fromGenericCsv(text) };
}
