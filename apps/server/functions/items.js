// Vault items. The server only stores two opaque ciphertexts per item:
//   meta_ct   - listable fields, returned to any authenticated device
//   secret_ct - sensitive fields, returned ONLY inside a TOTP step-up window (and audited)
import { LIMITS } from '@vaulturi/shared';
import { conflict, notFound, HttpError } from '../libs/errors.js';
import { tx } from '../libs/db.js';
import { audit } from './audit.js';

const listView = (r) => ({ id: r.id, meta: r.meta_ct, revision: r.revision, createdAt: r.created_at, updatedAt: r.updated_at, deletedAt: r.deleted_at });

export function listItems(ctx, { trash = false } = {}) {
  const rows = trash
    ? ctx.db.prepare('SELECT id, meta_ct, revision, created_at, updated_at, deleted_at FROM items WHERE deleted_at IS NOT NULL ORDER BY deleted_at DESC').all()
    : ctx.db.prepare('SELECT id, meta_ct, revision, created_at, updated_at, deleted_at FROM items WHERE deleted_at IS NULL ORDER BY updated_at DESC').all();
  return rows.map(listView);
}

export function createItem(ctx, { id, meta, secret }, auth, ip) {
  const n = ctx.db.prepare('SELECT COUNT(*) AS n FROM items').get().n;
  if (n >= LIMITS.maxItems) throw new HttpError(507, 'vault_full');
  if (ctx.db.prepare('SELECT 1 FROM items WHERE id = ?').get(id)) throw conflict('item_exists');
  const now = Date.now();
  ctx.db.prepare('INSERT INTO items (id, meta_ct, secret_ct, revision, created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?)').run(id, meta, secret, now, now);
  audit(ctx, 'item_created', { deviceId: auth.deviceId, ip, detail: { itemId: id } });
  ctx.events?.emit('items_changed', { id, by: auth.deviceId });
  return { id, revision: 1, updatedAt: now };
}

function getRow(ctx, id) {
  const r = ctx.db.prepare('SELECT * FROM items WHERE id = ?').get(id);
  if (!r) throw notFound('unknown_item');
  return r;
}

export function updateItem(ctx, id, { meta, secret, revision }, auth, ip) {
  const r = getRow(ctx, id);
  if (r.revision !== revision) throw conflict('revision_conflict', 'This item changed on another device. Reload and try again.', { revision: r.revision });
  const now = Date.now();
  ctx.db
    .prepare('UPDATE items SET meta_ct = ?, secret_ct = COALESCE(?, secret_ct), revision = revision + 1, updated_at = ? WHERE id = ? AND revision = ?')
    .run(meta, secret ?? null, now, id, revision);
  audit(ctx, 'item_updated', { deviceId: auth.deviceId, ip, detail: { itemId: id, secretChanged: !!secret } });
  ctx.events?.emit('items_changed', { id, by: auth.deviceId });
  return { id, revision: revision + 1, updatedAt: now };
}

export function trashItem(ctx, id, auth, ip) {
  getRow(ctx, id);
  ctx.db.prepare('UPDATE items SET deleted_at = ?, updated_at = ? WHERE id = ?').run(Date.now(), Date.now(), id);
  audit(ctx, 'item_trashed', { deviceId: auth.deviceId, ip, detail: { itemId: id } });
  ctx.events?.emit('items_changed', { id, by: auth.deviceId });
  return { ok: true };
}

export function restoreItem(ctx, id, auth, ip) {
  getRow(ctx, id);
  ctx.db.prepare('UPDATE items SET deleted_at = NULL, updated_at = ? WHERE id = ?').run(Date.now(), id);
  audit(ctx, 'item_restored', { deviceId: auth.deviceId, ip, detail: { itemId: id } });
  ctx.events?.emit('items_changed', { id, by: auth.deviceId });
  return { ok: true };
}

export function purgeItem(ctx, id, auth, ip) {
  const r = getRow(ctx, id);
  if (!r.deleted_at) throw conflict('not_in_trash', 'Move the item to trash first.');
  ctx.db.prepare('DELETE FROM items WHERE id = ?').run(id);
  audit(ctx, 'item_purged', { deviceId: auth.deviceId, ip, detail: { itemId: id } });
  ctx.events?.emit('items_changed', { id, by: auth.deviceId });
  return { ok: true };
}

export function revealSecret(ctx, id, auth, ip) {
  const r = getRow(ctx, id);
  audit(ctx, 'item_revealed', { deviceId: auth.deviceId, ip, detail: { itemId: id } });
  return { id, secret: r.secret_ct, revision: r.revision };
}

export function exportVault(ctx, auth, ip) {
  const o = ctx.db.prepare('SELECT kdf_salt, kdf_params, wrapped_vault_key, settings_ct FROM owner WHERE id = 1').get();
  const items = ctx.db.prepare('SELECT id, meta_ct, secret_ct, created_at, updated_at FROM items WHERE deleted_at IS NULL').all();
  audit(ctx, 'vault_exported', { deviceId: auth.deviceId, ip, detail: { count: items.length } });
  return {
    format: 'vaulturi-encrypted-export',
    version: 1,
    exportedAt: new Date().toISOString(),
    kdf: { salt: o.kdf_salt, params: JSON.parse(o.kdf_params) },
    wrappedVaultKey: o.wrapped_vault_key,
    settings: o.settings_ct,
    items: items.map((i) => ({ id: i.id, meta: i.meta_ct, secret: i.secret_ct, createdAt: i.created_at, updatedAt: i.updated_at })),
  };
}

/** Every live item's encrypted secret part, for the client-side password health check. */
export function allSecrets(ctx, auth, ip, purpose = 'health') {
  const rows = ctx.db.prepare('SELECT id, secret_ct FROM items WHERE deleted_at IS NULL').all();
  audit(ctx, purpose === 'offline' ? 'offline_sync' : 'health_check', { deviceId: auth.deviceId, ip, detail: { count: rows.length } });
  return { items: rows.map((r) => ({ id: r.id, secret: r.secret_ct })) };
}

/** Import already-encrypted items (re-encrypted client side under the current vault key). */
export function importItems(ctx, { items }, auth, ip) {
  const now = Date.now();
  let created = 0;
  let skipped = 0;
  const existing = ctx.db.prepare('SELECT COUNT(*) AS n FROM items').get().n;
  if (existing + items.length > LIMITS.maxItems) throw new HttpError(507, 'vault_full', `Import would exceed ${LIMITS.maxItems} items.`);
  tx(ctx.db, () => {
    const exists = ctx.db.prepare('SELECT 1 FROM items WHERE id = ?');
    const ins = ctx.db.prepare('INSERT INTO items (id, meta_ct, secret_ct, revision, created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?)');
    for (const it of items) {
      if (exists.get(it.id)) {
        skipped++;
        continue;
      }
      ins.run(it.id, it.meta, it.secret, now, now);
      created++;
    }
  });
  audit(ctx, 'vault_imported', { deviceId: auth.deviceId, ip, detail: { created, skipped } });
  ctx.events?.emit('items_changed', { by: auth.deviceId });
  return { created, skipped };
}

export function getSettings(ctx) {
  return { settings: ctx.db.prepare('SELECT settings_ct FROM owner WHERE id = 1').get()?.settings_ct ?? null };
}

export function putSettings(ctx, { settings }, auth) {
  ctx.db.prepare('UPDATE owner SET settings_ct = ?, updated_at = ? WHERE id = 1').run(settings, Date.now());
  ctx.events?.emit('settings_changed', { by: auth.deviceId });
  return { ok: true };
}
