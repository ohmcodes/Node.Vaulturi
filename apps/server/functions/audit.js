// Append-only, hash-chained audit log. Each row's hash covers the previous hash, so editing or
// deleting a row (DB triggers already block it) would break the chain and be detected by verify().
import { sha256 } from '../libs/serverCrypto.js';

const GENESIS = 'genesis';

export function audit(ctx, event, { deviceId = null, ip = null, detail = null } = {}) {
  const { db } = ctx;
  const prev = db.prepare('SELECT hash FROM audit ORDER BY seq DESC LIMIT 1').get();
  const prevHash = prev ? prev.hash : GENESIS;
  const ts = Date.now();
  const detailJson = detail ? JSON.stringify(detail) : null;
  const hash = sha256([prevHash, ts, event, deviceId ?? '', ip ?? '', detailJson ?? ''].join('|'));
  db.prepare('INSERT INTO audit (ts, event, device_id, ip, detail, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?)').run(
    ts, event, deviceId, ip, detailJson, prevHash, hash,
  );
  ctx.events?.emit('audit', { event, deviceId });
}

export function listAudit(ctx, { before, limit = 100 }) {
  const lim = Math.min(Math.max(Number(limit) || 100, 1), 500);
  const rows = before
    ? ctx.db.prepare('SELECT a.*, d.name AS device_name FROM audit a LEFT JOIN devices d ON d.id = a.device_id WHERE seq < ? ORDER BY seq DESC LIMIT ?').all(Number(before), lim)
    : ctx.db.prepare('SELECT a.*, d.name AS device_name FROM audit a LEFT JOIN devices d ON d.id = a.device_id ORDER BY seq DESC LIMIT ?').all(lim);
  return rows.map((r) => ({
    seq: r.seq,
    ts: r.ts,
    event: r.event,
    deviceId: r.device_id,
    deviceName: r.device_name,
    ip: r.ip,
    detail: r.detail ? JSON.parse(r.detail) : null,
  }));
}

export function verifyAuditChain(ctx) {
  let prevHash = GENESIS;
  let count = 0;
  for (const r of ctx.db.prepare('SELECT * FROM audit ORDER BY seq ASC').iterate()) {
    const expect = sha256([prevHash, r.ts, r.event, r.device_id ?? '', r.ip ?? '', r.detail ?? ''].join('|'));
    if (r.prev_hash !== prevHash || r.hash !== expect) return { ok: false, brokenAt: r.seq, count };
    prevHash = r.hash;
    count += 1;
  }
  return { ok: true, count };
}
