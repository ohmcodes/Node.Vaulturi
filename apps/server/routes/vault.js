import express, { Router } from 'express';
import { validate, clientIp, requireAuth, requireStepUp, requireEdit, requireMaster, limiter } from '../libs/middleware.js';
import { breachRanges } from '../functions/breach.js';
import { rpFor } from '../functions/passkeys.js';
import * as S from '../functions/schemas.js';
import * as Items from '../functions/items.js';
import * as Account from '../functions/account.js';
import { listAudit, verifyAuditChain, audit } from '../functions/audit.js';

export default function vaultRoutes(ctx) {
  const r = Router();
  const auth = requireAuth(ctx);
  const stepUp = requireStepUp(ctx);
  const edit = requireEdit(ctx);
  const master = requireMaster(ctx); // security settings: master (key holder) devices only

  r.use(auth);

  // Encrypted settings blob (custom categories, client preferences).
  r.get('/settings', (_req, res) => res.json(Items.getSettings(ctx)));
  r.put('/settings', edit, validate(S.settings), (req, res) => res.json(Items.putSettings(ctx, req.body, req.auth)));

  // Encrypted backup / restore.
  r.get('/export', stepUp, (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.json(Items.exportVault(ctx, req.auth, clientIp(req)));
  });
  r.post('/import', edit, express.json({ limit: '50mb' }), stepUp, validate(S.importItems), (req, res) => {
    res.json(Items.importItems(ctx, req.body, req.auth, clientIp(req)));
  });

  // Password health (decrypted and checked in the browser).
  r.get('/secrets', stepUp, (req, res) => {
    res.set('Cache-Control', 'no-store');
    // ?for=offline labels the audit entry when the phone refreshes its encrypted offline copy.
    res.json(Items.allSecrets(ctx, req.auth, clientIp(req), req.query.for === 'offline' && ctx.cfg.offlineMaxDays > 0 ? 'offline' : 'health'));
  });
  // Prefixes travel in the body (never in URLs or proxy logs), up to 100 per request.
  const breachLimit = limiter(ctx.cfg, { windowMs: 15 * 60_000, limit: 300 });
  r.post('/breach', breachLimit, validate(S.breachPrefixes), async (req, res) => {
    res.json(await breachRanges(ctx, req.body.prefixes));
  });

  // Account
  r.get('/account', (req, res) => res.json(Account.accountInfo(ctx, req.auth, rpFor(ctx, req).rpID)));
  r.post('/account/password', master, stepUp, validate(S.passwordChange), async (req, res) => {
    res.json(await Account.changePassword(ctx, req.body, req.auth, clientIp(req)));
  });
  r.post('/account/totp/begin', master, stepUp, (req, res) => res.json(Account.beginTotpReset(ctx, req.auth)));
  // No step-up on confirm: the ticket is bound to this session and was issued under step-up, and
  // setting up a new authenticator may take longer than the reveal window.
  r.post('/account/totp/confirm', master, validate(S.totpConfirm), (req, res) => {
    res.json(Account.confirmTotpReset(ctx, req.body, req.auth, clientIp(req)));
  });
  r.post('/account/recovery-codes', master, stepUp, (req, res) => res.json(Account.regenerateRecoveryCodes(ctx, req.auth, clientIp(req))));

  // Audit log
  r.get('/audit', (req, res) => res.json({ events: listAudit(ctx, { before: req.query.before, limit: req.query.limit }) }));
  r.get('/audit/verify', (_req, res) => res.json(verifyAuditChain(ctx)));
  r.post('/audit/event', validate(S.clientEvent), (req, res) => {
    const { event, itemId, field } = req.body;
    audit(ctx, `client_${event}`, { deviceId: req.auth.deviceId, ip: clientIp(req), detail: { itemId, field } });
    res.json({ ok: true });
  });

  return r;
}
