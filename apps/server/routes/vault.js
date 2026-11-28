import express, { Router } from 'express';
import { validate, clientIp, requireAuth, requireStepUp } from '../libs/middleware.js';
import * as S from '../functions/schemas.js';
import * as Items from '../functions/items.js';
import * as Account from '../functions/account.js';
import { listAudit, verifyAuditChain, audit } from '../functions/audit.js';

export default function vaultRoutes(ctx) {
  const r = Router();
  const auth = requireAuth(ctx);
  const stepUp = requireStepUp(ctx);

  r.use(auth);

  // Encrypted settings blob (custom categories, client preferences).
  r.get('/settings', (_req, res) => res.json(Items.getSettings(ctx)));
  r.put('/settings', validate(S.settings), (req, res) => res.json(Items.putSettings(ctx, req.body, req.auth)));

  // Encrypted backup / restore.
  r.get('/export', stepUp, (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.json(Items.exportVault(ctx, req.auth, clientIp(req)));
  });
  r.post('/import', express.json({ limit: '50mb' }), stepUp, validate(S.importItems), (req, res) => {
    res.json(Items.importItems(ctx, req.body, req.auth, clientIp(req)));
  });

  // Account
  r.get('/account', (req, res) => res.json(Account.accountInfo(ctx, req.auth)));
  r.post('/account/password', stepUp, validate(S.passwordChange), async (req, res) => {
    res.json(await Account.changePassword(ctx, req.body, req.auth, clientIp(req)));
  });
  r.post('/account/totp/begin', stepUp, (req, res) => res.json(Account.beginTotpReset(ctx, req.auth)));
  // No step-up on confirm: the ticket is bound to this session and was issued under step-up, and
  // setting up a new authenticator may take longer than the reveal window.
  r.post('/account/totp/confirm', validate(S.totpConfirm), (req, res) => {
    res.json(Account.confirmTotpReset(ctx, req.body, req.auth, clientIp(req)));
  });
  r.post('/account/recovery-codes', stepUp, (req, res) => res.json(Account.regenerateRecoveryCodes(ctx, req.auth, clientIp(req))));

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
