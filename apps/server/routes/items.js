import { Router } from 'express';
import { z } from 'zod';
import { validate, clientIp, requireAuth, requireStepUp, requireEdit } from '../libs/middleware.js';
import * as S from '../functions/schemas.js';
import * as Items from '../functions/items.js';

export default function itemRoutes(ctx) {
  const r = Router();
  const auth = requireAuth(ctx);
  const stepUp = requireStepUp(ctx);
  const edit = requireEdit(ctx); // view-only devices can read, reveal and copy, not change
  const id = validate(z.object({ id: S.uuid }), 'params');

  r.use(auth);

  r.get('/', (req, res) => res.json({ items: Items.listItems(ctx, { trash: req.query.trash === '1' }) }));
  r.post('/', edit, validate(S.itemCreate), (req, res) => res.status(201).json(Items.createItem(ctx, req.body, req.auth, clientIp(req))));
  r.put('/:id', edit, id, validate(S.itemUpdate), (req, res) => res.json(Items.updateItem(ctx, req.valid.id, req.body, req.auth, clientIp(req))));
  r.delete('/:id', edit, id, (req, res) => res.json(Items.trashItem(ctx, req.valid.id, req.auth, clientIp(req))));
  r.post('/:id/restore', edit, id, (req, res) => res.json(Items.restoreItem(ctx, req.valid.id, req.auth, clientIp(req))));

  // Sensitive operations need a fresh TOTP step-up.
  r.get('/:id/secret', stepUp, id, (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.json(Items.revealSecret(ctx, req.valid.id, req.auth, clientIp(req)));
  });
  r.delete('/:id/purge', edit, stepUp, id, (req, res) => res.json(Items.purgeItem(ctx, req.valid.id, req.auth, clientIp(req))));

  return r;
}
