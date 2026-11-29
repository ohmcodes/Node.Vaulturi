// Passkey management. Adding or removing one is a trust change: step-up required, audited.
import { Router } from 'express';
import { validate, clientIp, limiter, requireAuth, requireStepUp } from '../libs/middleware.js';
import * as S from '../functions/schemas.js';
import { rpFor, listPasskeys, registrationOptions, verifyRegistration, removePasskey } from '../functions/passkeys.js';

export default function passkeyRoutes(ctx) {
  const r = Router();
  const stepUp = requireStepUp(ctx);
  const regLimit = limiter(ctx.cfg, { windowMs: 15 * 60_000, limit: 20 });

  r.use(requireAuth(ctx));

  r.get('/', (req, res) => res.json({ passkeys: listPasskeys(ctx), rpId: rpFor(ctx, req).rpID }));

  r.post('/register/options', regLimit, stepUp, async (req, res) => {
    res.json(await registrationOptions(ctx, req.auth, rpFor(ctx, req)));
  });

  r.post('/register/verify', regLimit, stepUp, validate(S.passkeyRegistration), async (req, res) => {
    res.json(await verifyRegistration(ctx, req.auth, req.body, rpFor(ctx, req), clientIp(req)));
  });

  r.delete('/:id', stepUp, validate(S.passkeyId, 'params'), (req, res) => {
    res.json(removePasskey(ctx, req.valid.id, req.auth, clientIp(req)));
  });

  return r;
}
