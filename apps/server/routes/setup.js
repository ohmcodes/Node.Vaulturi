import { Router } from 'express';
import { validate, clientIp, limiter } from '../libs/middleware.js';
import * as S from '../functions/schemas.js';
import { setupStatus, beginSetup, completeSetup } from '../functions/setup.js';
import { sendSession } from './sessionResponse.js';
import { issueUnlockShare } from '../functions/sessions.js';

export default function setupRoutes(ctx) {
  const r = Router();
  const strict = limiter(ctx.cfg, { windowMs: 15 * 60_000, limit: 10 });

  r.get('/status', (_req, res) => res.json(setupStatus(ctx)));

  r.post('/begin', strict, validate(S.setupBegin), (req, res) => {
    res.json(beginSetup(ctx, req.body, clientIp(req)));
  });

  r.post('/complete', strict, validate(S.setupComplete), async (req, res) => {
    const { deviceId, recoveryCodes, session } = await completeSetup(ctx, req.body, clientIp(req));
    sendSession(ctx, res, req.body.client, session, {
      deviceId,
      recoveryCodes,
      ...(req.body.client === 'app' ? {} : { unlockShare: issueUnlockShare(ctx, session.sid) }),
    });
  });

  return r;
}
