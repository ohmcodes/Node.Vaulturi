import { Router } from 'express';
import { z } from 'zod';
import { validate, clientIp, limiter, requireAuth, requireStepUp } from '../libs/middleware.js';
import * as S from '../functions/schemas.js';
import { enrollDevice, deviceStatus, listDevices, approveDevice, approveWithToken, revokeDevice, renameDevice } from '../functions/devices.js';

export default function deviceRoutes(ctx) {
  const r = Router();
  const auth = requireAuth(ctx);
  const stepUp = requireStepUp(ctx);
  const enrollLimit = limiter(ctx.cfg, { windowMs: 60 * 60_000, limit: 10 });
  const statusLimit = limiter(ctx.cfg, { windowMs: 60_000, limit: 60 });
  const tokenLimit = limiter(ctx.cfg, { windowMs: 15 * 60_000, limit: 10 });
  const id = validate(z.object({ deviceId: S.uuid }), 'params');

  // Public: a new device asks to join (lands in "pending").
  r.post('/enroll', enrollLimit, validate(S.device), (req, res) => res.json(enrollDevice(ctx, req.body, clientIp(req))));

  // Public: a pending device polls whether it has been approved.
  r.post('/status', statusLimit, validate(S.deviceStatus), (req, res) => res.json(deviceStatus(ctx, req.body)));

  // Public: approve with deployment token + TOTP (when no trusted device is available).
  r.post('/:deviceId/approve-with-token', tokenLimit, id, validate(S.approveWithToken), (req, res) => {
    res.json(approveWithToken(ctx, req.valid.deviceId, req.body, clientIp(req)));
  });

  r.get('/', auth, (req, res) => res.json({ devices: listDevices(ctx, req.auth.deviceId) }));
  r.post('/:deviceId/approve', auth, stepUp, id, (req, res) => res.json(approveDevice(ctx, req.valid.deviceId, req.auth, clientIp(req))));
  r.post('/:deviceId/revoke', auth, stepUp, id, (req, res) => res.json(revokeDevice(ctx, req.valid.deviceId, req.auth, clientIp(req))));
  r.patch('/:deviceId', auth, id, validate(S.deviceRename), (req, res) => res.json(renameDevice(ctx, req.valid.deviceId, req.body, req.auth)));

  return r;
}
