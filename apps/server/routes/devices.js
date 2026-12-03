import { Router } from 'express';
import { z } from 'zod';
import { validate, clientIp, limiter, requireAuth, requireStepUp, requireMaster } from '../libs/middleware.js';
import * as S from '../functions/schemas.js';
import { enrollDevice, deviceStatus, listDevices, approveDevice, approveWithToken, revokeDevice, renameDevice, setDeviceRole, lockDevice, unlockDevice, promoteSelf, setDeviceBiometric } from '../functions/devices.js';

export default function deviceRoutes(ctx) {
  const r = Router();
  const auth = requireAuth(ctx);
  const stepUp = requireStepUp(ctx);
  const master = requireMaster(ctx);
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

  // Any approved device can become a master with the deployment token + 2FA (recovery path).
  r.post('/me/promote', tokenLimit, auth, validate(S.promoteSelf), (req, res) => res.json(promoteSelf(ctx, req.auth, req.body, clientIp(req))));

  r.get('/', auth, (req, res) => res.json({ devices: listDevices(ctx, req.auth.deviceId) }));
  // Managing devices is for master (key holder) devices only.
  r.post('/:deviceId/approve', auth, master, stepUp, id, validate(S.deviceApprove), (req, res) => res.json(approveDevice(ctx, req.valid.deviceId, req.auth, clientIp(req), req.body.role)));
  r.post('/:deviceId/revoke', auth, master, stepUp, id, (req, res) => res.json(revokeDevice(ctx, req.valid.deviceId, req.auth, clientIp(req))));
  r.patch('/:deviceId', auth, master, id, validate(S.deviceRename), (req, res) => res.json(renameDevice(ctx, req.valid.deviceId, req.body, req.auth)));
  r.put('/:deviceId/role', auth, master, stepUp, id, validate(S.deviceRole), (req, res) => res.json(setDeviceRole(ctx, req.valid.deviceId, req.body.role, req.auth, clientIp(req))));
  r.put('/:deviceId/biometric', auth, master, stepUp, id, validate(S.deviceBiometric), (req, res) => res.json(setDeviceBiometric(ctx, req.valid.deviceId, req.body.enabled, req.auth, clientIp(req))));
  r.post('/:deviceId/lock', auth, master, stepUp, id, (req, res) => res.json(lockDevice(ctx, req.valid.deviceId, req.auth, clientIp(req))));
  r.post('/:deviceId/unlock', auth, master, stepUp, id, (req, res) => res.json(unlockDevice(ctx, req.valid.deviceId, req.auth, clientIp(req))));

  return r;
}
