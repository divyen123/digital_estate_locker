import { Router } from "express";

export function createSecurityRoutes({
  controller,
  requireAuth,
  csrfProtection,
  rateLimiters,
}) {
  const router = Router();

  router.use(rateLimiters.securityManagementLimiter);
  router.use(requireAuth);

  router.get("/sessions", controller.getSessions);
  router.delete("/sessions", csrfProtection, controller.revokeAllSessions);
  router.delete("/sessions/:sessionId", csrfProtection, controller.revokeSession);

  router.get("/devices", controller.getDevices);
  router.delete("/devices/:deviceId", csrfProtection, controller.revokeDevice);

  return router;
}
