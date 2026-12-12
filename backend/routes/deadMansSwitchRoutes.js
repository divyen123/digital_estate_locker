import { Router } from "express";
import { requireRecentAuth } from "../middleware/requireRecentAuth.js";
import { validateBody } from "../middleware/validateRequest.js";
import {
  validateCheckInBody,
  validateDeadMansSwitchSettingsBody,
} from "../utils/phase6Validators.js";

export function createDeadMansSwitchRoutes({
  controller,
  requireAuth,
  requireAppUnlock,
  csrfProtection,
  rateLimiters,
}) {
  const router = Router();

  router.use(requireAuth);

  router.get(
    "/",
    rateLimiters.deadMansSwitchLimiter,
    requireAppUnlock,
    controller.getOverview
  );

  router.get(
    "/status",
    rateLimiters.deadMansSwitchLimiter,
    requireAppUnlock,
    controller.getStatusSummary
  );

  router.get(
    "/check-ins",
    rateLimiters.deadMansSwitchLimiter,
    requireAppUnlock,
    controller.getCheckInHistory
  );

  router.post(
    "/enable",
    rateLimiters.deadMansSwitchLimiter,
    csrfProtection,
    requireAppUnlock,
    requireRecentAuth,
    controller.enableSwitch
  );

  router.post(
    "/disable",
    rateLimiters.deadMansSwitchLimiter,
    csrfProtection,
    requireAppUnlock,
    requireRecentAuth,
    controller.disableSwitch
  );

  router.put(
    "/settings",
    rateLimiters.deadMansSwitchLimiter,
    csrfProtection,
    requireAppUnlock,
    requireRecentAuth,
    validateBody(validateDeadMansSwitchSettingsBody),
    controller.updateSettings
  );

  router.post(
    "/check-in",
    rateLimiters.checkInLimiter,
    csrfProtection,
    requireAppUnlock,
    validateBody(validateCheckInBody),
    controller.checkIn
  );

  return router;
}
