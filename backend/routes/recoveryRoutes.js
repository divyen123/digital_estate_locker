import { Router } from "express";
import { requireRecentAuth } from "../middleware/requireRecentAuth.js";
import { validateBody } from "../middleware/validateRequest.js";
import {
  validateCreateShareSetBody,
  validateUpdateRecoveryConfigBody,
} from "../utils/phase5Validators.js";

export function createRecoveryRoutes({
  controller,
  requireAuth,
  requireAppUnlock,
  requireVaultUnlock,
  csrfProtection,
  rateLimiters,
}) {
  const router = Router();

  router.use(requireAuth);

  // Vault owner recovery threshold & key share set endpoints
  router.get(
    "/configuration",
    rateLimiters.keyManagementLimiter,
    requireVaultUnlock,
    controller.getRecoveryConfiguration
  );

  router.put(
    "/configuration",
    rateLimiters.keyManagementLimiter,
    csrfProtection,
    requireVaultUnlock,
    requireRecentAuth,
    validateBody(validateUpdateRecoveryConfigBody),
    controller.updateRecoveryConfiguration
  );

  router.post(
    "/share-sets/prepare",
    rateLimiters.keyManagementLimiter,
    csrfProtection,
    requireVaultUnlock,
    requireRecentAuth,
    controller.prepareShareSet
  );

  router.post(
    "/share-sets",
    rateLimiters.keyManagementLimiter,
    csrfProtection,
    requireVaultUnlock,
    requireRecentAuth,
    validateBody(validateCreateShareSetBody),
    controller.createShareSet
  );

  router.get(
    "/share-sets",
    rateLimiters.keyManagementLimiter,
    requireVaultUnlock,
    controller.listShareSets
  );

  router.post(
    "/share-sets/:shareSetId/revoke",
    rateLimiters.keyManagementLimiter,
    csrfProtection,
    requireVaultUnlock,
    requireRecentAuth,
    controller.revokeShareSet
  );

  // Recovery participant endpoints (strictly recipient-scoped to req.user._id & active role)
  router.get(
    "/shares/my",
    rateLimiters.keyManagementLimiter,
    requireAppUnlock,
    controller.listMyEncryptedShares
  );

  router.get(
    "/shares/my/:shareId",
    rateLimiters.keyManagementLimiter,
    requireAppUnlock,
    controller.getMyEncryptedShare
  );

  return router;
}
