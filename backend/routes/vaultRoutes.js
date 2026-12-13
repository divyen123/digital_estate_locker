import { Router } from "express";
import { requireRecentAuth } from "../middleware/requireRecentAuth.js";
import { validateBody } from "../middleware/validateRequest.js";
import {
  validateReleaseKekBody,
  validateVaultKeyEnvelopeUpdateBody,
  validateVaultSetupBody,
} from "../utils/vaultValidators.js";

export function createVaultRoutes({
  controller,
  requireAuth,
  requireAppUnlock,
  requireVaultUnlock,
  csrfProtection,
  rateLimiters,
}) {
  const router = Router();

  router.use(requireAuth);

  // Readable whenever logged in & app unlocked (even before App Lock / Vault setup)
  router.get(
    "/status",
    rateLimiters.vaultLimiter,
    requireAppUnlock,
    controller.getVaultStatus
  );

  // Explicit client-triggered Vault Lock signal (keeps login session intact)
  router.post(
    "/lock",
    rateLimiters.vaultLimiter,
    csrfProtection,
    controller.lockVault
  );

  // Vault cryptographic setup & envelope endpoints require active App Lock + unlock
  router.post(
    "/setup",
    rateLimiters.vaultLimiter,
    csrfProtection,
    requireVaultUnlock,
    requireRecentAuth,
    validateBody(validateVaultSetupBody),
    controller.setupVault
  );

  router.get(
    "/key-envelope",
    rateLimiters.vaultLimiter,
    requireVaultUnlock,
    controller.getKeyEnvelope
  );

  router.put(
    "/key-envelope",
    rateLimiters.vaultLimiter,
    csrfProtection,
    requireVaultUnlock,
    requireRecentAuth,
    validateBody(validateVaultKeyEnvelopeUpdateBody),
    controller.updateKeyEnvelope
  );

  router.put(
    "/release-kek",
    rateLimiters.vaultLimiter,
    csrfProtection,
    requireVaultUnlock,
    requireRecentAuth,
    validateBody(validateReleaseKekBody),
    controller.upsertReleaseKek
  );

  return router;
}
