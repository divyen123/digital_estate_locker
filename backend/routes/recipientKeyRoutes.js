import { Router } from "express";
import { requireRecentAuth } from "../middleware/requireRecentAuth.js";
import { validateBody } from "../middleware/validateRequest.js";
import {
  validateKeyChallengeBody,
  validateRegisterRecipientKeyBody,
} from "../utils/phase5Validators.js";

export function createRecipientKeyRoutes({
  controller,
  requireAuth,
  requireAppUnlock,
  requireVaultUnlock,
  csrfProtection,
  rateLimiters,
}) {
  const router = Router();

  router.use(requireAuth);

  // Any verified account may manage its own recipient encryption keypair
  router.get(
    "/recipient/me",
    rateLimiters.keyManagementLimiter,
    requireAppUnlock,
    controller.getMyRecipientKey
  );

  router.post(
    "/recipient/challenge",
    rateLimiters.keyManagementLimiter,
    csrfProtection,
    requireAppUnlock,
    validateBody(validateKeyChallengeBody),
    controller.requestKeyChallenge
  );

  router.post(
    "/recipient",
    rateLimiters.keyManagementLimiter,
    csrfProtection,
    requireAppUnlock,
    requireRecentAuth,
    validateBody(validateRegisterRecipientKeyBody),
    controller.registerOrRotateKey
  );

  router.post(
    "/recipient/rotate",
    rateLimiters.keyManagementLimiter,
    csrfProtection,
    requireAppUnlock,
    requireRecentAuth,
    validateBody(validateRegisterRecipientKeyBody),
    controller.registerOrRotateKey
  );

  // Owner retrieves public keys strictly for their accepted recovery participants
  router.get(
    "/recipient/eligible",
    rateLimiters.keyManagementLimiter,
    requireVaultUnlock,
    controller.getEligibleParticipantKeys
  );

  return router;
}
