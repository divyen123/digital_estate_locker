import { Router } from "express";
import { requireRecentAuth } from "../middleware/requireRecentAuth.js";
import { validateBody } from "../middleware/validateRequest.js";
import {
  validateCreateEmergencyRequestBody,
  validateDecisionBody,
  validateDisputeOrCancelBody,
  validateRotateReleaseKekAndGrantsBody,
  validateShareContributionBody,
  validateSyncEmergencyGrantsBody,
  validateUpdateEmergencyPolicyBody,
  validateVerificationBody,
} from "../utils/phase7Validators.js";

export function createEmergencyAccessRoutes({
  controller,
  requireAuth,
  requireAppUnlock,
  requireVaultUnlock,
  csrfProtection,
  rateLimiters,
}) {
  const router = Router();

  router.use(requireAuth);

  // Owner Emergency Access Policy settings (requires enabled + unlocked App Lock & Vault boundary)
  router.get(
    "/policy",
    rateLimiters.emergencyPolicyLimiter,
    requireVaultUnlock,
    controller.getPolicyOverview
  );

  router.put(
    "/policy",
    rateLimiters.emergencyPolicyLimiter,
    csrfProtection,
    requireVaultUnlock,
    requireRecentAuth,
    validateBody(validateUpdateEmergencyPolicyBody),
    controller.updatePolicy
  );

  router.post(
    "/grants/sync",
    rateLimiters.emergencyPolicyLimiter,
    csrfProtection,
    requireVaultUnlock,
    requireRecentAuth,
    validateBody(validateSyncEmergencyGrantsBody),
    controller.syncEmergencyGrants
  );

  router.post(
    "/release-key/rotate",
    rateLimiters.emergencyPolicyLimiter,
    csrfProtection,
    requireVaultUnlock,
    requireRecentAuth,
    validateBody(validateRotateReleaseKekAndGrantsBody),
    controller.rotateReleaseKekAndSyncGrants
  );

  // Emergency requests listing & initiation (requires App Lock if enabled)
  router.get(
    "/requests",
    rateLimiters.emergencyRequestLimiter,
    requireAppUnlock,
    controller.listRequests
  );

  router.post(
    "/requests",
    rateLimiters.emergencyRequestLimiter,
    csrfProtection,
    requireAppUnlock,
    validateBody(validateCreateEmergencyRequestBody),
    controller.createRequest
  );

  router.get(
    "/requests/:requestId",
    rateLimiters.emergencyRequestLimiter,
    requireAppUnlock,
    controller.getRequestDetail
  );

  // Independent manual verification (separate from Dead-Man's Switch and requester)
  router.post(
    "/requests/:requestId/verification",
    rateLimiters.emergencyDecisionLimiter,
    csrfProtection,
    requireAppUnlock,
    validateBody(validateVerificationBody),
    controller.submitVerification
  );

  // Multi-party contact approval / rejection decisions
  router.post(
    "/requests/:requestId/decisions",
    rateLimiters.emergencyDecisionLimiter,
    csrfProtection,
    requireAppUnlock,
    validateBody(validateDecisionBody),
    controller.submitDecision
  );

  // Owner cancellation (requires recent password confirmation) & reviewer/owner dispute
  router.post(
    "/requests/:requestId/cancel",
    rateLimiters.emergencyRequestLimiter,
    csrfProtection,
    requireAppUnlock,
    requireRecentAuth,
    validateBody(validateDisputeOrCancelBody),
    controller.cancelRequest
  );

  router.post(
    "/requests/:requestId/dispute",
    rateLimiters.emergencyDecisionLimiter,
    csrfProtection,
    requireAppUnlock,
    validateBody(validateDisputeOrCancelBody),
    controller.disputeRequest
  );

  // Controlled Shamir Share Contribution & Authorized Policy-Filtered Vault Access
  router.get(
    "/requests/:requestId/recovery/my-share",
    rateLimiters.emergencyRecoveryLimiter,
    requireAppUnlock,
    controller.getShareForEmergencyContribution
  );

  router.post(
    "/requests/:requestId/recovery/contribute",
    rateLimiters.emergencyRecoveryLimiter,
    csrfProtection,
    requireAppUnlock,
    validateBody(validateShareContributionBody),
    controller.contributeShareForRecovery
  );

  router.post(
    "/requests/:requestId/recovery/unlock-package",
    rateLimiters.emergencyRecoveryLimiter,
    csrfProtection,
    requireAppUnlock,
    controller.getAuthorizedRecoveryPackage
  );

  router.get(
    "/requests/:requestId/vault/assets/:assetId/files/:fileId",
    rateLimiters.emergencyRecoveryLimiter,
    requireAppUnlock,
    controller.downloadAuthorizedAssetFile
  );

  return router;
}
