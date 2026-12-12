import { Router } from "express";
import { requireRecentAuth } from "../middleware/requireRecentAuth.js";
import { validateBody } from "../middleware/validateRequest.js";
import {
  validateInvitationTokenBody,
  validateInviteContactBody,
  validateUpdateContactBody,
} from "../utils/phase5Validators.js";

export function createTrustedContactRoutes({
  controller,
  requireAuth,
  requireAppUnlock,
  requireVaultUnlock,
  csrfProtection,
  rateLimiters,
}) {
  const router = Router();

  router.use(requireAuth);

  // Invitee endpoints (any verified signed-in account can respond to their invitation)
  router.post(
    "/invitations/inspect",
    rateLimiters.invitationRespondLimiter,
    csrfProtection,
    requireAppUnlock,
    validateBody(validateInvitationTokenBody),
    controller.inspectInvitation
  );

  router.post(
    "/invitations/accept",
    rateLimiters.invitationRespondLimiter,
    csrfProtection,
    requireAppUnlock,
    validateBody(validateInvitationTokenBody),
    controller.acceptInvitation
  );

  router.post(
    "/invitations/decline",
    rateLimiters.invitationRespondLimiter,
    csrfProtection,
    requireAppUnlock,
    validateBody(validateInvitationTokenBody),
    controller.declineInvitation
  );

  router.get(
    "/incoming",
    rateLimiters.securityManagementLimiter,
    requireAppUnlock,
    controller.listIncomingRelationships
  );

  // Vault-owner invitation & contact management (requires enabled + unlocked App Lock)
  router.post(
    "/invitations",
    rateLimiters.contactInviteLimiter,
    csrfProtection,
    requireVaultUnlock,
    validateBody(validateInviteContactBody),
    controller.createInvitation
  );

  router.get(
    "/invitations",
    rateLimiters.securityManagementLimiter,
    requireVaultUnlock,
    controller.listInvitations
  );

  router.post(
    "/invitations/:invitationId/resend",
    rateLimiters.contactInviteLimiter,
    csrfProtection,
    requireVaultUnlock,
    controller.resendInvitation
  );

  router.post(
    "/invitations/:invitationId/revoke",
    rateLimiters.securityManagementLimiter,
    csrfProtection,
    requireVaultUnlock,
    controller.revokeInvitation
  );

  router.get(
    "/audit-logs",
    rateLimiters.securityManagementLimiter,
    requireVaultUnlock,
    controller.listAuditLogs
  );

  router.get(
    "/",
    rateLimiters.securityManagementLimiter,
    requireVaultUnlock,
    controller.listContacts
  );

  router.get(
    "/:contactId",
    rateLimiters.securityManagementLimiter,
    requireVaultUnlock,
    controller.getContactDetails
  );

  router.patch(
    "/:contactId",
    rateLimiters.securityManagementLimiter,
    csrfProtection,
    requireVaultUnlock,
    requireRecentAuth,
    validateBody(validateUpdateContactBody),
    controller.updateContact
  );

  router.delete(
    "/:contactId",
    rateLimiters.securityManagementLimiter,
    csrfProtection,
    requireVaultUnlock,
    requireRecentAuth,
    controller.removeContact
  );

  return router;
}
