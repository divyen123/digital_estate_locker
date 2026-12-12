import { Router } from "express";
import { createRequireAppUnlock } from "../middleware/requireAppUnlock.js";
import { requireRecentAuth } from "../middleware/requireRecentAuth.js";
import { validateBody } from "../middleware/validateRequest.js";
import {
  validateAppLockSettingsUpdateBody,
  validatePinChangeBody,
  validatePinSetupBody,
  validatePinVerifyBody,
  validateWebAuthnAuthVerifyBody,
  validateWebAuthnOptionsBody,
  validateWebAuthnRegisterVerifyBody,
} from "../utils/appLockValidators.js";

export function createAppLockRoutes({
  controller,
  requireAuth,
  requireAppUnlock,
  csrfProtection,
  rateLimiters,
}) {
  const router = Router();
  const requireAppUnlockWithTouch = createRequireAppUnlock({ forceTouch: true });

  router.use(requireAuth);

  // Readable while locked so UI knows enrolled unlock methods & RP ID
  router.get("/status", controller.getStatus);

  // Explicit manual lock & foreground inactivity heartbeat
  router.post("/lock", csrfProtection, controller.lockApp);
  router.post("/activity", csrfProtection, requireAppUnlockWithTouch, controller.recordActivity);

  // Phase 3 protected API resource proving server-side App Lock enforcement
  router.get("/protected-demo", requireAppUnlock, controller.protectedDemo);

  // App Lock preferences & activation toggles (disable supports inline password recovery when locked)
  router.post(
    "/enable",
    rateLimiters.pinManageLimiter,
    csrfProtection,
    requireAppUnlock,
    requireRecentAuth,
    controller.enableAppLock
  );
  router.post(
    "/disable",
    rateLimiters.pinManageLimiter,
    csrfProtection,
    controller.disableAppLock
  );
  router.patch(
    "/settings",
    rateLimiters.securityManagementLimiter,
    csrfProtection,
    requireAppUnlock,
    requireRecentAuth,
    validateBody(validateAppLockSettingsUpdateBody),
    controller.updateSettings
  );

  // Six-digit PIN unlock (available while locked) & PIN management (requires unlock + recent password re-auth)
  router.post(
    "/pin/verify",
    rateLimiters.pinVerifyLimiter,
    csrfProtection,
    validateBody(validatePinVerifyBody),
    controller.verifyPin
  );
  router.post(
    "/pin/setup",
    rateLimiters.pinManageLimiter,
    csrfProtection,
    requireAppUnlock,
    requireRecentAuth,
    validateBody(validatePinSetupBody),
    controller.setupPin
  );
  router.post(
    "/pin/change",
    rateLimiters.pinManageLimiter,
    csrfProtection,
    requireAppUnlock,
    requireRecentAuth,
    validateBody(validatePinChangeBody),
    controller.changePin
  );
  router.post(
    "/pin/disable",
    rateLimiters.pinManageLimiter,
    csrfProtection,
    requireAppUnlock,
    requireRecentAuth,
    controller.disablePin
  );

  // WebAuthn / Passkey unlock (available while locked) & credential registration/management
  router.post(
    "/webauthn/authenticate/options",
    rateLimiters.webauthnLimiter,
    csrfProtection,
    controller.getWebAuthnAuthOptions
  );
  router.post(
    "/webauthn/authenticate/verify",
    rateLimiters.webauthnLimiter,
    csrfProtection,
    validateBody(validateWebAuthnAuthVerifyBody),
    controller.verifyWebAuthnAuth
  );
  router.post(
    "/webauthn/register/options",
    rateLimiters.webauthnLimiter,
    csrfProtection,
    requireAppUnlock,
    requireRecentAuth,
    validateBody(validateWebAuthnOptionsBody),
    controller.getWebAuthnRegisterOptions
  );
  router.post(
    "/webauthn/register/verify",
    rateLimiters.webauthnLimiter,
    csrfProtection,
    requireAppUnlock,
    requireRecentAuth,
    validateBody(validateWebAuthnRegisterVerifyBody),
    controller.verifyWebAuthnRegister
  );
  router.get(
    "/webauthn/credentials",
    rateLimiters.securityManagementLimiter,
    requireAppUnlock,
    controller.listPasskeys
  );
  router.patch(
    "/webauthn/credentials/:credentialId",
    rateLimiters.securityManagementLimiter,
    csrfProtection,
    requireAppUnlock,
    controller.renamePasskey
  );
  router.delete(
    "/webauthn/credentials/:credentialId",
    rateLimiters.webauthnLimiter,
    csrfProtection,
    requireAppUnlock,
    requireRecentAuth,
    controller.deletePasskey
  );

  return router;
}
