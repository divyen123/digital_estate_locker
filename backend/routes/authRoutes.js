import { Router } from "express";
import { requireDatabase } from "../middleware/requireDatabase.js";
import { validateBody } from "../middleware/validateRequest.js";
import {
  validateEmailOnlyBody,
  validateLoginBody,
  validateRegisterBody,
  validateResetPasswordBody,
  validateVerifyDeviceBody,
  validateVerifyEmailBody,
} from "../utils/authValidators.js";
import { validateReauthenticateBody } from "../utils/appLockValidators.js";

export function createAuthRoutes({
  controller,
  requireAuth,
  csrfProtection,
  rateLimiters,
}) {
  const router = Router();

  router.get("/csrf-token", controller.getCsrfToken);

  router.post(
    "/register",
    rateLimiters.registerLimiter,
    csrfProtection,
    requireDatabase,
    validateBody(validateRegisterBody),
    controller.register
  );

  router.post(
    "/verify-email",
    rateLimiters.verifyEmailLimiter,
    csrfProtection,
    requireDatabase,
    validateBody(validateVerifyEmailBody),
    controller.verifyEmail
  );

  router.post(
    "/resend-verification",
    rateLimiters.resendVerificationLimiter,
    csrfProtection,
    requireDatabase,
    validateBody(validateEmailOnlyBody),
    controller.resendVerification
  );

  router.post(
    "/login",
    rateLimiters.loginLimiter,
    csrfProtection,
    requireDatabase,
    validateBody(validateLoginBody),
    controller.login
  );

  router.post(
    "/verify-device",
    rateLimiters.otpVerifyLimiter,
    csrfProtection,
    requireDatabase,
    validateBody(validateVerifyDeviceBody),
    controller.verifyDevice
  );

  router.post(
    "/resend-device-otp",
    rateLimiters.otpResendLimiter,
    csrfProtection,
    requireDatabase,
    controller.resendDeviceOtp
  );

  router.post(
    "/logout",
    csrfProtection,
    requireDatabase,
    controller.logout
  );

  router.get("/me", requireAuth, controller.getCurrentUser);

  router.post(
    "/reauthenticate",
    rateLimiters.reauthLimiter,
    csrfProtection,
    requireAuth,
    validateBody(validateReauthenticateBody),
    controller.reauthenticate
  );

  router.post(
    "/forgot-password",
    rateLimiters.passwordResetRequestLimiter,
    csrfProtection,
    requireDatabase,
    validateBody(validateEmailOnlyBody),
    controller.forgotPassword
  );

  router.post(
    "/reset-password",
    rateLimiters.passwordResetConfirmLimiter,
    csrfProtection,
    requireDatabase,
    validateBody(validateResetPasswordBody),
    controller.resetPassword
  );

  return router;
}
