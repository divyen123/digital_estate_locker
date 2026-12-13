import { rateLimit } from "express-rate-limit";

function createLimiter({ windowMs, max, message }) {
  return rateLimit({
    windowMs,
    max,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    handler(_req, res) {
      res.status(429).json({
        success: false,
        code: "RATE_LIMIT_EXCEEDED",
        message,
      });
    },
  });
}

/**
 * Builds route-specific rate limiters for authentication and security endpoints.
 * Optional overrides allow deterministic rate-limit testing in automated suites.
 *
 * @param {Partial<Record<string, number>>} [overrides]
 */
export function createRateLimiters(overrides = {}) {
  return {
    registerLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.registerMax ?? 10,
      message:
        "Too many registration attempts. Please wait before trying again.",
    }),
    loginLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.loginMax ?? 10,
      message: "Too many sign-in attempts. Please try again in 15 minutes.",
    }),
    verifyEmailLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.verifyEmailMax ?? 15,
      message: "Too many email verification attempts. Please try again later.",
    }),
    resendVerificationLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.resendVerificationMax ?? 5,
      message:
        "Too many verification email requests. Please wait before requesting another.",
    }),
    otpVerifyLimiter: createLimiter({
      windowMs: 10 * 60 * 1000,
      max: overrides.otpVerifyMax ?? 10,
      message: "Too many device verification attempts. Please try again later.",
    }),
    otpResendLimiter: createLimiter({
      windowMs: 10 * 60 * 1000,
      max: overrides.otpResendMax ?? 5,
      message: "Too many OTP resend requests. Please wait before requesting another.",
    }),
    passwordResetRequestLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.passwordResetRequestMax ?? 5,
      message:
        "Too many password reset requests. Please wait before trying again.",
    }),
    passwordResetConfirmLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.passwordResetConfirmMax ?? 10,
      message: "Too many password reset attempts. Please try again later.",
    }),
    securityManagementLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.securityManagementMax ?? 60,
      message: "Too many security management requests. Please slow down.",
    }),
    pinVerifyLimiter: createLimiter({
      windowMs: 10 * 60 * 1000,
      max: overrides.pinVerifyMax ?? 10,
      message:
        "Too many PIN unlock attempts. Wait a few minutes or unlock with your passkey.",
    }),
    pinManageLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.pinManageMax ?? 12,
      message: "Too many PIN or App Lock security changes. Please try again later.",
    }),
    webauthnLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.webauthnMax ?? 30,
      message: "Too many passkey requests. Please wait before trying again.",
    }),
    reauthLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.reauthMax ?? 10,
      message: "Too many password confirmation attempts. Please try again later.",
    }),
    vaultLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.vaultMax ?? 180,
      message: "Too many vault requests. Please slow down briefly.",
    }),
    vaultUploadLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.vaultUploadMax ?? 40,
      message: "Too many encrypted document uploads. Please try again shortly.",
    }),
    contactInviteLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.contactInviteMax ?? 20,
      message: "Too many trusted contact invitations sent. Please try again later.",
    }),
    invitationRespondLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.invitationRespondMax ?? 30,
      message: "Too many invitation lookup or response attempts. Please try again later.",
    }),
    keyManagementLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.keyManagementMax ?? 40,
      message: "Too many recipient key or recovery share requests. Please slow down.",
    }),
    checkInLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.checkInMax ?? 30,
      message: "Too many check-in submissions. Please wait briefly before retrying.",
    }),
    deadMansSwitchLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.deadMansSwitchMax ?? 60,
      message: "Too many Dead-Man's Switch requests. Please slow down briefly.",
    }),
    emergencyReviewLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.emergencyReviewMax ?? 60,
      message: "Too many emergency review requests. Please slow down briefly.",
    }),
    emergencyPolicyLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.emergencyPolicyMax ?? 40,
      message: "Too many emergency access policy changes. Please slow down briefly.",
    }),
    emergencyRequestLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.emergencyRequestMax ?? 30,
      message: "Too many emergency access request actions. Please try again later.",
    }),
    emergencyDecisionLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.emergencyDecisionMax ?? 40,
      message: "Too many emergency verification or approval actions. Please slow down briefly.",
    }),
    emergencyRecoveryLimiter: createLimiter({
      windowMs: 15 * 60 * 1000,
      max: overrides.emergencyRecoveryMax ?? 40,
      message: "Too many emergency Shamir recovery attempts. Please try again later.",
    }),
  };
}
