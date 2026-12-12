import {
  DEVICE_OTP_MAX_ATTEMPTS,
  DEVICE_OTP_TTL_MS,
  EMAIL_VERIFICATION_TTL_MS,
  PASSWORD_RESET_TTL_MS,
  RECENT_AUTH_WINDOW_MS,
} from "../config/security.js";
import PendingDeviceVerification from "../models/PendingDeviceVerification.js";
import User from "../models/User.js";
import WebAuthnChallenge from "../models/WebAuthnChallenge.js";
import {
  revokeAllUserAppUnlockGrants,
  revokeSessionAppUnlockGrants,
} from "../services/appLockService.js";
import {
  createTrustedDevice,
  findValidTrustedDevice,
  revokeAllTrustedDevicesForUser,
} from "../services/deviceService.js";
import {
  checkEmailConfiguration,
  sendDeviceOtpEmail,
  sendPasswordChangedNotification,
  sendPasswordResetEmail,
  sendVerificationEmail,
} from "../services/emailService.js";
import {
  hashSecret,
  verifyDummyPassword,
  verifySecret,
} from "../services/passwordService.js";
import {
  destroySessionAndClearCookie,
  establishAuthenticatedSession,
  revokeAllUserSessions,
} from "../services/sessionService.js";
import { AppError } from "../utils/AppError.js";
import {
  generateNumericOtp,
  generateSecureToken,
  hashToken,
} from "../utils/crypto.js";
import { getClientIp, parseDeviceMetadata } from "../utils/deviceParser.js";
import { normalizeEmail } from "../utils/validators.js";

const GENERIC_REGISTER_MESSAGE =
  "If this email is eligible, a verification link has been sent to your inbox.";

/**
 * Factory creating authentication route handlers bound to security configuration
 * and the CSRF token issuer.
 */
export function createAuthController({ securityConfig, issueCsrfToken }) {
  function getCsrfToken(req, res) {
    const csrfToken = issueCsrfToken(req, res);
    res.status(200).json({
      success: true,
      csrfToken,
    });
  }

  async function register(req, res, next) {
    try {
      const email = normalizeEmail(req.body.email);
      const name = String(req.body.name).trim();
      const password = req.body.password;

      const existingUser = await User.findOne({ email });
      if (existingUser) {
        // Refresh verification link only if account is still unverified and active
        if (!existingUser.emailVerified && existingUser.accountStatus === "active") {
          const verificationToken = generateSecureToken(32);
          existingUser.emailVerificationTokenHash = hashToken(verificationToken);
          existingUser.emailVerificationExpiresAt = new Date(
            Date.now() + EMAIL_VERIFICATION_TTL_MS
          );
          await existingUser.save();
          await sendVerificationEmail({
            to: existingUser.email,
            name: existingUser.name,
            token: verificationToken,
          });
        }

        return res.status(201).json({
          success: true,
          message: GENERIC_REGISTER_MESSAGE,
        });
      }

      const passwordHash = await hashSecret(password);
      const verificationToken = generateSecureToken(32);
      const verificationTokenHash = hashToken(verificationToken);
      const verificationExpiresAt = new Date(
        Date.now() + EMAIL_VERIFICATION_TTL_MS
      );

      let createdUser;
      try {
        createdUser = await User.create({
          name,
          email,
          passwordHash,
          emailVerified: false,
          emailVerificationTokenHash: verificationTokenHash,
          emailVerificationExpiresAt: verificationExpiresAt,
        });
      } catch (err) {
        // Handle concurrent duplicate registration race cleanly without enumeration
        if (err?.code === 11000) {
          return res.status(201).json({
            success: true,
            message: GENERIC_REGISTER_MESSAGE,
          });
        }
        throw err;
      }

      try {
        await sendVerificationEmail({
          to: createdUser.email,
          name: createdUser.name,
          token: verificationToken,
        });
      } catch (emailErr) {
        // Remove newly created unverified account if email could not be sent
        await User.deleteOne({ _id: createdUser._id });
        throw emailErr;
      }

      return res.status(201).json({
        success: true,
        message: GENERIC_REGISTER_MESSAGE,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function verifyEmail(req, res, next) {
    try {
      const tokenHash = hashToken(String(req.body.token).trim());
      const now = new Date();

      const user = await User.findOne({
        emailVerificationTokenHash: tokenHash,
        emailVerificationExpiresAt: { $gt: now },
      }).select("+emailVerificationTokenHash +emailVerificationExpiresAt");

      if (!user) {
        return next(
          new AppError("Verification link is invalid or has expired.", 400, {
            code: "INVALID_VERIFICATION_TOKEN",
          })
        );
      }

      user.emailVerified = true;
      user.emailVerificationTokenHash = null;
      user.emailVerificationExpiresAt = null;
      await user.save();

      return res.status(200).json({
        success: true,
        message: "Email verified successfully. You may now sign in.",
      });
    } catch (error) {
      return next(error);
    }
  }

  async function resendVerification(req, res, next) {
    try {
      const email = normalizeEmail(req.body.email);
      const user = await User.findOne({ email });

      if (user && !user.emailVerified && user.accountStatus === "active") {
        const verificationToken = generateSecureToken(32);
        user.emailVerificationTokenHash = hashToken(verificationToken);
        user.emailVerificationExpiresAt = new Date(
          Date.now() + EMAIL_VERIFICATION_TTL_MS
        );
        await user.save();

        await sendVerificationEmail({
          to: user.email,
          name: user.name,
          token: verificationToken,
        });
      }

      return res.status(200).json({
        success: true,
        message:
          "If an unverified account matches that email, a new verification link has been sent.",
      });
    } catch (error) {
      return next(error);
    }
  }

  async function login(req, res, next) {
    try {
      const email = normalizeEmail(req.body.email);
      const password = req.body.password;

      const user = await User.findOne({ email }).select("+passwordHash");
      if (!user) {
        await verifyDummyPassword(password);
        return next(
          new AppError("Invalid email or password.", 401, {
            code: "INVALID_CREDENTIALS",
          })
        );
      }

      const passwordMatches = await verifySecret(user.passwordHash, password);
      if (!passwordMatches) {
        return next(
          new AppError("Invalid email or password.", 401, {
            code: "INVALID_CREDENTIALS",
          })
        );
      }

      if (user.accountStatus !== "active") {
        return next(
          new AppError("This account has been disabled.", 403, {
            code: "ACCOUNT_DISABLED",
          })
        );
      }

      if (!user.emailVerified) {
        return next(
          new AppError(
            "Please verify your email address before signing in.",
            403,
            { code: "EMAIL_NOT_VERIFIED" }
          )
        );
      }

      const metadata = {
        ...parseDeviceMetadata(req.get("user-agent")),
        ipAddress: getClientIp(req),
      };

      const rawTrustedDeviceToken =
        req.cookies?.[securityConfig.cookieNames.trustedDevice];
      const trustedDevice = await findValidTrustedDevice(
        user._id,
        rawTrustedDeviceToken
      );

      if (trustedDevice) {
        trustedDevice.lastUsedAt = new Date();
        trustedDevice.ipAddress = metadata.ipAddress;
        await trustedDevice.save();

        await establishAuthenticatedSession(req, user, {
          ...metadata,
          trustedDeviceId: String(trustedDevice._id),
        });
        res.clearCookie(
          securityConfig.cookieNames.pendingDevice,
          securityConfig.baseCookieOptions
        );

        const csrfToken = issueCsrfToken(req, res);

        return res.status(200).json({
          success: true,
          requiresDeviceVerification: false,
          user: user.toSafeObject(),
          csrfToken,
        });
      }

      // Unrecognized device: require second-factor email OTP before creating session
      const otp = generateNumericOtp();
      const otpHash = await hashSecret(otp);
      const challengeToken = generateSecureToken(32);
      const challengeTokenHash = hashToken(challengeToken);
      const expiresAt = new Date(Date.now() + DEVICE_OTP_TTL_MS);

      // Clean up expired challenges for this user without invalidating active logins on other browsers
      await PendingDeviceVerification.deleteMany({
        userId: user._id,
        expiresAt: { $lte: new Date() },
      });

      const pendingChallenge = await PendingDeviceVerification.create({
        userId: user._id,
        challengeTokenHash,
        otpHash,
        maxAttempts: DEVICE_OTP_MAX_ATTEMPTS,
        userAgent: metadata.userAgent,
        ipAddress: metadata.ipAddress,
        expiresAt,
      });

      try {
        await sendDeviceOtpEmail({
          to: user.email,
          name: user.name,
          otp,
          deviceName: metadata.deviceName,
          ipAddress: metadata.ipAddress,
        });
      } catch (emailErr) {
        await PendingDeviceVerification.deleteOne({ _id: pendingChallenge._id });
        throw emailErr;
      }

      res.cookie(securityConfig.cookieNames.pendingDevice, challengeToken, {
        ...securityConfig.baseCookieOptions,
        maxAge: DEVICE_OTP_TTL_MS,
      });

      return res.status(200).json({
        success: true,
        requiresDeviceVerification: true,
        message:
          "Unrecognized device detected. A 6-digit verification code has been sent to your email.",
      });
    } catch (error) {
      return next(error);
    }
  }

  async function verifyDevice(req, res, next) {
    try {
      const challengeToken =
        req.cookies?.[securityConfig.cookieNames.pendingDevice];
      if (!challengeToken || typeof challengeToken !== "string") {
        return next(
          new AppError(
            "No active device verification request found. Please sign in again.",
            400,
            { code: "MISSING_DEVICE_CHALLENGE" }
          )
        );
      }

      const otp = String(req.body.otp).trim();
      const trustDevice = Boolean(req.body.trustDevice);
      const challengeTokenHash = hashToken(challengeToken);

      const pending = await PendingDeviceVerification.findOne({
        challengeTokenHash,
      });

      if (!pending || pending.consumedAt) {
        return next(
          new AppError(
            "Device verification request is invalid or already used. Please sign in again.",
            400,
            { code: "INVALID_DEVICE_CHALLENGE" }
          )
        );
      }

      if (pending.expiresAt <= new Date()) {
        return next(
          new AppError(
            "Verification code has expired. Request a new code or sign in again.",
            400,
            { code: "OTP_EXPIRED" }
          )
        );
      }

      if (pending.attempts >= pending.maxAttempts) {
        return next(
          new AppError(
            "Maximum verification attempts exceeded. Please sign in again.",
            429,
            { code: "OTP_ATTEMPTS_EXCEEDED" }
          )
        );
      }

      const otpValid = await verifySecret(pending.otpHash, otp);
      if (!otpValid) {
        const updated = await PendingDeviceVerification.findOneAndUpdate(
          { _id: pending._id, consumedAt: null },
          { $inc: { attempts: 1 } },
          { returnDocument: "after" }
        );

        const attemptsLeft = Math.max(
          0,
          (updated?.maxAttempts ?? DEVICE_OTP_MAX_ATTEMPTS) -
            (updated?.attempts ?? DEVICE_OTP_MAX_ATTEMPTS)
        );

        if (attemptsLeft === 0) {
          return next(
            new AppError(
              "Maximum verification attempts exceeded. Please sign in again.",
              429,
              { code: "OTP_ATTEMPTS_EXCEEDED" }
            )
          );
        }

        return next(
          new AppError("Invalid verification code.", 401, {
            code: "INVALID_OTP",
          })
        );
      }

      // Atomically mark challenge consumed so concurrent requests cannot reuse the OTP
      const consumed = await PendingDeviceVerification.findOneAndUpdate(
        {
          _id: pending._id,
          consumedAt: null,
          expiresAt: { $gt: new Date() },
        },
        { $set: { consumedAt: new Date() } },
        { returnDocument: "after" }
      );

      if (!consumed) {
        return next(
          new AppError(
            "Verification code has already been used or expired.",
            400,
            { code: "OTP_ALREADY_USED" }
          )
        );
      }

      const user = await User.findById(consumed.userId);
      if (!user || user.accountStatus !== "active" || !user.emailVerified) {
        return next(
          new AppError("Unable to complete verification.", 403, {
            code: "ACCOUNT_UNAVAILABLE",
          })
        );
      }

      const metadata = {
        ...parseDeviceMetadata(req.get("user-agent")),
        ipAddress: getClientIp(req),
      };

      let trustedDeviceId = null;
      if (trustDevice) {
        const { rawToken, device } = await createTrustedDevice({
          userId: user._id,
          deviceName: metadata.deviceName,
          userAgent: metadata.userAgent,
          ipAddress: metadata.ipAddress,
          maxAgeMs: securityConfig.deviceTrustMaxAge,
        });
        trustedDeviceId = String(device._id);

        res.cookie(securityConfig.cookieNames.trustedDevice, rawToken, {
          ...securityConfig.baseCookieOptions,
          maxAge: securityConfig.deviceTrustMaxAge,
        });
      }

      await establishAuthenticatedSession(req, user, {
        ...metadata,
        trustedDeviceId,
      });

      res.clearCookie(
        securityConfig.cookieNames.pendingDevice,
        securityConfig.baseCookieOptions
      );

      const csrfToken = issueCsrfToken(req, res);

      return res.status(200).json({
        success: true,
        trustedDeviceAdded: trustDevice,
        user: user.toSafeObject(),
        csrfToken,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function resendDeviceOtp(req, res, next) {
    try {
      const challengeToken =
        req.cookies?.[securityConfig.cookieNames.pendingDevice];
      if (!challengeToken || typeof challengeToken !== "string") {
        return next(
          new AppError(
            "No active device verification request found. Please sign in again.",
            400,
            { code: "MISSING_DEVICE_CHALLENGE" }
          )
        );
      }

      const challengeTokenHash = hashToken(challengeToken);
      const pending = await PendingDeviceVerification.findOne({
        challengeTokenHash,
        consumedAt: null,
      });

      if (!pending || pending.expiresAt <= new Date()) {
        return next(
          new AppError(
            "Device verification session expired. Please sign in again.",
            400,
            { code: "INVALID_DEVICE_CHALLENGE" }
          )
        );
      }

      if (pending.resendCount >= 5) {
        return next(
          new AppError(
            "Maximum OTP resend limit reached. Please sign in again.",
            429,
            { code: "OTP_RESEND_LIMIT" }
          )
        );
      }

      const user = await User.findById(pending.userId);
      if (!user || user.accountStatus !== "active" || !user.emailVerified) {
        return next(
          new AppError("Unable to resend verification code.", 400, {
            code: "INVALID_DEVICE_CHALLENGE",
          })
        );
      }

      const otp = generateNumericOtp();
      const otpHash = await hashSecret(otp);
      const metadata = {
        ...parseDeviceMetadata(req.get("user-agent")),
        ipAddress: getClientIp(req),
      };

      pending.otpHash = otpHash;
      pending.attempts = 0;
      pending.resendCount += 1;
      pending.lastSentAt = new Date();
      pending.expiresAt = new Date(Date.now() + DEVICE_OTP_TTL_MS);
      await pending.save();

      await sendDeviceOtpEmail({
        to: user.email,
        name: user.name,
        otp,
        deviceName: metadata.deviceName,
        ipAddress: metadata.ipAddress,
      });

      res.cookie(securityConfig.cookieNames.pendingDevice, challengeToken, {
        ...securityConfig.baseCookieOptions,
        maxAge: DEVICE_OTP_TTL_MS,
      });

      return res.status(200).json({
        success: true,
        message: "A new 6-digit verification code has been sent to your email.",
      });
    } catch (error) {
      return next(error);
    }
  }

  async function logout(req, res, next) {
    try {
      const userId = req.session?.userId;
      const sessionId = req.sessionID;

      if (userId && sessionId) {
        await revokeSessionAppUnlockGrants(userId, sessionId);
        await WebAuthnChallenge.deleteMany({ userId });
      }

      await destroySessionAndClearCookie(req, res, securityConfig);
      res.clearCookie(
        securityConfig.cookieNames.pendingDevice,
        securityConfig.baseCookieOptions
      );

      const csrfToken = issueCsrfToken(req, res);

      return res.status(200).json({
        success: true,
        message: "Signed out successfully.",
        csrfToken,
      });
    } catch (error) {
      return next(error);
    }
  }

  function getCurrentUser(req, res) {
    res.status(200).json({
      success: true,
      user: req.user.toSafeObject(),
    });
  }

  async function forgotPassword(req, res, next) {
    try {
      const email = normalizeEmail(req.body.email);
      const user = await User.findOne({ email });

      if (user && user.accountStatus === "active") {
        const resetToken = generateSecureToken(32);
        user.passwordResetTokenHash = hashToken(resetToken);
        user.passwordResetExpiresAt = new Date(
          Date.now() + PASSWORD_RESET_TTL_MS
        );
        await user.save();

        await sendPasswordResetEmail({
          to: user.email,
          name: user.name,
          token: resetToken,
        });
      }

      return res.status(200).json({
        success: true,
        message:
          "If an account exists for that email, a password reset link has been sent.",
      });
    } catch (error) {
      return next(error);
    }
  }

  async function resetPassword(req, res, next) {
    try {
      const tokenHash = hashToken(String(req.body.token).trim());
      const now = new Date();

      const user = await User.findOne({
        passwordResetTokenHash: tokenHash,
        passwordResetExpiresAt: { $gt: now },
        accountStatus: "active",
      }).select("+passwordResetTokenHash +passwordResetExpiresAt");

      if (!user) {
        return next(
          new AppError(
            "Password reset link is invalid or has expired.",
            400,
            { code: "INVALID_RESET_TOKEN" }
          )
        );
      }

      user.passwordHash = await hashSecret(req.body.password);
      user.passwordChangedAt = new Date();
      user.passwordResetTokenHash = null;
      user.passwordResetExpiresAt = null;
      await user.save();

      // Revoke all sessions, App Unlock grants, WebAuthn challenges, trusted devices, and pending device verifications
      await Promise.all([
        revokeAllUserSessions(user._id),
        revokeAllUserAppUnlockGrants(user._id),
        WebAuthnChallenge.deleteMany({ userId: user._id }),
        revokeAllTrustedDevicesForUser(user._id),
        PendingDeviceVerification.deleteMany({ userId: user._id }),
      ]);

      if (req.session) {
        await destroySessionAndClearCookie(req, res, securityConfig);
      } else {
        res.clearCookie(
          securityConfig.cookieNames.session,
          securityConfig.baseCookieOptions
        );
      }

      res.clearCookie(
        securityConfig.cookieNames.trustedDevice,
        securityConfig.baseCookieOptions
      );
      res.clearCookie(
        securityConfig.cookieNames.pendingDevice,
        securityConfig.baseCookieOptions
      );

      // Send security alert best-effort if email is configured
      if (checkEmailConfiguration().configured) {
        const metadata = parseDeviceMetadata(req.get("user-agent"));
        sendPasswordChangedNotification({
          to: user.email,
          name: user.name,
          deviceName: metadata.deviceName,
          ipAddress: getClientIp(req),
        }).catch(() => {});
      }

      const csrfToken = issueCsrfToken(req, res);

      return res.status(200).json({
        success: true,
        message:
          "Your password has been reset. Please sign in with your new password.",
        csrfToken,
      });
    } catch (error) {
      return next(error);
    }
  }

  /**
   * Re-verifies the logged-in user's account password to authorize sensitive
   * App Lock credential and configuration mutations.
   */
  async function reauthenticate(req, res, next) {
    try {
      const user = await User.findById(req.user._id).select("+passwordHash");
      if (!user || user.accountStatus !== "active") {
        return next(
          new AppError("Unable to verify account credentials.", 401, {
            code: "UNAUTHENTICATED",
          })
        );
      }

      const validPassword = await verifySecret(
        user.passwordHash,
        req.body.password
      );
      if (!validPassword) {
        return next(
          new AppError("Incorrect account password.", 401, {
            code: "REAUTH_FAILED",
          })
        );
      }

      const now = Date.now();
      req.session.reauthenticatedAt = now;
      await new Promise((resolve, reject) => {
        req.session.save((err) => {
          if (err) return reject(err);
          return resolve();
        });
      });

      return res.status(200).json({
        success: true,
        message: "Account password verified.",
        reauthenticatedUntil: new Date(
          now + RECENT_AUTH_WINDOW_MS
        ).toISOString(),
      });
    } catch (error) {
      return next(error);
    }
  }

  return {
    getCsrfToken,
    register,
    verifyEmail,
    resendVerification,
    login,
    verifyDevice,
    resendDeviceOtp,
    logout,
    getCurrentUser,
    reauthenticate,
    forgotPassword,
    resetPassword,
  };
}
