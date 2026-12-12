import { RECENT_AUTH_WINDOW_MS } from "../config/security.js";
import PasskeyCredential from "../models/PasskeyCredential.js";
import User from "../models/User.js";
import WebAuthnChallenge from "../models/WebAuthnChallenge.js";
import {
  countActivePasskeys,
  getAppLockPublicStatus,
  getOrCreateAppLockSettings,
  issueAppUnlockGrant,
  revokeAllUserAppUnlockGrants,
  revokeSessionAppUnlockGrants,
  setOrUpdateUserPin,
  verifyAndTouchAppUnlockGrant,
  verifyUserPinAndUnlock,
} from "../services/appLockService.js";
import { verifySecret } from "../services/passwordService.js";
import {
  createPasskeyAuthenticationOptions,
  createPasskeyRegistrationOptions,
  verifyPasskeyAuthenticationAndUnlock,
  verifyPasskeyRegistration,
} from "../services/webauthnService.js";
import { AppError } from "../utils/AppError.js";
import { validateReauthenticateBody } from "../utils/appLockValidators.js";
import { hashToken } from "../utils/crypto.js";
import { isValidObjectId } from "../utils/validators.js";

/**
 * Factory creating Phase 3 App Lock, WebAuthn passkey, and PIN handlers.
 */
export function createAppLockController({ securityConfig }) {
  async function getStatus(req, res, next) {
    try {
      const status = await getAppLockPublicStatus(req.user._id, securityConfig);

      let unlockStatus = {
        unlocked: !status.enabled,
        unlockMethod: null,
        lastActivityAt: null,
        expiresAt: null,
      };

      if (status.enabled) {
        const rawToken = req.get("x-app-unlock-token");
        if (rawToken) {
          try {
            const settings = await getOrCreateAppLockSettings(req.user._id);
            const grant = await verifyAndTouchAppUnlockGrant({
              userId: req.user._id,
              userPasswordChangedAt: req.user.passwordChangedAt,
              sessionId: req.sessionID,
              rawToken,
              settings,
            });
            unlockStatus = {
              unlocked: true,
              unlockMethod: grant.unlockMethod,
              lastActivityAt: grant.lastActivityAt.toISOString(),
              expiresAt: grant.expiresAt.toISOString(),
            };
          } catch {
            unlockStatus = {
              unlocked: false,
              unlockMethod: null,
              lastActivityAt: null,
              expiresAt: null,
            };
          }
        }
      }

      return res.status(200).json({
        success: true,
        status,
        unlockStatus,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function protectedDemo(req, res) {
    return res.status(200).json({
      success: true,
      message: "Backend App Lock authorization verified.",
      protectedResource: {
        verifiedAt: new Date().toISOString(),
        appLockEnabled: req.appLock.enabled,
        unlockMethod: req.appLock.grant?.unlockMethod || "not-enabled",
        lastActivityAt: req.appLock.grant?.lastActivityAt
          ? req.appLock.grant.lastActivityAt.toISOString()
          : null,
        expiresAt: req.appLock.grant?.expiresAt
          ? req.appLock.grant.expiresAt.toISOString()
          : null,
      },
    });
  }

  async function recordActivity(req, res) {
    return res.status(200).json({
      success: true,
      lastActivityAt: req.appLock.grant?.lastActivityAt
        ? req.appLock.grant.lastActivityAt.toISOString()
        : new Date().toISOString(),
      inactivityTimeoutSeconds: req.appLock.settings.inactivityTimeoutSeconds,
    });
  }

  async function lockApp(req, res, next) {
    try {
      const scope = req.body?.scope === "all" ? "all" : "session";
      const revokedCount =
        scope === "all"
          ? await revokeAllUserAppUnlockGrants(req.user._id)
          : await revokeSessionAppUnlockGrants(req.user._id, req.sessionID);

      await WebAuthnChallenge.deleteMany({
        userId: req.user._id,
        ...(scope === "all"
          ? {}
          : { sessionBindingHash: hashToken(req.sessionID) }),
        consumedAt: null,
      });

      return res.status(200).json({
        success: true,
        message: "Application locked.",
        revokedCount,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function enableAppLock(req, res, next) {
    try {
      const [settings, activePasskeys] = await Promise.all([
        getOrCreateAppLockSettings(req.user._id, { selectPin: true }),
        countActivePasskeys(req.user._id),
      ]);

      if (!settings.pinHash && activePasskeys === 0) {
        return next(
          new AppError(
            "Configure a 6-digit PIN or register a passkey before enabling App Lock.",
            400,
            { code: "UNLOCK_METHOD_REQUIRED" }
          )
        );
      }

      const wasEnabled = Boolean(settings.enabled);
      settings.enabled = true;
      settings.lastConfiguredAt = new Date();
      await settings.save();

      let issuedGrant = null;
      if (!wasEnabled && !req.appLock?.grant) {
        issuedGrant = await issueAppUnlockGrant({
          userId: req.user._id,
          sessionId: req.sessionID,
          unlockMethod: "setup",
          settings,
        });
      }

      const status = await getAppLockPublicStatus(req.user._id, securityConfig);
      return res.status(200).json({
        success: true,
        message: "App Lock enabled.",
        status,
        ...(issuedGrant
          ? {
              unlockToken: issuedGrant.rawToken,
              grant: issuedGrant.grant,
            }
          : {}),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function disableAppLock(req, res, next) {
    try {
      const reauthAt = req.session?.reauthenticatedAt;
      const passwordChangedAt = req.user?.passwordChangedAt?.getTime() || 0;
      const hasRecentAuth =
        typeof reauthAt === "number" &&
        Date.now() - reauthAt <= RECENT_AUTH_WINDOW_MS &&
        reauthAt >= passwordChangedAt;

      if (typeof req.body?.password === "string" && req.body.password.length > 0) {
        const errors = validateReauthenticateBody(req.body);
        if (Object.keys(errors).length > 0) {
          return next(
            new AppError(Object.values(errors)[0], 400, {
              code: "VALIDATION_ERROR",
              errors,
            })
          );
        }
        const userWithHash = await User.findById(req.user._id).select(
          "+passwordHash"
        );
        const matches = await verifySecret(
          userWithHash?.passwordHash,
          req.body.password
        );
        if (!matches) {
          return next(
            new AppError("Incorrect account password.", 401, {
              code: "REAUTH_FAILED",
            })
          );
        }
      } else if (!hasRecentAuth) {
        return next(
          new AppError(
            "Confirm your account password to disable App Lock.",
            403,
            { code: "RECENT_AUTH_REQUIRED" }
          )
        );
      }

      const settings = await getOrCreateAppLockSettings(req.user._id);
      settings.enabled = false;
      settings.lastConfiguredAt = new Date();
      await settings.save();

      await revokeAllUserAppUnlockGrants(req.user._id);
      const status = await getAppLockPublicStatus(req.user._id, securityConfig);

      return res.status(200).json({
        success: true,
        message: "App Lock disabled.",
        status,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function updateSettings(req, res, next) {
    try {
      const settings = await getOrCreateAppLockSettings(req.user._id);
      const { lockOnInactivity, inactivityTimeoutSeconds, primaryMethod } =
        req.body;

      if (typeof lockOnInactivity === "boolean") {
        settings.lockOnInactivity = lockOnInactivity;
      }
      if (inactivityTimeoutSeconds !== undefined) {
        settings.inactivityTimeoutSeconds = Number(inactivityTimeoutSeconds);
      }
      if (primaryMethod) {
        settings.primaryMethod = primaryMethod;
      }
      settings.lastConfiguredAt = new Date();
      await settings.save();

      const status = await getAppLockPublicStatus(req.user._id, securityConfig);
      return res.status(200).json({
        success: true,
        message: "App Lock preferences updated.",
        status,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function setupPin(req, res, next) {
    try {
      const existing = await getOrCreateAppLockSettings(req.user._id);
      const wasEnabled = Boolean(existing.enabled);
      const autoEnable =
        req.body.autoEnable === undefined ? true : Boolean(req.body.autoEnable);

      const settings = await setOrUpdateUserPin(req.user._id, req.body.pin, {
        autoEnable,
      });

      let issuedGrant = null;
      if (!wasEnabled && settings.enabled && !req.appLock?.grant) {
        issuedGrant = await issueAppUnlockGrant({
          userId: req.user._id,
          sessionId: req.sessionID,
          unlockMethod: "setup",
          settings,
        });
      }

      const status = await getAppLockPublicStatus(req.user._id, securityConfig);
      return res.status(200).json({
        success: true,
        message: "Six-digit PIN configured securely.",
        status,
        ...(issuedGrant
          ? {
              unlockToken: issuedGrant.rawToken,
              grant: issuedGrant.grant,
            }
          : {}),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function verifyPin(req, res, next) {
    try {
      const result = await verifyUserPinAndUnlock({
        userId: req.user._id,
        sessionId: req.sessionID,
        pin: req.body.pin,
      });

      const status = await getAppLockPublicStatus(req.user._id, securityConfig);
      return res.status(200).json({
        success: true,
        message: "Application unlocked with 6-digit PIN.",
        unlockToken: result.rawToken,
        grant: result.grant,
        status,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function changePin(req, res, next) {
    try {
      const settings = await getOrCreateAppLockSettings(req.user._id, {
        selectPin: true,
      });
      if (!settings.pinHash) {
        return next(
          new AppError("No PIN is currently configured.", 400, {
            code: "PIN_NOT_CONFIGURED",
          })
        );
      }

      if (typeof req.body.currentPin === "string") {
        const currentMatches = await verifySecret(
          settings.pinHash,
          req.body.currentPin
        );
        if (!currentMatches) {
          return next(
            new AppError("Current PIN did not match.", 401, {
              code: "INVALID_PIN",
            })
          );
        }
      }

      await setOrUpdateUserPin(req.user._id, req.body.newPin, {
        autoEnable: Boolean(settings.enabled),
      });

      const status = await getAppLockPublicStatus(req.user._id, securityConfig);
      return res.status(200).json({
        success: true,
        message: "Six-digit PIN updated.",
        status,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function disablePin(req, res, next) {
    try {
      const [settings, activePasskeys] = await Promise.all([
        getOrCreateAppLockSettings(req.user._id, { selectPin: true }),
        countActivePasskeys(req.user._id),
      ]);

      if (!settings.pinHash) {
        return next(
          new AppError("No 6-digit PIN is currently configured.", 400, {
            code: "PIN_NOT_CONFIGURED",
          })
        );
      }

      if (settings.enabled && activePasskeys === 0) {
        return next(
          new AppError(
            "Cannot remove your final unlock method while App Lock is enabled. Register a passkey or disable App Lock first.",
            400,
            { code: "LAST_UNLOCK_METHOD_REQUIRED" }
          )
        );
      }

      settings.pinHash = null;
      settings.pinFailedAttempts = 0;
      settings.pinLockedUntil = null;
      settings.pinUpdatedAt = null;
      settings.lastConfiguredAt = new Date();
      await settings.save();

      const status = await getAppLockPublicStatus(req.user._id, securityConfig);
      return res.status(200).json({
        success: true,
        message: "Six-digit PIN removed.",
        status,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function getWebAuthnRegisterOptions(req, res, next) {
    try {
      const options = await createPasskeyRegistrationOptions({
        user: req.user,
        sessionId: req.sessionID,
        securityConfig,
        attachmentType: req.body?.attachmentType || "platform",
      });

      return res.status(200).json({
        success: true,
        options,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function verifyWebAuthnRegister(req, res, next) {
    try {
      const existingSettings = await getOrCreateAppLockSettings(req.user._id);
      const wasEnabled = Boolean(existingSettings.enabled);
      const autoEnable =
        req.body.autoEnable === undefined ? true : Boolean(req.body.autoEnable);

      const { credential, settings } = await verifyPasskeyRegistration({
        user: req.user,
        sessionId: req.sessionID,
        response: req.body.response,
        securityConfig,
        friendlyName: req.body.friendlyName,
        autoEnable,
      });

      let issuedGrant = null;
      if (!wasEnabled && settings.enabled && !req.appLock?.grant) {
        issuedGrant = await issueAppUnlockGrant({
          userId: req.user._id,
          sessionId: req.sessionID,
          unlockMethod: "setup",
          settings,
        });
      }

      const status = await getAppLockPublicStatus(req.user._id, securityConfig);
      return res.status(201).json({
        success: true,
        message: "Passkey registered for App Lock.",
        credential,
        status,
        ...(issuedGrant
          ? {
              unlockToken: issuedGrant.rawToken,
              grant: issuedGrant.grant,
            }
          : {}),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function getWebAuthnAuthOptions(req, res, next) {
    try {
      const options = await createPasskeyAuthenticationOptions({
        user: req.user,
        sessionId: req.sessionID,
        securityConfig,
      });

      return res.status(200).json({
        success: true,
        options,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function verifyWebAuthnAuth(req, res, next) {
    try {
      const result = await verifyPasskeyAuthenticationAndUnlock({
        user: req.user,
        sessionId: req.sessionID,
        response: req.body.response,
        securityConfig,
      });

      const status = await getAppLockPublicStatus(req.user._id, securityConfig);
      return res.status(200).json({
        success: true,
        message: "Application unlocked with passkey.",
        unlockToken: result.rawToken,
        grant: result.grant,
        credential: result.credential,
        status,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function listPasskeys(req, res, next) {
    try {
      const [settings, credentials] = await Promise.all([
        getOrCreateAppLockSettings(req.user._id),
        PasskeyCredential.find({
          userId: req.user._id,
          revokedAt: null,
        }).sort({ createdAt: -1 }),
      ]);

      return res.status(200).json({
        success: true,
        rpId: securityConfig.webauthn.rpID,
        userId: settings.webauthnUserId,
        credentials: credentials.map((cred) => cred.toSafeObject()),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function renamePasskey(req, res, next) {
    try {
      const { credentialId } = req.params;
      if (!isValidObjectId(credentialId)) {
        return next(
          new AppError("Invalid passkey identifier.", 400, {
            code: "INVALID_CREDENTIAL_ID",
          })
        );
      }

      const rawName = req.body?.friendlyName;
      if (
        typeof rawName !== "string" ||
        rawName.trim().length < 1 ||
        rawName.trim().length > 80
      ) {
        return next(
          new AppError("Passkey label must be between 1 and 80 characters.", 400, {
            code: "VALIDATION_ERROR",
          })
        );
      }

      const credential = await PasskeyCredential.findOne({
        _id: credentialId,
        userId: req.user._id,
        revokedAt: null,
      });
      if (!credential) {
        return next(
          new AppError("Passkey credential not found.", 404, {
            code: "CREDENTIAL_NOT_FOUND",
          })
        );
      }

      credential.friendlyName = rawName.trim();
      await credential.save();

      return res.status(200).json({
        success: true,
        message: "Passkey name updated.",
        credential: credential.toSafeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function deletePasskey(req, res, next) {
    try {
      const { credentialId } = req.params;
      if (!isValidObjectId(credentialId)) {
        return next(
          new AppError("Invalid passkey identifier.", 400, {
            code: "INVALID_CREDENTIAL_ID",
          })
        );
      }

      const [credential, settings, activePasskeys] = await Promise.all([
        PasskeyCredential.findOne({
          _id: credentialId,
          userId: req.user._id,
          revokedAt: null,
        }),
        getOrCreateAppLockSettings(req.user._id, { selectPin: true }),
        countActivePasskeys(req.user._id),
      ]);

      if (!credential) {
        return next(
          new AppError("Passkey credential not found.", 404, {
            code: "CREDENTIAL_NOT_FOUND",
          })
        );
      }

      const remainingAfterRevoke = activePasskeys - 1;
      if (settings.enabled && !settings.pinHash && remainingAfterRevoke <= 0) {
        return next(
          new AppError(
            "Cannot remove your final passkey while App Lock is enabled without a 6-digit PIN configured. Configure a PIN or disable App Lock first.",
            400,
            { code: "LAST_UNLOCK_METHOD_REQUIRED" }
          )
        );
      }

      credential.revokedAt = new Date();
      await credential.save();

      settings.lastConfiguredAt = new Date();
      await settings.save();

      const remainingCredentials = await PasskeyCredential.find({
        userId: req.user._id,
        revokedAt: null,
      }).sort({ createdAt: -1 });

      const status = await getAppLockPublicStatus(req.user._id, securityConfig);
      return res.status(200).json({
        success: true,
        message: "Passkey revoked successfully.",
        rpId: securityConfig.webauthn.rpID,
        userId: settings.webauthnUserId,
        credentials: remainingCredentials.map((cred) => cred.toSafeObject()),
        status,
      });
    } catch (error) {
      return next(error);
    }
  }

  return {
    getStatus,
    protectedDemo,
    recordActivity,
    lockApp,
    enableAppLock,
    disableAppLock,
    updateSettings,
    setupPin,
    verifyPin,
    changePin,
    disablePin,
    getWebAuthnRegisterOptions,
    verifyWebAuthnRegister,
    getWebAuthnAuthOptions,
    verifyWebAuthnAuth,
    listPasskeys,
    renamePasskey,
    deletePasskey,
  };
}
