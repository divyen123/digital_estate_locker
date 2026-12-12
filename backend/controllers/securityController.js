import WebAuthnChallenge from "../models/WebAuthnChallenge.js";
import {
  revokeAllUserAppUnlockGrants,
  revokeGrantsForSessionIds,
  revokeSessionAppUnlockGrants,
} from "../services/appLockService.js";
import {
  listTrustedDevicesForUser,
  revokeTrustedDeviceById,
} from "../services/deviceService.js";
import {
  destroySessionAndClearCookie,
  listActiveUserSessions,
  revokeAllUserSessions,
  revokeSessionsByTrustedDevice,
  revokeUserSession,
} from "../services/sessionService.js";
import { AppError } from "../utils/AppError.js";
import { isValidObjectId, isValidUuid } from "../utils/validators.js";

/**
 * Factory creating authenticated session and trusted-device management handlers.
 */
export function createSecurityController({ securityConfig, issueCsrfToken }) {
  async function getSessions(req, res, next) {
    try {
      const sessions = await listActiveUserSessions(
        req.user._id,
        req.sessionID
      );

      return res.status(200).json({
        success: true,
        sessions,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function revokeSession(req, res, next) {
    try {
      const { sessionId } = req.params;
      if (!isValidUuid(sessionId)) {
        return next(
          new AppError("Invalid session identifier.", 400, {
            code: "INVALID_SESSION_ID",
          })
        );
      }

      const { deletedCount, deletedSessionId, revokedCurrent } =
        await revokeUserSession(req.user._id, sessionId, req.sessionID);

      if (deletedCount === 0) {
        return next(
          new AppError("Session not found.", 404, {
            code: "SESSION_NOT_FOUND",
          })
        );
      }

      if (deletedSessionId) {
        await revokeGrantsForSessionIds(req.user._id, [deletedSessionId]);
      }

      let csrfToken;
      if (revokedCurrent) {
        await destroySessionAndClearCookie(req, res, securityConfig);
        csrfToken = issueCsrfToken(req, res);
      }

      return res.status(200).json({
        success: true,
        message: "Session revoked successfully.",
        revokedCurrent,
        ...(csrfToken ? { csrfToken } : {}),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function revokeAllSessions(req, res, next) {
    try {
      const revokedCount = await revokeAllUserSessions(req.user._id);
      await revokeAllUserAppUnlockGrants(req.user._id);
      await WebAuthnChallenge.deleteMany({ userId: req.user._id });
      await destroySessionAndClearCookie(req, res, securityConfig);
      const csrfToken = issueCsrfToken(req, res);

      return res.status(200).json({
        success: true,
        message: "All active sessions have been revoked.",
        revokedCount,
        revokedCurrent: true,
        csrfToken,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function getDevices(req, res, next) {
    try {
      const currentRawToken =
        req.cookies?.[securityConfig.cookieNames.trustedDevice];
      const devices = await listTrustedDevicesForUser(
        req.user._id,
        currentRawToken
      );

      return res.status(200).json({
        success: true,
        devices,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function revokeDevice(req, res, next) {
    try {
      const { deviceId } = req.params;
      if (!isValidObjectId(deviceId)) {
        return next(
          new AppError("Invalid device identifier.", 400, {
            code: "INVALID_DEVICE_ID",
          })
        );
      }

      const currentRawToken =
        req.cookies?.[securityConfig.cookieNames.trustedDevice];
      const { revoked, revokedCurrent } = await revokeTrustedDeviceById(
        req.user._id,
        deviceId,
        currentRawToken
      );

      if (!revoked) {
        return next(
          new AppError("Trusted device not found.", 404, {
            code: "DEVICE_NOT_FOUND",
          })
        );
      }

      let revokedSessionCount = 0;
      let relocked = false;

      if (revokedCurrent) {
        res.clearCookie(
          securityConfig.cookieNames.trustedDevice,
          securityConfig.baseCookieOptions
        );
        // Revoke current session's unlock grants so fresh passkey/PIN verification is required.
        const revokedGrants = await revokeSessionAppUnlockGrants(
          req.user._id,
          req.sessionID
        );
        relocked = revokedGrants > 0;
      } else {
        // Revoke sessions previously established on that remote trusted device and their unlock grants.
        const revokedIds = await revokeSessionsByTrustedDevice(
          req.user._id,
          deviceId,
          req.sessionID
        );
        revokedSessionCount = revokedIds.length;
        await revokeGrantsForSessionIds(req.user._id, revokedIds);
      }

      return res.status(200).json({
        success: true,
        message: "Trusted device revoked successfully.",
        revokedCurrent,
        revokedSessionCount,
        relocked,
      });
    } catch (error) {
      return next(error);
    }
  }

  return {
    getSessions,
    revokeSession,
    revokeAllSessions,
    getDevices,
    revokeDevice,
  };
}
