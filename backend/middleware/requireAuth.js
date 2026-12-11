import { getDatabaseStatus } from "../config/db.js";
import User from "../models/User.js";
import { destroySessionAndClearCookie } from "../services/sessionService.js";
import { AppError } from "../utils/AppError.js";

const ACTIVITY_UPDATE_INTERVAL_MS = 60 * 1000;

/**
 * Authenticates requests strictly from the server-side Express session stored
 * in MongoDB. Rejects unauthenticated, unverified, disabled, or password-stale sessions.
 *
 * @param {ReturnType<import("../config/security.js").getSecurityConfig>} securityConfig
 */
export function createRequireAuth(securityConfig) {
  return async function requireAuth(req, res, next) {
    try {
      if (!getDatabaseStatus().connected) {
        return next(
          new AppError("Database connection is unavailable.", 503, {
            code: "DATABASE_UNAVAILABLE",
          })
        );
      }

      if (!req.session || !req.session.userId) {
        if (req.cookies?.[securityConfig.cookieNames.session]) {
          res.clearCookie(
            securityConfig.cookieNames.session,
            securityConfig.baseCookieOptions
          );
        }
        return next(
          new AppError("Authentication required.", 401, {
            code: "UNAUTHENTICATED",
          })
        );
      }

      const user = await User.findById(req.session.userId);
      if (
        !user ||
        user.accountStatus !== "active" ||
        !user.emailVerified
      ) {
        await destroySessionAndClearCookie(req, res, securityConfig);
        return next(
          new AppError("Authentication required.", 401, {
            code: "UNAUTHENTICATED",
          })
        );
      }

      // Defense-in-depth: reject sessions created prior to the most recent password change
      if (
        user.passwordChangedAt &&
        (!req.session.authenticatedAt ||
          req.session.authenticatedAt < user.passwordChangedAt.getTime())
      ) {
        await destroySessionAndClearCookie(req, res, securityConfig);
        return next(
          new AppError("Session expired due to password change.", 401, {
            code: "SESSION_INVALIDATED",
          })
        );
      }

      const now = Date.now();
      if (
        !req.session.lastActivityAt ||
        now - req.session.lastActivityAt >= ACTIVITY_UPDATE_INTERVAL_MS
      ) {
        req.session.lastActivityAt = now;
      }

      req.user = user;
      return next();
    } catch (error) {
      return next(error);
    }
  };
}
