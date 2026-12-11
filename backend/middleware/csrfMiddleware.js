import { doubleCsrf } from "csrf-csrf";
import { getAllowedOrigins } from "../config/security.js";
import { AppError } from "../utils/AppError.js";
import { generateSecureToken } from "../utils/crypto.js";

const STATE_CHANGING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/**
 * Rejects browser state-changing requests whose Origin (or Referer origin)
 * does not match the configured FRONTEND_URL allowlist.
 */
export function validateOrigin(req, _res, next) {
  if (!STATE_CHANGING_METHODS.has(req.method)) {
    return next();
  }

  const allowedOrigins = getAllowedOrigins();
  const originHeader = req.get("origin");

  if (originHeader) {
    const normalizedOrigin = originHeader.trim().replace(/\/$/, "");
    if (!allowedOrigins.includes(normalizedOrigin)) {
      return next(
        new AppError("Request origin is not permitted.", 403, {
          code: "INVALID_ORIGIN",
        })
      );
    }
    return next();
  }

  const refererHeader = req.get("referer");
  if (refererHeader) {
    try {
      const refererOrigin = new URL(refererHeader).origin.replace(/\/$/, "");
      if (!allowedOrigins.includes(refererOrigin)) {
        return next(
          new AppError("Request referer origin is not permitted.", 403, {
            code: "INVALID_ORIGIN",
          })
        );
      }
    } catch {
      return next(
        new AppError("Malformed referer header.", 403, {
          code: "INVALID_ORIGIN",
        })
      );
    }
  }

  return next();
}

/**
 * Builds double-submit CSRF protection bound to the current Express session ID
 * when authenticated, or an HttpOnly pre-auth context cookie before login.
 *
 * @param {ReturnType<import("../config/security.js").getSecurityConfig>} securityConfig
 */
export function createCsrfProtection(securityConfig) {
  const { generateCsrfToken, doubleCsrfProtection } = doubleCsrf({
    getSecret: () => securityConfig.sessionSecret,
    getSessionIdentifier: (req) => {
      if (req.session?.userId && req.sessionID) {
        return req.sessionID;
      }
      return (
        req.csrfContextId ||
        req.cookies?.[securityConfig.cookieNames.csrfContext] ||
        ""
      );
    },
    cookieName: securityConfig.cookieNames.csrf,
    cookieOptions: securityConfig.baseCookieOptions,
    getCsrfTokenFromRequest: (req) => req.headers["x-csrf-token"],
    errorConfig: {
      statusCode: 403,
      message: "Invalid or missing CSRF token.",
      code: "EBADCSRFTOKEN",
    },
  });

  /**
   * Issues a fresh CSRF token and sets any needed HttpOnly binding cookie.
   *
   * @param {import("express").Request} req
   * @param {import("express").Response} res
   * @returns {string}
   */
  function issueCsrfToken(req, res) {
    if (!req.session?.userId) {
      let contextId = req.cookies?.[securityConfig.cookieNames.csrfContext];
      if (!contextId || typeof contextId !== "string") {
        contextId = generateSecureToken(16);
        res.cookie(
          securityConfig.cookieNames.csrfContext,
          contextId,
          securityConfig.baseCookieOptions
        );
      }
      req.csrfContextId = contextId;
    }

    return generateCsrfToken(req, res, { overwrite: true });
  }

  return {
    doubleCsrfProtection,
    issueCsrfToken,
  };
}
