import { RECENT_AUTH_WINDOW_MS } from "../config/security.js";
import { AppError } from "../utils/AppError.js";

/**
 * Requires that the authenticated user confirmed their account password within the
 * recent re-authentication window before sensitive PIN, passkey, or lock changes.
 */
export function requireRecentAuth(req, _res, next) {
  const reauthAt = req.session?.reauthenticatedAt;
  const passwordChangedAt = req.user?.passwordChangedAt?.getTime() || 0;

  if (
    typeof reauthAt !== "number" ||
    Date.now() - reauthAt > RECENT_AUTH_WINDOW_MS ||
    reauthAt < passwordChangedAt
  ) {
    return next(
      new AppError(
        "Confirm your account password to modify App Lock credentials or security controls.",
        403,
        { code: "RECENT_AUTH_REQUIRED" }
      )
    );
  }

  return next();
}
