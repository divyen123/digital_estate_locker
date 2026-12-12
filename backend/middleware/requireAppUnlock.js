import {
  getOrCreateAppLockSettings,
  verifyAndTouchAppUnlockGrant,
} from "../services/appLockService.js";

/**
 * Enforces Phase 3 App Lock unlock authorization independently of Phase 2 login sessions.
 * Passes when App Lock is disabled on the user's account; otherwise validates the
 * in-memory X-App-Unlock-Token against MongoDB AppUnlockGrant and inactivity limits,
 * emitting HTTP 401 with code APP_LOCK_REQUIRED so the login session remains intact.
 *
 * @param {{ forceTouch?: boolean }} [options]
 */
export function createRequireAppUnlock(options = {}) {
  const { forceTouch = false, requireEnabled = false } = options;

  return async function requireAppUnlock(req, _res, next) {
    try {
      if (!req.user || !req.sessionID) {
        return next();
      }

      const settings = await getOrCreateAppLockSettings(req.user._id);
      if (!settings.enabled) {
        if (requireEnabled) {
          const err = new Error(
            "Enable App Lock with a passkey or 6-digit PIN before setting up or accessing the Digital Asset Vault."
          );
          err.statusCode = 403;
          err.code = "APP_LOCK_SETUP_REQUIRED";
          return next(err);
        }
        req.appLock = {
          enabled: false,
          unlocked: true,
          settings,
          grant: null,
        };
        return next();
      }

      const rawToken = req.get("x-app-unlock-token");
      const grant = await verifyAndTouchAppUnlockGrant({
        userId: req.user._id,
        userPasswordChangedAt: req.user.passwordChangedAt,
        sessionId: req.sessionID,
        rawToken,
        settings,
        forceTouch,
      });

      req.appLock = {
        enabled: true,
        unlocked: true,
        settings,
        grant,
      };
      return next();
    } catch (error) {
      return next(error);
    }
  };
}

export const requireAppUnlock = createRequireAppUnlock();
export const requireVaultUnlock = createRequireAppUnlock({ requireEnabled: true });
