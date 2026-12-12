import {
  APP_LOCK_DEFAULT_INACTIVITY_SECONDS,
  APP_UNLOCK_GRANT_MAX_AGE_MS,
} from "../config/security.js";
import AppLockSettings from "../models/AppLockSettings.js";
import AppUnlockGrant from "../models/AppUnlockGrant.js";
import PasskeyCredential from "../models/PasskeyCredential.js";
import { hashSecret, verifyDummyPassword, verifySecret } from "./passwordService.js";
import { AppError } from "../utils/AppError.js";
import {
  generateBase64UrlId,
  generateSecureToken,
  hashToken,
  timingSafeEqualHex,
} from "../utils/crypto.js";
import { isValidHexToken } from "../utils/validators.js";

const ACTIVITY_TOUCH_DEBOUNCE_MS = 5000;

function computeLockoutDurationMs(failedCount) {
  if (failedCount < 4) {
    return 0;
  }
  if (failedCount === 4) {
    return 15 * 1000; // 15 seconds
  }
  if (failedCount === 5) {
    return 60 * 1000; // 1 minute
  }
  if (failedCount === 6) {
    return 5 * 60 * 1000; // 5 minutes
  }
  return 15 * 60 * 1000; // 15 minutes cap
}

/**
 * Ensures an AppLockSettings record exists for userId using the exact Phase 3 defaults.
 *
 * @param {string | import("mongoose").Types.ObjectId} userId
 * @param {{ selectPin?: boolean }} [options]
 */
export async function getOrCreateAppLockSettings(userId, options = {}) {
  const { selectPin = false } = options;

  let query = AppLockSettings.findOne({ userId });
  if (selectPin) {
    query = query.select("+pinHash");
  }
  let settings = await query;

  if (!settings) {
    const defaultInactivitySeconds = APP_LOCK_DEFAULT_INACTIVITY_SECONDS;
    let createQuery = AppLockSettings.findOneAndUpdate(
      { userId },
      {
        $setOnInsert: {
          userId,
          enabled: false,
          lockOnReopen: true,
          lockOnInactivity: true,
          inactivityTimeoutSeconds: defaultInactivitySeconds,
          primaryMethod: "webauthn",
          fallbackMethod: "pin",
          freshPageLoadLocked: true,
          browserRefreshLocked: true,
          manualLockSupported: true,
          webauthnUserId: generateBase64UrlId(32),
        },
      },
      {
        upsert: true,
        returnDocument: "after",
        setDefaultsOnInsert: true,
      }
    );
    if (selectPin) {
      createQuery = createQuery.select("+pinHash");
    }
    settings = await createQuery;
  }

  return settings;
}

/**
 * Counts active (unrevoked) passkeys registered to userId.
 */
export async function countActivePasskeys(userId) {
  return PasskeyCredential.countDocuments({ userId, revokedAt: null });
}

/**
 * Projects a safe, client-facing summary of the user's App Lock preferences and enrolled methods.
 * Never exposes pinHash or internal token hashes.
 */
export async function getAppLockPublicStatus(userId, securityConfig) {
  const [settings, activePasskeyCount] = await Promise.all([
    getOrCreateAppLockSettings(userId, { selectPin: true }),
    countActivePasskeys(userId),
  ]);

  const now = Date.now();
  const hasPinConfigured = Boolean(settings.pinHash);
  const pinLockedUntil =
    settings.pinLockedUntil && settings.pinLockedUntil.getTime() > now
      ? settings.pinLockedUntil.toISOString()
      : null;

  return {
    enabled: Boolean(settings.enabled),
    lockOnReopen: Boolean(settings.lockOnReopen),
    lockOnInactivity: Boolean(settings.lockOnInactivity),
    inactivityTimeoutSeconds: settings.inactivityTimeoutSeconds,
    primaryMethod: settings.primaryMethod,
    fallbackMethod: settings.fallbackMethod,
    freshPageLoadLocked: Boolean(settings.freshPageLoadLocked),
    browserRefreshLocked: Boolean(settings.browserRefreshLocked),
    manualLockSupported: Boolean(settings.manualLockSupported),
    hasPinConfigured,
    activePasskeyCount,
    hasAnyUnlockMethod: hasPinConfigured || activePasskeyCount > 0,
    pinLockedUntil,
    pinUpdatedAt: settings.pinUpdatedAt,
    lastConfiguredAt: settings.lastConfiguredAt,
    webauthn: {
      rpId: securityConfig.webauthn.rpID,
      rpName: securityConfig.webauthn.rpName,
      userId: settings.webauthnUserId,
    },
  };
}

/**
 * Issues a high-entropy, session-bound App Unlock Grant returning the raw token once
 * to be kept strictly in client JavaScript memory.
 */
export async function issueAppUnlockGrant({
  userId,
  sessionId,
  unlockMethod,
  settings,
}) {
  if (!sessionId) {
    throw new AppError("Active session is required to unlock the app.", 401, {
      code: "UNAUTHENTICATED",
    });
  }

  const rawToken = generateSecureToken(32);
  const tokenHash = hashToken(rawToken);
  const sessionBindingHash = hashToken(sessionId);

  const now = new Date();
  const inactivityTimeoutMs =
    (settings?.inactivityTimeoutSeconds ||
      APP_LOCK_DEFAULT_INACTIVITY_SECONDS) * 1000;
  const expiresAt = new Date(
    now.getTime() + Math.max(inactivityTimeoutMs, APP_UNLOCK_GRANT_MAX_AGE_MS)
  );

  const grant = await AppUnlockGrant.create({
    userId,
    sessionBindingHash,
    tokenHash,
    unlockMethod,
    inactivityTimeoutMs,
    lastActivityAt: now,
    expiresAt,
  });

  return {
    rawToken,
    grant: {
      unlockMethod: grant.unlockMethod,
      inactivityTimeoutMs: grant.inactivityTimeoutMs,
      lastActivityAt: grant.lastActivityAt.toISOString(),
      expiresAt: grant.expiresAt.toISOString(),
    },
  };
}

/**
 * Verifies an unlock token with constant-time hash comparison, checks session binding,
 * revocation, absolute expiry, password-change invalidation, and inactivity expiration.
 */
export async function verifyAndTouchAppUnlockGrant({
  userId,
  userPasswordChangedAt,
  sessionId,
  rawToken,
  settings,
  forceTouch = false,
}) {
  if (!isValidHexToken(rawToken) || !sessionId) {
    throw new AppError(
      "Application is locked. Unlock with your passkey or PIN to continue.",
      401,
      { code: "APP_LOCK_REQUIRED" }
    );
  }

  const presentedTokenHash = hashToken(rawToken.trim());
  const expectedSessionHash = hashToken(sessionId);

  const grant = await AppUnlockGrant.findOne({
    tokenHash: presentedTokenHash,
  }).select("+tokenHash");

  if (!grant) {
    throw new AppError(
      "Application is locked. Unlock authorization is invalid or missing.",
      401,
      { code: "APP_LOCK_REQUIRED" }
    );
  }

  const tokenMatches = timingSafeEqualHex(grant.tokenHash, presentedTokenHash);
  const sessionMatches = timingSafeEqualHex(
    grant.sessionBindingHash,
    expectedSessionHash
  );
  const userMatches = String(grant.userId) === String(userId);

  if (!tokenMatches || !sessionMatches || !userMatches) {
    throw new AppError(
      "Unlock authorization does not match this authenticated session.",
      401,
      { code: "APP_LOCK_REQUIRED" }
    );
  }

  const nowMs = Date.now();
  const nowDate = new Date(nowMs);

  if (grant.revokedAt) {
    throw new AppError(
      "Application was locked. Verify your passkey or PIN to unlock.",
      401,
      { code: "APP_LOCK_REQUIRED" }
    );
  }

  if (grant.expiresAt.getTime() <= nowMs) {
    grant.revokedAt = nowDate;
    await grant.save();
    throw new AppError(
      "Application unlock authorization expired. Please unlock again.",
      401,
      { code: "APP_LOCK_REQUIRED" }
    );
  }

  if (
    userPasswordChangedAt &&
    grant.createdAt.getTime() < userPasswordChangedAt.getTime()
  ) {
    grant.revokedAt = nowDate;
    await grant.save();
    throw new AppError(
      "Unlock authorization invalidated after password change.",
      401,
      { code: "APP_LOCK_REQUIRED" }
    );
  }

  const configuredInactivityMs = settings?.lockOnInactivity
    ? (settings.inactivityTimeoutSeconds ||
        APP_LOCK_DEFAULT_INACTIVITY_SECONDS) * 1000
    : APP_UNLOCK_GRANT_MAX_AGE_MS;
  const elapsedInactiveMs = nowMs - grant.lastActivityAt.getTime();

  if (elapsedInactiveMs >= configuredInactivityMs) {
    grant.revokedAt = nowDate;
    await grant.save();
    throw new AppError(
      "Application locked due to inactivity. Please unlock to continue.",
      401,
      { code: "APP_LOCK_REQUIRED" }
    );
  }

  if (forceTouch || elapsedInactiveMs >= ACTIVITY_TOUCH_DEBOUNCE_MS) {
    grant.lastActivityAt = nowDate;
    await grant.save();
  }

  return grant;
}

/**
 * Sets or changes the 6-digit PIN hashed with Argon2id and clears failure counters.
 */
export async function setOrUpdateUserPin(userId, pin, { autoEnable = true } = {}) {
  const settings = await getOrCreateAppLockSettings(userId, { selectPin: true });
  const pinHash = await hashSecret(pin);
  const now = new Date();

  settings.pinHash = pinHash;
  settings.pinFailedAttempts = 0;
  settings.pinLockedUntil = null;
  settings.pinUpdatedAt = now;
  settings.lastConfiguredAt = now;
  if (autoEnable) {
    settings.enabled = true;
  }

  await settings.save();
  return settings;
}

/**
 * Verifies a 6-digit PIN with progressive temporary lockouts and uniform failure handling.
 */
export async function verifyUserPinAndUnlock({ userId, sessionId, pin }) {
  const settings = await getOrCreateAppLockSettings(userId, { selectPin: true });
  const now = Date.now();

  if (settings.pinLockedUntil && settings.pinLockedUntil.getTime() > now) {
    const retryAfterSeconds = Math.max(
      1,
      Math.ceil((settings.pinLockedUntil.getTime() - now) / 1000)
    );
    throw new AppError(
      `Too many incorrect PIN attempts. Try again in ${retryAfterSeconds} seconds.`,
      429,
      {
        code: "PIN_TEMPORARILY_LOCKED",
      }
    );
  }

  if (!settings.pinHash) {
    await verifyDummyPassword(pin);
    throw new AppError(
      "PIN verification failed. Check your 6-digit PIN and try again.",
      401,
      { code: "INVALID_PIN" }
    );
  }

  const isMatch = await verifySecret(settings.pinHash, pin);

  if (!isMatch) {
    const nextFailures = (settings.pinFailedAttempts || 0) + 1;
    const lockoutMs = computeLockoutDurationMs(nextFailures);
    settings.pinFailedAttempts = nextFailures;
    settings.pinLockedUntil =
      lockoutMs > 0 ? new Date(Date.now() + lockoutMs) : null;
    await settings.save();

    throw new AppError(
      "PIN verification failed. Please check your 6-digit PIN and try again.",
      401,
      { code: "INVALID_PIN" }
    );
  }

  settings.pinFailedAttempts = 0;
  settings.pinLockedUntil = null;
  await settings.save();

  const unlockGrant = await issueAppUnlockGrant({
    userId,
    sessionId,
    unlockMethod: "pin",
    settings,
  });

  return {
    settings,
    ...unlockGrant,
  };
}

/**
 * Revokes every active AppUnlockGrant tied to the specified Express session.
 */
export async function revokeSessionAppUnlockGrants(userId, sessionId) {
  if (!userId || !sessionId) {
    return 0;
  }
  const result = await AppUnlockGrant.updateMany(
    {
      userId,
      sessionBindingHash: hashToken(sessionId),
      revokedAt: null,
    },
    { $set: { revokedAt: new Date() } }
  );
  return result.modifiedCount || 0;
}

/**
 * Revokes active AppUnlockGrant records for multiple raw Express session IDs.
 */
export async function revokeGrantsForSessionIds(userId, rawSessionIds) {
  if (!userId || !Array.isArray(rawSessionIds) || rawSessionIds.length === 0) {
    return 0;
  }
  const sessionHashes = rawSessionIds
    .filter((sid) => typeof sid === "string" && sid.length > 0)
    .map((sid) => hashToken(sid));
  if (sessionHashes.length === 0) {
    return 0;
  }

  const result = await AppUnlockGrant.updateMany(
    {
      userId,
      sessionBindingHash: { $in: sessionHashes },
      revokedAt: null,
    },
    { $set: { revokedAt: new Date() } }
  );
  return result.modifiedCount || 0;
}

/**
 * Revokes every active AppUnlockGrant owned by a user (logout-all, password reset, disable App Lock).
 */
export async function revokeAllUserAppUnlockGrants(userId) {
  if (!userId) {
    return 0;
  }
  const result = await AppUnlockGrant.updateMany(
    { userId, revokedAt: null },
    { $set: { revokedAt: new Date() } }
  );
  return result.modifiedCount || 0;
}
