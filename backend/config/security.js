import crypto from "node:crypto";

let ephemeralDevSessionSecret = null;
let warnedMissingDevSecret = false;

export const DEFAULT_SESSION_MAX_AGE = 24 * 60 * 60 * 1000; // 24 hours
export const DEFAULT_DEVICE_TRUST_MAX_AGE = 30 * 24 * 60 * 60 * 1000; // 30 days
export const EMAIL_VERIFICATION_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
export const PASSWORD_RESET_TTL_MS = 30 * 60 * 1000; // 30 minutes
export const DEVICE_OTP_TTL_MS = 5 * 60 * 1000; // 5 minutes
export const DEVICE_OTP_MAX_ATTEMPTS = 5;

// Phase 3 App Lock & WebAuthn timing policies
export const APP_LOCK_DEFAULT_INACTIVITY_SECONDS = 300; // 5 minutes exact default
export const APP_LOCK_MIN_INACTIVITY_SECONDS = 60; // 1 minute
export const APP_LOCK_MAX_INACTIVITY_SECONDS = 1800; // 30 minutes
export const APP_UNLOCK_GRANT_MAX_AGE_MS = 12 * 60 * 60 * 1000; // 12h absolute cap
export const APP_LOCK_CHALLENGE_TTL_MS = 5 * 60 * 1000; // 5 minutes
export const RECENT_AUTH_WINDOW_MS = 5 * 60 * 1000; // 5 minutes for PIN/passkey mutations

/**
 * Resolves the session secret strictly from environment variables in production.
 * In development only, generates an ephemeral per-process CSPRNG secret if unset.
 *
 * @returns {string}
 */
export function getSessionSecret() {
  const isProduction = process.env.NODE_ENV === "production";
  const configured = process.env.SESSION_SECRET?.trim();

  if (configured) {
    if (isProduction && configured.length < 32) {
      throw new Error(
        "SESSION_SECRET must be at least 32 characters in production."
      );
    }
    return configured;
  }

  if (isProduction) {
    throw new Error(
      "SESSION_SECRET environment variable is required in production."
    );
  }

  if (!ephemeralDevSessionSecret) {
    ephemeralDevSessionSecret = crypto.randomBytes(32).toString("hex");
  }
  if (!warnedMissingDevSecret) {
    warnedMissingDevSecret = true;
    console.warn(
      "[Security] SESSION_SECRET is not set in backend/.env; using an ephemeral development secret (sessions reset on server restart)."
    );
  }

  return ephemeralDevSessionSecret;
}

/**
 * Parses allowed CORS/Origin URLs from FRONTEND_URL.
 *
 * @returns {string[]}
 */
export function getAllowedOrigins() {
  return (process.env.FRONTEND_URL || "http://localhost:5173")
    .split(",")
    .map((origin) => origin.trim().replace(/\/$/, ""))
    .filter(Boolean);
}

/**
 * Returns the primary frontend origin used in verification/reset emails.
 *
 * @returns {string}
 */
export function getPrimaryFrontendUrl() {
  const origins = getAllowedOrigins();
  return origins[0] || "http://localhost:5173";
}

/**
 * Returns WebAuthn relying-party and origin settings from environment variables,
 * falling back to the primary FRONTEND_URL origin in development.
 */
export function getWebAuthnConfig() {
  const isProduction = process.env.NODE_ENV === "production";
  const primaryFrontend = getPrimaryFrontendUrl();
  let defaultRpId;
  try {
    defaultRpId = new URL(primaryFrontend).hostname || "localhost";
  } catch {
    defaultRpId = "localhost";
  }

  const rpName =
    (process.env.WEBAUTHN_RP_NAME || "Digital Estate Planner").trim() ||
    "Digital Estate Planner";
  const rpID = (process.env.WEBAUTHN_RP_ID || defaultRpId).trim();

  const rawOrigins = process.env.WEBAUTHN_ORIGIN;
  const expectedOrigins = rawOrigins
    ? rawOrigins
        .split(",")
        .map((origin) => origin.trim().replace(/\/$/, ""))
        .filter(Boolean)
    : getAllowedOrigins();

  return {
    isProduction,
    rpName,
    rpID,
    expectedOrigins:
      expectedOrigins.length > 0 ? expectedOrigins : [primaryFrontend],
  };
}

/**
 * Returns normalized cookie names, TTLs, and security flags for the current environment.
 */
export function getSecurityConfig() {
  const isProduction = process.env.NODE_ENV === "production";

  const parsedSessionMaxAge = Number(process.env.SESSION_MAX_AGE);
  const sessionMaxAge =
    Number.isFinite(parsedSessionMaxAge) && parsedSessionMaxAge > 0
      ? parsedSessionMaxAge
      : DEFAULT_SESSION_MAX_AGE;

  const parsedDeviceTrustMaxAge = Number(process.env.DEVICE_TRUST_MAX_AGE);
  const deviceTrustMaxAge =
    Number.isFinite(parsedDeviceTrustMaxAge) && parsedDeviceTrustMaxAge > 0
      ? parsedDeviceTrustMaxAge
      : DEFAULT_DEVICE_TRUST_MAX_AGE;

  const parsedInactivityMs = Number(process.env.APP_LOCK_DEFAULT_INACTIVITY_MS);
  const appLockDefaultInactivityMs =
    Number.isFinite(parsedInactivityMs) &&
    parsedInactivityMs >= APP_LOCK_MIN_INACTIVITY_SECONDS * 1000 &&
    parsedInactivityMs <= APP_LOCK_MAX_INACTIVITY_SECONDS * 1000
      ? parsedInactivityMs
      : APP_LOCK_DEFAULT_INACTIVITY_SECONDS * 1000;

  return {
    isProduction,
    sessionSecret: getSessionSecret(),
    sessionMaxAge,
    deviceTrustMaxAge,
    appLockDefaultInactivityMs,
    webauthn: getWebAuthnConfig(),
    cookieNames: {
      session: isProduction ? "__Host-dep.sid" : "dep.sid",
      csrf: isProduction ? "__Host-dep.csrf" : "dep.csrf",
      csrfContext: isProduction ? "__Host-dep.csrf_ctx" : "dep.csrf_ctx",
      trustedDevice: isProduction ? "__Host-dep.td" : "dep.td",
      pendingDevice: isProduction ? "__Host-dep.pd" : "dep.pd",
    },
    baseCookieOptions: {
      httpOnly: true,
      sameSite: "lax",
      secure: isProduction,
      path: "/",
    },
  };
}
