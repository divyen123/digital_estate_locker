import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const BACKEND_ROOT = path.resolve(__dirname, "..");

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

// Phase 5 Trusted Contacts & Shamir Recovery policies
export const DEFAULT_CONTACT_INVITATION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
export const RECIPIENT_KEY_CHALLENGE_TTL_MS = 5 * 60 * 1000; // 5 minutes
export const RECOVERY_DEFAULT_THRESHOLD = 3;
export const RECOVERY_DEFAULT_PARTICIPANTS = 5;
export const RECOVERY_MIN_THRESHOLD = 2;
export const RECOVERY_MAX_PARTICIPANTS = 12;

// Phase 6 Dead-Man's Switch & Periodic Check-In policies
export const DEAD_MANS_SWITCH_INTERVALS_DAYS = [7, 14, 30, 60, 90];
export const DEAD_MANS_SWITCH_GRACE_PERIODS_DAYS = [7, 14, 30];
export const DEAD_MANS_SWITCH_REMINDER_OPTIONS_DAYS = [7, 3, 1, 0];
export const DEAD_MANS_SWITCH_DEFAULT_INTERVAL_DAYS = 30;
export const DEAD_MANS_SWITCH_DEFAULT_GRACE_DAYS = 14;
export const DEAD_MANS_SWITCH_DEFAULT_REMINDERS_DAYS = [3, 1, 0];
export const DEAD_MANS_SWITCH_GRACE_CADENCE_OPTIONS_DAYS = [0, 1, 3, 7];
export const DEAD_MANS_SWITCH_DEFAULT_POLL_MS = 60 * 1000; // 60 seconds

// Phase 7 Emergency Access & Controlled Inheritance policies
export const EMERGENCY_ACCESS_WAITING_PERIODS_DAYS = [1, 3, 7, 14, 30];
export const EMERGENCY_ACCESS_DEFAULT_WAITING_DAYS = 7;
export const EMERGENCY_ACCESS_DEFAULT_APPROVAL_THRESHOLD = 2;
export const EMERGENCY_ACCESS_MIN_APPROVAL_THRESHOLD = 1;
export const EMERGENCY_ACCESS_MAX_APPROVAL_THRESHOLD = 12;
export const EMERGENCY_ACCESS_CLAIMED_TYPES = ["death", "incapacity"];
export const EMERGENCY_ACCESS_VERIFICATION_METHODS = [
  "manual_document_review",
  "external_confirmation_attestation",
  "trusted_verifier_review",
  "legal_notice_review",
];
export const EMERGENCY_ACCESS_RELEASE_MODES = [
  "selected_categories",
  "selected_assets",
  "categories_plus_assets",
];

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

export const VAULT_MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024; // 10 MiB plaintext cap
export const VAULT_ENCRYPTION_OVERHEAD_BYTES = 4096;
export const VAULT_ALLOWED_MIME_TYPES = [
  "application/pdf",
  "image/png",
  "image/jpeg",
  "image/webp",
  "text/plain",
  "text/csv",
  "application/json",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
];

/**
 * Returns private vault file storage & ciphertext size limits.
 */
export function getVaultConfig() {
  const rawDir = (process.env.VAULT_STORAGE_DIR || "./storage/vault").trim();
  const storageDir = path.isAbsolute(rawDir)
    ? path.resolve(rawDir)
    : path.resolve(BACKEND_ROOT, rawDir);

  const parsedMaxBytes = Number(process.env.VAULT_MAX_FILE_SIZE_BYTES);
  const maxPlaintextFileBytes =
    Number.isFinite(parsedMaxBytes) &&
    parsedMaxBytes >= 1024 &&
    parsedMaxBytes <= 25 * 1024 * 1024
      ? parsedMaxBytes
      : VAULT_MAX_FILE_SIZE_BYTES;

  return {
    storageDir,
    maxPlaintextFileBytes,
    maxEncryptedFileBytes:
      maxPlaintextFileBytes + VAULT_ENCRYPTION_OVERHEAD_BYTES,
    allowedMimeTypes: VAULT_ALLOWED_MIME_TYPES,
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

  const parsedInviteTtl = Number(process.env.CONTACT_INVITATION_TTL_MS);
  const contactInvitationTtlMs =
    Number.isFinite(parsedInviteTtl) &&
    parsedInviteTtl >= 60 * 1000 &&
    parsedInviteTtl <= 30 * 24 * 60 * 60 * 1000
      ? parsedInviteTtl
      : DEFAULT_CONTACT_INVITATION_TTL_MS;

  const parsedPollMs = Number(process.env.DEAD_MANS_SWITCH_POLL_INTERVAL_MS);
  const deadMansSwitchPollIntervalMs =
    Number.isFinite(parsedPollMs) &&
    parsedPollMs >= 5000 &&
    parsedPollMs <= 3600000
      ? parsedPollMs
      : DEAD_MANS_SWITCH_DEFAULT_POLL_MS;

  return {
    isProduction,
    sessionSecret: getSessionSecret(),
    sessionMaxAge,
    deviceTrustMaxAge,
    appLockDefaultInactivityMs,
    contactInvitationTtlMs,
    deadMansSwitchPollIntervalMs,
    webauthn: getWebAuthnConfig(),
    vault: getVaultConfig(),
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
