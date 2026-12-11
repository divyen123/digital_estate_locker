import crypto from "node:crypto";

/**
 * Generates a cryptographically secure random hex token.
 *
 * @param {number} [byteLength=32]
 * @returns {string}
 */
export function generateSecureToken(byteLength = 32) {
  return crypto.randomBytes(byteLength).toString("hex");
}

/**
 * Computes a deterministic SHA-256 hex digest for high-entropy tokens
 * (verification links, reset links, device credentials, challenge tokens).
 *
 * @param {string} token
 * @returns {string}
 */
export function hashToken(token) {
  return crypto.createHash("sha256").update(String(token)).digest("hex");
}

/**
 * Generates an unbiased, cryptographically secure 6-digit numeric OTP.
 *
 * @returns {string}
 */
export function generateNumericOtp() {
  return crypto.randomInt(0, 1_000_000).toString().padStart(6, "0");
}
