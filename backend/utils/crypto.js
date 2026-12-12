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

/**
 * Generates an unpadded Base64URL opaque identifier suitable for WebAuthn user.id.
 *
 * @param {number} [byteLength=32]
 * @returns {string}
 */
export function generateBase64UrlId(byteLength = 32) {
  return crypto.randomBytes(byteLength).toString("base64url");
}

/**
 * Compares two fixed-length hexadecimal SHA-256 digests in constant time to mitigate
 * timing side channels during unlock token and session-binding verification.
 *
 * @param {unknown} leftHex
 * @param {unknown} rightHex
 * @returns {boolean}
 */
export function timingSafeEqualHex(leftHex, rightHex) {
  if (typeof leftHex !== "string" || typeof rightHex !== "string") {
    return false;
  }
  if (leftHex.length !== rightHex.length || leftHex.length === 0) {
    return false;
  }
  if (!/^[0-9a-f]+$/i.test(leftHex) || !/^[0-9a-f]+$/i.test(rightHex)) {
    return false;
  }

  const leftBuf = Buffer.from(leftHex, "hex");
  const rightBuf = Buffer.from(rightHex, "hex");
  if (leftBuf.length !== rightBuf.length || leftBuf.length === 0) {
    return false;
  }

  return crypto.timingSafeEqual(leftBuf, rightBuf);
}

/**
 * Generates an HMAC-SHA256 hex signature over structured server allocation payloads
 * (binding pre-allocated asset/file IDs cleanly to the authenticated owner).
 *
 * @param {string} secret
 * @param {string} payload
 * @returns {string}
 */
export function signAllocationPayload(secret, payload) {
  return crypto
    .createHmac("sha256", String(secret))
    .update(String(payload))
    .digest("hex");
}
