const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const OBJECT_ID_REGEX = /^[0-9a-f]{24}$/i;
const OTP_REGEX = /^\d{6}$/;

export const PASSWORD_MIN_LENGTH = 8;
export const PASSWORD_MAX_LENGTH = 128;

/**
 * Normalizes an email address for lookup and storage.
 *
 * @param {unknown} email
 * @returns {string}
 */
export function normalizeEmail(email) {
  return typeof email === "string" ? email.trim().toLowerCase() : "";
}

/**
 * Validates email format and length limits (RFC max 254).
 *
 * @param {unknown} email
 * @returns {string | null} Error message or null if valid
 */
export function validateEmail(email) {
  const normalized = normalizeEmail(email);
  if (!normalized) {
    return "Email address is required.";
  }
  if (normalized.length > 254 || !EMAIL_REGEX.test(normalized)) {
    return "Please enter a valid email address.";
  }
  return null;
}

/**
 * Validates user display name.
 *
 * @param {unknown} name
 * @returns {string | null}
 */
export function validateName(name) {
  if (typeof name !== "string") {
    return "Full name is required.";
  }
  const trimmed = name.trim();
  if (trimmed.length < 2) {
    return "Full name must be at least 2 characters.";
  }
  if (trimmed.length > 100) {
    return "Full name cannot exceed 100 characters.";
  }
  return null;
}

/**
 * Enforces password strength and maximum length without truncating passwords.
 *
 * @param {unknown} password
 * @returns {string | null}
 */
export function validatePasswordStrength(password) {
  if (typeof password !== "string" || password.length === 0) {
    return "Password is required.";
  }
  if (password.length < PASSWORD_MIN_LENGTH) {
    return `Password must be at least ${PASSWORD_MIN_LENGTH} characters long.`;
  }
  if (password.length > PASSWORD_MAX_LENGTH) {
    return `Password cannot exceed ${PASSWORD_MAX_LENGTH} characters.`;
  }
  if (
    !/[a-z]/.test(password) ||
    !/[A-Z]/.test(password) ||
    !/\d/.test(password) ||
    !/[^A-Za-z0-9]/.test(password)
  ) {
    return "Password must include uppercase, lowercase, number, and special characters.";
  }
  return null;
}

/**
 * Checks login password input length limits without applying registration complexity rules
 * (so legacy/valid passwords still go through Argon2id verify without premature leak).
 *
 * @param {unknown} password
 * @returns {string | null}
 */
export function validateLoginPasswordInput(password) {
  if (typeof password !== "string" || password.length === 0) {
    return "Password is required.";
  }
  if (password.length > PASSWORD_MAX_LENGTH) {
    return `Password cannot exceed ${PASSWORD_MAX_LENGTH} characters.`;
  }
  return null;
}

/**
 * Validates a 6-digit numeric OTP string.
 *
 * @param {unknown} otp
 * @returns {boolean}
 */
export function isValidOtpFormat(otp) {
  return typeof otp === "string" && OTP_REGEX.test(otp.trim());
}

/**
 * Validates a cryptographically generated hex token string.
 *
 * @param {unknown} token
 * @returns {boolean}
 */
export function isValidHexToken(token) {
  return typeof token === "string" && /^[0-9a-f]{32,128}$/i.test(token.trim());
}

/**
 * Validates public session UUID format to prevent session identifier injection.
 *
 * @param {unknown} value
 * @returns {boolean}
 */
export function isValidUuid(value) {
  return typeof value === "string" && UUID_REGEX.test(value);
}

/**
 * Validates MongoDB ObjectId string format.
 *
 * @param {unknown} value
 * @returns {boolean}
 */
export function isValidObjectId(value) {
  return typeof value === "string" && OBJECT_ID_REGEX.test(value);
}
