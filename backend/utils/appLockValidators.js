import {
  APP_LOCK_MAX_INACTIVITY_SECONDS,
  APP_LOCK_MIN_INACTIVITY_SECONDS,
} from "../config/security.js";

const PIN_REGEX = /^\d{6}$/;

/**
 * Validates that a PIN is strictly a 6-digit numeric string.
 * Rejects numbers, shorter/longer values, or non-digit characters.
 *
 * @param {unknown} pin
 * @returns {boolean}
 */
export function isValidPinFormat(pin) {
  return typeof pin === "string" && PIN_REGEX.test(pin);
}

export function validateReauthenticateBody(body) {
  const errors = {};
  if (typeof body.password !== "string" || body.password.length === 0) {
    errors.password = "Account password is required.";
  } else if (body.password.length > 128) {
    errors.password = "Password cannot exceed 128 characters.";
  }
  return errors;
}

export function validatePinSetupBody(body) {
  const errors = {};
  if (!isValidPinFormat(body.pin)) {
    errors.pin = "PIN must consist of exactly 6 numeric digits.";
  }
  if (body.confirmPin !== undefined && body.confirmPin !== body.pin) {
    errors.confirmPin = "PIN confirmation does not match.";
  }
  if (body.autoEnable !== undefined && typeof body.autoEnable !== "boolean") {
    errors.autoEnable = "Invalid autoEnable option.";
  }
  return errors;
}

export function validatePinVerifyBody(body) {
  const errors = {};
  if (!isValidPinFormat(body.pin)) {
    errors.pin = "Enter your 6-digit numeric PIN.";
  }
  return errors;
}

export function validatePinChangeBody(body) {
  const errors = {};
  if (!isValidPinFormat(body.newPin)) {
    errors.newPin = "New PIN must consist of exactly 6 numeric digits.";
  }
  if (body.confirmPin !== undefined && body.confirmPin !== body.newPin) {
    errors.confirmPin = "PIN confirmation does not match.";
  }
  if (body.currentPin !== undefined && !isValidPinFormat(body.currentPin)) {
    errors.currentPin = "Current PIN must consist of 6 numeric digits.";
  }
  return errors;
}

export function validateWebAuthnOptionsBody(body) {
  const errors = {};
  if (
    body.attachmentType !== undefined &&
    !["platform", "any"].includes(body.attachmentType)
  ) {
    errors.attachmentType =
      "Attachment preference must be 'platform' or 'any'.";
  }
  if (body.friendlyName !== undefined) {
    if (
      typeof body.friendlyName !== "string" ||
      body.friendlyName.trim().length < 1 ||
      body.friendlyName.trim().length > 80
    ) {
      errors.friendlyName =
        "Passkey label must be between 1 and 80 characters.";
    }
  }
  return errors;
}

export function validateWebAuthnRegisterVerifyBody(body) {
  const errors = {};
  if (!body.response || typeof body.response !== "object") {
    errors.response = "WebAuthn attestation response payload is required.";
  }
  if (body.friendlyName !== undefined) {
    if (
      typeof body.friendlyName !== "string" ||
      body.friendlyName.trim().length < 1 ||
      body.friendlyName.trim().length > 80
    ) {
      errors.friendlyName =
        "Passkey label must be between 1 and 80 characters.";
    }
  }
  if (body.autoEnable !== undefined && typeof body.autoEnable !== "boolean") {
    errors.autoEnable = "Invalid autoEnable option.";
  }
  return errors;
}

export function validateWebAuthnAuthVerifyBody(body) {
  const errors = {};
  if (!body.response || typeof body.response !== "object") {
    errors.response = "WebAuthn assertion response payload is required.";
  }
  return errors;
}

export function validateAppLockSettingsUpdateBody(body) {
  const errors = {};

  if (body.lockOnReopen !== undefined) {
    if (body.lockOnReopen !== true) {
      errors.lockOnReopen =
        "Lock on reopening cannot be disabled because unlock tokens are kept in volatile memory only.";
    }
  }

  if (
    body.lockOnInactivity !== undefined &&
    typeof body.lockOnInactivity !== "boolean"
  ) {
    errors.lockOnInactivity = "lockOnInactivity must be a boolean value.";
  }

  if (body.inactivityTimeoutSeconds !== undefined) {
    const num = Number(body.inactivityTimeoutSeconds);
    if (
      !Number.isInteger(num) ||
      num < APP_LOCK_MIN_INACTIVITY_SECONDS ||
      num > APP_LOCK_MAX_INACTIVITY_SECONDS
    ) {
      errors.inactivityTimeoutSeconds = `Inactivity timeout must be an integer between ${APP_LOCK_MIN_INACTIVITY_SECONDS} and ${APP_LOCK_MAX_INACTIVITY_SECONDS} seconds.`;
    }
  }

  if (
    body.primaryMethod !== undefined &&
    !["webauthn", "pin"].includes(body.primaryMethod)
  ) {
    errors.primaryMethod = "Primary method must be 'webauthn' or 'pin'.";
  }

  return errors;
}
