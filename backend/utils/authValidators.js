import {
  isValidHexToken,
  isValidOtpFormat,
  validateEmail,
  validateLoginPasswordInput,
  validateName,
  validatePasswordStrength,
} from "./validators.js";

export function validateRegisterBody(body) {
  const errors = {};

  const nameError = validateName(body.name);
  if (nameError) errors.name = nameError;

  const emailError = validateEmail(body.email);
  if (emailError) errors.email = emailError;

  const passwordError = validatePasswordStrength(body.password);
  if (passwordError) errors.password = passwordError;

  if (
    body.confirmPassword !== undefined &&
    body.confirmPassword !== body.password
  ) {
    errors.confirmPassword = "Passwords do not match.";
  }

  return errors;
}

export function validateVerifyEmailBody(body) {
  const errors = {};
  if (!isValidHexToken(body.token)) {
    errors.token = "Invalid verification token format.";
  }
  return errors;
}

export function validateEmailOnlyBody(body) {
  const errors = {};
  const emailError = validateEmail(body.email);
  if (emailError) errors.email = emailError;
  return errors;
}

export function validateLoginBody(body) {
  const errors = {};
  const emailError = validateEmail(body.email);
  if (emailError) errors.email = emailError;

  const passwordError = validateLoginPasswordInput(body.password);
  if (passwordError) errors.password = passwordError;

  return errors;
}

export function validateVerifyDeviceBody(body) {
  const errors = {};
  if (!isValidOtpFormat(body.otp)) {
    errors.otp = "Please enter a valid 6-digit verification code.";
  }
  if (
    body.trustDevice !== undefined &&
    typeof body.trustDevice !== "boolean"
  ) {
    errors.trustDevice = "Invalid trustDevice option.";
  }
  return errors;
}

export function validateResetPasswordBody(body) {
  const errors = {};
  if (!isValidHexToken(body.token)) {
    errors.token = "Invalid password reset token format.";
  }

  const passwordError = validatePasswordStrength(body.password);
  if (passwordError) errors.password = passwordError;

  if (
    body.confirmPassword !== undefined &&
    body.confirmPassword !== body.password
  ) {
    errors.confirmPassword = "Passwords do not match.";
  }

  return errors;
}
