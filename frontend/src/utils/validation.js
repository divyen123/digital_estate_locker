const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export const PASSWORD_MIN_LENGTH = 8;
export const PASSWORD_MAX_LENGTH = 128;

export function validateEmailInput(email) {
  const value = String(email || "").trim().toLowerCase();
  if (!value) {
    return "Email address is required.";
  }
  if (value.length > 254 || !EMAIL_REGEX.test(value)) {
    return "Please enter a valid email address.";
  }
  return "";
}

export function validateNameInput(name) {
  const value = String(name || "").trim();
  if (!value) {
    return "Full name is required.";
  }
  if (value.length < 2) {
    return "Full name must be at least 2 characters.";
  }
  if (value.length > 100) {
    return "Full name cannot exceed 100 characters.";
  }
  return "";
}

export function validateStrongPassword(password) {
  const value = String(password || "");
  if (!value) {
    return "Password is required.";
  }
  if (value.length < PASSWORD_MIN_LENGTH) {
    return `Password must be at least ${PASSWORD_MIN_LENGTH} characters long.`;
  }
  if (value.length > PASSWORD_MAX_LENGTH) {
    return `Password cannot exceed ${PASSWORD_MAX_LENGTH} characters.`;
  }
  if (
    !/[a-z]/.test(value) ||
    !/[A-Z]/.test(value) ||
    !/\d/.test(value) ||
    !/[^A-Za-z0-9]/.test(value)
  ) {
    return "Use uppercase, lowercase, a number, and a special character.";
  }
  return "";
}

export function getPasswordRequirements(password) {
  const value = String(password || "");
  return [
    {
      label: `At least ${PASSWORD_MIN_LENGTH} characters (max ${PASSWORD_MAX_LENGTH})`,
      met:
        value.length >= PASSWORD_MIN_LENGTH &&
        value.length <= PASSWORD_MAX_LENGTH,
    },
    { label: "Uppercase and lowercase letters", met: /[a-z]/.test(value) && /[A-Z]/.test(value) },
    { label: "At least one number", met: /\d/.test(value) },
    { label: "At least one special character", met: /[^A-Za-z0-9]/.test(value) },
  ];
}

export function validateOtpInput(otp) {
  const value = String(otp || "").trim();
  if (!/^\d{6}$/.test(value)) {
    return "Enter the 6-digit verification code from your email.";
  }
  return "";
}
