import apiClient from "./api";

export async function registerUser({ name, email, password, confirmPassword }) {
  const response = await apiClient.post("/api/auth/register", {
    name,
    email,
    password,
    confirmPassword,
  });
  return response.data;
}

export async function verifyEmailToken(token) {
  const response = await apiClient.post("/api/auth/verify-email", { token });
  return response.data;
}

export async function resendVerificationEmail(email) {
  const response = await apiClient.post("/api/auth/resend-verification", {
    email,
  });
  return response.data;
}

export async function loginUser({ email, password }) {
  const response = await apiClient.post("/api/auth/login", {
    email,
    password,
  });
  return response.data;
}

export async function verifyNewDevice({ otp, trustDevice }) {
  const response = await apiClient.post("/api/auth/verify-device", {
    otp,
    trustDevice,
  });
  return response.data;
}

export async function resendDeviceOtp() {
  const response = await apiClient.post("/api/auth/resend-device-otp");
  return response.data;
}

export async function logoutUser() {
  const response = await apiClient.post("/api/auth/logout");
  return response.data;
}

export async function fetchCurrentUser(signal) {
  const response = await apiClient.get("/api/auth/me", { signal });
  return response.data;
}

export async function reauthenticatePassword(password) {
  const response = await apiClient.post("/api/auth/reauthenticate", {
    password,
  });
  return response.data;
}

export async function requestPasswordReset(email) {
  const response = await apiClient.post("/api/auth/forgot-password", {
    email,
  });
  return response.data;
}

export async function confirmPasswordReset({
  token,
  password,
  confirmPassword,
}) {
  const response = await apiClient.post("/api/auth/reset-password", {
    token,
    password,
    confirmPassword,
  });
  return response.data;
}
