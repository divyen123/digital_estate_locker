import apiClient from "./api";

export async function fetchActiveSessions(signal) {
  const response = await apiClient.get("/api/security/sessions", { signal });
  return response.data;
}

export async function revokeSessionById(sessionId) {
  const response = await apiClient.delete(`/api/security/sessions/${sessionId}`);
  return response.data;
}

export async function revokeAllSessions() {
  const response = await apiClient.delete("/api/security/sessions");
  return response.data;
}

export async function fetchTrustedDevices(signal) {
  const response = await apiClient.get("/api/security/devices", { signal });
  return response.data;
}

export async function revokeTrustedDeviceById(deviceId) {
  const response = await apiClient.delete(`/api/security/devices/${deviceId}`);
  return response.data;
}
