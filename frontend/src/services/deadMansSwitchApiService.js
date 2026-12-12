import apiClient from "./api";

// Dead-Man's Switch configuration, check-in, and history
export async function fetchDeadMansSwitchOverview(signal) {
  const { data } = await apiClient.get("/api/dead-mans-switch", { signal });
  return data;
}

export async function fetchDeadMansSwitchStatus(signal) {
  const { data } = await apiClient.get("/api/dead-mans-switch/status", {
    signal,
  });
  return data;
}

export async function fetchCheckInHistory(limit = 20, signal) {
  const { data } = await apiClient.get(
    `/api/dead-mans-switch/check-ins?limit=${Number(limit)}`,
    { signal }
  );
  return data;
}

export async function enableDeadMansSwitch() {
  const { data } = await apiClient.post("/api/dead-mans-switch/enable");
  return data;
}

export async function disableDeadMansSwitch() {
  const { data } = await apiClient.post("/api/dead-mans-switch/disable");
  return data;
}

export async function updateDeadMansSwitchSettings(payload) {
  const { data } = await apiClient.put(
    "/api/dead-mans-switch/settings",
    payload
  );
  return data;
}

export async function submitOwnerCheckIn(idempotencyKey) {
  const { data } = await apiClient.post("/api/dead-mans-switch/check-in", {
    idempotencyKey,
  });
  return data;
}

// Controlled Emergency Review (Owner + Authorized Trusted Contacts)
export async function fetchEmergencyReviews(signal) {
  const { data } = await apiClient.get("/api/emergency-reviews", { signal });
  return data;
}

export async function fetchEmergencyReviewDetail(reviewId, signal) {
  const { data } = await apiClient.get(`/api/emergency-reviews/${reviewId}`, {
    signal,
  });
  return data;
}

export async function cancelEmergencyReview(reviewId, reason = "") {
  const { data } = await apiClient.post(
    `/api/emergency-reviews/${reviewId}/cancel`,
    { reason }
  );
  return data;
}

export async function respondToEmergencyReview(reviewId, payload) {
  const { data } = await apiClient.post(
    `/api/emergency-reviews/${reviewId}/respond`,
    payload
  );
  return data;
}
