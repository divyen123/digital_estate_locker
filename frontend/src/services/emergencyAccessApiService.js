import apiClient from "./api";

export async function fetchEmergencyPolicyOverview(signal) {
  const { data } = await apiClient.get("/api/emergency-access/policy", {
    signal,
  });
  return data;
}

export async function updateEmergencyAccessPolicy(payload) {
  const { data } = await apiClient.put("/api/emergency-access/policy", payload);
  return data;
}

export async function syncEmergencyGrantsServer(payload) {
  const { data } = await apiClient.post(
    "/api/emergency-access/grants/sync",
    payload
  );
  return data;
}

export async function rotateReleaseKekAndGrantsServer(payload) {
  const { data } = await apiClient.post(
    "/api/emergency-access/release-key/rotate",
    payload
  );
  return data;
}

export async function fetchEmergencyRequests(signal) {
  const { data } = await apiClient.get("/api/emergency-access/requests", {
    signal,
  });
  return data;
}

export async function createEmergencyAccessRequest(payload) {
  const { data } = await apiClient.post(
    "/api/emergency-access/requests",
    payload
  );
  return data;
}

export async function fetchEmergencyRequestDetail(requestId, signal) {
  const { data } = await apiClient.get(
    `/api/emergency-access/requests/${requestId}`,
    { signal }
  );
  return data;
}

export async function submitEmergencyVerification(requestId, payload) {
  const { data } = await apiClient.post(
    `/api/emergency-access/requests/${requestId}/verification`,
    payload
  );
  return data;
}

export async function submitEmergencyDecision(requestId, payload) {
  const { data } = await apiClient.post(
    `/api/emergency-access/requests/${requestId}/decisions`,
    payload
  );
  return data;
}

export async function cancelEmergencyRequest(requestId, payload = {}) {
  const { data } = await apiClient.post(
    `/api/emergency-access/requests/${requestId}/cancel`,
    payload
  );
  return data;
}

export async function disputeEmergencyRequest(requestId, payload = {}) {
  const { data } = await apiClient.post(
    `/api/emergency-access/requests/${requestId}/dispute`,
    payload
  );
  return data;
}

export async function fetchShareForContribution(requestId, signal) {
  const { data } = await apiClient.get(
    `/api/emergency-access/requests/${requestId}/recovery/my-share`,
    { signal }
  );
  return data;
}

export async function contributeEmergencyShare(requestId, payload) {
  const { data } = await apiClient.post(
    `/api/emergency-access/requests/${requestId}/recovery/contribute`,
    payload
  );
  return data;
}

export async function unlockEmergencyRecoveryPackage(requestId) {
  const { data } = await apiClient.post(
    `/api/emergency-access/requests/${requestId}/recovery/unlock-package`
  );
  return data;
}

export async function downloadEmergencyRecoveryFile(
  requestId,
  assetId,
  fileId,
  signal
) {
  const response = await apiClient.get(
    `/api/emergency-access/requests/${requestId}/vault/assets/${assetId}/files/${fileId}`,
    {
      responseType: "arraybuffer",
      signal,
    }
  );
  return response.data;
}
