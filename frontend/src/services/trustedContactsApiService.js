import apiClient from "./api";

// Trusted contacts & invitations
export async function inviteTrustedContact(payload) {
  const { data } = await apiClient.post(
    "/api/trusted-contacts/invitations",
    payload
  );
  return data;
}

export async function fetchSentInvitations(signal) {
  const { data } = await apiClient.get("/api/trusted-contacts/invitations", {
    signal,
  });
  return data;
}

export async function resendTrustedInvitation(invitationId) {
  const { data } = await apiClient.post(
    `/api/trusted-contacts/invitations/${invitationId}/resend`
  );
  return data;
}

export async function revokeTrustedInvitation(invitationId) {
  const { data } = await apiClient.post(
    `/api/trusted-contacts/invitations/${invitationId}/revoke`
  );
  return data;
}

export async function inspectContactInvitation(token) {
  const { data } = await apiClient.post(
    "/api/trusted-contacts/invitations/inspect",
    { token }
  );
  return data;
}

export async function acceptContactInvitation(token) {
  const { data } = await apiClient.post(
    "/api/trusted-contacts/invitations/accept",
    { token }
  );
  return data;
}

export async function declineContactInvitation(token) {
  const { data } = await apiClient.post(
    "/api/trusted-contacts/invitations/decline",
    { token }
  );
  return data;
}

export async function fetchTrustedContacts(signal) {
  const { data } = await apiClient.get("/api/trusted-contacts", { signal });
  return data;
}

export async function fetchTrustedContactDetail(contactId, signal) {
  const { data } = await apiClient.get(`/api/trusted-contacts/${contactId}`, {
    signal,
  });
  return data;
}

export async function updateTrustedContact(contactId, payload) {
  const { data } = await apiClient.patch(
    `/api/trusted-contacts/${contactId}`,
    payload
  );
  return data;
}

export async function removeTrustedContact(contactId) {
  const { data } = await apiClient.delete(`/api/trusted-contacts/${contactId}`);
  return data;
}

export async function fetchIncomingTrustRelationships(signal) {
  const { data } = await apiClient.get("/api/trusted-contacts/incoming", {
    signal,
  });
  return data;
}

export async function fetchTrustedContactAuditLogs(limit = 30, signal) {
  const { data } = await apiClient.get(
    `/api/trusted-contacts/audit-logs?limit=${Number(limit)}`,
    { signal }
  );
  return data;
}

// Recipient public keys
export async function fetchMyRecipientKey(signal) {
  const { data } = await apiClient.get("/api/keys/recipient/me", { signal });
  return data;
}

export async function requestRecipientKeyChallenge(publicKeySpkiB64) {
  const { data } = await apiClient.post("/api/keys/recipient/challenge", {
    publicKeySpkiB64,
  });
  return data;
}

export async function registerRecipientPublicKey(payload) {
  const { data } = await apiClient.post("/api/keys/recipient", payload);
  return data;
}

export async function rotateRecipientPublicKey(payload) {
  const { data } = await apiClient.post("/api/keys/recipient/rotate", payload);
  return data;
}

export async function fetchEligibleParticipantKeys(signal) {
  const { data } = await apiClient.get("/api/keys/recipient/eligible", {
    signal,
  });
  return data;
}

// Recovery configuration & encrypted Shamir share sets
export async function fetchRecoveryConfiguration(signal) {
  const { data } = await apiClient.get("/api/recovery/configuration", {
    signal,
  });
  return data;
}

export async function updateRecoveryConfiguration(payload) {
  const { data } = await apiClient.put("/api/recovery/configuration", payload);
  return data;
}

export async function prepareRecoveryShareSet(payload = {}) {
  const { data } = await apiClient.post("/api/recovery/share-sets/prepare", payload);
  return data;
}

export async function uploadRecoveryShareSet(payload) {
  const { data } = await apiClient.post("/api/recovery/share-sets", payload);
  return data;
}

export async function fetchShareSets(signal) {
  const { data } = await apiClient.get("/api/recovery/share-sets", { signal });
  return data;
}

export async function revokeRecoveryShareSet(shareSetId) {
  const { data } = await apiClient.post(
    `/api/recovery/share-sets/${shareSetId}/revoke`
  );
  return data;
}

export async function fetchMyAssignedShares(signal) {
  const { data } = await apiClient.get("/api/recovery/shares/my", { signal });
  return data;
}
