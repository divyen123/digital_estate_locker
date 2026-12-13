import apiClient from "./api";

export async function fetchVaultStatus(signal) {
  const response = await apiClient.get("/api/vault/status", { signal });
  return response.data;
}

export async function setupVaultEnvelope(payload) {
  const response = await apiClient.post("/api/vault/setup", payload);
  return response.data;
}

export async function fetchVaultKeyEnvelope(signal) {
  const response = await apiClient.get("/api/vault/key-envelope", { signal });
  return response.data;
}

export async function updateVaultKeyEnvelope(payload) {
  const response = await apiClient.put("/api/vault/key-envelope", payload);
  return response.data;
}

export async function lockVaultServer() {
  const response = await apiClient.post("/api/vault/lock");
  return response.data;
}

export async function upsertReleaseKekEnvelope(payload) {
  const response = await apiClient.put("/api/vault/release-kek", payload);
  return response.data;
}

export async function fetchVaultMigrationStatus(signal) {
  const response = await apiClient.get("/api/vault/migration/status", {
    signal,
  });
  return response.data;
}

export async function prepareAssetMigrationServer(assetId, payload = {}) {
  const response = await apiClient.post(
    `/api/vault/migration/assets/${assetId}/prepare`,
    payload
  );
  return response.data;
}

export async function stageFileMigrationUpload(assetId, fileId, formData) {
  const response = await apiClient.post(
    `/api/vault/migration/assets/${assetId}/stage-file/${fileId}`,
    formData,
    {
      headers: {
        "Content-Type": "multipart/form-data",
      },
    }
  );
  return response.data;
}

export async function commitAssetMigrationServer(assetId, payload) {
  const response = await apiClient.post(
    `/api/vault/migration/assets/${assetId}/commit`,
    payload
  );
  return response.data;
}

export async function confirmAssetMigrationServer(assetId, payload) {
  const response = await apiClient.post(
    `/api/vault/migration/assets/${assetId}/confirm`,
    payload
  );
  return response.data;
}

export async function rollbackAssetMigrationServer(assetId, payload) {
  const response = await apiClient.post(
    `/api/vault/migration/assets/${assetId}/rollback`,
    payload
  );
  return response.data;
}

export async function prepareAssetAllocation() {
  const response = await apiClient.post("/api/assets/prepare");
  return response.data;
}

export async function createEncryptedAsset(payload) {
  const response = await apiClient.post("/api/assets", payload);
  return response.data;
}

export async function fetchEncryptedAssets(
  { category = "all", page = 1, limit = 50 } = {},
  signal
) {
  const params = new URLSearchParams();
  if (category && category !== "all") {
    params.set("category", category);
  }
  params.set("page", String(page));
  params.set("limit", String(limit));

  const response = await apiClient.get(`/api/assets?${params.toString()}`, {
    signal,
  });
  return response.data;
}

export async function fetchEncryptedAssetById(assetId, signal) {
  const response = await apiClient.get(`/api/assets/${assetId}`, { signal });
  return response.data;
}

export async function updateEncryptedAsset(assetId, payload) {
  const response = await apiClient.put(`/api/assets/${assetId}`, payload);
  return response.data;
}

export async function deleteEncryptedAsset(assetId) {
  const response = await apiClient.delete(`/api/assets/${assetId}`);
  return response.data;
}

export async function prepareFileAllocation(assetId) {
  const response = await apiClient.post(`/api/assets/${assetId}/files/prepare`);
  return response.data;
}

export async function uploadEncryptedAssetFile(assetId, formData, onProgress) {
  const response = await apiClient.post(
    `/api/assets/${assetId}/files`,
    formData,
    {
      headers: {
        "Content-Type": "multipart/form-data",
      },
      onUploadProgress: onProgress
        ? (evt) => {
            if (evt.total) {
              onProgress(Math.round((evt.loaded * 100) / evt.total));
            }
          }
        : undefined,
    }
  );
  return response.data;
}

export async function downloadEncryptedAssetFile(assetId, fileId, signal) {
  const response = await apiClient.get(
    `/api/assets/${assetId}/files/${fileId}`,
    {
      responseType: "arraybuffer",
      signal,
    }
  );
  return response.data;
}

export async function deleteEncryptedAssetFile(assetId, fileId) {
  const response = await apiClient.delete(
    `/api/assets/${assetId}/files/${fileId}`
  );
  return response.data;
}
