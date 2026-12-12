// Strictly volatile RAM state for the unwrapped AES-256-GCM Vault Master Key
// and active decrypted Object URLs. Never written to persistent browser storage.

let inMemoryVmkKey = null;
let inMemoryVaultEnvelope = null;
const trackedObjectUrls = new Set();

export function hasUnlockedVmk() {
  return Boolean(inMemoryVmkKey);
}

export function getUnlockedVmk() {
  return inMemoryVmkKey;
}

export function getCachedEnvelopeMeta() {
  return inMemoryVaultEnvelope;
}

export function setUnlockedVmk(vmkKey, envelopeMeta = null) {
  inMemoryVmkKey = vmkKey || null;
  if (envelopeMeta) {
    inMemoryVaultEnvelope = envelopeMeta;
  }
}

export function clearUnlockedVmk() {
  inMemoryVmkKey = null;
  inMemoryVaultEnvelope = null;
}

export function trackObjectUrl(objectUrl) {
  if (typeof objectUrl === "string" && objectUrl.startsWith("blob:")) {
    trackedObjectUrls.add(objectUrl);
  }
  return objectUrl;
}

export function revokeSingleObjectUrl(objectUrl) {
  if (typeof objectUrl === "string" && trackedObjectUrls.has(objectUrl)) {
    URL.revokeObjectURL(objectUrl);
    trackedObjectUrls.delete(objectUrl);
  }
}

export function revokeAllObjectUrls() {
  for (const url of trackedObjectUrls) {
    URL.revokeObjectURL(url);
  }
  trackedObjectUrls.clear();
}
