import { argon2id } from "hash-wasm";

export const VAULT_KDF_DEFAULTS = {
  algorithm: "argon2id",
  memoryCost: 65536, // 64 MiB (in KiB)
  timeCost: 3,
  parallelism: 1,
  hashLength: 32,
};

export const VAULT_PASSPHRASE_MIN_LENGTH = 10;
export const VAULT_PASSPHRASE_MAX_LENGTH = 128;

export function bytesToBase64(uint8Array) {
  const bytes =
    uint8Array instanceof Uint8Array ? uint8Array : new Uint8Array(uint8Array);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function base64ToBytes(base64String) {
  const binary = atob(base64String);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function validateVaultPassphraseInput(passphrase) {
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    return "Vault passphrase is required.";
  }
  if (passphrase.length < VAULT_PASSPHRASE_MIN_LENGTH) {
    return `Vault passphrase must be at least ${VAULT_PASSPHRASE_MIN_LENGTH} characters long.`;
  }
  if (passphrase.length > VAULT_PASSPHRASE_MAX_LENGTH) {
    return `Vault passphrase cannot exceed ${VAULT_PASSPHRASE_MAX_LENGTH} characters.`;
  }
  return "";
}

function buildWrapAad({ userId, keyVersion = 1, encryptionVersion = 1 }) {
  const aadText = `DEP-VAULT-WRAP-v${encryptionVersion}|${String(userId)}|${Number(keyVersion)}`;
  return new TextEncoder().encode(aadText);
}

/**
 * Generates a fresh 256-bit random Vault Master Key (VMK) on the client using CSPRNG.
 * Extractable only in-memory so passphrase rotation and future Shamir recovery can rewrap
 * the exact same VMK without changing encrypted asset records.
 */
export async function generateVaultMasterKey() {
  const rawVmkBytes = crypto.getRandomValues(new Uint8Array(32));
  try {
    return await crypto.subtle.importKey(
      "raw",
      rawVmkBytes,
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt", "decrypt", "wrapKey", "unwrapKey"]
    );
  } finally {
    rawVmkBytes.fill(0);
  }
}

/**
 * Derives a non-extractable AES-256-GCM key-wrapping key (KEK) from the separate Vault
 * Passphrase via WebAssembly Argon2id with unique salt and memory-hard parameters.
 */
export async function deriveWrappingKeyFromPassphrase({
  passphrase,
  saltBytes,
  kdfParameters = VAULT_KDF_DEFAULTS,
}) {
  const derivedBytes = await argon2id({
    password: passphrase,
    salt: saltBytes,
    iterations: kdfParameters.timeCost,
    parallelism: kdfParameters.parallelism,
    memorySize: kdfParameters.memoryCost,
    hashLength: kdfParameters.hashLength || 32,
    outputType: "binary",
  });

  try {
    return await crypto.subtle.importKey(
      "raw",
      derivedBytes,
      { name: "AES-GCM", length: 256 },
      false,
      ["wrapKey", "unwrapKey"]
    );
  } finally {
    derivedBytes.fill(0);
  }
}

/**
 * Wraps the Vault Master Key using AES-256-GCM authenticated wrapping bound to owner AAD.
 */
export async function wrapVaultMasterKey({
  vmkKey,
  wrappingKey,
  userId,
  keyVersion = 1,
  encryptionVersion = 1,
}) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const additionalData = buildWrapAad({ userId, keyVersion, encryptionVersion });

  const wrappedBuffer = await crypto.subtle.wrapKey("raw", vmkKey, wrappingKey, {
    name: "AES-GCM",
    iv,
    additionalData,
  });

  return {
    wrappedMasterKey: bytesToBase64(new Uint8Array(wrappedBuffer)),
    wrappingIV: bytesToBase64(iv),
  };
}

/**
 * Creates the initial Vault Master Key and key envelope entirely inside the browser.
 * Never transmits the passphrase or unwrapped VMK to the backend.
 */
export async function createVaultSetupPayload({ passphrase, userId }) {
  const vmkKey = await generateVaultMasterKey();
  const saltBytes = crypto.getRandomValues(new Uint8Array(16));
  const kdfParameters = { ...VAULT_KDF_DEFAULTS };

  const wrappingKey = await deriveWrappingKeyFromPassphrase({
    passphrase,
    saltBytes,
    kdfParameters: {
      memoryCost: kdfParameters.memoryCost,
      timeCost: kdfParameters.timeCost,
      parallelism: kdfParameters.parallelism,
      hashLength: kdfParameters.hashLength,
    },
  });

  const { wrappedMasterKey, wrappingIV } = await wrapVaultMasterKey({
    vmkKey,
    wrappingKey,
    userId,
    keyVersion: 1,
    encryptionVersion: 1,
  });

  return {
    vmkKey,
    envelopePayload: {
      wrappedMasterKey,
      wrappingSalt: bytesToBase64(saltBytes),
      wrappingIV,
      kdfAlgorithm: "argon2id",
      kdfParameters: {
        memoryCost: kdfParameters.memoryCost,
        timeCost: kdfParameters.timeCost,
        parallelism: kdfParameters.parallelism,
        hashLength: kdfParameters.hashLength,
      },
      encryptionAlgorithm: "AES-256-GCM",
      encryptionVersion: 1,
    },
  };
}

/**
 * Unwraps the Vault Master Key in browser memory using the stored server key envelope
 * and user-entered Vault Passphrase. Rejects wrong passphrases or tampered envelopes.
 */
export async function unwrapVaultMasterKey({ envelope, passphrase }) {
  const saltBytes = base64ToBytes(envelope.wrappingSalt);
  const ivBytes = base64ToBytes(envelope.wrappingIV);
  const wrappedBytes = base64ToBytes(envelope.wrappedMasterKey);
  const additionalData = buildWrapAad({
    userId: envelope.userId,
    keyVersion: envelope.keyVersion || 1,
    encryptionVersion: envelope.encryptionVersion || 1,
  });

  const wrappingKey = await deriveWrappingKeyFromPassphrase({
    passphrase,
    saltBytes,
    kdfParameters: envelope.kdfParameters,
  });

  try {
    return await crypto.subtle.unwrapKey(
      "raw",
      wrappedBytes,
      wrappingKey,
      {
        name: "AES-GCM",
        iv: ivBytes,
        additionalData,
      },
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt", "decrypt", "wrapKey", "unwrapKey"]
    );
  } catch {
    throw new Error(
      "Incorrect vault passphrase or corrupted key envelope. Please try again."
    );
  }
}

/**
 * Rewraps the exact same active VMK under a new passphrase, fresh random salt,
 * and fresh random 96-bit IV so existing assets remain decryptable.
 */
export async function rewrapExistingMasterKey({
  vmkKey,
  newPassphrase,
  userId,
  currentKeyVersion,
  encryptionVersion = 1,
}) {
  const saltBytes = crypto.getRandomValues(new Uint8Array(16));
  const nextKeyVersion = currentKeyVersion + 1;
  const kdfParameters = { ...VAULT_KDF_DEFAULTS };

  const nextWrappingKey = await deriveWrappingKeyFromPassphrase({
    passphrase: newPassphrase,
    saltBytes,
    kdfParameters: {
      memoryCost: kdfParameters.memoryCost,
      timeCost: kdfParameters.timeCost,
      parallelism: kdfParameters.parallelism,
      hashLength: kdfParameters.hashLength,
    },
  });

  const { wrappedMasterKey, wrappingIV } = await wrapVaultMasterKey({
    vmkKey,
    wrappingKey: nextWrappingKey,
    userId,
    keyVersion: nextKeyVersion,
    encryptionVersion,
  });

  return {
    wrappedMasterKey,
    wrappingSalt: bytesToBase64(saltBytes),
    wrappingIV,
    kdfAlgorithm: "argon2id",
    kdfParameters: {
      memoryCost: kdfParameters.memoryCost,
      timeCost: kdfParameters.timeCost,
      parallelism: kdfParameters.parallelism,
      hashLength: kdfParameters.hashLength,
    },
    encryptionAlgorithm: "AES-256-GCM",
    encryptionVersion,
    expectedKeyVersion: currentKeyVersion,
  };
}

export function buildReleaseKekWrapAad({
  userId,
  releaseKekVersion = 1,
  releaseKekVaultKeyVersion = 1,
}) {
  return new TextEncoder().encode(
    `DEP-RELEASE-KEK-WRAP-v1|${String(userId)}|${Number(releaseKekVersion)}|${Number(releaseKekVaultKeyVersion)}`
  );
}

export function buildOwnerDekAad({
  userId,
  assetId,
  dekVersion = 1,
  ownerDekVaultKeyVersion = 1,
}) {
  return new TextEncoder().encode(
    `DEP-ASSET-DEK-OWNER-v2|${String(userId)}|${String(assetId)}|${Number(dekVersion)}|${Number(ownerDekVaultKeyVersion)}`
  );
}

export function buildEmergencyGrantAad({
  ownerUserId,
  assetId,
  releaseKekVersion,
  policyVersion,
  dekVersion = 1,
}) {
  return new TextEncoder().encode(
    `DEP-EMERGENCY-GRANT-v2|${String(ownerUserId)}|${String(assetId)}|${Number(releaseKekVersion)}|${Number(policyVersion)}|${Number(dekVersion)}`
  );
}

/**
 * Generates an independent random 256-bit Emergency Release KEK completely distinct
 * from the owner's global VMK. Never derived from VMK or account password.
 */
export async function generateEmergencyReleaseKek() {
  const rawBytes = crypto.getRandomValues(new Uint8Array(32));
  try {
    return await crypto.subtle.importKey(
      "raw",
      rawBytes,
      { name: "AES-GCM", length: 256 },
      true,
      ["wrapKey", "unwrapKey"]
    );
  } finally {
    rawBytes.fill(0);
  }
}

export async function wrapReleaseKekWithVmk({
  releaseKek,
  vmkKey,
  userId,
  releaseKekVersion = 1,
  releaseKekVaultKeyVersion = 1,
}) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = buildReleaseKekWrapAad({
    userId,
    releaseKekVersion,
    releaseKekVaultKeyVersion,
  });
  const wrapped = await crypto.subtle.wrapKey("raw", releaseKek, vmkKey, {
    name: "AES-GCM",
    iv,
    additionalData: aad,
  });

  return {
    wrappedEmergencyReleaseKek: bytesToBase64(new Uint8Array(wrapped)),
    releaseKekIv: bytesToBase64(iv),
    releaseKekVaultKeyVersion,
  };
}

export async function unwrapReleaseKekWithVmk({
  envelope,
  vmkKey,
  userId,
  extractable = true,
}) {
  if (!envelope?.wrappedEmergencyReleaseKek || !envelope?.releaseKekIv) {
    throw new Error("Emergency ReleaseKEK is not initialized in your vault.");
  }
  const releaseKekVersion = envelope.releaseKekVersion || 1;
  const releaseKekVaultKeyVersion =
    envelope.releaseKekVaultKeyVersion || envelope.keyVersion || 1;

  return crypto.subtle.unwrapKey(
    "raw",
    base64ToBytes(envelope.wrappedEmergencyReleaseKek),
    vmkKey,
    {
      name: "AES-GCM",
      iv: base64ToBytes(envelope.releaseKekIv),
      additionalData: buildReleaseKekWrapAad({
        userId: userId || envelope.userId,
        releaseKekVersion,
        releaseKekVaultKeyVersion,
      }),
    },
    { name: "AES-GCM", length: 256 },
    extractable,
    ["wrapKey", "unwrapKey"]
  );
}

/**
 * Generates a fresh 256-bit random Data Encryption Key (DEK) for a single asset.
 */
export async function generateAssetDek() {
  const rawDek = crypto.getRandomValues(new Uint8Array(32));
  try {
    return await crypto.subtle.importKey(
      "raw",
      rawDek,
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt", "decrypt"]
    );
  } finally {
    rawDek.fill(0);
  }
}

export async function wrapAssetDekForOwner({
  dekKey,
  vmkKey,
  userId,
  assetId,
  dekVersion = 1,
  ownerDekVaultKeyVersion = 1,
}) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = buildOwnerDekAad({
    userId,
    assetId,
    dekVersion,
    ownerDekVaultKeyVersion,
  });
  const wrapped = await crypto.subtle.wrapKey("raw", dekKey, vmkKey, {
    name: "AES-GCM",
    iv,
    additionalData: aad,
  });
  return {
    ownerWrappedDek: bytesToBase64(new Uint8Array(wrapped)),
    ownerDekIv: bytesToBase64(iv),
    ownerDekVaultKeyVersion,
    dekVersion,
  };
}

export async function unwrapAssetDekForOwner({
  asset,
  vmkKey,
  userId,
  extractable = false,
}) {
  const ownerId = asset.userId || userId;
  const dekVersion = asset.dekVersion || 1;
  const ownerDekVaultKeyVersion = asset.ownerDekVaultKeyVersion || 1;

  return crypto.subtle.unwrapKey(
    "raw",
    base64ToBytes(asset.ownerWrappedDek),
    vmkKey,
    {
      name: "AES-GCM",
      iv: base64ToBytes(asset.ownerDekIv),
      additionalData: buildOwnerDekAad({
        userId: ownerId,
        assetId: asset.id,
        dekVersion,
        ownerDekVaultKeyVersion,
      }),
    },
    { name: "AES-GCM", length: 256 },
    extractable,
    ["encrypt", "decrypt"]
  );
}

export async function wrapAssetDekForEmergencyGrant({
  dekKey,
  releaseKek,
  ownerUserId,
  assetId,
  releaseKekVersion,
  policyVersion,
  dekVersion = 1,
}) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = buildEmergencyGrantAad({
    ownerUserId,
    assetId,
    releaseKekVersion,
    policyVersion,
    dekVersion,
  });
  const wrapped = await crypto.subtle.wrapKey("raw", dekKey, releaseKek, {
    name: "AES-GCM",
    iv,
    additionalData: aad,
  });
  return {
    assetId: String(assetId),
    releaseKekVersion,
    policyVersion,
    dekVersion,
    wrappedAssetDek: bytesToBase64(new Uint8Array(wrapped)),
    wrappingIV: bytesToBase64(iv),
  };
}

export async function unwrapAssetDekFromEmergencyGrant({
  grant,
  releaseKek,
}) {
  return crypto.subtle.unwrapKey(
    "raw",
    base64ToBytes(grant.wrappedAssetDek),
    releaseKek,
    {
      name: "AES-GCM",
      iv: base64ToBytes(grant.wrappingIV),
      additionalData: buildEmergencyGrantAad({
        ownerUserId: grant.ownerUserId,
        assetId: grant.assetId,
        releaseKekVersion: grant.releaseKekVersion,
        policyVersion: grant.policyVersion,
        dekVersion: grant.dekVersion || 1,
      }),
    },
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
}
