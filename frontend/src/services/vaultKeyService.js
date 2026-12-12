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
      ["encrypt", "decrypt"]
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
      ["encrypt", "decrypt"]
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
