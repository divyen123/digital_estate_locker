import {
  VAULT_KDF_DEFAULTS,
  base64ToBytes,
  bytesToBase64,
  deriveWrappingKeyFromPassphrase,
} from "./vaultKeyService";

export const RECIPIENT_KEY_PASSPHRASE_MIN_LENGTH = 10;
export const RECIPIENT_KEY_PASSPHRASE_MAX_LENGTH = 128;

export function validateKeyPassphrase(passphrase) {
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    return "Recipient key protection passphrase is required.";
  }
  if (passphrase.length < RECIPIENT_KEY_PASSPHRASE_MIN_LENGTH) {
    return `Key passphrase must be at least ${RECIPIENT_KEY_PASSPHRASE_MIN_LENGTH} characters long.`;
  }
  if (passphrase.length > RECIPIENT_KEY_PASSPHRASE_MAX_LENGTH) {
    return `Key passphrase cannot exceed ${RECIPIENT_KEY_PASSPHRASE_MAX_LENGTH} characters.`;
  }
  return "";
}

async function computeSha256Hex(uint8Bytes) {
  const digest = await crypto.subtle.digest("SHA-256", uint8Bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function buildPrivateKeyWrapAad({ userId, keyVersion, keyFingerprint }) {
  return new TextEncoder().encode(
    `DEP-RECIPIENT-PRIVKEY-v1|${String(userId)}|${Number(keyVersion)}|${String(keyFingerprint)}`
  );
}

/**
 * Generates an extractable-in-RAM ECDH P-256 keypair inside browser Web Crypto.
 */
export async function generateRecipientKeyPair() {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );

  const spkiBuffer = await crypto.subtle.exportKey("spki", keyPair.publicKey);
  const spkiBytes = new Uint8Array(spkiBuffer);
  const publicKeySpkiB64 = bytesToBase64(spkiBytes);
  const keyFingerprint = await computeSha256Hex(spkiBytes);

  return {
    keyPair,
    publicKeySpkiB64,
    keyFingerprint,
  };
}

/**
 * Decrypts the backend's ECDH + HKDF + AES-GCM proof-of-possession challenge
 * using the client's local ECDH P-256 private key (never exposing the private key).
 */
export async function solveKeyPossessionChallenge({ privateKey, challenge }) {
  const serverEphPubBytes = base64ToBytes(
    challenge.serverEphemeralPublicKeySpkiB64
  );
  const serverEphPubKey = await crypto.subtle.importKey(
    "spki",
    serverEphPubBytes,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );

  const sharedBits = await crypto.subtle.deriveBits(
    { name: "ECDH", public: serverEphPubKey },
    privateKey,
    256
  );

  const hkdfBaseKey = await crypto.subtle.importKey(
    "raw",
    sharedBits,
    "HKDF",
    false,
    ["deriveKey"]
  );

  const aesKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: new TextEncoder().encode(challenge.hkdfInfo),
    },
    hkdfBaseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );

  const plainSecretBuf = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: base64ToBytes(challenge.challengeIvB64),
      additionalData: new TextEncoder().encode(challenge.aadText),
    },
    aesKey,
    base64ToBytes(challenge.challengeCiphertextB64)
  );

  return {
    challengeId: challenge.challengeId,
    proofB64: bytesToBase64(new Uint8Array(plainSecretBuf)),
  };
}

/**
 * Wraps the recipient's PKCS8 ECDH private key client-side with a passphrase-derived
 * Argon2id + AES-256-GCM wrapping key before storing ciphertext backup on server.
 */
export async function wrapRecipientPrivateKey({
  privateKey,
  passphrase,
  userId,
  keyVersion,
  keyFingerprint,
}) {
  const saltBytes = crypto.getRandomValues(new Uint8Array(16));
  const ivBytes = crypto.getRandomValues(new Uint8Array(12));
  const kdfParameters = {
    memoryCost: VAULT_KDF_DEFAULTS.memoryCost,
    timeCost: VAULT_KDF_DEFAULTS.timeCost,
    parallelism: VAULT_KDF_DEFAULTS.parallelism,
    hashLength: VAULT_KDF_DEFAULTS.hashLength,
  };

  const wrappingKey = await deriveWrappingKeyFromPassphrase({
    passphrase,
    saltBytes,
    kdfParameters,
  });

  const wrappedBuffer = await crypto.subtle.wrapKey(
    "pkcs8",
    privateKey,
    wrappingKey,
    {
      name: "AES-GCM",
      iv: ivBytes,
      additionalData: buildPrivateKeyWrapAad({
        userId,
        keyVersion,
        keyFingerprint,
      }),
    }
  );

  return {
    wrappedPrivateKey: bytesToBase64(new Uint8Array(wrappedBuffer)),
    wrappingSalt: bytesToBase64(saltBytes),
    wrappingIV: bytesToBase64(ivBytes),
    kdfParameters,
  };
}

/**
 * Unwraps the recipient's own encrypted private key in browser memory only.
 */
export async function unwrapRecipientPrivateKey({ recipientKeyDoc, passphrase }) {
  const wrappingKey = await deriveWrappingKeyFromPassphrase({
    passphrase,
    saltBytes: base64ToBytes(recipientKeyDoc.wrappingSalt),
    kdfParameters: recipientKeyDoc.kdfParameters,
  });

  try {
    return await crypto.subtle.unwrapKey(
      "pkcs8",
      base64ToBytes(recipientKeyDoc.wrappedPrivateKey),
      wrappingKey,
      {
        name: "AES-GCM",
        iv: base64ToBytes(recipientKeyDoc.wrappingIV),
        additionalData: buildPrivateKeyWrapAad({
          userId: recipientKeyDoc.userId,
          keyVersion: recipientKeyDoc.keyVersion,
          keyFingerprint: recipientKeyDoc.keyFingerprint,
        }),
      },
      { name: "ECDH", namedCurve: "P-256" },
      false,
      ["deriveBits"]
    );
  } catch {
    throw new Error(
      "Incorrect key protection passphrase or corrupted private key envelope."
    );
  }
}
