import { VAULT_ALLOWED_MIME_TYPES } from "../config/security.js";
import { DIGITAL_ASSET_CATEGORIES } from "../models/DigitalAsset.js";
import { isValidHexToken, isValidObjectId } from "./validators.js";

const BASE64_REGEX = /^[A-Za-z0-9+/]+={0,2}$/;
const AES_GCM_IV_BYTE_LENGTH = 12;
const MIN_SALT_BYTE_LENGTH = 16;
const MAX_SALT_BYTE_LENGTH = 64;
const MIN_WRAPPED_KEY_BYTE_LENGTH = 48; // 32-byte VMK + 16-byte GCM auth tag

/**
 * Decodes and validates a standard Base64 payload string against expected byte bounds.
 */
export function getDecodedBase64ByteLength(value) {
  if (typeof value !== "string" || value.length === 0 || value.length % 4 !== 0) {
    return null;
  }
  if (!BASE64_REGEX.test(value)) {
    return null;
  }
  const buf = Buffer.from(value, "base64");
  // Confirm canonical Base64 round-trip to reject non-Base64 trailing garbage
  if (buf.toString("base64") !== value) {
    return null;
  }
  return buf.length;
}

function validateBase64Ciphertext(value, { minBytes = 17, maxBytes = 512_000, label = "Ciphertext" } = {}) {
  const len = getDecodedBase64ByteLength(value);
  if (len === null || len < minBytes || len > maxBytes) {
    return `${label} must be a valid encrypted AES-256-GCM Base64 payload (${minBytes}–${maxBytes} bytes).`;
  }
  return null;
}

function validateAesGcmIv(value, label = "IV") {
  const len = getDecodedBase64ByteLength(value);
  if (len !== AES_GCM_IV_BYTE_LENGTH) {
    return `${label} must be a Base64-encoded 96-bit (12-byte) IV.`;
  }
  return null;
}

function validateVaultEnvelopeFields(body, errors) {
  const wrappedErr = validateBase64Ciphertext(body.wrappedMasterKey, {
    minBytes: MIN_WRAPPED_KEY_BYTE_LENGTH,
    maxBytes: 256,
    label: "wrappedMasterKey",
  });
  if (wrappedErr) errors.wrappedMasterKey = wrappedErr;

  const saltLen = getDecodedBase64ByteLength(body.wrappingSalt);
  if (
    saltLen === null ||
    saltLen < MIN_SALT_BYTE_LENGTH ||
    saltLen > MAX_SALT_BYTE_LENGTH
  ) {
    errors.wrappingSalt =
      "wrappingSalt must be a Base64-encoded random 16–64 byte salt.";
  }

  const ivErr = validateAesGcmIv(body.wrappingIV, "wrappingIV");
  if (ivErr) errors.wrappingIV = ivErr;

  if (body.kdfAlgorithm !== undefined && body.kdfAlgorithm !== "argon2id") {
    errors.kdfAlgorithm = "kdfAlgorithm must be 'argon2id'.";
  }

  if (
    body.encryptionAlgorithm !== undefined &&
    body.encryptionAlgorithm !== "AES-256-GCM"
  ) {
    errors.encryptionAlgorithm = "encryptionAlgorithm must be 'AES-256-GCM'.";
  }

  if (
    body.encryptionVersion !== undefined &&
    body.encryptionVersion !== 1
  ) {
    errors.encryptionVersion = "Unsupported encryptionVersion.";
  }

  const params = body.kdfParameters;
  if (!params || typeof params !== "object") {
    errors.kdfParameters = "Argon2id kdfParameters object is required.";
  } else {
    if (
      !Number.isInteger(params.memoryCost) ||
      params.memoryCost < 16384 ||
      params.memoryCost > 262144
    ) {
      errors.kdfParameters =
        "kdfParameters.memoryCost must be an integer between 16384 and 262144 KiB.";
    } else if (
      !Number.isInteger(params.timeCost) ||
      params.timeCost < 2 ||
      params.timeCost > 16
    ) {
      errors.kdfParameters =
        "kdfParameters.timeCost must be an integer between 2 and 16 iterations.";
    } else if (
      !Number.isInteger(params.parallelism) ||
      params.parallelism < 1 ||
      params.parallelism > 8
    ) {
      errors.kdfParameters =
        "kdfParameters.parallelism must be an integer between 1 and 8.";
    } else if (params.hashLength !== undefined && params.hashLength !== 32) {
      errors.kdfParameters = "kdfParameters.hashLength must be 32 bytes.";
    }
  }
}

export function validateVaultSetupBody(body) {
  const errors = {};
  validateVaultEnvelopeFields(body, errors);
  return errors;
}

export function validateVaultKeyEnvelopeUpdateBody(body) {
  const errors = {};
  validateVaultEnvelopeFields(body, errors);

  if (
    !Number.isInteger(body.expectedKeyVersion) ||
    body.expectedKeyVersion < 1
  ) {
    errors.expectedKeyVersion = "expectedKeyVersion must be a positive integer.";
  }
  return errors;
}

function validateAssetCipherFields(body, errors, { requireDekEnvelopeOnV2 = true } = {}) {
  if (!DIGITAL_ASSET_CATEGORIES.includes(body.category)) {
    errors.category = "Select a valid digital asset category.";
  }

  const keyFormatVersion =
    body.keyFormatVersion === undefined ? 1 : Number(body.keyFormatVersion);
  const encryptionVersion =
    body.encryptionVersion === undefined ? 1 : Number(body.encryptionVersion);

  if (![1, 2].includes(keyFormatVersion)) {
    errors.keyFormatVersion = "Unsupported keyFormatVersion.";
  }
  if (![1, 2].includes(encryptionVersion)) {
    errors.encryptionVersion = "Unsupported encryptionVersion.";
  }

  const titleErr = validateBase64Ciphertext(body.encryptedTitle, {
    minBytes: 17,
    maxBytes: 4096,
    label: "encryptedTitle",
  });
  if (titleErr) errors.encryptedTitle = titleErr;

  const titleIvErr = validateAesGcmIv(body.titleIV, "titleIV");
  if (titleIvErr) errors.titleIV = titleIvErr;

  const payloadErr = validateBase64Ciphertext(body.encryptedPayload, {
    minBytes: 17,
    maxBytes: 512_000,
    label: "encryptedPayload",
  });
  if (payloadErr) errors.encryptedPayload = payloadErr;

  const payloadIvErr = validateAesGcmIv(body.encryptionIV, "encryptionIV");
  if (payloadIvErr) errors.encryptionIV = payloadIvErr;

  if (body.titleIV && body.encryptionIV && body.titleIV === body.encryptionIV) {
    errors.encryptionIV =
      "titleIV and encryptionIV must be distinct 96-bit nonces.";
  }

  if (keyFormatVersion === 2 && requireDekEnvelopeOnV2) {
    if (encryptionVersion !== 2) {
      errors.encryptionVersion = "v2 DEK assets require encryptionVersion = 2.";
    }
    const dekErr = validateBase64Ciphertext(body.ownerWrappedDek, {
      minBytes: MIN_WRAPPED_KEY_BYTE_LENGTH,
      maxBytes: 256,
      label: "ownerWrappedDek",
    });
    if (dekErr) errors.ownerWrappedDek = dekErr;

    const dekIvErr = validateAesGcmIv(body.ownerDekIv, "ownerDekIv");
    if (dekIvErr) errors.ownerDekIv = dekIvErr;

    if (
      body.ownerDekIv &&
      (body.ownerDekIv === body.titleIV || body.ownerDekIv === body.encryptionIV)
    ) {
      errors.ownerDekIv =
        "ownerDekIv must be distinct from titleIV and encryptionIV.";
    }

    if (
      !Number.isInteger(body.ownerDekVaultKeyVersion) ||
      body.ownerDekVaultKeyVersion < 1
    ) {
      errors.ownerDekVaultKeyVersion =
        "ownerDekVaultKeyVersion must be a positive integer.";
    }

    if (
      body.dekVersion !== undefined &&
      (!Number.isInteger(body.dekVersion) || body.dekVersion < 1)
    ) {
      errors.dekVersion = "dekVersion must be a positive integer.";
    }
  }
}

export function validateCreateAssetBody(body) {
  const errors = {};
  if (!isValidObjectId(body.assetId)) {
    errors.assetId = "A server-allocated assetId is required before encryption.";
  }
  if (!isValidHexToken(body.allocationToken)) {
    errors.allocationToken = "A valid server allocationToken is required.";
  }
  validateAssetCipherFields(body, errors);
  return errors;
}

export function validateUpdateAssetBody(body) {
  const errors = {};
  if (
    !Number.isInteger(body.expectedAssetVersion) ||
    body.expectedAssetVersion < 1
  ) {
    errors.expectedAssetVersion =
      "expectedAssetVersion must be provided as a positive integer.";
  }
  // During updates of existing v2 assets, either keep existing DEK envelope (omitted) or provide full updated DEK envelope
  const hasAnyDekField =
    body.ownerWrappedDek !== undefined || body.ownerDekIv !== undefined;
  validateAssetCipherFields(body, errors, {
    requireDekEnvelopeOnV2: Boolean(hasAnyDekField),
  });
  return errors;
}

export function validateEncryptedFileMetadata(body) {
  const errors = {};
  if (!isValidObjectId(body.fileId)) {
    errors.fileId = "A server-allocated fileId is required before encryption.";
  }
  if (!isValidHexToken(body.allocationToken)) {
    errors.allocationToken = "A valid server allocationToken is required.";
  }

  const nameErr = validateBase64Ciphertext(body.encryptedFileName, {
    minBytes: 17,
    maxBytes: 4096,
    label: "encryptedFileName",
  });
  if (nameErr) errors.encryptedFileName = nameErr;

  const nameIvErr = validateAesGcmIv(body.fileNameIV, "fileNameIV");
  if (nameIvErr) errors.fileNameIV = nameIvErr;

  const fileIvErr = validateAesGcmIv(body.encryptionIV, "encryptionIV");
  if (fileIvErr) errors.encryptionIV = fileIvErr;

  if (body.fileNameIV && body.encryptionIV && body.fileNameIV === body.encryptionIV) {
    errors.encryptionIV =
      "fileNameIV and encryptionIV must be distinct 96-bit nonces.";
  }

  if (
    typeof body.mimeType !== "string" ||
    !VAULT_ALLOWED_MIME_TYPES.includes(body.mimeType.trim())
  ) {
    errors.mimeType = "File MIME type is not permitted in the vault.";
  }

  if (
    body.encryptionVersion !== undefined &&
    ![1, 2].includes(Number(body.encryptionVersion))
  ) {
    errors.encryptionVersion = "Unsupported encryptionVersion.";
  }

  if (
    body.keyFormatVersion !== undefined &&
    ![1, 2].includes(Number(body.keyFormatVersion))
  ) {
    errors.keyFormatVersion = "Unsupported keyFormatVersion.";
  }

  return errors;
}

export function validateReleaseKekBody(body) {
  const errors = {};
  const wrappedErr = validateBase64Ciphertext(body.wrappedEmergencyReleaseKek, {
    minBytes: MIN_WRAPPED_KEY_BYTE_LENGTH,
    maxBytes: 256,
    label: "wrappedEmergencyReleaseKek",
  });
  if (wrappedErr) errors.wrappedEmergencyReleaseKek = wrappedErr;

  const ivErr = validateAesGcmIv(body.releaseKekIv, "releaseKekIv");
  if (ivErr) errors.releaseKekIv = ivErr;

  if (
    !Number.isInteger(body.releaseKekVaultKeyVersion) ||
    body.releaseKekVaultKeyVersion < 1
  ) {
    errors.releaseKekVaultKeyVersion =
      "releaseKekVaultKeyVersion must be a positive integer.";
  }

  if (
    body.expectedReleaseKekVersion !== undefined &&
    (!Number.isInteger(body.expectedReleaseKekVersion) ||
      body.expectedReleaseKekVersion < 0)
  ) {
    errors.expectedReleaseKekVersion =
      "expectedReleaseKekVersion must be a non-negative integer.";
  }

  return errors;
}

export function validateMigrationPrepareBody(body) {
  const errors = {};
  if (
    body.expectedAssetVersion !== undefined &&
    (!Number.isInteger(body.expectedAssetVersion) ||
      body.expectedAssetVersion < 1)
  ) {
    errors.expectedAssetVersion =
      "expectedAssetVersion must be a positive integer.";
  }
  return errors;
}

export function validateMigrationCommitBody(body) {
  const errors = {};
  if (!isValidHexToken(body.migrationToken)) {
    errors.migrationToken = "A valid server migrationToken is required.";
  }
  if (
    !Number.isInteger(body.expectedAssetVersion) ||
    body.expectedAssetVersion < 1
  ) {
    errors.expectedAssetVersion =
      "expectedAssetVersion must be a positive integer.";
  }
  validateAssetCipherFields(
    {
      ...body,
      keyFormatVersion: 2,
      encryptionVersion: 2,
    },
    errors,
    { requireDekEnvelopeOnV2: true }
  );

  if (body.emergencyGrant !== undefined && body.emergencyGrant !== null) {
    const g = body.emergencyGrant;
    if (typeof g !== "object") {
      errors.emergencyGrant = "emergencyGrant must be an object.";
    } else {
      const gWrapErr = validateBase64Ciphertext(g.wrappedAssetDek, {
        minBytes: MIN_WRAPPED_KEY_BYTE_LENGTH,
        maxBytes: 256,
        label: "emergencyGrant.wrappedAssetDek",
      });
      if (gWrapErr) errors.emergencyGrant = gWrapErr;
      const gIvErr = validateAesGcmIv(g.wrappingIV, "emergencyGrant.wrappingIV");
      if (gIvErr) errors.emergencyGrant = gIvErr;
      if (!Number.isInteger(g.releaseKekVersion) || g.releaseKekVersion < 1) {
        errors.emergencyGrant = "emergencyGrant.releaseKekVersion must be >= 1.";
      }
      if (!Number.isInteger(g.policyVersion) || g.policyVersion < 1) {
        errors.emergencyGrant = "emergencyGrant.policyVersion must be >= 1.";
      }
    }
  }

  return errors;
}

export function validateMigrationConfirmBody(body) {
  const errors = {};
  if (!isValidHexToken(body.migrationToken)) {
    errors.migrationToken = "A valid migrationToken is required.";
  }
  return errors;
}
