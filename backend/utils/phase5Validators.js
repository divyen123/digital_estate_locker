import {
  RECOVERY_MAX_PARTICIPANTS,
  RECOVERY_MIN_THRESHOLD,
} from "../config/security.js";
import { CONTACT_ROLES } from "../models/ContactInvitation.js";
import {
  getDecodedBase64ByteLength,
} from "./vaultValidators.js";
import {
  isValidHexToken,
  isValidObjectId,
  normalizeEmail,
  validateEmail,
  validateName,
} from "./validators.js";

const HEX64_REGEX = /^[0-9a-f]{64}$/i;

function validateAesGcmIv(value, label = "encryptionIV") {
  const len = getDecodedBase64ByteLength(value);
  if (len !== 12) {
    return `${label} must be a Base64-encoded 96-bit (12-byte) IV.`;
  }
  return null;
}

function validateSpkiPublicKeyB64(value, label = "publicKeySpkiB64") {
  const len = getDecodedBase64ByteLength(value);
  // ECDH P-256 SPKI SubjectPublicKeyInfo is 91 bytes (allow 80..256 bounded ASN.1)
  if (len === null || len < 80 || len > 256) {
    return `${label} must be a valid Base64-encoded SPKI ECDH P-256 public key.`;
  }
  return null;
}

function validateKdfParams(params, errors) {
  if (!params || typeof params !== "object") {
    errors.kdfParameters = "Argon2id kdfParameters object is required.";
    return;
  }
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

export function validateInviteContactBody(body) {
  const errors = {};
  const emailErr = validateEmail(body.email);
  if (emailErr) {
    errors.email = emailErr;
  }

  const nameErr = validateName(body.name);
  if (nameErr) {
    errors.name = nameErr;
  }

  if (body.relationship !== undefined && typeof body.relationship !== "string") {
    errors.relationship = "Relationship label must be text.";
  } else if (String(body.relationship || "").trim().length > 80) {
    errors.relationship = "Relationship label cannot exceed 80 characters.";
  }

  if (body.personalNote !== undefined && typeof body.personalNote !== "string") {
    errors.personalNote = "Personal note must be text.";
  } else if (String(body.personalNote || "").trim().length > 500) {
    errors.personalNote = "Personal note cannot exceed 500 characters.";
  }

  if (!CONTACT_ROLES.includes(body.assignedRole)) {
    errors.assignedRole = "Select a valid trusted contact role.";
  }

  return errors;
}

export function validateInvitationTokenBody(body) {
  const errors = {};
  if (!isValidHexToken(body.token)) {
    errors.token = "A valid invitation token is required.";
  }
  return errors;
}

export function validateUpdateContactBody(body) {
  const errors = {};

  if (body.role !== undefined && !CONTACT_ROLES.includes(body.role)) {
    errors.role = "Select a valid trusted contact role.";
  }

  if (body.displayName !== undefined) {
    const nameErr = validateName(body.displayName);
    if (nameErr) {
      errors.displayName = nameErr;
    }
  }

  if (
    body.relationship !== undefined &&
    (typeof body.relationship !== "string" || body.relationship.trim().length > 80)
  ) {
    errors.relationship = "Relationship label cannot exceed 80 characters.";
  }

  if (
    body.personalNote !== undefined &&
    (typeof body.personalNote !== "string" || body.personalNote.trim().length > 500)
  ) {
    errors.personalNote = "Personal note cannot exceed 500 characters.";
  }

  if (
    body.receiveEmergencyNotifications !== undefined &&
    typeof body.receiveEmergencyNotifications !== "boolean"
  ) {
    errors.receiveEmergencyNotifications =
      "Emergency notification permission must be a boolean value.";
  }

  if (
    body.role === undefined &&
    body.displayName === undefined &&
    body.relationship === undefined &&
    body.personalNote === undefined &&
    body.receiveEmergencyNotifications === undefined
  ) {
    errors.role = "Provide at least one contact field or role to update.";
  }

  return errors;
}

export function validateKeyChallengeBody(body) {
  const errors = {};
  const keyErr = validateSpkiPublicKeyB64(body.publicKeySpkiB64);
  if (keyErr) {
    errors.publicKeySpkiB64 = keyErr;
  }
  return errors;
}

export function validateRegisterRecipientKeyBody(body) {
  const errors = {};
  if (!isValidObjectId(body.challengeId)) {
    errors.challengeId = "A valid key possession challengeId is required.";
  }

  const proofLen = getDecodedBase64ByteLength(body.proofB64);
  if (proofLen !== 32) {
    errors.proofB64 = "Decrypted key-possession proof must be 32 bytes.";
  }

  const keyErr = validateSpkiPublicKeyB64(body.publicKeySpkiB64);
  if (keyErr) {
    errors.publicKeySpkiB64 = keyErr;
  }

  if (
    typeof body.keyFingerprint !== "string" ||
    !HEX64_REGEX.test(body.keyFingerprint.trim())
  ) {
    errors.keyFingerprint = "keyFingerprint must be a 64-character SHA-256 hex digest.";
  }

  const wrappedLen = getDecodedBase64ByteLength(body.wrappedPrivateKey);
  if (wrappedLen === null || wrappedLen < 80 || wrappedLen > 1024) {
    errors.wrappedPrivateKey =
      "wrappedPrivateKey must be a valid AES-256-GCM wrapped PKCS8 private key envelope.";
  }

  const saltLen = getDecodedBase64ByteLength(body.wrappingSalt);
  if (saltLen === null || saltLen < 16 || saltLen > 64) {
    errors.wrappingSalt =
      "wrappingSalt must be a Base64-encoded random 16–64 byte salt.";
  }

  const ivErr = validateAesGcmIv(body.wrappingIV, "wrappingIV");
  if (ivErr) {
    errors.wrappingIV = ivErr;
  }

  validateKdfParams(body.kdfParameters, errors);
  return errors;
}

export function validateUpdateRecoveryConfigBody(body) {
  const errors = {};

  if (
    !Number.isInteger(body.requiredThreshold) ||
    body.requiredThreshold < RECOVERY_MIN_THRESHOLD ||
    body.requiredThreshold > RECOVERY_MAX_PARTICIPANTS
  ) {
    errors.requiredThreshold = `Required threshold must be an integer between ${RECOVERY_MIN_THRESHOLD} and ${RECOVERY_MAX_PARTICIPANTS}.`;
  }

  if (
    !Number.isInteger(body.totalParticipants) ||
    body.totalParticipants < RECOVERY_MIN_THRESHOLD ||
    body.totalParticipants > RECOVERY_MAX_PARTICIPANTS
  ) {
    errors.totalParticipants = `Total participants must be an integer between ${RECOVERY_MIN_THRESHOLD} and ${RECOVERY_MAX_PARTICIPANTS}.`;
  }

  if (
    Number.isInteger(body.requiredThreshold) &&
    Number.isInteger(body.totalParticipants) &&
    body.requiredThreshold > body.totalParticipants
  ) {
    errors.requiredThreshold =
      "Required threshold shares cannot exceed configured participant count.";
  }

  if (body.participantContactIds !== undefined) {
    if (!Array.isArray(body.participantContactIds)) {
      errors.participantContactIds =
        "participantContactIds must be an array of trusted contact IDs.";
    } else {
      const uniqueIds = new Set();
      for (const id of body.participantContactIds) {
        if (!isValidObjectId(id) || uniqueIds.has(String(id))) {
          errors.participantContactIds =
            "All selected recovery participant IDs must be unique and valid.";
          break;
        }
        uniqueIds.add(String(id));
      }
      if (
        !errors.participantContactIds &&
        uniqueIds.size > 0 &&
        Number.isInteger(body.totalParticipants) &&
        uniqueIds.size !== body.totalParticipants
      ) {
        errors.participantContactIds =
          "Selected participant count must match totalParticipants.";
      }
    }
  }

  return errors;
}

export function validateCreateShareSetBody(body) {
  const errors = {};

  if (!isValidObjectId(body.shareSetId)) {
    errors.shareSetId = "A server-allocated shareSetId is required before encrypting shares.";
  }
  if (!isValidHexToken(body.allocationToken)) {
    errors.allocationToken = "A valid allocationToken is required.";
  }
  if (!Number.isInteger(body.vaultKeyVersion) || body.vaultKeyVersion < 1) {
    errors.vaultKeyVersion = "vaultKeyVersion must be a positive integer.";
  }

  const shareTargetType =
    body.shareTargetType === undefined
      ? "vault_master_key"
      : body.shareTargetType;
  if (!["vault_master_key", "emergency_release_kek"].includes(shareTargetType)) {
    errors.shareTargetType =
      "shareTargetType must be 'vault_master_key' or 'emergency_release_kek'.";
  }

  if (shareTargetType === "emergency_release_kek") {
    if (!Number.isInteger(body.releaseKekVersion) || body.releaseKekVersion < 1) {
      errors.releaseKekVersion =
        "releaseKekVersion must be a positive integer for emergency_release_kek share sets.";
    }
  }
  if (
    !Number.isInteger(body.threshold) ||
    body.threshold < RECOVERY_MIN_THRESHOLD ||
    body.threshold > RECOVERY_MAX_PARTICIPANTS
  ) {
    errors.threshold = `threshold must be between ${RECOVERY_MIN_THRESHOLD} and ${RECOVERY_MAX_PARTICIPANTS}.`;
  }

  if (!Array.isArray(body.shares) || body.shares.length < RECOVERY_MIN_THRESHOLD) {
    errors.shares = `At least ${RECOVERY_MIN_THRESHOLD} encrypted participant shares are required.`;
    return errors;
  }

  if (body.shares.length > RECOVERY_MAX_PARTICIPANTS) {
    errors.shares = `Maximum ${RECOVERY_MAX_PARTICIPANTS} participants supported per share set.`;
    return errors;
  }

  if (Number.isInteger(body.threshold) && body.threshold > body.shares.length) {
    errors.threshold = "threshold cannot exceed uploaded encrypted share count.";
  }

  const seenContacts = new Set();
  const seenIndices = new Set();
  const seenIvs = new Set();

  for (let idx = 0; idx < body.shares.length; idx += 1) {
    const share = body.shares[idx];
    if (!share || typeof share !== "object") {
      errors.shares = "Each share entry must be a structured object.";
      break;
    }
    if (!isValidObjectId(share.trustedContactId)) {
      errors.shares = `Share #${idx + 1} has an invalid trustedContactId.`;
      break;
    }
    if (seenContacts.has(String(share.trustedContactId))) {
      errors.shares = "Each participant can receive only one assigned encrypted share.";
      break;
    }
    seenContacts.add(String(share.trustedContactId));

    if (
      !Number.isInteger(share.shareIndex) ||
      share.shareIndex < 1 ||
      share.shareIndex > body.shares.length ||
      seenIndices.has(share.shareIndex)
    ) {
      errors.shares = `Share #${idx + 1} has an invalid or duplicate shareIndex.`;
      break;
    }
    seenIndices.add(share.shareIndex);

    if (
      typeof share.recipientKeyFingerprint !== "string" ||
      !HEX64_REGEX.test(share.recipientKeyFingerprint.trim())
    ) {
      errors.shares = `Share #${idx + 1} requires a valid recipientKeyFingerprint.`;
      break;
    }

    if (!Number.isInteger(share.recipientKeyVersion) || share.recipientKeyVersion < 1) {
      errors.shares = `Share #${idx + 1} requires a valid recipientKeyVersion.`;
      break;
    }

    const ephErr = validateSpkiPublicKeyB64(
      share.ephemeralPublicKeySpkiB64,
      `shares[${idx}].ephemeralPublicKeySpkiB64`
    );
    if (ephErr) {
      errors.shares = ephErr;
      break;
    }

    const ivErr = validateAesGcmIv(
      share.encryptionIV,
      `shares[${idx}].encryptionIV`
    );
    if (ivErr) {
      errors.shares = ivErr;
      break;
    }
    if (seenIvs.has(share.encryptionIV)) {
      errors.shares = "Every encrypted share must use a distinct 96-bit IV.";
      break;
    }
    seenIvs.add(share.encryptionIV);

    const cipherLen = getDecodedBase64ByteLength(share.encryptedShareCiphertext);
    // Shamir shares of a 32-byte key >= 33 bytes + 16-byte GCM tag >= 49 bytes (bound <= 4096)
    if (cipherLen === null || cipherLen < 33 || cipherLen > 4096) {
      errors.shares = `Share #${idx + 1} encryptedShareCiphertext is malformed or out of bounds.`;
      break;
    }

    const expectedShareEncVer =
      shareTargetType === "emergency_release_kek" ? 2 : 1;
    if (
      share.encryptionVersion !== undefined &&
      share.encryptionVersion !== expectedShareEncVer
    ) {
      errors.shares = "Unsupported share encryptionVersion.";
      break;
    }
  }

  return errors;
}

export { normalizeEmail };
