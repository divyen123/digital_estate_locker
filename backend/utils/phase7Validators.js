import {
  EMERGENCY_ACCESS_CLAIMED_TYPES,
  EMERGENCY_ACCESS_MAX_APPROVAL_THRESHOLD,
  EMERGENCY_ACCESS_MIN_APPROVAL_THRESHOLD,
  EMERGENCY_ACCESS_RELEASE_MODES,
  EMERGENCY_ACCESS_VERIFICATION_METHODS,
  EMERGENCY_ACCESS_WAITING_PERIODS_DAYS,
} from "../config/security.js";
import { DIGITAL_ASSET_CATEGORIES } from "../models/DigitalAsset.js";
import { EMERGENCY_DECISION_VALUES } from "../models/EmergencyAccessDecision.js";
import { isValidObjectId } from "./validators.js";
import { getDecodedBase64ByteLength } from "./vaultValidators.js";

const IDEMPOTENCY_KEY_REGEX = /^[a-zA-Z0-9._:-]{12,128}$/;
const HEX64_REGEX = /^[0-9a-f]{64}$/i;

function validateUniqueObjectIdArray(values, label) {
  if (!Array.isArray(values)) {
    return `${label} must be an array of valid identifiers.`;
  }
  const seen = new Set();
  for (const val of values) {
    if (!isValidObjectId(val)) {
      return `${label} contains an invalid identifier.`;
    }
    const str = String(val);
    if (seen.has(str)) {
      return `${label} must not contain duplicate identifiers.`;
    }
    seen.add(str);
  }
  return null;
}

export function validateUpdateEmergencyPolicyBody(body) {
  const errors = {};

  if (body.enabled !== undefined && typeof body.enabled !== "boolean") {
    errors.enabled = "enabled must be a boolean.";
  }

  if (body.eligibleContactIds !== undefined) {
    const err = validateUniqueObjectIdArray(
      body.eligibleContactIds,
      "eligibleContactIds"
    );
    if (err) errors.eligibleContactIds = err;
  }

  if (body.designatedVerifierContactIds !== undefined) {
    const err = validateUniqueObjectIdArray(
      body.designatedVerifierContactIds,
      "designatedVerifierContactIds"
    );
    if (err) errors.designatedVerifierContactIds = err;
  }

  if (body.approvalThreshold !== undefined) {
    if (
      !Number.isInteger(body.approvalThreshold) ||
      body.approvalThreshold < EMERGENCY_ACCESS_MIN_APPROVAL_THRESHOLD ||
      body.approvalThreshold > EMERGENCY_ACCESS_MAX_APPROVAL_THRESHOLD
    ) {
      errors.approvalThreshold = `Approval threshold must be an integer between ${EMERGENCY_ACCESS_MIN_APPROVAL_THRESHOLD} and ${EMERGENCY_ACCESS_MAX_APPROVAL_THRESHOLD}.`;
    }
  }

  if (body.requireIndependentVerification === false) {
    errors.requireIndependentVerification =
      "Independent verification cannot be disabled in Phase 7 emergency access policy.";
  } else if (
    body.requireIndependentVerification !== undefined &&
    typeof body.requireIndependentVerification !== "boolean"
  ) {
    errors.requireIndependentVerification =
      "requireIndependentVerification must be boolean.";
  }

  if (
    body.waitingPeriodDays !== undefined &&
    !EMERGENCY_ACCESS_WAITING_PERIODS_DAYS.includes(body.waitingPeriodDays)
  ) {
    errors.waitingPeriodDays = `Waiting period must be one of ${EMERGENCY_ACCESS_WAITING_PERIODS_DAYS.join(", ")} days.`;
  }

  if (
    body.allowDuplicateActiveRequests !== undefined &&
    typeof body.allowDuplicateActiveRequests !== "boolean"
  ) {
    errors.allowDuplicateActiveRequests =
      "allowDuplicateActiveRequests must be a boolean.";
  }

  if (body.notificationPreferences !== undefined) {
    if (
      !body.notificationPreferences ||
      typeof body.notificationPreferences !== "object" ||
      Array.isArray(body.notificationPreferences)
    ) {
      errors.notificationPreferences =
        "notificationPreferences must be a configuration object.";
    } else {
      for (const key of [
        "emailOwnerOnRequest",
        "emailContactsOnRequest",
        "emailOnVerificationChange",
        "emailOnWaitingStart",
        "emailOnRecoveryAuthorized",
        "emailOnCancelOrDispute",
      ]) {
        if (
          body.notificationPreferences[key] !== undefined &&
          typeof body.notificationPreferences[key] !== "boolean"
        ) {
          errors.notificationPreferences = `${key} must be a boolean.`;
          break;
        }
      }
    }
  }

  if (body.releaseScope !== undefined) {
    const scope = body.releaseScope;
    if (!scope || typeof scope !== "object" || Array.isArray(scope)) {
      errors.releaseScope = "releaseScope must be an object.";
    } else {
      if (
        scope.mode !== undefined &&
        !EMERGENCY_ACCESS_RELEASE_MODES.includes(scope.mode)
      ) {
        errors.releaseScope = `releaseScope.mode must be one of ${EMERGENCY_ACCESS_RELEASE_MODES.join(", ")}.`;
      } else if (scope.allowedCategories !== undefined) {
        if (!Array.isArray(scope.allowedCategories)) {
          errors.releaseScope = "allowedCategories must be an array.";
        } else {
          const seen = new Set();
          for (const cat of scope.allowedCategories) {
            if (!DIGITAL_ASSET_CATEGORIES.includes(cat) || seen.has(cat)) {
              errors.releaseScope =
                "allowedCategories must contain unique valid digital asset categories.";
              break;
            }
            seen.add(cat);
          }
        }
      }

      if (!errors.releaseScope && scope.allowedAssetIds !== undefined) {
        const err = validateUniqueObjectIdArray(
          scope.allowedAssetIds,
          "releaseScope.allowedAssetIds"
        );
        if (err) errors.releaseScope = err;
      }

      if (!errors.releaseScope && scope.excludedAssetIds !== undefined) {
        const err = validateUniqueObjectIdArray(
          scope.excludedAssetIds,
          "releaseScope.excludedAssetIds"
        );
        if (err) errors.releaseScope = err;
      }
    }
  }

  if (body.recoveryInstructions !== undefined) {
    if (typeof body.recoveryInstructions !== "string") {
      errors.recoveryInstructions = "Recovery instructions must be text.";
    } else if (body.recoveryInstructions.trim().length > 1000) {
      errors.recoveryInstructions =
        "Recovery instructions cannot exceed 1000 characters.";
    }
  }

  return errors;
}

export function validateCreateEmergencyRequestBody(body) {
  const errors = {};

  if (!isValidObjectId(body.ownerUserId)) {
    errors.ownerUserId = "A valid owner account identifier is required.";
  }

  if (!EMERGENCY_ACCESS_CLAIMED_TYPES.includes(body.claimedEmergencyType)) {
    errors.claimedEmergencyType = `Emergency type must be one of: ${EMERGENCY_ACCESS_CLAIMED_TYPES.join(", ")}.`;
  }

  if (typeof body.reason !== "string" || body.reason.trim().length < 10) {
    errors.reason =
      "Provide a clear explanation of at least 10 characters for this emergency request.";
  } else if (body.reason.trim().length > 1000) {
    errors.reason = "Request reason cannot exceed 1000 characters.";
  }

  if (body.supportingInfo !== undefined) {
    if (typeof body.supportingInfo !== "string") {
      errors.supportingInfo = "Supporting information must be text.";
    } else if (body.supportingInfo.trim().length > 1500) {
      errors.supportingInfo =
        "Supporting information cannot exceed 1500 characters.";
    }
  }

  if (body.idempotencyKey !== undefined && body.idempotencyKey !== null) {
    if (
      typeof body.idempotencyKey !== "string" ||
      !IDEMPOTENCY_KEY_REGEX.test(body.idempotencyKey.trim())
    ) {
      errors.idempotencyKey =
        "idempotencyKey must be a 12-128 character alphanumeric token.";
    }
  }

  return errors;
}

export function validateVerificationBody(body) {
  const errors = {};

  if (!["passed", "failed"].includes(body.outcome)) {
    errors.outcome = "Verification outcome must be either 'passed' or 'failed'.";
  }

  if (!EMERGENCY_ACCESS_VERIFICATION_METHODS.includes(body.method)) {
    errors.method = `Verification method must be one of: ${EMERGENCY_ACCESS_VERIFICATION_METHODS.join(", ")}.`;
  }

  if (
    typeof body.evidenceSummary !== "string" ||
    body.evidenceSummary.trim().length < 8
  ) {
    errors.evidenceSummary =
      "Provide a concise summary of reviewed verification evidence (minimum 8 characters).";
  } else if (body.evidenceSummary.trim().length > 500) {
    errors.evidenceSummary = "Evidence summary cannot exceed 500 characters.";
  }

  if (body.reviewNotes !== undefined) {
    if (typeof body.reviewNotes !== "string") {
      errors.reviewNotes = "Review notes must be text.";
    } else if (body.reviewNotes.trim().length > 1000) {
      errors.reviewNotes = "Review notes cannot exceed 1000 characters.";
    }
  }

  return errors;
}

export function validateDecisionBody(body) {
  const errors = {};

  if (!EMERGENCY_DECISION_VALUES.includes(body.decision)) {
    errors.decision = "Decision must be 'approve' or 'reject'.";
  }

  if (body.reason !== undefined) {
    if (typeof body.reason !== "string" || body.reason.trim().length > 500) {
      errors.reason = "Decision note cannot exceed 500 characters.";
    }
  }

  return errors;
}

export function validateDisputeOrCancelBody(body) {
  const errors = {};

  if (body.reason !== undefined) {
    if (typeof body.reason !== "string" || body.reason.trim().length > 500) {
      errors.reason = "Reason text cannot exceed 500 characters.";
    }
  }

  return errors;
}

export function validateShareContributionBody(body) {
  const errors = {};

  if (!isValidObjectId(body.sourceShareId)) {
    errors.sourceShareId = "Valid sourceShareId is required.";
  }

  if (!isValidObjectId(body.targetRecipientUserId)) {
    errors.targetRecipientUserId = "Valid targetRecipientUserId is required.";
  }

  if (!Number.isInteger(body.shareIndex) || body.shareIndex < 1) {
    errors.shareIndex = "shareIndex must be a positive integer.";
  }

  if (
    !Number.isInteger(body.targetRecipientKeyVersion) ||
    body.targetRecipientKeyVersion < 1
  ) {
    errors.targetRecipientKeyVersion =
      "targetRecipientKeyVersion must be a positive integer.";
  }

  if (
    typeof body.targetRecipientKeyFingerprint !== "string" ||
    !HEX64_REGEX.test(body.targetRecipientKeyFingerprint.trim())
  ) {
    errors.targetRecipientKeyFingerprint =
      "Valid SHA-256 hex targetRecipientKeyFingerprint is required.";
  }

  const spkiLen = getDecodedBase64ByteLength(body.ephemeralPublicKeySpkiB64);
  if (spkiLen === null || spkiLen < 80 || spkiLen > 256) {
    errors.ephemeralPublicKeySpkiB64 =
      "ephemeralPublicKeySpkiB64 must be a valid Base64 SPKI ECDH P-256 key.";
  }

  const ivLen = getDecodedBase64ByteLength(body.encryptionIV);
  if (ivLen !== 12) {
    errors.encryptionIV = "encryptionIV must be a 96-bit (12-byte) Base64 IV.";
  }

  const cipherLen = getDecodedBase64ByteLength(
    body.encryptedContributionCiphertext
  );
  if (cipherLen === null || cipherLen < 17 || cipherLen > 8192) {
    errors.encryptedContributionCiphertext =
      "encryptedContributionCiphertext must be valid Base64 AES-GCM ciphertext.";
  }

  return errors;
}

function validateGrantEntriesArray(grants, errors) {
  if (!Array.isArray(grants)) {
    errors.grants = "grants must be an array of encrypted DEK grant envelopes.";
    return;
  }
  if (grants.length > 500) {
    errors.grants = "Too many grants in a single sync request (max 500).";
    return;
  }
  const seenAssets = new Set();
  const seenIvs = new Set();
  for (let i = 0; i < grants.length; i += 1) {
    const g = grants[i];
    if (!g || typeof g !== "object") {
      errors.grants = `grants[${i}] must be an object.`;
      return;
    }
    if (!isValidObjectId(g.assetId) || seenAssets.has(String(g.assetId))) {
      errors.grants = `grants[${i}].assetId is invalid or duplicated.`;
      return;
    }
    seenAssets.add(String(g.assetId));

    const wrapLen = getDecodedBase64ByteLength(g.wrappedAssetDek);
    if (wrapLen === null || wrapLen < 48 || wrapLen > 256) {
      errors.grants = `grants[${i}].wrappedAssetDek must be AES-GCM wrapped key material.`;
      return;
    }
    const ivLen = getDecodedBase64ByteLength(g.wrappingIV);
    if (ivLen !== 12) {
      errors.grants = `grants[${i}].wrappingIV must be a 96-bit Base64 IV.`;
      return;
    }
    if (seenIvs.has(g.wrappingIV)) {
      errors.grants = "Every emergency DEK grant must use a distinct 96-bit IV.";
      return;
    }
    seenIvs.add(g.wrappingIV);

    if (!Number.isInteger(g.dekVersion) || g.dekVersion < 1) {
      errors.grants = `grants[${i}].dekVersion must be >= 1.`;
      return;
    }
  }
}

export function validateSyncEmergencyGrantsBody(body) {
  const errors = {};
  if (!Number.isInteger(body.releaseKekVersion) || body.releaseKekVersion < 1) {
    errors.releaseKekVersion = "releaseKekVersion must be a positive integer.";
  }
  if (!Number.isInteger(body.policyVersion) || body.policyVersion < 1) {
    errors.policyVersion = "policyVersion must be a positive integer.";
  }
  validateGrantEntriesArray(body.grants, errors);
  return errors;
}

export function validateRotateReleaseKekAndGrantsBody(body) {
  const errors = {};
  const wrapLen = getDecodedBase64ByteLength(body.wrappedEmergencyReleaseKek);
  if (wrapLen === null || wrapLen < 48 || wrapLen > 256) {
    errors.wrappedEmergencyReleaseKek =
      "wrappedEmergencyReleaseKek must be valid AES-256-GCM wrapped ReleaseKEK ciphertext.";
  }
  const ivLen = getDecodedBase64ByteLength(body.releaseKekIv);
  if (ivLen !== 12) {
    errors.releaseKekIv = "releaseKekIv must be a 96-bit Base64 IV.";
  }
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
  if (!Number.isInteger(body.policyVersion) || body.policyVersion < 1) {
    errors.policyVersion = "policyVersion must be a positive integer.";
  }
  validateGrantEntriesArray(body.grants || [], errors);
  return errors;
}
