import mongoose from "mongoose";
import {
  EMERGENCY_ACCESS_DEFAULT_APPROVAL_THRESHOLD,
  EMERGENCY_ACCESS_DEFAULT_WAITING_DAYS,
} from "../config/security.js";
import DigitalAsset from "../models/DigitalAsset.js";
import EmergencyAccessDecision from "../models/EmergencyAccessDecision.js";
import EmergencyAccessPolicy from "../models/EmergencyAccessPolicy.js";
import EmergencyAccessRequest, {
  ACTIVE_EMERGENCY_REQUEST_STATUSES,
} from "../models/EmergencyAccessRequest.js";
import EmergencyShareContribution from "../models/EmergencyShareContribution.js";
import KeyShareSet from "../models/KeyShareSet.js";
import TrustedContact from "../models/TrustedContact.js";
import User from "../models/User.js";
import Vault from "../models/Vault.js";
import { AppError } from "../utils/AppError.js";
import { recordPhase5AuditEvent } from "./auditLogService.js";
import { MS_PER_DAY } from "./deadMansSwitchService.js";
import {
  notifyEmergencyRequestTerminal,
  notifyRecoveryAuthorized,
  notifyWaitingPeriodStarted,
  processEmergencyAccessNotificationRetries,
  suppressPendingEmergencyAccessNotifications,
} from "./emergencyAccessNotificationService.js";

const CLAIM_LEASE_MS = 60 * 1000;
const DEFAULT_BATCH_LIMIT = 50;

export async function getOrCreateEmergencyAccessPolicy(ownerUserId) {
  return EmergencyAccessPolicy.findOneAndUpdate(
    { ownerUserId },
    {
      $setOnInsert: {
        ownerUserId,
        enabled: false,
        eligibleContactIds: [],
        designatedVerifierContactIds: [],
        approvalThreshold: EMERGENCY_ACCESS_DEFAULT_APPROVAL_THRESHOLD,
        requireIndependentVerification: true,
        waitingPeriodDays: EMERGENCY_ACCESS_DEFAULT_WAITING_DAYS,
        allowDuplicateActiveRequests: false,
        releaseScope: {
          mode: "selected_categories",
          allowedCategories: [],
          allowedAssetIds: [],
          excludedAssetIds: [],
        },
        recoveryInstructions: "",
      },
    },
    {
      upsert: true,
      returnDocument: "after",
      setDefaultsOnInsert: true,
    }
  );
}

/**
 * Builds the strict server-side MongoDB query filter matching ONLY vault assets
 * explicitly allowed by the owner's policy, with excludedAssetIds always enforced.
 * Returns null if zero categories/assets are authorized (never grants blanket access).
 */
export function buildPermittedAssetsMongoQuery({ ownerUserId, policy }) {
  const scope = policy?.releaseScope || {};
  const mode = scope.mode || "selected_categories";
  const allowedCategories = Array.isArray(scope.allowedCategories)
    ? scope.allowedCategories
    : [];
  const excludedIds = (scope.excludedAssetIds || []).map(
    (id) => new mongoose.Types.ObjectId(String(id))
  );
  const excludedSet = new Set(excludedIds.map((id) => String(id)));
  const allowedAssetObjectIds = (scope.allowedAssetIds || [])
    .filter((id) => !excludedSet.has(String(id)))
    .map((id) => new mongoose.Types.ObjectId(String(id)));

  if (mode === "selected_categories") {
    if (allowedCategories.length === 0) return null;
    const query = {
      userId: ownerUserId,
      category: { $in: allowedCategories },
    };
    if (excludedIds.length > 0) {
      query._id = { $nin: excludedIds };
    }
    return query;
  }

  if (mode === "selected_assets") {
    if (allowedAssetObjectIds.length === 0) return null;
    return {
      userId: ownerUserId,
      _id: { $in: allowedAssetObjectIds },
    };
  }

  if (mode === "categories_plus_assets") {
    const branches = [];
    if (allowedCategories.length > 0) {
      branches.push({ category: { $in: allowedCategories } });
    }
    if (allowedAssetObjectIds.length > 0) {
      branches.push({ _id: { $in: allowedAssetObjectIds } });
    }
    if (branches.length === 0) return null;

    const query = {
      userId: ownerUserId,
      $or: branches,
    };
    if (excludedIds.length > 0) {
      query._id = { $nin: excludedIds };
    }
    return query;
  }

  return null;
}

/**
 * Authoritative single-asset policy evaluator checking exclusion overrides first.
 */
export function isAssetPermittedByPolicy(asset, policy) {
  if (!asset || !policy) return false;
  if (String(asset.userId) !== String(policy.ownerUserId)) {
    return false;
  }
  const scope = policy.releaseScope || {};
  const assetIdStr = String(asset._id || asset.id);
  const excludedSet = new Set(
    (scope.excludedAssetIds || []).map((id) => String(id))
  );
  if (excludedSet.has(assetIdStr)) {
    return false;
  }

  const allowedCategories = new Set(scope.allowedCategories || []);
  const allowedAssets = new Set(
    (scope.allowedAssetIds || []).map((id) => String(id))
  );
  const mode = scope.mode || "selected_categories";

  if (mode === "selected_categories") {
    return allowedCategories.has(asset.category);
  }
  if (mode === "selected_assets") {
    return allowedAssets.has(assetIdStr);
  }
  if (mode === "categories_plus_assets") {
    return allowedCategories.has(asset.category) || allowedAssets.has(assetIdStr);
  }
  return false;
}

/**
 * Evaluates whether a contact remains an active, distinct authorized verifier
 * under the current emergency access policy.
 */
export function isVerifierContactAuthorizedForRequest({
  verifierContact,
  request,
  policy,
}) {
  if (!verifierContact || verifierContact.status !== "active") {
    return false;
  }
  if (
    String(verifierContact.contactUserId) === String(request.requesterUserId)
  ) {
    return false;
  }
  const contactIdStr = String(verifierContact._id);
  const designated = (policy?.designatedVerifierContactIds || []).map((id) =>
    String(id)
  );
  if (designated.length > 0) {
    return designated.includes(contactIdStr);
  }
  const eligible = (policy?.eligibleContactIds || []).map((id) => String(id));
  return eligible.includes(contactIdStr);
}

export function computeEffectiveWaitingDeadline(request, policy) {
  if (!request?.waitingPeriodStartedAt) return null;
  const effectiveDays = Math.max(
    Number(request.waitingPeriodDays || 1),
    Number(policy?.waitingPeriodDays || 1)
  );
  const computedMs =
    request.waitingPeriodStartedAt.getTime() + effectiveDays * MS_PER_DAY;
  const storedMs = request.waitingPeriodEndsAt
    ? request.waitingPeriodEndsAt.getTime()
    : 0;
  return new Date(Math.max(computedMs, storedMs));
}

/**
 * Re-evaluates all active requests whenever emergency policy, verifier contacts,
 * contact eligibility, ReleaseKEK, or share sets change. Prevents stale snapshots,
 * extended deadlines, removed verifiers, or legacy share sets from bypassing policy.
 */
export async function reevaluateActiveRequestsForOwner(
  ownerUserId,
  {
    actorUserId = ownerUserId,
    reason = "Emergency policy or contact eligibility changed.",
    now = new Date(),
  } = {}
) {
  const [policy, activeContacts, activeRequests] = await Promise.all([
    EmergencyAccessPolicy.findOne({ ownerUserId }),
    TrustedContact.find({ ownerUserId, status: "active" }),
    EmergencyAccessRequest.find({
      ownerUserId,
      status: { $in: ACTIVE_EMERGENCY_REQUEST_STATUSES },
    }),
  ]);

  if (activeRequests.length === 0) {
    return { updatedCount: 0, demotedCount: 0 };
  }

  const activeContactById = new Map(
    activeContacts.map((c) => [String(c._id), c])
  );
  let updatedCount = 0;
  let demotedCount = 0;

  for (const request of activeRequests) {
    let dirty = false;
    let mustDemoteToPending = false;
    let mustDemoteToWaiting = false;

    const effectiveWaitingDays = Math.max(
      Number(request.waitingPeriodDays || 1),
      Number(policy?.waitingPeriodDays || 1)
    );
    if (request.waitingPeriodDays !== effectiveWaitingDays) {
      request.waitingPeriodDays = effectiveWaitingDays;
      dirty = true;
    }

    if (policy) {
      request.requiredApprovalThreshold = policy.approvalThreshold;
      dirty = true;
    }

    // Check verifier eligibility (Audit Finding 3)
    if (request.verification?.status === "verified") {
      const reviewerContact = request.verification.reviewerContactId
        ? activeContactById.get(String(request.verification.reviewerContactId))
        : null;
      if (
        !isVerifierContactAuthorizedForRequest({
          verifierContact: reviewerContact,
          request,
          policy,
        })
      ) {
        request.verification = {
          status: "pending",
          outcome: "pending",
          method: null,
          evidenceSummary: "",
          reviewNotes: "",
          reviewerUserId: null,
          reviewerContactId: null,
          reviewerRole: null,
          reviewedAt: null,
          legallyConclusive: false,
        };
        dirty = true;
        mustDemoteToPending = true;
      }
    }

    // Recompute live approval/rejection counts against active policy & contacts
    const activeEligibleIdSet = new Set(
      (policy?.eligibleContactIds || []).map((id) => String(id))
    );
    await EmergencyAccessDecision.deleteMany({
      requestId: request._id,
      trustedContactId: { $nin: Array.from(activeEligibleIdSet) },
    });

    const { approvalsCount, rejectionsCount } = await computeLiveDecisionCounts({
      request,
      policy,
    });
    if (
      request.approvalsCount !== approvalsCount ||
      request.rejectionsCount !== rejectionsCount
    ) {
      request.approvalsCount = approvalsCount;
      request.rejectionsCount = rejectionsCount;
      dirty = true;
    }

    const reqContact = activeContactById.get(String(request.requesterContactId));
    const requesterValid = Boolean(
      reqContact &&
        (policy?.eligibleContactIds || []).some(
          (id) => String(id) === String(reqContact._id)
        )
    );

    const requiredThreshold = Math.max(
      request.requiredApprovalThreshold,
      policy?.approvalThreshold || 1
    );

    // Waiting-period recalculation (Audit Finding 2)
    if (
      (request.status === "waiting_period" ||
        request.status === "recovery_authorized") &&
      request.waitingPeriodStartedAt
    ) {
      const effectiveEndsAt = computeEffectiveWaitingDeadline(request, policy);
      if (
        effectiveEndsAt &&
        (!request.waitingPeriodEndsAt ||
          effectiveEndsAt.getTime() > request.waitingPeriodEndsAt.getTime())
      ) {
        request.waitingPeriodEndsAt = effectiveEndsAt;
        dirty = true;
        if (
          request.status === "recovery_authorized" &&
          now.getTime() < effectiveEndsAt.getTime()
        ) {
          mustDemoteToWaiting = true;
        }
      }
    }

    if (
      request.status === "waiting_period" ||
      request.status === "recovery_authorized"
    ) {
      if (
        !policy?.enabled ||
        !requesterValid ||
        request.verification?.status !== "verified" ||
        rejectionsCount > 0 ||
        approvalsCount < requiredThreshold
      ) {
        mustDemoteToPending = true;
      }
    }

    if (mustDemoteToPending) {
      request.status = "pending_review";
      request.waitingPeriodStartedAt = null;
      request.waitingPeriodEndsAt = null;
      request.waitingPeriodCompletedAt = null;
      request.recoveryAuthorizedAt = null;
      request.boundShareSetId = null;
      request.boundShareTargetType = null;
      request.boundVaultKeyVersion = null;
      request.boundReleaseKekVersion = null;
      request.boundPolicyVersion = null;
      request.processingLockUntil = null;
      dirty = true;
      demotedCount += 1;
      await EmergencyShareContribution.deleteMany({ requestId: request._id });
    } else if (mustDemoteToWaiting) {
      request.status = "waiting_period";
      request.waitingPeriodCompletedAt = null;
      request.recoveryAuthorizedAt = null;
      request.processingLockUntil = null;
      dirty = true;
      demotedCount += 1;
      await EmergencyShareContribution.deleteMany({ requestId: request._id });
    }

    if (dirty) {
      await request.save();
      updatedCount += 1;
      await recordPhase5AuditEvent({
        ownerUserId,
        actorUserId,
        actorRole: "owner",
        eventType: "EMERGENCY_REQUEST_REEVALUATED",
        targetEmergencyRequestId: request._id,
        outcome: "success",
        details: `${reason} Re-evaluated request status -> ${request.status}.`,
      }).catch(() => {});
    }
  }

  return { updatedCount, demotedCount };
}

/**
 * Computes authoritative distinct active non-requester approval & rejection counts directly from DB.
 */
export async function computeLiveDecisionCounts({ request, policy }) {
  const eligibleSet = new Set(
    [
      ...(policy?.eligibleContactIds || []),
      ...(request?.eligibleContactIdsSnapshot || []),
    ].map((id) => String(id))
  );

  // If current policy restricts eligible contacts, enforce intersection with policy.eligibleContactIds
  const activePolicyEligibleSet = new Set(
    (policy?.eligibleContactIds || []).map((id) => String(id))
  );

  const decisions = await EmergencyAccessDecision.find({
    requestId: request._id,
    ownerUserId: request.ownerUserId,
  });

  if (decisions.length === 0) {
    return { approvalsCount: 0, rejectionsCount: 0, decisions: [] };
  }

  const activeContacts = await TrustedContact.find({
    _id: { $in: decisions.map((d) => d.trustedContactId) },
    ownerUserId: request.ownerUserId,
    status: "active",
  });
  const activeContactById = new Map(
    activeContacts.map((c) => [String(c._id), c])
  );

  let approvalsCount = 0;
  let rejectionsCount = 0;
  const seenVoters = new Set();

  for (const decision of decisions) {
    const voterKey = String(decision.voterUserId);
    if (seenVoters.has(voterKey)) continue;
    if (voterKey === String(request.requesterUserId)) continue;

    const contact = activeContactById.get(String(decision.trustedContactId));
    if (!contact || String(contact.contactUserId) !== voterKey) continue;

    const contactKey = String(contact._id);
    if (!eligibleSet.has(contactKey) || !activePolicyEligibleSet.has(contactKey)) {
      continue;
    }

    seenVoters.add(voterKey);
    if (decision.decision === "approve") {
      approvalsCount += 1;
    } else if (decision.decision === "reject") {
      rejectionsCount += 1;
    }
  }

  return { approvalsCount, rejectionsCount, decisions };
}

/**
 * Atomically promotes a pending request to "waiting_period" only when ALL
 * pre-waiting prerequisites are satisfied:
 *  - policy is enabled
 *  - independent verification is passed ("verified") by a non-requester
 *  - live distinct eligible approvals >= required threshold and zero rejections
 */
export async function maybeStartWaitingPeriod({
  requestId,
  now = new Date(),
}) {
  const request = await EmergencyAccessRequest.findById(requestId);
  if (!request || request.status !== "pending_review") {
    return { started: false, request };
  }

  const policy = await EmergencyAccessPolicy.findOne({
    ownerUserId: request.ownerUserId,
  });
  if (!policy || !policy.enabled) {
    return { started: false, request };
  }

  if (
    request.verification?.status !== "verified" ||
    request.verification?.outcome !== "passed" ||
    !request.verification?.reviewerUserId ||
    String(request.verification.reviewerUserId) ===
      String(request.requesterUserId)
  ) {
    return { started: false, request };
  }

  const { approvalsCount, rejectionsCount } = await computeLiveDecisionCounts({
    request,
    policy,
  });
  const required = Math.max(
    request.requiredApprovalThreshold,
    policy.approvalThreshold
  );

  if (rejectionsCount > 0 || approvalsCount < required) {
    await EmergencyAccessRequest.updateOne(
      { _id: request._id, status: "pending_review" },
      { $set: { approvalsCount, rejectionsCount } }
    );
    return {
      started: false,
      request: await EmergencyAccessRequest.findById(request._id),
    };
  }

  const [activeShareSet, reviewerContact] = await Promise.all([
    KeyShareSet.findOne({
      ownerUserId: request.ownerUserId,
      status: "active",
      shareTargetType: "emergency_release_kek",
    }),
    request.verification?.reviewerContactId
      ? TrustedContact.findOne({
          _id: request.verification.reviewerContactId,
          ownerUserId: request.ownerUserId,
          status: "active",
        })
      : null,
  ]);

  if (
    request.verification?.status !== "verified" ||
    request.verification?.outcome !== "passed" ||
    !request.verification?.reviewerUserId ||
    !isVerifierContactAuthorizedForRequest({
      verifierContact: reviewerContact,
      request,
      policy,
    })
  ) {
    return { started: false, request };
  }

  const effectiveWaitingDays = Math.max(
    Number(request.waitingPeriodDays || 1),
    Number(policy.waitingPeriodDays || 1)
  );
  const waitingEndsAt = new Date(
    now.getTime() + effectiveWaitingDays * MS_PER_DAY
  );

  const promoted = await EmergencyAccessRequest.findOneAndUpdate(
    {
      _id: request._id,
      status: "pending_review",
      "verification.status": "verified",
      "verification.outcome": "passed",
    },
    {
      $set: {
        status: "waiting_period",
        waitingPeriodDays: effectiveWaitingDays,
        approvalsCount,
        rejectionsCount,
        waitingPeriodStartedAt: now,
        waitingPeriodEndsAt: waitingEndsAt,
        boundShareSetId: activeShareSet?._id || null,
        boundShareTargetType: activeShareSet ? "emergency_release_kek" : null,
        boundVaultKeyVersion: activeShareSet?.vaultKeyVersion || null,
        boundReleaseKekVersion: activeShareSet?.releaseKekVersion || null,
        boundPolicyVersion: policy.policyVersion || 1,
      },
    },
    { returnDocument: "after" }
  );

  if (!promoted) {
    return {
      started: false,
      request: await EmergencyAccessRequest.findById(request._id),
    };
  }

  await recordPhase5AuditEvent({
    ownerUserId: promoted.ownerUserId,
    actorUserId: promoted.ownerUserId,
    actorRole: "system",
    eventType: "EMERGENCY_WAITING_PERIOD_STARTED",
    targetEmergencyRequestId: promoted._id,
    targetShareSetId: promoted.boundShareSetId,
    outcome: "success",
    details: `Verification passed and ${approvalsCount}/${required} approvals reached. Mandatory ${promoted.waitingPeriodDays}-day waiting period ends ${waitingEndsAt.toISOString()}.`,
  }).catch(() => {});

  const ownerUser = await User.findById(promoted.ownerUserId).select(
    "name email accountStatus emailVerified"
  );
  await notifyWaitingPeriodStarted({
    ownerUser,
    policy,
    request: promoted,
    now,
  });

  return { started: true, request: promoted };
}

/**
 * Authoritative gate checking EVERY authorization prerequisite on the backend
 * before any Shamir share contribution, recovery session unlock, or asset access.
 * Never trusts client flags or cached completion booleans.
 */
export async function verifyRecoveryPrerequisites({
  requestId,
  now = new Date(),
  promoteIfWaitingExpired = false,
  readOnly = false,
}) {
  let request = await EmergencyAccessRequest.findById(requestId);
  if (!request) {
    throw new AppError("Emergency access request not found.", 404, {
      code: "EMERGENCY_REQUEST_NOT_FOUND",
    });
  }

  if (
    ["cancelled", "rejected", "disputed"].includes(request.status)
  ) {
    throw new AppError(
      `This emergency access request is ${request.status} and cannot proceed to key recovery.`,
      409,
      { code: "EMERGENCY_REQUEST_NOT_ACTIVE" }
    );
  }

  const [policy, vault, requesterContact, activeEmergencyShareSet, legacyAssetsRemaining] =
    await Promise.all([
      EmergencyAccessPolicy.findOne({ ownerUserId: request.ownerUserId }),
      Vault.findOne({ userId: request.ownerUserId }),
      TrustedContact.findOne({
        _id: request.requesterContactId,
        ownerUserId: request.ownerUserId,
        status: "active",
      }),
      KeyShareSet.findOne({
        ownerUserId: request.ownerUserId,
        status: "active",
        shareTargetType: "emergency_release_kek",
      }),
      DigitalAsset.countDocuments({
        userId: request.ownerUserId,
        $or: [
          { keyFormatVersion: { $ne: 2 } },
          { migrationState: { $in: ["in_progress", "committed_unverified"] } },
        ],
      }),
    ]);

  if (!policy || !policy.enabled) {
    throw new AppError(
      "Owner emergency access policy is disabled.",
      403,
      { code: "EMERGENCY_POLICY_DISABLED" }
    );
  }

  if (!vault) {
    throw new AppError("Owner vault not initialized.", 404, {
      code: "VAULT_NOT_INITIALIZED",
    });
  }

  if (!vault.wrappedEmergencyReleaseKek || !vault.releaseKekVersion) {
    throw new AppError(
      "Owner vault has not initialized an Emergency ReleaseKEK for v2 cryptographic isolation.",
      409,
      { code: "RELEASE_KEK_NOT_INITIALIZED" }
    );
  }

  if (vault.releaseKekRotationRequired) {
    throw new AppError(
      "Emergency scope changed after an asset exclusion; owner must rotate ReleaseKEK and re-sync grants before recovery can proceed.",
      409,
      { code: "RELEASE_KEK_ROTATION_REQUIRED" }
    );
  }

  if (legacyAssetsRemaining > 0) {
    throw new AppError(
      "Owner vault still has unmigrated or unverified legacy v1 assets. Selective recovery requires complete v2 DEK migration.",
      409,
      { code: "LEGACY_ASSETS_MIGRATION_REQUIRED" }
    );
  }

  if (
    !requesterContact ||
    !policy.eligibleContactIds.some(
      (id) => String(id) === String(requesterContact._id)
    )
  ) {
    throw new AppError(
      "Requesting contact is no longer active or eligible under policy.",
      403,
      { code: "REQUESTER_NO_LONGER_ELIGIBLE" }
    );
  }

  const reviewerContact = request.verification?.reviewerContactId
    ? await TrustedContact.findOne({
        _id: request.verification.reviewerContactId,
        ownerUserId: request.ownerUserId,
        status: "active",
      })
    : null;

  if (
    request.verification?.status !== "verified" ||
    request.verification?.outcome !== "passed" ||
    !request.verification?.reviewerUserId ||
    !isVerifierContactAuthorizedForRequest({
      verifierContact: reviewerContact,
      request,
      policy,
    })
  ) {
    throw new AppError(
      "Independent verification has not passed or verifier is no longer eligible under policy.",
      403,
      { code: "INDEPENDENT_VERIFICATION_REQUIRED" }
    );
  }

  const { approvalsCount, rejectionsCount } = await computeLiveDecisionCounts({
    request,
    policy,
  });
  const required = Math.max(
    request.requiredApprovalThreshold,
    policy.approvalThreshold
  );

  if (rejectionsCount > 0) {
    throw new AppError(
      "Request has an active rejection and cannot proceed to recovery.",
      409,
      { code: "REQUEST_REJECTED" }
    );
  }

  if (approvalsCount < required) {
    throw new AppError(
      `Approval threshold not met (${approvalsCount}/${required} distinct approvals).`,
      403,
      { code: "APPROVAL_THRESHOLD_NOT_MET" }
    );
  }

  if (
    request.status === "pending_review" ||
    !request.waitingPeriodEndsAt ||
    !request.waitingPeriodStartedAt
  ) {
    throw new AppError(
      "Waiting period has not been initiated or completed.",
      403,
      { code: "WAITING_PERIOD_ACTIVE" }
    );
  }

  const effectiveWaitingEndsAt = computeEffectiveWaitingDeadline(request, policy);
  if (now.getTime() < effectiveWaitingEndsAt.getTime()) {
    throw new AppError(
      `Waiting period remains active until ${effectiveWaitingEndsAt.toISOString()}.`,
      403,
      { code: "WAITING_PERIOD_ACTIVE" }
    );
  }

  // Strictly require an active ReleaseKEK ShareSet — never accept legacy vault_master_key shares
  const activeShareSet = activeEmergencyShareSet;
  if (!activeShareSet) {
    const legacyVmkSetExists = await KeyShareSet.exists({
      ownerUserId: request.ownerUserId,
      status: "active",
      $or: [
        { shareTargetType: "vault_master_key" },
        { shareTargetType: { $exists: false } },
      ],
    });
    if (legacyVmkSetExists) {
      throw new AppError(
        "Legacy global-VMK ShareSets cannot be used for selective Phase 7 emergency recovery. Owner must generate an emergency_release_kek share set.",
        409,
        { code: "LEGACY_VMK_SHARE_SET_FORBIDDEN" }
      );
    }
    throw new AppError(
      "No active ReleaseKEK Shamir ShareSet is available for this vault.",
      409,
      { code: "SHARE_SET_NOT_ACTIVE" }
    );
  }

  if (activeShareSet.shareTargetType !== "emergency_release_kek") {
    throw new AppError(
      "Only emergency_release_kek ShareSets are accepted for Phase 7 emergency recovery.",
      409,
      { code: "LEGACY_VMK_SHARE_SET_FORBIDDEN" }
    );
  }

  if (
    request.boundShareSetId &&
    String(request.boundShareSetId) !== String(activeShareSet._id)
  ) {
    throw new AppError(
      "The Shamir share set bound to this request was revoked or superseded.",
      409,
      { code: "SHARE_SET_REVOKED_OR_CHANGED" }
    );
  }

  if (
    activeShareSet.releaseKekVersion !== vault.releaseKekVersion ||
    (request.boundReleaseKekVersion &&
      request.boundReleaseKekVersion !== vault.releaseKekVersion)
  ) {
    throw new AppError(
      "Active Emergency ShareSet ReleaseKEK version is stale after rotation.",
      409,
      { code: "RELEASE_KEK_VERSION_MISMATCH" }
    );
  }

  // Note: Vault.keyVersion tracks owner Vault Passphrase rewrap iterations, which keep the
  // same underlying VMK and ReleaseKEK. Emergency ReleaseKEK share sets bind creation-time
  // vaultKeyVersion inside ECIES AAD and remain valid across passphrase rotations as long as
  // ReleaseKEK version and active ShareSet status match.

  if (request.status === "waiting_period" && !readOnly) {
    if (!promoteIfWaitingExpired) {
      throw new AppError(
        "Waiting period has not finalized recovery authorization yet.",
        403,
        { code: "WAITING_PERIOD_NOT_FINALIZED" }
      );
    }

    const updated = await EmergencyAccessRequest.findOneAndUpdate(
      {
        _id: request._id,
        status: "waiting_period",
        waitingPeriodEndsAt: { $lte: now },
      },
      {
        $set: {
          status: "recovery_authorized",
          waitingPeriodDays: Math.max(
            request.waitingPeriodDays,
            policy.waitingPeriodDays
          ),
          waitingPeriodEndsAt: effectiveWaitingEndsAt,
          boundShareSetId: request.boundShareSetId || activeShareSet._id,
          boundShareTargetType: "emergency_release_kek",
          boundVaultKeyVersion:
            request.boundVaultKeyVersion || activeShareSet.vaultKeyVersion,
          boundReleaseKekVersion:
            request.boundReleaseKekVersion || activeShareSet.releaseKekVersion,
          boundPolicyVersion: request.boundPolicyVersion || policy.policyVersion || 1,
          waitingPeriodCompletedAt: now,
          recoveryAuthorizedAt: now,
          processingLockUntil: null,
        },
      },
      { returnDocument: "after" }
    );

    if (updated) {
      request = updated;
      await Promise.all([
        recordPhase5AuditEvent({
          ownerUserId: updated.ownerUserId,
          actorUserId: updated.ownerUserId,
          actorRole: "system",
          eventType: "EMERGENCY_WAITING_PERIOD_COMPLETED",
          targetEmergencyRequestId: updated._id,
          targetShareSetId: activeShareSet._id,
          outcome: "success",
          details: "Mandatory waiting period expired without owner cancellation or dispute.",
        }),
        recordPhase5AuditEvent({
          ownerUserId: updated.ownerUserId,
          actorUserId: updated.ownerUserId,
          actorRole: "system",
          eventType: "EMERGENCY_RECOVERY_AUTHORIZED",
          targetEmergencyRequestId: updated._id,
          targetShareSetId: activeShareSet._id,
          outcome: "success",
          details: `Controlled ReleaseKEK Shamir recovery authorized against active share set (${activeShareSet.threshold}-of-${activeShareSet.totalShares}, ReleaseKEK v${activeShareSet.releaseKekVersion}).`,
        }),
      ]).catch(() => {});

      const ownerUser = await User.findById(updated.ownerUserId).select(
        "name email accountStatus emailVerified"
      );
      await notifyRecoveryAuthorized({
        ownerUser,
        policy,
        request: updated,
        now,
      });
    } else {
      request = await EmergencyAccessRequest.findById(requestId);
      if (!request || request.status !== "recovery_authorized") {
        throw new AppError(
          "Emergency access request cannot finalize authorization.",
          409,
          { code: "EMERGENCY_REQUEST_NOT_ACTIVE" }
        );
      }
    }
  }

  return {
    request,
    policy,
    vault,
    activeShareSet,
    requesterContact,
    approvalsCount,
  };
}

/**
 * Non-mutating prerequisite check used by getRequestDetail (Audit Finding 4) so
 * stale instructions or contribution flags are never exposed when prerequisites fail.
 */
export async function evaluateRecoveryReadinessSnapshot({ requestId, now = new Date() }) {
  try {
    const res = await verifyRecoveryPrerequisites({
      requestId,
      now,
      promoteIfWaitingExpired: false,
      readOnly: true,
    });
    return { ready: true, ...res };
  } catch (err) {
    return { ready: false, reasonCode: err?.code || "NOT_READY", reason: err?.message || "" };
  }
}

/**
 * Transitions an active request into a terminal cancelled/disputed/rejected state
 * atomically, clearing singleActiveLock and suppressing pending outbound notifications.
 */
export async function finalizeTerminalEmergencyRequest({
  request,
  targetStatus,
  actorUserId,
  actorRole,
  reason,
  auditEventType,
  auditDetails,
  notifyActionType = null,
  now = new Date(),
}) {
  if (!ACTIVE_EMERGENCY_REQUEST_STATUSES.includes(request.status)) {
    throw new AppError(
      `This emergency access request is already ${request.status}.`,
      409,
      { code: "EMERGENCY_REQUEST_ALREADY_TERMINAL" }
    );
  }

  const setUpdate = {
    status: targetStatus,
    singleActiveLock: null,
    processingLockUntil: null,
  };

  if (targetStatus === "cancelled") {
    setUpdate.cancelledByUserId = actorUserId;
    setUpdate.cancellationReason = reason;
    setUpdate.cancelledAt = now;
  } else if (targetStatus === "disputed") {
    setUpdate.disputedByUserId = actorUserId;
    setUpdate.disputedByRole = actorRole;
    setUpdate.disputeReason = reason;
    setUpdate.disputedAt = now;
  } else if (targetStatus === "rejected") {
    setUpdate.rejectedReason = reason;
    setUpdate.rejectedAt = now;
  }

  const updated = await EmergencyAccessRequest.findOneAndUpdate(
    {
      _id: request._id,
      status: { $in: ACTIVE_EMERGENCY_REQUEST_STATUSES },
    },
    { $set: setUpdate },
    { returnDocument: "after" }
  );

  if (!updated) {
    throw new AppError(
      "Emergency access request was already updated concurrently.",
      409,
      { code: "EMERGENCY_REQUEST_CONFLICT" }
    );
  }

  await Promise.all([
    suppressPendingEmergencyAccessNotifications({
      ownerUserId: updated.ownerUserId,
      requestId: updated._id,
    }),
    EmergencyShareContribution.deleteMany({ requestId: updated._id }),
    recordPhase5AuditEvent({
      ownerUserId: updated.ownerUserId,
      actorUserId,
      actorRole,
      eventType: auditEventType,
      targetEmergencyRequestId: updated._id,
      outcome: "success",
      details: auditDetails,
    }),
  ]).catch(() => {});

  if (notifyActionType) {
    const [ownerUser, policy] = await Promise.all([
      User.findById(updated.ownerUserId).select("name email accountStatus emailVerified"),
      EmergencyAccessPolicy.findOne({ ownerUserId: updated.ownerUserId }),
    ]);
    await notifyEmergencyRequestTerminal({
      ownerUser,
      policy,
      request: updated,
      actionType: notifyActionType,
      now,
    });
  }

  return updated;
}

/**
 * Bounded idempotent background sweep processing expired waiting periods and
 * Phase 7 notification retries without bypassing cancellation, dispute, or verification checks.
 */
export async function runEmergencyAccessTick({
  now = new Date(),
  batchLimit = DEFAULT_BATCH_LIMIT,
} = {}) {
  let authorizedCount = 0;

  for (let i = 0; i < batchLimit; i += 1) {
    const claimed = await EmergencyAccessRequest.findOneAndUpdate(
      {
        status: "waiting_period",
        waitingPeriodEndsAt: { $lte: now },
        $or: [
          { processingLockUntil: null },
          { processingLockUntil: { $lt: now } },
        ],
      },
      {
        $set: {
          processingLockUntil: new Date(now.getTime() + CLAIM_LEASE_MS),
        },
      },
      {
        sort: { waitingPeriodEndsAt: 1 },
        returnDocument: "after",
      }
    );

    if (!claimed) break;

    try {
      await verifyRecoveryPrerequisites({
        requestId: claimed._id,
        now,
        promoteIfWaitingExpired: true,
      });
      authorizedCount += 1;
    } catch {
      // Preconditions failed (disabled policy, revoked share set, or insufficient approvals);
      // clear lease safely so waiting_period cannot authorize until valid.
      await EmergencyAccessRequest.updateOne(
        { _id: claimed._id, status: "waiting_period" },
        { $set: { processingLockUntil: null } }
      ).catch(() => {});
    }
  }

  const retries = await processEmergencyAccessNotificationRetries({
    now,
    batchLimit,
  });

  return {
    authorizedCount,
    ...retries,
  };
}
