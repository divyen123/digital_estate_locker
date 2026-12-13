import DigitalAsset, {
  DIGITAL_ASSET_CATEGORIES,
} from "../models/DigitalAsset.js";
import EmergencyAccessDecision from "../models/EmergencyAccessDecision.js";
import EmergencyAccessPolicy from "../models/EmergencyAccessPolicy.js";
import EmergencyAccessRequest, {
  ACTIVE_EMERGENCY_REQUEST_STATUSES,
} from "../models/EmergencyAccessRequest.js";
import EmergencyAssetKeyGrant from "../models/EmergencyAssetKeyGrant.js";
import EmergencyReview from "../models/EmergencyReview.js";
import EmergencyShareContribution from "../models/EmergencyShareContribution.js";
import EncryptedKeyShare from "../models/EncryptedKeyShare.js";
import KeyShareSet from "../models/KeyShareSet.js";
import RecipientPublicKey from "../models/RecipientPublicKey.js";
import RecoveryConfiguration from "../models/RecoveryConfiguration.js";
import TrustedContact from "../models/TrustedContact.js";
import TrustedContactAuditLog from "../models/TrustedContactAuditLog.js";
import User from "../models/User.js";
import Vault from "../models/Vault.js";
import VaultFile from "../models/VaultFile.js";
import {
  EMERGENCY_ACCESS_MAX_APPROVAL_THRESHOLD,
  EMERGENCY_ACCESS_MIN_APPROVAL_THRESHOLD,
  EMERGENCY_ACCESS_RELEASE_MODES,
  EMERGENCY_ACCESS_VERIFICATION_METHODS,
  EMERGENCY_ACCESS_WAITING_PERIODS_DAYS,
} from "../config/security.js";
import { recordPhase5AuditEvent } from "../services/auditLogService.js";
import { invalidateActiveShareSet } from "../services/phase5LifecycleService.js";
import {
  notifyEmergencyRequestCreated,
  notifyVerificationUpdated,
} from "../services/emergencyAccessNotificationService.js";
import {
  buildPermittedAssetsMongoQuery,
  computeLiveDecisionCounts,
  evaluateRecoveryReadinessSnapshot,
  finalizeTerminalEmergencyRequest,
  getOrCreateEmergencyAccessPolicy,
  isAssetPermittedByPolicy,
  isVerifierContactAuthorizedForRequest,
  maybeStartWaitingPeriod,
  reevaluateActiveRequestsForOwner,
  verifyRecoveryPrerequisites,
} from "../services/emergencyAccessService.js";
import { AppError } from "../utils/AppError.js";
import { isValidObjectId } from "../utils/validators.js";

const LEGAL_INHERITANCE_NOTICE =
  "Important Legal Notice: Authorized emergency recovery grants controlled technical access to permitted encrypted estate records only. It does NOT transfer legal ownership of bank accounts, subscriptions, financial accounts, domains, or third-party services.";

/**
 * Factory creating Phase 7 Emergency Access policy, request initiation,
 * independent verification, multi-party approval/rejection, dispute/cancellation,
 * controlled Shamir share contribution, and policy-filtered vault access handlers.
 */
export function createEmergencyAccessController({ vaultStorage }) {
  async function loadRequestAccessContext(requestId, userId) {
    const request = await EmergencyAccessRequest.findById(requestId);
    if (!request) {
      throw new AppError("Emergency access request not found.", 404, {
        code: "EMERGENCY_REQUEST_NOT_FOUND",
      });
    }

    const policy = await EmergencyAccessPolicy.findOne({
      ownerUserId: request.ownerUserId,
    });
    const isOwner = String(request.ownerUserId) === String(userId);

    if (isOwner) {
      return {
        request,
        policy,
        isOwner: true,
        contact: null,
      };
    }

    const contact = await TrustedContact.findOne({
      ownerUserId: request.ownerUserId,
      contactUserId: userId,
      status: "active",
    });

    if (!contact) {
      throw new AppError("Emergency access request not found.", 404, {
        code: "EMERGENCY_REQUEST_NOT_FOUND",
      });
    }

    const contactIdStr = String(contact._id);
    const inSnapshot = (request.eligibleContactIdsSnapshot || []).some(
      (id) => String(id) === contactIdStr
    );
    const inPolicyEligible = (policy?.eligibleContactIds || []).some(
      (id) => String(id) === contactIdStr
    );
    const inPolicyVerifiers = (policy?.designatedVerifierContactIds || []).some(
      (id) => String(id) === contactIdStr
    );

    if (!inSnapshot && !inPolicyEligible && !inPolicyVerifiers) {
      throw new AppError("Emergency access request not found.", 404, {
        code: "EMERGENCY_REQUEST_NOT_FOUND",
      });
    }

    return {
      request,
      policy,
      isOwner: false,
      contact,
    };
  }

  function isVerifierAuthorized({ policy, request, contact }) {
    return isVerifierContactAuthorizedForRequest({
      verifierContact: contact,
      request,
      policy,
    });
  }

  function isDecisionContactAuthorized({ policy, request, contact }) {
    if (!contact || contact.status !== "active") return false;
    if (String(contact.contactUserId) === String(request.requesterUserId)) {
      return false;
    }
    const contactIdStr = String(contact._id);
    const inPolicy = (policy?.eligibleContactIds || []).some(
      (id) => String(id) === contactIdStr
    );
    const inSnapshot = (request.eligibleContactIdsSnapshot || []).some(
      (id) => String(id) === contactIdStr
    );
    return inPolicy && inSnapshot;
  }

  // =========================================================================
  // 1. OWNER POLICY CONFIGURATION
  // =========================================================================

  async function getPolicyOverview(req, res, next) {
    try {
      const [
        policy,
        vault,
        recoveryConfig,
        activeEmergencyShareSet,
        legacyVmkShareSet,
        contacts,
        assets,
        activeGrants,
        auditLogs,
      ] = await Promise.all([
        getOrCreateEmergencyAccessPolicy(req.user._id),
        Vault.findOne({ userId: req.user._id }),
        RecoveryConfiguration.findOne({ ownerUserId: req.user._id }),
        KeyShareSet.findOne({
          ownerUserId: req.user._id,
          status: "active",
          shareTargetType: "emergency_release_kek",
        }),
        KeyShareSet.findOne({
          ownerUserId: req.user._id,
          status: "active",
          $or: [
            { shareTargetType: "vault_master_key" },
            { shareTargetType: { $exists: false } },
          ],
        }),
        TrustedContact.find({
          ownerUserId: req.user._id,
          status: "active",
        }).sort({ displayName: 1 }),
        DigitalAsset.find({ userId: req.user._id })
          .sort({ updatedAt: -1 })
          .limit(500),
        EmergencyAssetKeyGrant.find({
          ownerUserId: req.user._id,
          status: "active",
        }),
        TrustedContactAuditLog.find({
          ownerUserId: req.user._id,
          eventType: {
            $regex: /^(EMERGENCY_|RELEASE_KEK_|VAULT_ASSET_MIGRATED)/,
          },
        })
          .sort({ createdAt: -1 })
          .limit(35),
      ]);

      const currentReleaseVersion = vault?.releaseKekVersion || 0;
      const currentPolicyVersion = policy.policyVersion || 1;

      let v1RemainingCount = 0;
      let committedUnverifiedCount = 0;
      let v2VerifiedCount = 0;

      const alignedGrantByAssetId = new Map();
      const staleGrantAssetIds = [];
      for (const grant of activeGrants) {
        const isAligned =
          currentReleaseVersion >= 1 &&
          grant.releaseKekVersion === currentReleaseVersion &&
          grant.policyVersion === currentPolicyVersion;
        if (isAligned) {
          alignedGrantByAssetId.set(String(grant.assetId), grant);
        } else {
          staleGrantAssetIds.push(String(grant.assetId));
        }
      }

      const permittedAssets = [];
      const assetsMissingGrantIds = [];
      const activeGrantedAssetIds = [];

      for (const asset of assets) {
        if ((asset.keyFormatVersion || 1) !== 2) {
          v1RemainingCount += 1;
        } else if (asset.migrationState === "committed_unverified") {
          committedUnverifiedCount += 1;
        } else {
          v2VerifiedCount += 1;
        }

        if (isAssetPermittedByPolicy(asset, policy)) {
          permittedAssets.push(asset);
          const aligned = alignedGrantByAssetId.get(String(asset._id));
          if (aligned && (asset.keyFormatVersion || 1) === 2) {
            activeGrantedAssetIds.push(String(asset._id));
          } else {
            assetsMissingGrantIds.push(String(asset._id));
          }
        }
      }

      return res.status(200).json({
        success: true,
        policy: policy.toSafeObject(),
        vaultInitialized: Boolean(vault),
        vaultEncryption: vault
          ? {
              encryptionSchemaVersion: vault.encryptionSchemaVersion || 1,
              hasReleaseKek: Boolean(vault.wrappedEmergencyReleaseKek),
              releaseKekVersion: currentReleaseVersion,
              releaseKekRotationRequired: Boolean(
                vault.releaseKekRotationRequired
              ),
              wrappedEmergencyReleaseKek:
                vault.wrappedEmergencyReleaseKek || null,
              releaseKekIv: vault.releaseKekIv || null,
              releaseKekVaultKeyVersion:
                vault.releaseKekVaultKeyVersion || null,
              keyVersion: vault.keyVersion,
              totalAssets: assets.length,
              v1RemainingCount,
              committedUnverifiedCount,
              v2VerifiedCount,
              migrationComplete: Boolean(
                vault.wrappedEmergencyReleaseKek &&
                  v1RemainingCount === 0 &&
                  committedUnverifiedCount === 0
              ),
            }
          : null,
        grantOverview: {
          totalPermittedAssets: permittedAssets.length,
          activeAlignedGrantCount: activeGrantedAssetIds.length,
          assetsMissingGrantIds,
          activeGrantedAssetIds,
          staleGrantAssetIds,
          grantsOutdated:
            assetsMissingGrantIds.length > 0 || staleGrantAssetIds.length > 0,
        },
        shamirConfiguration: recoveryConfig
          ? {
              requiredThreshold: recoveryConfig.requiredThreshold,
              totalParticipants: recoveryConfig.totalParticipants,
              hasActiveShareSet: Boolean(activeEmergencyShareSet),
              activeShareSetTargetType:
                activeEmergencyShareSet?.shareTargetType || null,
              activeShareSetReleaseKekVersion:
                activeEmergencyShareSet?.releaseKekVersion || null,
              activeShareSetThreshold:
                activeEmergencyShareSet?.threshold || null,
              activeShareSetTotal:
                activeEmergencyShareSet?.totalShares || null,
              hasLegacyVmkShareSet: Boolean(legacyVmkShareSet),
              shareSetVersionAligned: Boolean(
                activeEmergencyShareSet &&
                  currentReleaseVersion >= 1 &&
                  !vault?.releaseKekRotationRequired &&
                  activeEmergencyShareSet.releaseKekVersion ===
                    currentReleaseVersion
              ),
            }
          : {
              requiredThreshold: null,
              totalParticipants: null,
              hasActiveShareSet: false,
              activeShareSetTargetType: null,
              activeShareSetReleaseKekVersion: null,
              activeShareSetThreshold: null,
              activeShareSetTotal: null,
              hasLegacyVmkShareSet: Boolean(legacyVmkShareSet),
              shareSetVersionAligned: false,
            },
        contacts: contacts.map((c) => c.toSafeObject()),
        encryptedAssets: assets.map((a) => a.toSafeObject()),
        policyMetadata: {
          waitingPeriodsDays: EMERGENCY_ACCESS_WAITING_PERIODS_DAYS,
          approvalMin: EMERGENCY_ACCESS_MIN_APPROVAL_THRESHOLD,
          approvalMax: EMERGENCY_ACCESS_MAX_APPROVAL_THRESHOLD,
          releaseModes: EMERGENCY_ACCESS_RELEASE_MODES,
          categories: DIGITAL_ASSET_CATEGORIES,
          verificationMethods: EMERGENCY_ACCESS_VERIFICATION_METHODS,
        },
        auditLogs: auditLogs.map((l) => l.toSafeObject()),
        legalNotice: LEGAL_INHERITANCE_NOTICE,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function updatePolicy(req, res, next) {
    try {
      const policy = await getOrCreateEmergencyAccessPolicy(req.user._id);
      const vault = await Vault.findOne({ userId: req.user._id });

      const nextEnabled =
        req.body.enabled !== undefined ? req.body.enabled : policy.enabled;

      if (nextEnabled && !vault) {
        return next(
          new AppError(
            "Initialize your encrypted Digital Asset Vault before enabling Emergency Access.",
            404,
            { code: "VAULT_NOT_INITIALIZED" }
          )
        );
      }

      if (nextEnabled) {
        if (!vault.wrappedEmergencyReleaseKek || !vault.releaseKekVersion) {
          return next(
            new AppError(
              "Initialize an Emergency ReleaseKEK and migrate vault assets to v2 before enabling selective Emergency Access.",
              400,
              { code: "RELEASE_KEK_NOT_INITIALIZED" }
            )
          );
        }

        const unmigratedCount = await DigitalAsset.countDocuments({
          userId: req.user._id,
          $or: [
            { keyFormatVersion: { $ne: 2 } },
            { migrationState: { $in: ["in_progress", "committed_unverified"] } },
          ],
        });
        if (unmigratedCount > 0) {
          return next(
            new AppError(
              `Cannot enable selective Emergency Access while ${unmigratedCount} legacy v1 or unverified asset(s) remain. Complete v1-to-v2 DEK migration first.`,
              409,
              { code: "LEGACY_ASSETS_MIGRATION_REQUIRED" }
            )
          );
        }
      }

      const nextEligibleIds =
        req.body.eligibleContactIds !== undefined
          ? req.body.eligibleContactIds
          : policy.eligibleContactIds.map((id) => String(id));

      const nextVerifierIds =
        req.body.designatedVerifierContactIds !== undefined
          ? req.body.designatedVerifierContactIds
          : policy.designatedVerifierContactIds.map((id) => String(id));

      const allContactIdsToVerify = [
        ...new Set([...nextEligibleIds, ...nextVerifierIds]),
      ];

      if (allContactIdsToVerify.length > 0) {
        const ownedContacts = await TrustedContact.find({
          _id: { $in: allContactIdsToVerify },
          ownerUserId: req.user._id,
          status: "active",
        });

        if (ownedContacts.length !== allContactIdsToVerify.length) {
          return next(
            new AppError(
              "All selected eligible contacts and verifiers must be active accepted Trusted Contacts in your estate.",
              400,
              { code: "INVALID_POLICY_CONTACTS" }
            )
          );
        }
      }

      const nextThreshold =
        req.body.approvalThreshold !== undefined
          ? req.body.approvalThreshold
          : policy.approvalThreshold;

      // Requester cannot self-approve, so enabling requires at least threshold + 1 eligible contacts
      if (nextEnabled && nextEligibleIds.length < nextThreshold + 1) {
        return next(
          new AppError(
            `Enabling emergency access with an approval threshold of ${nextThreshold} requires at least ${nextThreshold + 1} eligible trusted contacts (requesters cannot approve their own request).`,
            400,
            { code: "INSUFFICIENT_ELIGIBLE_CONTACTS" }
          )
        );
      }

      const nextScope = {
        mode:
          req.body.releaseScope?.mode !== undefined
            ? req.body.releaseScope.mode
            : policy.releaseScope?.mode || "selected_categories",
        allowedCategories:
          req.body.releaseScope?.allowedCategories !== undefined
            ? req.body.releaseScope.allowedCategories
            : policy.releaseScope?.allowedCategories || [],
        allowedAssetIds:
          req.body.releaseScope?.allowedAssetIds !== undefined
            ? req.body.releaseScope.allowedAssetIds
            : (policy.releaseScope?.allowedAssetIds || []).map((id) =>
                String(id)
              ),
        excludedAssetIds:
          req.body.releaseScope?.excludedAssetIds !== undefined
            ? req.body.releaseScope.excludedAssetIds
            : (policy.releaseScope?.excludedAssetIds || []).map((id) =>
                String(id)
              ),
      };

      const assetIdsToVerify = [
        ...new Set([...nextScope.allowedAssetIds, ...nextScope.excludedAssetIds]),
      ];

      if (assetIdsToVerify.length > 0) {
        const ownedCount = await DigitalAsset.countDocuments({
          _id: { $in: assetIdsToVerify },
          userId: req.user._id,
        });
        if (ownedCount !== assetIdsToVerify.length) {
          return next(
            new AppError(
              "All permitted or private-excluded asset references must belong to your vault.",
              400,
              { code: "INVALID_POLICY_ASSETS" }
            )
          );
        }
      }

      policy.enabled = nextEnabled;
      policy.eligibleContactIds = nextEligibleIds;
      policy.designatedVerifierContactIds = nextVerifierIds;
      policy.approvalThreshold = nextThreshold;
      policy.requireIndependentVerification = true;
      if (req.body.waitingPeriodDays !== undefined) {
        policy.waitingPeriodDays = req.body.waitingPeriodDays;
      }
      if (req.body.allowDuplicateActiveRequests !== undefined) {
        policy.allowDuplicateActiveRequests =
          req.body.allowDuplicateActiveRequests;
      }
      if (req.body.notificationPreferences !== undefined) {
        policy.notificationPreferences = {
          ...policy.notificationPreferences?.toObject?.(),
          ...req.body.notificationPreferences,
        };
      }
      policy.releaseScope = nextScope;
      if (req.body.recoveryInstructions !== undefined) {
        policy.recoveryInstructions = req.body.recoveryInstructions.trim();
      }
      policy.policyVersion = (policy.policyVersion || 1) + 1;
      policy.lastConfiguredAt = new Date();
      await policy.save();

      // Revoke any active grants whose assets are no longer permitted by the updated scope;
      // trigger ReleaseKEK rotation + emergency ShareSet invalidation whenever a previously
      // granted asset becomes excluded/narrowed.
      const existingActiveGrants = await EmergencyAssetKeyGrant.find({
        ownerUserId: req.user._id,
        status: "active",
      });
      let revokedGrantsCount = 0;
      if (existingActiveGrants.length > 0) {
        const assetIds = existingActiveGrants.map((g) => g.assetId);
        const ownerAssets = await DigitalAsset.find({
          _id: { $in: assetIds },
          userId: req.user._id,
        });
        const assetById = new Map(ownerAssets.map((a) => [String(a._id), a]));

        const grantIdsToRevoke = [];
        for (const grant of existingActiveGrants) {
          const asset = assetById.get(String(grant.assetId));
          if (!asset || !isAssetPermittedByPolicy(asset, policy)) {
            grantIdsToRevoke.push(grant._id);
          }
        }

        if (grantIdsToRevoke.length > 0) {
          await EmergencyAssetKeyGrant.updateMany(
            { _id: { $in: grantIdsToRevoke } },
            {
              $set: {
                status: "revoked",
                revokedAt: new Date(),
                revocationReason: `Excluded under emergency access policy v${policy.policyVersion}.`,
              },
            }
          );
          revokedGrantsCount = grantIdsToRevoke.length;
        }
      }

      let shareSetInvalidated = false;
      let releaseKekRotationRequired = Boolean(vault?.releaseKekRotationRequired);

      if (revokedGrantsCount > 0 && vault) {
        await Vault.updateOne(
          { _id: vault._id },
          { $set: { releaseKekRotationRequired: true } }
        );
        releaseKekRotationRequired = true;

        const invalidated = await invalidateActiveShareSet({
          ownerUserId: req.user._id,
          actorUserId: req.user._id,
          actorRole: "owner",
          shareTargetType: "emergency_release_kek",
          statusToSet: "superseded",
          reason: `Excluded ${revokedGrantsCount} asset(s) under policy v${policy.policyVersion}; ReleaseKEK rotation and fresh emergency shares required.`,
        });
        shareSetInvalidated = Boolean(invalidated);

        await recordPhase5AuditEvent({
          ownerUserId: req.user._id,
          actorUserId: req.user._id,
          actorRole: "owner",
          eventType: "EMERGENCY_GRANT_REVOKED",
          outcome: "success",
          details: `Revoked ${revokedGrantsCount} obsolete asset DEK grant(s) after policy v${policy.policyVersion} exclusion.`,
        });
      }

      const reevalResult = await reevaluateActiveRequestsForOwner(req.user._id, {
        actorUserId: req.user._id,
        reason: `Policy updated to v${policy.policyVersion}.`,
      });

      await recordPhase5AuditEvent({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        eventType: "EMERGENCY_POLICY_UPDATED",
        outcome: "success",
        details: `Updated emergency access policy v${policy.policyVersion} (enabled=${policy.enabled}, approvalThreshold=${policy.approvalThreshold}, waitingDays=${policy.waitingPeriodDays}, eligibleContacts=${nextEligibleIds.length}).`,
      });

      return res.status(200).json({
        success: true,
        message: revokedGrantsCount > 0
          ? "Emergency access policy updated. Previously granted excluded assets were revoked; rotate ReleaseKEK and regenerate shares."
          : "Emergency access policy updated.",
        policy: policy.toSafeObject(),
        revokedGrantsCount,
        releaseKekRotationRequired,
        shareSetInvalidated,
        reevaluatedRequests: reevalResult,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function pruneOrphanedGrantsAfterSync({
    ownerUserId,
    insertedGrants,
    expectedReleaseKekVersion,
    expectedPolicyVersion,
  }) {
    if (!Array.isArray(insertedGrants) || insertedGrants.length === 0) {
      return 0;
    }
    const insertedIds = insertedGrants.map((g) => g._id);
    const assetIds = insertedGrants.map((g) => g.assetId);

    const [latestVault, latestPolicy, liveAssets] = await Promise.all([
      Vault.findOne({ userId: ownerUserId }),
      EmergencyAccessPolicy.findOne({ ownerUserId }),
      DigitalAsset.find({
        _id: { $in: assetIds },
        userId: ownerUserId,
        keyFormatVersion: 2,
        migrationState: { $ne: "committed_unverified" },
      }),
    ]);

    if (
      !latestVault ||
      latestVault.releaseKekVersion !== expectedReleaseKekVersion ||
      latestVault.releaseKekRotationRequired ||
      !latestPolicy ||
      (latestPolicy.policyVersion || 1) !== expectedPolicyVersion
    ) {
      await EmergencyAssetKeyGrant.deleteMany({ _id: { $in: insertedIds } });
      throw new AppError(
        "Policy or ReleaseKEK updated concurrently during grant synchronization. Reload and retry.",
        409,
        { code: "CONCURRENT_POLICY_OR_KEY_UPDATE" }
      );
    }

    const liveById = new Map(liveAssets.map((a) => [String(a._id), a]));
    const staleIds = [];
    for (const g of insertedGrants) {
      const liveAsset = liveById.get(String(g.assetId));
      if (
        !liveAsset ||
        !isAssetPermittedByPolicy(liveAsset, latestPolicy) ||
        (g.dekVersion || 1) !== (liveAsset.dekVersion || 1)
      ) {
        staleIds.push(g._id);
      }
    }

    if (staleIds.length > 0) {
      await EmergencyAssetKeyGrant.deleteMany({ _id: { $in: staleIds } });
    }
    return insertedGrants.length - staleIds.length;
  }

  async function syncEmergencyGrants(req, res, next) {
    try {
      const [vault, policy] = await Promise.all([
        Vault.findOne({ userId: req.user._id }),
        getOrCreateEmergencyAccessPolicy(req.user._id),
      ]);
      if (!vault || !vault.wrappedEmergencyReleaseKek || !vault.releaseKekVersion) {
        return next(
          new AppError("Emergency ReleaseKEK is not initialized.", 400, {
            code: "RELEASE_KEK_NOT_INITIALIZED",
          })
        );
      }
      if (vault.releaseKekRotationRequired) {
        return next(
          new AppError(
            "Rotate Emergency ReleaseKEK before syncing emergency asset grants after exclusion changes.",
            409,
            { code: "RELEASE_KEK_ROTATION_REQUIRED" }
          )
        );
      }

      const { releaseKekVersion, policyVersion, grants } = req.body;
      if (releaseKekVersion !== vault.releaseKekVersion) {
        return next(
          new AppError("ReleaseKEK version mismatch. Reload and retry.", 409, {
            code: "RELEASE_KEK_VERSION_CONFLICT",
          })
        );
      }
      if (policyVersion !== (policy.policyVersion || 1)) {
        return next(
          new AppError("Policy version mismatch. Reload and retry.", 409, {
            code: "POLICY_VERSION_CONFLICT",
          })
        );
      }

      const ownerAssets = await DigitalAsset.find({ userId: req.user._id });
      const assetById = new Map(ownerAssets.map((a) => [String(a._id), a]));

      for (const entry of grants) {
        const asset = assetById.get(String(entry.assetId));
        if (!asset) {
          return next(
            new AppError("Grant references an unknown vault asset.", 404, {
              code: "ASSET_NOT_FOUND",
            })
          );
        }
        if ((asset.keyFormatVersion || 1) !== 2) {
          return next(
            new AppError(
              "Legacy v1 assets cannot receive cryptographic v2 DEK grants until migrated.",
              409,
              { code: "LEGACY_ASSETS_MIGRATION_REQUIRED" }
            )
          );
        }
        if (asset.migrationState === "committed_unverified") {
          return next(
            new AppError(
              "Unverified asset migration cannot receive emergency grants until confirmed.",
              409,
              { code: "LEGACY_ASSETS_MIGRATION_REQUIRED" }
            )
          );
        }
        if (entry.dekVersion !== (asset.dekVersion || 1)) {
          return next(
            new AppError(
              "Grant dekVersion does not match the asset's current DEK version.",
              409,
              { code: "ASSET_DEK_VERSION_MISMATCH" }
            )
          );
        }
        if (!isAssetPermittedByPolicy(asset, policy)) {
          return next(
            new AppError(
              "Cannot create an emergency grant for an excluded or non-permitted asset.",
              400,
              { code: "GRANT_FOR_EXCLUDED_ASSET_FORBIDDEN" }
            )
          );
        }
      }

      const now = new Date();
      // Revoke any existing active grants for assets no longer permitted or being replaced cleanly
      await EmergencyAssetKeyGrant.updateMany(
        {
          ownerUserId: req.user._id,
          status: "active",
        },
        {
          $set: {
            status: "superseded",
            revokedAt: now,
            revocationReason: `Superseded by grant sync for policy v${policy.policyVersion}.`,
          },
        }
      );

      let syncedCount = 0;
      if (grants.length > 0) {
        const insertedGrants = await EmergencyAssetKeyGrant.insertMany(
          grants.map((g) => ({
            ownerUserId: req.user._id,
            vaultId: vault._id,
            assetId: g.assetId,
            releaseKekVersion,
            policyVersion,
            dekVersion: g.dekVersion,
            wrappedAssetDek: g.wrappedAssetDek,
            wrappingIV: g.wrappingIV,
            encryptionAlgorithm: "AES-256-GCM",
            encryptionVersion: 2,
            status: "active",
          }))
        );
        syncedCount = await pruneOrphanedGrantsAfterSync({
          ownerUserId: req.user._id,
          insertedGrants,
          expectedReleaseKekVersion: releaseKekVersion,
          expectedPolicyVersion: policyVersion,
        });
      }

      await recordPhase5AuditEvent({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        eventType: "EMERGENCY_GRANTS_SYNCED",
        outcome: "success",
        details: `Synced ${syncedCount} cryptographic asset DEK grant(s) under ReleaseKEK v${releaseKekVersion} and policy v${policyVersion}.`,
      });

      return res.status(200).json({
        success: true,
        message: `Synced ${syncedCount} cryptographic asset DEK grant(s).`,
        syncedCount,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function rotateReleaseKekAndSyncGrants(req, res, next) {
    try {
      const [vault, policy] = await Promise.all([
        Vault.findOne({ userId: req.user._id }),
        getOrCreateEmergencyAccessPolicy(req.user._id),
      ]);
      if (!vault) {
        return next(
          new AppError("Digital Asset Vault has not been initialized.", 404, {
            code: "VAULT_NOT_INITIALIZED",
          })
        );
      }

      const {
        wrappedEmergencyReleaseKek,
        releaseKekIv,
        releaseKekVaultKeyVersion,
        expectedReleaseKekVersion,
        policyVersion,
        grants = [],
      } = req.body;

      const currentVersion = vault.releaseKekVersion || 0;
      if (
        expectedReleaseKekVersion !== undefined &&
        currentVersion !== expectedReleaseKekVersion
      ) {
        return next(
          new AppError("ReleaseKEK version conflict. Reload and retry.", 409, {
            code: "RELEASE_KEK_VERSION_CONFLICT",
          })
        );
      }
      if (policyVersion !== (policy.policyVersion || 1)) {
        return next(
          new AppError("Policy version mismatch. Reload and retry.", 409, {
            code: "POLICY_VERSION_CONFLICT",
          })
        );
      }
      if (releaseKekIv === vault.releaseKekIv) {
        return next(
          new AppError("A fresh 96-bit releaseKekIv is required.", 400, {
            code: "FRESH_IV_REQUIRED",
          })
        );
      }

      const ownerAssets = await DigitalAsset.find({ userId: req.user._id });
      const assetById = new Map(ownerAssets.map((a) => [String(a._id), a]));

      for (const entry of grants) {
        const asset = assetById.get(String(entry.assetId));
        if (
          !asset ||
          (asset.keyFormatVersion || 1) !== 2 ||
          asset.migrationState === "committed_unverified"
        ) {
          return next(
            new AppError(
              "Grants may only reference verified v2 DEK-encrypted vault assets.",
              400,
              { code: "INVALID_POLICY_ASSETS" }
            )
          );
        }
        if (entry.dekVersion !== (asset.dekVersion || 1)) {
          return next(
            new AppError(
              "Grant dekVersion does not match the asset's current DEK version.",
              409,
              { code: "ASSET_DEK_VERSION_MISMATCH" }
            )
          );
        }
        if (!isAssetPermittedByPolicy(asset, policy)) {
          return next(
            new AppError(
              "Cannot include an excluded asset in ReleaseKEK emergency grants.",
              400,
              { code: "GRANT_FOR_EXCLUDED_ASSET_FORBIDDEN" }
            )
          );
        }
      }

      const nextVersion = currentVersion + 1;
      const updatedVault = await Vault.findOneAndUpdate(
        {
          _id: vault._id,
          userId: req.user._id,
          releaseKekVersion: currentVersion,
        },
        {
          $set: {
            encryptionSchemaVersion: 2,
            wrappedEmergencyReleaseKek,
            releaseKekIv,
            releaseKekVersion: nextVersion,
            releaseKekVaultKeyVersion,
            releaseKekRotationRequired: false,
          },
        },
        { returnDocument: "after" }
      );

      if (!updatedVault) {
        return next(
          new AppError("Concurrent ReleaseKEK update detected. Reload and retry.", 409, {
            code: "RELEASE_KEK_VERSION_CONFLICT",
          })
        );
      }

      const now = new Date();
      await EmergencyAssetKeyGrant.updateMany(
        { ownerUserId: req.user._id, status: "active" },
        {
          $set: {
            status: "superseded",
            revokedAt: now,
            revocationReason: `Superseded by ReleaseKEK rotation to v${nextVersion}.`,
          },
        }
      );

      let syncedGrantsCount = 0;
      if (grants.length > 0) {
        const insertedGrants = await EmergencyAssetKeyGrant.insertMany(
          grants.map((g) => ({
            ownerUserId: req.user._id,
            vaultId: vault._id,
            assetId: g.assetId,
            releaseKekVersion: nextVersion,
            policyVersion,
            dekVersion: g.dekVersion,
            wrappedAssetDek: g.wrappedAssetDek,
            wrappingIV: g.wrappingIV,
            encryptionAlgorithm: "AES-256-GCM",
            encryptionVersion: 2,
            status: "active",
          }))
        );
        syncedGrantsCount = await pruneOrphanedGrantsAfterSync({
          ownerUserId: req.user._id,
          insertedGrants,
          expectedReleaseKekVersion: nextVersion,
          expectedPolicyVersion: policyVersion,
        });
      }

      await invalidateActiveShareSet({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        shareTargetType: "emergency_release_kek",
        statusToSet: "superseded",
        reason: `Emergency ReleaseKEK rotated to v${nextVersion}; regenerate emergency share set.`,
      });

      await reevaluateActiveRequestsForOwner(req.user._id, {
        actorUserId: req.user._id,
        reason: `Emergency ReleaseKEK rotated to v${nextVersion}.`,
      });

      await recordPhase5AuditEvent({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        eventType:
          currentVersion === 0
            ? "RELEASE_KEK_INITIALIZED"
            : "RELEASE_KEK_ROTATED",
        outcome: "success",
        details: `Rotated ReleaseKEK to v${nextVersion} and synced ${syncedGrantsCount} permitted asset DEK grant(s).`,
      });

      return res.status(200).json({
        success: true,
        message: `Emergency ReleaseKEK rotated to v${nextVersion} with ${syncedGrantsCount} synced asset grant(s). Regenerate emergency recovery shares for participants.`,
        envelope: updatedVault.toSafeEnvelope(),
        syncedGrantsCount,
      });
    } catch (error) {
      return next(error);
    }
  }

  // =========================================================================
  // 2. EMERGENCY REQUESTS LIST, DETAIL & SUBMISSION
  // =========================================================================

  async function listRequests(req, res, next) {
    try {
      const [ownerRequestDocs, activeContactLinks] = await Promise.all([
        EmergencyAccessRequest.find({ ownerUserId: req.user._id })
          .sort({ createdAt: -1 })
          .limit(30),
        TrustedContact.find({
          contactUserId: req.user._id,
          status: "active",
        }),
      ]);

      const ownerIdsFromLinks = activeContactLinks.map((c) => c.ownerUserId);
      const policies =
        ownerIdsFromLinks.length > 0
          ? await EmergencyAccessPolicy.find({
              ownerUserId: { $in: ownerIdsFromLinks },
            })
          : [];
      const policyByOwnerId = new Map(
        policies.map((p) => [String(p.ownerUserId), p])
      );

      const candidateRequestDocs =
        ownerIdsFromLinks.length > 0
          ? await EmergencyAccessRequest.find({
              ownerUserId: { $in: ownerIdsFromLinks },
            })
              .sort({ createdAt: -1 })
              .limit(40)
          : [];

      const linkByOwnerId = new Map(
        activeContactLinks.map((c) => [String(c.ownerUserId), c])
      );

      const visibleContactRequests = candidateRequestDocs.filter((reqDoc) => {
        if (String(reqDoc.ownerUserId) === String(req.user._id)) return false;
        const link = linkByOwnerId.get(String(reqDoc.ownerUserId));
        if (!link) return false;
        const policy = policyByOwnerId.get(String(reqDoc.ownerUserId));
        const linkIdStr = String(link._id);
        const inSnapshot = (reqDoc.eligibleContactIdsSnapshot || []).some(
          (id) => String(id) === linkIdStr
        );
        const inEligible = (policy?.eligibleContactIds || []).some(
          (id) => String(id) === linkIdStr
        );
        const inVerifiers = (policy?.designatedVerifierContactIds || []).some(
          (id) => String(id) === linkIdStr
        );
        return inSnapshot || inEligible || inVerifiers;
      });

      const activeOwnerIdsSet = new Set(
        candidateRequestDocs
          .filter((r) => ACTIVE_EMERGENCY_REQUEST_STATUSES.includes(r.status))
          .map((r) => String(r.ownerUserId))
      );

      const eligibleEstatesRaw = activeContactLinks.filter((link) => {
        const policy = policyByOwnerId.get(String(link.ownerUserId));
        if (!policy || !policy.enabled) return false;
        return (policy.eligibleContactIds || []).some(
          (id) => String(id) === String(link._id)
        );
      });

      const allUserIdsToLookup = [
        ...new Set([
          ...ownerRequestDocs.map((r) => String(r.requesterUserId)),
          ...visibleContactRequests.flatMap((r) => [
            String(r.ownerUserId),
            String(r.requesterUserId),
          ]),
          ...eligibleEstatesRaw.map((l) => String(l.ownerUserId)),
        ]),
      ];

      const users =
        allUserIdsToLookup.length > 0
          ? await User.find({ _id: { $in: allUserIdsToLookup } }).select("name")
          : [];
      const userNameById = new Map(users.map((u) => [String(u._id), u.name]));

      return res.status(200).json({
        success: true,
        ownerRequests: ownerRequestDocs.map((r) =>
          r.toSafeObject({
            ownerName: req.user.name,
            requesterName: userNameById.get(String(r.requesterUserId)),
          })
        ),
        contactRequests: visibleContactRequests.map((r) =>
          r.toSafeObject({
            ownerName:
              userNameById.get(String(r.ownerUserId)) || "Estate Owner",
            requesterName: userNameById.get(String(r.requesterUserId)),
          })
        ),
        eligibleOwnerEstates: eligibleEstatesRaw.map((link) => {
          const ownerIdStr = String(link.ownerUserId);
          const policy = policyByOwnerId.get(ownerIdStr);
          return {
            ownerUserId: ownerIdStr,
            ownerName: userNameById.get(ownerIdStr) || "Estate Owner",
            contactId: String(link._id),
            role: link.role,
            approvalThreshold: policy.approvalThreshold,
            waitingPeriodDays: policy.waitingPeriodDays,
            allowDuplicateActiveRequests: policy.allowDuplicateActiveRequests,
            hasActiveRequest: activeOwnerIdsSet.has(ownerIdStr),
          };
        }),
        legalNotice: LEGAL_INHERITANCE_NOTICE,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function createRequest(req, res, next) {
    try {
      const {
        ownerUserId,
        claimedEmergencyType,
        reason,
        supportingInfo = "",
        idempotencyKey = null,
      } = req.body;

      if (String(ownerUserId) === String(req.user._id)) {
        return next(
          new AppError(
            "Owners cannot submit an emergency access request against their own estate.",
            400,
            { code: "SELF_REQUEST_NOT_ALLOWED" }
          )
        );
      }

      const [requesterContact, policy, vault, ownerUser] = await Promise.all([
        TrustedContact.findOne({
          ownerUserId,
          contactUserId: req.user._id,
          status: "active",
        }),
        EmergencyAccessPolicy.findOne({ ownerUserId }),
        Vault.findOne({ userId: ownerUserId }),
        User.findById(ownerUserId).select("name email emailVerified accountStatus"),
      ]);

      if (!requesterContact) {
        return next(
          new AppError(
            "You are not an active Trusted Contact for this account.",
            403,
            { code: "CONTACT_NOT_ELIGIBLE" }
          )
        );
      }

      if (!policy || !policy.enabled) {
        return next(
          new AppError(
            "Emergency access is not enabled by the estate owner.",
            403,
            { code: "EMERGENCY_POLICY_DISABLED" }
          )
        );
      }

      const isEligible = (policy.eligibleContactIds || []).some(
        (id) => String(id) === String(requesterContact._id)
      );
      if (!isEligible) {
        return next(
          new AppError(
            "Your trusted contact role is not configured as eligible to initiate emergency access requests.",
            403,
            { code: "CONTACT_NOT_ELIGIBLE" }
          )
        );
      }

      if (!vault) {
        return next(
          new AppError(
            "The target estate does not have an initialized encrypted vault.",
            404,
            { code: "VAULT_NOT_INITIALIZED" }
          )
        );
      }

      const normalizedIdem =
        typeof idempotencyKey === "string" && idempotencyKey.trim()
          ? idempotencyKey.trim()
          : null;

      if (normalizedIdem) {
        const replay = await EmergencyAccessRequest.findOne({
          requesterUserId: req.user._id,
          idempotencyKey: normalizedIdem,
        });
        if (replay) {
          return next(
            new AppError(
              "Duplicate emergency request submission detected.",
              409,
              { code: "DUPLICATE_REQUEST_REPLAY" }
            )
          );
        }
      }

      if (!policy.allowDuplicateActiveRequests) {
        const existingActive = await EmergencyAccessRequest.findOne({
          ownerUserId,
          status: { $in: ACTIVE_EMERGENCY_REQUEST_STATUSES },
        });
        if (existingActive) {
          return next(
            new AppError(
              "An active emergency access request already exists for this estate.",
              409,
              { code: "DUPLICATE_ACTIVE_REQUEST" }
            )
          );
        }
      }

      // Informational link only if an active Phase 6 EmergencyReview exists;
      // never treated as verification proof.
      const existingReview = await EmergencyReview.findOne({
        ownerUserId,
        status: "pending_emergency_review",
      }).select("_id");

      let created;
      try {
        created = await EmergencyAccessRequest.create({
          ownerUserId,
          policyId: policy._id,
          vaultId: vault._id,
          requesterContactId: requesterContact._id,
          requesterUserId: req.user._id,
          claimedEmergencyType,
          reason: reason.trim(),
          supportingInfo: String(supportingInfo || "").trim(),
          linkedEmergencyReviewId: existingReview?._id || null,
          status: "pending_review",
          singleActiveLock: policy.allowDuplicateActiveRequests
            ? null
            : String(ownerUserId),
          idempotencyKey: normalizedIdem,
          requiredApprovalThreshold: policy.approvalThreshold,
          waitingPeriodDays: policy.waitingPeriodDays,
          eligibleContactIdsSnapshot: [...policy.eligibleContactIds],
          verification: {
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
          },
        });
      } catch (err) {
        if (err?.code === 11000) {
          const isIdemDup = String(err.message || "").includes(
            "uniq_emergency_request_idempotency"
          );
          return next(
            new AppError(
              isIdemDup
                ? "Duplicate emergency request submission detected."
                : "An active emergency access request already exists for this estate.",
              409,
              {
                code: isIdemDup
                  ? "DUPLICATE_REQUEST_REPLAY"
                  : "DUPLICATE_ACTIVE_REQUEST",
              }
            )
          );
        }
        throw err;
      }

      await recordPhase5AuditEvent({
        ownerUserId,
        actorUserId: req.user._id,
        actorRole: "contact",
        eventType: "EMERGENCY_REQUEST_CREATED",
        targetContactId: requesterContact._id,
        targetEmergencyRequestId: created._id,
        outcome: "success",
        details: `${requesterContact.displayName} initiated ${claimedEmergencyType} emergency access request (verification pending).`,
      });

      await notifyEmergencyRequestCreated({
        ownerUser,
        requesterContact,
        policy,
        request: created,
        now: new Date(),
      });

      return res.status(201).json({
        success: true,
        message:
          "Emergency access request submitted. Independent verification, multi-party approval, and waiting period remain required before any key recovery.",
        request: created.toSafeObject({
          ownerName: ownerUser?.name || "Estate Owner",
          requesterName: req.user.name,
        }),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function getRequestDetail(req, res, next) {
    try {
      const { requestId } = req.params;
      if (!isValidObjectId(requestId)) {
        return next(
          new AppError("Invalid emergency request identifier.", 400, {
            code: "INVALID_REQUEST_ID",
          })
        );
      }

      const { request, policy, isOwner, contact } =
        await loadRequestAccessContext(requestId, req.user._id);

      const [
        ownerUser,
        requesterUser,
        verifierUser,
        decisionDocs,
        contributionDocs,
        activeShareSet,
        auditLogs,
      ] = await Promise.all([
        User.findById(request.ownerUserId).select("name"),
        User.findById(request.requesterUserId).select("name"),
        request.verification?.reviewerUserId
          ? User.findById(request.verification.reviewerUserId).select("name")
          : null,
        EmergencyAccessDecision.find({ requestId: request._id }).sort({
          decidedAt: -1,
        }),
        EmergencyShareContribution.find({
          requestId: request._id,
          ...(request.boundShareSetId
            ? { shareSetId: request.boundShareSetId }
            : {}),
        }).sort({ shareIndex: 1 }),
        KeyShareSet.findOne({
          ownerUserId: request.ownerUserId,
          status: "active",
          shareTargetType: "emergency_release_kek",
        }),
        TrustedContactAuditLog.find(
          isOwner
            ? {
                ownerUserId: request.ownerUserId,
                $or: [
                  { targetEmergencyRequestId: request._id },
                  { eventType: { $regex: /^EMERGENCY_/ } },
                ],
              }
            : {
                ownerUserId: request.ownerUserId,
                targetEmergencyRequestId: request._id,
              }
        )
          .sort({ createdAt: -1 })
          .limit(35),
      ]);

      const voterIds = [
        ...new Set([
          ...decisionDocs.map((d) => String(d.voterUserId)),
          ...contributionDocs.map((c) => String(c.contributorUserId)),
        ]),
      ];
      const voterUsers =
        voterIds.length > 0
          ? await User.find({ _id: { $in: voterIds } }).select("name")
          : [];
      const userNameMap = new Map(
        voterUsers.map((u) => [String(u._id), u.name])
      );

      const myDecision =
        decisionDocs.find(
          (d) => String(d.voterUserId) === String(req.user._id)
        ) || null;

      const isRequester =
        String(request.requesterUserId) === String(req.user._id);

      const canVerify =
        !isOwner &&
        request.status === "pending_review" &&
        request.verification?.status === "pending" &&
        isVerifierAuthorized({ policy, request, contact });

      const canDecide =
        !isOwner &&
        request.status === "pending_review" &&
        !myDecision &&
        isDecisionContactAuthorized({ policy, request, contact });

      const canDispute =
        ACTIVE_EMERGENCY_REQUEST_STATUSES.includes(request.status) &&
        (isOwner ||
          (contact &&
            (isDecisionContactAuthorized({ policy, request, contact }) ||
              isVerifierAuthorized({ policy, request, contact }))));

      const canCancel =
        isOwner && ACTIVE_EMERGENCY_REQUEST_STATUSES.includes(request.status);

      const isParticipantInActiveSet =
        !isOwner &&
        Boolean(
          activeShareSet &&
            contact?.role === "recovery_participant" &&
            (activeShareSet.participantRefs || []).some(
              (ref) => String(ref.contactUserId) === String(req.user._id)
            )
        );

      const now = new Date();
      const readinessSnapshot = await evaluateRecoveryReadinessSnapshot({
        requestId: request._id,
        now,
      });
      const isAuthorizedState = Boolean(readinessSnapshot.ready);

      const alreadyContributed = contributionDocs.some(
        (c) => String(c.contributorUserId) === String(req.user._id)
      );

      const canContributeShare = Boolean(
        isAuthorizedState &&
          isParticipantInActiveSet &&
          !alreadyContributed &&
          activeShareSet &&
          (!request.boundShareSetId ||
            String(request.boundShareSetId) === String(activeShareSet._id))
      );

      const contributionsTargetedToMe = contributionDocs.filter(
        (c) => String(c.targetRecipientUserId) === String(req.user._id)
      );

      const canUnlockRecoveryVault = Boolean(
        !isOwner &&
          isAuthorizedState &&
          activeShareSet &&
          contributionsTargetedToMe.length >= activeShareSet.threshold
      );

      return res.status(200).json({
        success: true,
        request: request.toSafeObject({
          ownerName: ownerUser?.name || "Estate Owner",
          requesterName: requesterUser?.name || "Trusted Contact",
          reviewerName: verifierUser?.name || null,
        }),
        decisions: decisionDocs.map((d) =>
          d.toSafeObject({
            voterName: userNameMap.get(String(d.voterUserId)) || "Contact",
          })
        ),
        myDecision: myDecision ? myDecision.toSafeObject() : null,
        contributions: contributionDocs.map((c) =>
          c.toSafeSummary({
            contributorName:
              userNameMap.get(String(c.contributorUserId)) || "Participant",
          })
        ),
        shareSetSummary: activeShareSet
          ? {
              id: String(activeShareSet._id),
              shareTargetType:
                activeShareSet.shareTargetType || "emergency_release_kek",
              releaseKekVersion: activeShareSet.releaseKekVersion || null,
              threshold: activeShareSet.threshold,
              totalShares: activeShareSet.totalShares,
              vaultKeyVersion: activeShareSet.vaultKeyVersion,
              status: activeShareSet.status,
              contributedCount: contributionDocs.length,
              contributionsTargetedToMeCount: contributionsTargetedToMe.length,
            }
          : null,
        permissions: {
          isOwner,
          isRequester,
          canVerify,
          canDecide,
          canDispute,
          canCancel,
          canContributeShare,
          canUnlockRecoveryVault,
        },
        policySummary: policy
          ? {
              enabled: policy.enabled,
              policyVersion: policy.policyVersion || 1,
              approvalThreshold: policy.approvalThreshold,
              waitingPeriodDays: policy.waitingPeriodDays,
              releaseMode: policy.releaseScope?.mode || "selected_categories",
              allowedCategoriesCount:
                policy.releaseScope?.allowedCategories?.length || 0,
              recoveryInstructions:
                isOwner || isAuthorizedState
                  ? policy.recoveryInstructions || ""
                  : "",
            }
          : null,
        readinessBlockedReason:
          !isAuthorizedState && readinessSnapshot?.reasonCode
            ? readinessSnapshot.reasonCode
            : null,
        auditLogs: auditLogs.map((a) => a.toSafeObject()),
        legalNotice: LEGAL_INHERITANCE_NOTICE,
      });
    } catch (error) {
      return next(error);
    }
  }

  // =========================================================================
  // 3. INDEPENDENT VERIFICATION
  // =========================================================================

  async function submitVerification(req, res, next) {
    try {
      const { requestId } = req.params;
      if (!isValidObjectId(requestId)) {
        return next(
          new AppError("Invalid emergency request identifier.", 400, {
            code: "INVALID_REQUEST_ID",
          })
        );
      }

      const { request, policy, isOwner, contact } =
        await loadRequestAccessContext(requestId, req.user._id);

      if (isOwner) {
        return next(
          new AppError(
            "Owners should use Cancel or Dispute controls rather than third-party verification review.",
            403,
            { code: "VERIFIER_ONLY_ACTION" }
          )
        );
      }

      if (String(req.user._id) === String(request.requesterUserId)) {
        return next(
          new AppError(
            "The requesting contact cannot perform independent verification on their own request.",
            403,
            { code: "SELF_VERIFICATION_FORBIDDEN" }
          )
        );
      }

      if (!isVerifierAuthorized({ policy, request, contact })) {
        return next(
          new AppError(
            "You are not authorized as an independent verifier for this request.",
            403,
            { code: "VERIFIER_NOT_AUTHORIZED" }
          )
        );
      }

      if (request.status !== "pending_review") {
        return next(
          new AppError(
            `Cannot verify request in status '${request.status}'.`,
            409,
            { code: "EMERGENCY_REQUEST_NOT_PENDING" }
          )
        );
      }

      if (request.verification?.status !== "pending") {
        return next(
          new AppError(
            `Verification was already recorded (${request.verification.status}).`,
            409,
            { code: "VERIFICATION_ALREADY_RECORDED" }
          )
        );
      }

      const now = new Date();
      const { method, outcome, evidenceSummary, reviewNotes = "" } = req.body;
      const designatedSet = new Set(
        (policy?.designatedVerifierContactIds || []).map((id) => String(id))
      );
      const reviewerRole = designatedSet.has(String(contact._id))
        ? "designated_verifier"
        : "eligible_contact";

      const verificationStatus = outcome === "passed" ? "verified" : "rejected";

      const updated = await EmergencyAccessRequest.findOneAndUpdate(
        {
          _id: request._id,
          status: "pending_review",
          "verification.status": "pending",
        },
        {
          $set: {
            "verification.status": verificationStatus,
            "verification.outcome": outcome,
            "verification.method": method,
            "verification.evidenceSummary": evidenceSummary.trim(),
            "verification.reviewNotes": String(reviewNotes || "").trim(),
            "verification.reviewerUserId": req.user._id,
            "verification.reviewerContactId": contact._id,
            "verification.reviewerRole": reviewerRole,
            "verification.reviewedAt": now,
          },
        },
        { returnDocument: "after" }
      );

      if (!updated) {
        return next(
          new AppError(
            "Verification was already submitted concurrently.",
            409,
            { code: "VERIFICATION_ALREADY_RECORDED" }
          )
        );
      }

      const ownerUser = await User.findById(updated.ownerUserId).select(
        "name email emailVerified accountStatus"
      );

      if (outcome === "failed") {
        const rejectedReq = await finalizeTerminalEmergencyRequest({
          request: updated,
          targetStatus: "rejected",
          actorUserId: req.user._id,
          actorRole: "contact",
          reason: `Independent verification failed (${method}): ${evidenceSummary.trim()}`,
          auditEventType: "EMERGENCY_REQUEST_VERIFICATION_REJECTED",
          auditDetails: `${contact.displayName} marked independent verification FAILED (${method}).`,
          now,
        });

        await notifyVerificationUpdated({
          ownerUser,
          policy,
          request: rejectedReq,
          outcome: "failed",
          now,
        });

        return res.status(200).json({
          success: true,
          message:
            "Verification outcome recorded as failed. Emergency access request has been rejected.",
          request: rejectedReq.toSafeObject({
            ownerName: ownerUser?.name || "Estate Owner",
            reviewerName: req.user.name,
          }),
        });
      }

      await recordPhase5AuditEvent({
        ownerUserId: updated.ownerUserId,
        actorUserId: req.user._id,
        actorRole: "contact",
        eventType: "EMERGENCY_REQUEST_VERIFIED",
        targetContactId: contact._id,
        targetEmergencyRequestId: updated._id,
        outcome: "success",
        details: `${contact.displayName} recorded independent manual verification PASSED (${method}); non-conclusive notice maintained.`,
      });

      await notifyVerificationUpdated({
        ownerUser,
        policy,
        request: updated,
        outcome: "passed",
        now,
      });

      const waitingResult = await maybeStartWaitingPeriod({
        requestId: updated._id,
        now,
      });

      return res.status(200).json({
        success: true,
        message: waitingResult.started
          ? "Verification recorded and approval quorum reached. Mandatory waiting period has started."
          : "Independent verification recorded. Awaiting required distinct contact approvals before waiting period can begin.",
        request: waitingResult.request.toSafeObject({
          ownerName: ownerUser?.name || "Estate Owner",
          reviewerName: req.user.name,
        }),
      });
    } catch (error) {
      return next(error);
    }
  }

  // =========================================================================
  // 4. MULTI-PARTY APPROVAL & REJECTION
  // =========================================================================

  async function submitDecision(req, res, next) {
    try {
      const { requestId } = req.params;
      if (!isValidObjectId(requestId)) {
        return next(
          new AppError("Invalid emergency request identifier.", 400, {
            code: "INVALID_REQUEST_ID",
          })
        );
      }

      const { request, policy, isOwner, contact } =
        await loadRequestAccessContext(requestId, req.user._id);

      if (isOwner) {
        return next(
          new AppError(
            "Account owners must use Cancel or Dispute controls rather than contact approval.",
            403,
            { code: "CONTACT_ONLY_ACTION" }
          )
        );
      }

      if (String(req.user._id) === String(request.requesterUserId)) {
        return next(
          new AppError(
            "Requesters cannot approve or vote on their own emergency access request.",
            403,
            { code: "SELF_APPROVAL_FORBIDDEN" }
          )
        );
      }

      if (!isDecisionContactAuthorized({ policy, request, contact })) {
        return next(
          new AppError(
            "You are not an eligible decision contact for this emergency access request.",
            403,
            { code: "CONTACT_NOT_ELIGIBLE" }
          )
        );
      }

      if (request.status !== "pending_review") {
        return next(
          new AppError(
            `This emergency request is '${request.status}' and is no longer accepting approval votes.`,
            409,
            { code: "REQUEST_NOT_AWAITING_DECISION" }
          )
        );
      }

      const { decision, reason = "" } = req.body;
      const now = new Date();

      let decisionDoc;
      try {
        decisionDoc = await EmergencyAccessDecision.create({
          requestId: request._id,
          ownerUserId: request.ownerUserId,
          trustedContactId: contact._id,
          voterUserId: req.user._id,
          decision,
          reason: String(reason || "").trim(),
          decidedAt: now,
        });
      } catch (err) {
        if (err?.code === 11000) {
          return next(
            new AppError(
              "You have already submitted an effective decision for this request.",
              409,
              { code: "DUPLICATE_DECISION" }
            )
          );
        }
        throw err;
      }

      if (decision === "reject") {
        const rejectedReq = await finalizeTerminalEmergencyRequest({
          request,
          targetStatus: "rejected",
          actorUserId: req.user._id,
          actorRole: "contact",
          reason:
            String(reason || "").trim() ||
            `Rejected by trusted contact ${contact.displayName}.`,
          auditEventType: "EMERGENCY_REQUEST_REJECTED",
          auditDetails: `${contact.displayName} rejected emergency access request.`,
          now,
        });

        await EmergencyAccessRequest.updateOne(
          { _id: rejectedReq._id },
          { $set: { rejectionsCount: 1 } }
        );

        const refreshedRejected = await EmergencyAccessRequest.findById(
          rejectedReq._id
        );

        return res.status(200).json({
          success: true,
          message:
            "Rejection recorded. This emergency access request cannot proceed to key recovery.",
          decision: decisionDoc.toSafeObject({ voterName: req.user.name }),
          request: refreshedRejected.toSafeObject(),
        });
      }

      await recordPhase5AuditEvent({
        ownerUserId: request.ownerUserId,
        actorUserId: req.user._id,
        actorRole: "contact",
        eventType: "EMERGENCY_REQUEST_APPROVED",
        targetContactId: contact._id,
        targetEmergencyRequestId: request._id,
        outcome: "success",
        details: `${contact.displayName} recorded approval vote.`,
      });

      const waitingResult = await maybeStartWaitingPeriod({
        requestId: request._id,
        now,
      });

      const live = await computeLiveDecisionCounts({
        request: waitingResult.request,
        policy,
      });
      if (waitingResult.request.status === "pending_review") {
        await EmergencyAccessRequest.updateOne(
          { _id: waitingResult.request._id },
          {
            $set: {
              approvalsCount: live.approvalsCount,
              rejectionsCount: live.rejectionsCount,
            },
          }
        );
      }

      const refreshed = await EmergencyAccessRequest.findById(request._id);

      return res.status(200).json({
        success: true,
        message: waitingResult.started
          ? "Approval recorded, quorum met, and verification passed. Mandatory waiting period started."
          : `Approval recorded (${live.approvalsCount}/${Math.max(policy.approvalThreshold, refreshed.requiredApprovalThreshold)} approvals).`,
        decision: decisionDoc.toSafeObject({ voterName: req.user.name }),
        request: refreshed.toSafeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  // =========================================================================
  // 5. OWNER CANCELLATION & REVIEWER/OWNER DISPUTE
  // =========================================================================

  async function cancelRequest(req, res, next) {
    try {
      const { requestId } = req.params;
      if (!isValidObjectId(requestId)) {
        return next(
          new AppError("Invalid emergency request identifier.", 400, {
            code: "INVALID_REQUEST_ID",
          })
        );
      }

      const { request, isOwner } = await loadRequestAccessContext(
        requestId,
        req.user._id
      );

      if (!isOwner) {
        return next(
          new AppError(
            "Only the verified estate owner can cancel an emergency access request.",
            403,
            { code: "OWNER_ONLY_ACTION" }
          )
        );
      }

      const reason =
        String(req.body?.reason || "").trim() ||
        "Cancelled by verified estate owner.";

      const cancelled = await finalizeTerminalEmergencyRequest({
        request,
        targetStatus: "cancelled",
        actorUserId: req.user._id,
        actorRole: "owner",
        reason,
        auditEventType: "EMERGENCY_REQUEST_CANCELLED",
        auditDetails: `Owner cancelled emergency access request (${reason}).`,
        notifyActionType: "cancelled",
        now: new Date(),
      });

      return res.status(200).json({
        success: true,
        message:
          "Emergency access request cancelled. Any pending waiting period or recovery authorization has been permanently invalidated.",
        request: cancelled.toSafeObject({ ownerName: req.user.name }),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function disputeRequest(req, res, next) {
    try {
      const { requestId } = req.params;
      if (!isValidObjectId(requestId)) {
        return next(
          new AppError("Invalid emergency request identifier.", 400, {
            code: "INVALID_REQUEST_ID",
          })
        );
      }

      const { request, policy, isOwner, contact } =
        await loadRequestAccessContext(requestId, req.user._id);

      const allowed =
        isOwner ||
        isDecisionContactAuthorized({ policy, request, contact }) ||
        isVerifierAuthorized({ policy, request, contact });

      if (!allowed) {
        return next(
          new AppError(
            "You are not authorized to dispute or flag this request.",
            403,
            { code: "DISPUTE_NOT_AUTHORIZED" }
          )
        );
      }

      const reason =
        String(req.body?.reason || "").trim() ||
        (isOwner
          ? "Disputed directly by estate owner."
          : `Flagged as suspicious by ${contact.displayName}.`);

      const disputed = await finalizeTerminalEmergencyRequest({
        request,
        targetStatus: "disputed",
        actorUserId: req.user._id,
        actorRole: isOwner ? "owner" : "contact",
        reason,
        auditEventType: "EMERGENCY_REQUEST_DISPUTED",
        auditDetails: `${isOwner ? "Owner" : contact.displayName} disputed/flagged request (${reason}).`,
        notifyActionType: "disputed",
        now: new Date(),
      });

      return res.status(200).json({
        success: true,
        message:
          "Request flagged as disputed. Key recovery has been halted immediately.",
        request: disputed.toSafeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  // =========================================================================
  // 6. CONTROLLED SHAMIR KEY RECOVERY & POLICY-FILTERED VAULT ACCESS
  // =========================================================================

  async function getShareForEmergencyContribution(req, res, next) {
    try {
      const { requestId } = req.params;
      if (!isValidObjectId(requestId)) {
        return next(
          new AppError("Invalid emergency request identifier.", 400, {
            code: "INVALID_REQUEST_ID",
          })
        );
      }

      const { request, activeShareSet, policy } =
        await verifyRecoveryPrerequisites({
          requestId,
          now: new Date(),
          promoteIfWaitingExpired: true,
        });

      const participantContact = await TrustedContact.findOne({
        ownerUserId: request.ownerUserId,
        contactUserId: req.user._id,
        status: "active",
        role: "recovery_participant",
      });

      if (!participantContact) {
        return next(
          new AppError(
            "Only active Recovery Participants holding a share in the bound active share set can contribute.",
            403,
            { code: "NOT_RECOVERY_PARTICIPANT" }
          )
        );
      }

      const share = await EncryptedKeyShare.findOne({
        ownerUserId: request.ownerUserId,
        shareSetId: activeShareSet._id,
        trustedContactId: participantContact._id,
        recipientUserId: req.user._id,
        status: "active",
      });

      if (!share) {
        return next(
          new AppError(
            "No active Shamir share found for your account in the current KeyShareSet.",
            404,
            { code: "SHARE_NOT_FOUND" }
          )
        );
      }

      const myRecipientKey = await RecipientPublicKey.findOne({
        userId: req.user._id,
        status: "active",
      });

      // Target recipients are active eligible contacts (including requester or recovery participants)
      // for this owner who have an active verified RecipientPublicKey.
      const eligibleContactDocs = await TrustedContact.find({
        _id: { $in: policy.eligibleContactIds },
        ownerUserId: request.ownerUserId,
        status: "active",
      });
      const eligibleUserIds = [
        ...new Set(eligibleContactDocs.map((c) => String(c.contactUserId))),
      ];
      const [eligibleUsers, targetKeys] = await Promise.all([
        eligibleUserIds.length > 0
          ? User.find({ _id: { $in: eligibleUserIds } }).select("name")
          : [],
        eligibleUserIds.length > 0
          ? RecipientPublicKey.find({
              userId: { $in: eligibleUserIds },
              status: "active",
            })
          : [],
      ]);

      const nameByUserId = new Map(
        eligibleUsers.map((u) => [String(u._id), u.name])
      );
      const keyByUserId = new Map(
        targetKeys.map((k) => [String(k.userId), k.toPublicDirectoryObject()])
      );

      const eligibleTargetRecipients = eligibleContactDocs
        .filter((c) => keyByUserId.has(String(c.contactUserId)))
        .map((c) => ({
          contactId: String(c._id),
          userId: String(c.contactUserId),
          displayName:
            nameByUserId.get(String(c.contactUserId)) || c.displayName,
          role: c.role,
          isRequester:
            String(c.contactUserId) === String(request.requesterUserId),
          recipientKey: keyByUserId.get(String(c.contactUserId)),
        }));

      return res.status(200).json({
        success: true,
        requestId: String(request._id),
        shareSet: activeShareSet.toSafeObject(),
        myShare: share.toRecipientObject(),
        myRecipientKey: myRecipientKey
          ? myRecipientKey.toOwnerEnvelopeObject()
          : null,
        eligibleTargetRecipients,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function contributeShareForRecovery(req, res, next) {
    try {
      const { requestId } = req.params;
      if (!isValidObjectId(requestId)) {
        return next(
          new AppError("Invalid emergency request identifier.", 400, {
            code: "INVALID_REQUEST_ID",
          })
        );
      }

      const now = new Date();
      const { request, policy, vault, activeShareSet } =
        await verifyRecoveryPrerequisites({
          requestId,
          now,
          promoteIfWaitingExpired: true,
        });

      const participantContact = await TrustedContact.findOne({
        ownerUserId: request.ownerUserId,
        contactUserId: req.user._id,
        status: "active",
        role: "recovery_participant",
      });

      if (!participantContact) {
        return next(
          new AppError(
            "Only active Recovery Participants for this estate can contribute a share.",
            403,
            { code: "NOT_RECOVERY_PARTICIPANT" }
          )
        );
      }

      const {
        sourceShareId,
        targetRecipientUserId,
        shareIndex,
        targetRecipientKeyVersion,
        targetRecipientKeyFingerprint,
        ephemeralPublicKeySpkiB64,
        encryptedContributionCiphertext,
        encryptionIV,
      } = req.body;

      // Reject wrong-owner shares, wrong-user shares, and revoked/superseded shares strictly!
      const sourceShare = await EncryptedKeyShare.findById(sourceShareId);
      if (!sourceShare) {
        return next(
          new AppError("Encrypted key share not found.", 404, {
            code: "SHARE_NOT_FOUND",
          })
        );
      }

      if (
        String(sourceShare.ownerUserId) !== String(request.ownerUserId) ||
        String(sourceShare.vaultId) !== String(vault._id)
      ) {
        return next(
          new AppError(
            "Share belongs to a different estate or vault and cannot be used here.",
            403,
            { code: "WRONG_OWNER_SHARE_REJECTED" }
          )
        );
      }

      if (
        String(sourceShare.recipientUserId) !== String(req.user._id) ||
        String(sourceShare.trustedContactId) !== String(participantContact._id)
      ) {
        return next(
          new AppError(
            "You can only contribute your own assigned recovery share.",
            403,
            { code: "SHARE_OWNERSHIP_MISMATCH" }
          )
        );
      }

      if (
        sourceShare.status !== "active" ||
        String(sourceShare.shareSetId) !== String(activeShareSet._id) ||
        sourceShare.shareTargetType !== "emergency_release_kek" ||
        sourceShare.releaseKekVersion !== activeShareSet.releaseKekVersion
      ) {
        return next(
          new AppError(
            "This share belongs to an inactive, revoked, superseded, or legacy VMK share set.",
            409,
            { code: "EXPIRED_OR_REVOKED_SHARE_SET" }
          )
        );
      }

      if (sourceShare.shareIndex !== shareIndex) {
        return next(
          new AppError("Share index does not match assigned share.", 400, {
            code: "SHARE_INDEX_MISMATCH",
          })
        );
      }

      // Verify target recipient is an active eligible contact with active verified RecipientPublicKey
      const targetContact = await TrustedContact.findOne({
        ownerUserId: request.ownerUserId,
        contactUserId: targetRecipientUserId,
        status: "active",
      });
      const isTargetEligible =
        targetContact &&
        (policy.eligibleContactIds || []).some(
          (id) => String(id) === String(targetContact._id)
        );

      if (!isTargetEligible) {
        return next(
          new AppError(
            "Target recovery recipient is not an active eligible contact for this request.",
            403,
            { code: "TARGET_RECIPIENT_NOT_ELIGIBLE" }
          )
        );
      }

      const targetKey = await RecipientPublicKey.findOne({
        userId: targetRecipientUserId,
        status: "active",
      });
      if (
        !targetKey ||
        targetKey.keyVersion !== targetRecipientKeyVersion ||
        targetKey.keyFingerprint !==
          targetRecipientKeyFingerprint.trim().toLowerCase()
      ) {
        return next(
          new AppError(
            "Target recipient public key metadata is missing or stale.",
            409,
            { code: "TARGET_RECIPIENT_KEY_MISMATCH" }
          )
        );
      }

      let contribution;
      try {
        contribution = await EmergencyShareContribution.create({
          requestId: request._id,
          ownerUserId: request.ownerUserId,
          vaultId: vault._id,
          shareSetId: activeShareSet._id,
          vaultKeyVersion: activeShareSet.vaultKeyVersion,
          shareTargetType: "emergency_release_kek",
          releaseKekVersion: activeShareSet.releaseKekVersion,
          contributorContactId: participantContact._id,
          contributorUserId: req.user._id,
          sourceShareId: sourceShare._id,
          shareIndex: sourceShare.shareIndex,
          targetRecipientUserId,
          targetRecipientKeyId: targetKey._id,
          targetRecipientKeyVersion: targetKey.keyVersion,
          targetRecipientKeyFingerprint: targetKey.keyFingerprint,
          ephemeralPublicKeySpkiB64,
          encryptedContributionCiphertext,
          encryptionIV,
          encryptionAlgorithm: "ECDH-P256+HKDF-SHA256+AES-256-GCM",
          encryptionVersion: 1,
          contributedAt: now,
        });
      } catch (err) {
        if (err?.code === 11000) {
          return next(
            new AppError(
              "You have already contributed your share for this emergency recovery request.",
              409,
              { code: "DUPLICATE_SHARE_CONTRIBUTION" }
            )
          );
        }
        throw err;
      }

      // Guard against concurrent ShareSet revocation or ReleaseKEK rotation mid-contribution
      const [stillActiveShareSet, stillAlignedVault] = await Promise.all([
        KeyShareSet.exists({
          _id: activeShareSet._id,
          status: "active",
          releaseKekVersion: activeShareSet.releaseKekVersion,
        }),
        Vault.exists({
          _id: vault._id,
          releaseKekVersion: activeShareSet.releaseKekVersion,
          releaseKekRotationRequired: false,
        }),
      ]);
      if (!stillActiveShareSet || !stillAlignedVault) {
        await EmergencyShareContribution.deleteOne({ _id: contribution._id }).catch(
          () => {}
        );
        return next(
          new AppError(
            "The Emergency ShareSet or ReleaseKEK rotated concurrently while submitting your share.",
            409,
            { code: "SHARE_SET_REVOKED_OR_CHANGED" }
          )
        );
      }

      await recordPhase5AuditEvent({
        ownerUserId: request.ownerUserId,
        actorUserId: req.user._id,
        actorRole: "recipient_user",
        eventType: "EMERGENCY_SHARE_CONTRIBUTED",
        targetContactId: participantContact._id,
        targetShareSetId: activeShareSet._id,
        targetEmergencyRequestId: request._id,
        outcome: "success",
        details: `${participantContact.displayName} contributed ECIES-encrypted Shamir share #${sourceShare.shareIndex} for authorized threshold reconstruction.`,
      });

      const targetCount = await EmergencyShareContribution.countDocuments({
        requestId: request._id,
        shareSetId: activeShareSet._id,
        targetRecipientUserId,
      });

      return res.status(201).json({
        success: true,
        message: `Encrypted Shamir share #${sourceShare.shareIndex} contributed cleanly (${targetCount}/${activeShareSet.threshold} contributions collected for recipient).`,
        contribution: contribution.toSafeSummary({
          contributorName: req.user.name,
        }),
        contributedForTargetCount: targetCount,
        requiredShamirThreshold: activeShareSet.threshold,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function validateAuthorizedRecoverySession({ requestId, userId }) {
    const now = new Date();
    const { request, policy, vault, activeShareSet } =
      await verifyRecoveryPrerequisites({
        requestId,
        now,
        promoteIfWaitingExpired: true,
      });

    const callerContact = await TrustedContact.findOne({
      ownerUserId: request.ownerUserId,
      contactUserId: userId,
      status: "active",
    });

    const callerEligible =
      callerContact &&
      (policy.eligibleContactIds || []).some(
        (id) => String(id) === String(callerContact._id)
      );

    if (!callerEligible) {
      throw new AppError(
        "Only active eligible emergency contacts can open recovery access.",
        403,
        { code: "CONTACT_NOT_ELIGIBLE" }
      );
    }

    const rawContribs = await EmergencyShareContribution.find({
      requestId: request._id,
      shareSetId: activeShareSet._id,
      shareTargetType: "emergency_release_kek",
      releaseKekVersion: vault.releaseKekVersion,
      targetRecipientUserId: userId,
    }).sort({ shareIndex: 1 });

    // Authoritatively re-validate every contribution against active recovery_participant links and shareSet!
    const validRefUsers = new Set(
      (activeShareSet.participantRefs || []).map((ref) =>
        String(ref.contactUserId)
      )
    );
    const contributorIds = rawContribs.map((c) => c.contributorUserId);
    const activeContributors =
      contributorIds.length > 0
        ? await TrustedContact.find({
            ownerUserId: request.ownerUserId,
            contactUserId: { $in: contributorIds },
            status: "active",
            role: "recovery_participant",
          })
        : [];
    const activeContribUserSet = new Set(
      activeContributors.map((c) => String(c.contactUserId))
    );

    const seenContributors = new Set();
    const seenIndexes = new Set();
    const validContributions = [];

    for (const row of rawContribs) {
      const uidStr = String(row.contributorUserId);
      if (
        !validRefUsers.has(uidStr) ||
        !activeContribUserSet.has(uidStr) ||
        seenContributors.has(uidStr) ||
        seenIndexes.has(row.shareIndex)
      ) {
        continue;
      }
      seenContributors.add(uidStr);
      seenIndexes.add(row.shareIndex);
      validContributions.push(row);
    }

    if (validContributions.length < activeShareSet.threshold) {
      throw new AppError(
        `Shamir threshold not yet satisfied (${validContributions.length}/${activeShareSet.threshold} distinct participant share contributions for your account).`,
        403,
        { code: "INSUFFICIENT_RECOVERY_SHARES" }
      );
    }

    return {
      request,
      policy,
      vault,
      activeShareSet,
      callerContact,
      validContributions,
    };
  }

  async function getAuthorizedRecoveryPackage(req, res, next) {
    try {
      const { requestId } = req.params;
      if (!isValidObjectId(requestId)) {
        return next(
          new AppError("Invalid emergency request identifier.", 400, {
            code: "INVALID_REQUEST_ID",
          })
        );
      }

      const {
        request,
        policy,
        vault,
        activeShareSet,
        callerContact,
        validContributions,
      } = await validateAuthorizedRecoverySession({
        requestId,
        userId: req.user._id,
      });

      const myRecipientKey = await RecipientPublicKey.findOne({
        userId: req.user._id,
        status: "active",
      });

      if (!myRecipientKey) {
        return next(
          new AppError(
            "Your active RecipientPublicKey is required to unwrap share contributions.",
            403,
            { code: "RECIPIENT_KEY_MISSING" }
          )
        );
      }

      const assetFilter = buildPermittedAssetsMongoQuery({
        ownerUserId: request.ownerUserId,
        policy,
      });

      const [permittedAssetsAll, totalOwnerAssets] = await Promise.all([
        assetFilter
          ? DigitalAsset.find({
              ...assetFilter,
              keyFormatVersion: 2,
              migrationState: { $in: ["none", "migrated"] },
            })
              .sort({ updatedAt: -1 })
              .populate("fileReferences")
          : [],
        DigitalAsset.countDocuments({ userId: request.ownerUserId }),
      ]);

      // Strictly query active EmergencyAssetKeyGrant matching BOTH active ReleaseKEK version & Policy version
      const permittedAssetIds = permittedAssetsAll.map((a) => a._id);
      const activeGrants =
        permittedAssetIds.length > 0
          ? await EmergencyAssetKeyGrant.find({
              ownerUserId: request.ownerUserId,
              assetId: { $in: permittedAssetIds },
              status: "active",
              releaseKekVersion: vault.releaseKekVersion,
              policyVersion: policy.policyVersion || 1,
            })
          : [];

      const grantByAssetId = new Map(
        activeGrants.map((g) => [String(g.assetId), g])
      );
      const validGrants = [];
      const grantedAssets = permittedAssetsAll.filter((asset) => {
        const g = grantByAssetId.get(String(asset._id));
        if (!g || (g.dekVersion || 1) !== (asset.dekVersion || 1)) {
          return false;
        }
        validGrants.push(g);
        return true;
      });
      const missingGrantCount = Math.max(
        0,
        permittedAssetsAll.length - grantedAssets.length
      );

      // Guard against concurrent policy narrowing or ReleaseKEK rotation during assembly
      const [latestPolicy, latestVault] = await Promise.all([
        EmergencyAccessPolicy.findById(policy._id),
        Vault.findById(vault._id),
      ]);
      if (
        !latestPolicy ||
        !latestPolicy.enabled ||
        (latestPolicy.policyVersion || 1) !== (policy.policyVersion || 1) ||
        !latestVault ||
        latestVault.releaseKekVersion !== vault.releaseKekVersion ||
        latestVault.releaseKekRotationRequired
      ) {
        return next(
          new AppError(
            "Emergency policy or ReleaseKEK updated concurrently; retry recovery unlock.",
            409,
            { code: "CONCURRENT_POLICY_OR_KEY_UPDATE" }
          )
        );
      }

      await recordPhase5AuditEvent({
        ownerUserId: request.ownerUserId,
        actorUserId: req.user._id,
        actorRole: "recipient_user",
        eventType: "EMERGENCY_VAULT_ACCESSED",
        targetContactId: callerContact._id,
        targetShareSetId: activeShareSet._id,
        targetEmergencyRequestId: request._id,
        outcome: "success",
        details: `${callerContact.displayName} retrieved cryptographic DEK grants & ciphertext (${grantedAssets.length}/${totalOwnerAssets} permitted records released; never exposing VMK).`,
      });

      return res.status(200).json({
        success: true,
        ownerUserId: String(request.ownerUserId),
        policyVersion: policy.policyVersion || 1,
        shareSet: {
          id: String(activeShareSet._id),
          shareTargetType: activeShareSet.shareTargetType,
          releaseKekVersion: activeShareSet.releaseKekVersion,
          threshold: activeShareSet.threshold,
          totalShares: activeShareSet.totalShares,
          vaultKeyVersion: activeShareSet.vaultKeyVersion,
        },
        myRecipientKey: myRecipientKey.toOwnerEnvelopeObject(),
        contributions: validContributions.map((c) => c.toTargetPayload()),
        permittedGrants: validGrants.map((g) => g.toSafeObject()),
        permittedAssets: grantedAssets.map((a) =>
          a.toEmergencyRecoveryObject()
        ),
        policyReleaseSummary: {
          mode: policy.releaseScope?.mode || "selected_categories",
          allowedCategories: policy.releaseScope?.allowedCategories || [],
          permittedAssetCount: grantedAssets.length,
          missingGrantCount,
          totalOwnerAssetsCount: totalOwnerAssets,
          privateWithheldCount: Math.max(
            0,
            totalOwnerAssets - grantedAssets.length
          ),
          recoveryInstructions: policy.recoveryInstructions || "",
        },
        legalNotice: LEGAL_INHERITANCE_NOTICE,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function downloadAuthorizedAssetFile(req, res, next) {
    try {
      const { requestId, assetId, fileId } = req.params;
      if (
        !isValidObjectId(requestId) ||
        !isValidObjectId(assetId) ||
        !isValidObjectId(fileId)
      ) {
        return next(
          new AppError("Invalid recovery, asset, or file identifier.", 400, {
            code: "INVALID_IDENTIFIER",
          })
        );
      }

      const { request, policy, vault } = await validateAuthorizedRecoverySession({
        requestId,
        userId: req.user._id,
      });

      const asset = await DigitalAsset.findOne({
        _id: assetId,
        userId: request.ownerUserId,
      });

      if (
        !asset ||
        (asset.keyFormatVersion || 1) !== 2 ||
        !isAssetPermittedByPolicy(asset, policy)
      ) {
        return next(
          new AppError(
            "This asset is either private or outside the permitted emergency release scope.",
            403,
            { code: "ASSET_NOT_PERMITTED_BY_POLICY" }
          )
        );
      }

      const activeGrant = await EmergencyAssetKeyGrant.exists({
        ownerUserId: request.ownerUserId,
        assetId: asset._id,
        status: "active",
        releaseKekVersion: vault.releaseKekVersion,
        policyVersion: policy.policyVersion || 1,
        dekVersion: asset.dekVersion || 1,
      });
      if (!activeGrant) {
        return next(
          new AppError(
            "No active emergency DEK grant authorizes access to this asset's attachments.",
            403,
            { code: "EMERGENCY_GRANT_MISSING_OR_REVOKED" }
          )
        );
      }

      const fileRecord = await VaultFile.findOne({
        _id: fileId,
        assetId: asset._id,
        userId: request.ownerUserId,
      }).select("+encryptedFileLocation");

      if (!fileRecord) {
        return next(
          new AppError("Encrypted document not found.", 404, {
            code: "FILE_NOT_FOUND",
          })
        );
      }

      const ciphertextBuffer = await vaultStorage.readEncryptedObject({
        storageKey: fileRecord.encryptedFileLocation,
      });

      res.setHeader("Content-Type", "application/octet-stream");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Cache-Control", "no-store");
      res.setHeader(
        "Content-Disposition",
        'attachment; filename="encrypted-recovery-object.bin"'
      );
      res.setHeader("X-File-Encryption-IV", fileRecord.encryptionIV);
      res.setHeader("X-File-Name-IV", fileRecord.fileNameIV);
      res.setHeader("X-Encrypted-File-Name", fileRecord.encryptedFileName);
      res.setHeader("X-File-Mime-Type", fileRecord.mimeType);
      res.setHeader(
        "X-Encryption-Version",
        String(fileRecord.encryptionVersion)
      );
      res.setHeader(
        "X-Key-Format-Version",
        String(fileRecord.keyFormatVersion || 2)
      );
      res.setHeader(
        "X-Dek-Version",
        String(fileRecord.dekVersion || asset.dekVersion || 1)
      );

      return res.status(200).send(ciphertextBuffer);
    } catch (error) {
      return next(error);
    }
  }

  return {
    getPolicyOverview,
    updatePolicy,
    syncEmergencyGrants,
    rotateReleaseKekAndSyncGrants,
    listRequests,
    createRequest,
    getRequestDetail,
    submitVerification,
    submitDecision,
    cancelRequest,
    disputeRequest,
    getShareForEmergencyContribution,
    contributeShareForRecovery,
    getAuthorizedRecoveryPackage,
    downloadAuthorizedAssetFile,
  };
}
