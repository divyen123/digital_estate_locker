import mongoose from "mongoose";
import EncryptedKeyShare from "../models/EncryptedKeyShare.js";
import KeyShareSet from "../models/KeyShareSet.js";
import RecipientPublicKey from "../models/RecipientPublicKey.js";
import RecoveryConfiguration from "../models/RecoveryConfiguration.js";
import TrustedContact from "../models/TrustedContact.js";
import Vault from "../models/Vault.js";
import { recordPhase5AuditEvent } from "../services/auditLogService.js";
import { invalidateActiveShareSet } from "../services/phase5LifecycleService.js";
import { AppError } from "../utils/AppError.js";
import { signAllocationPayload, timingSafeEqualHex } from "../utils/crypto.js";
import { isValidObjectId } from "../utils/validators.js";

/**
 * Factory creating recovery threshold settings, Shamir share-set registration,
 * revocation, and recipient-scoped encrypted share endpoints.
 *
 * @param {{ securityConfig: ReturnType<import("../config/security.js").getSecurityConfig> }} deps
 */
export function createRecoveryController({ securityConfig }) {
  function shareSetAllocationSignature(
    userId,
    vaultId,
    shareSetId,
    vaultKeyVersion,
    shareTargetType = "vault_master_key",
    releaseKekVersion = 0
  ) {
    return signAllocationPayload(
      securityConfig.sessionSecret,
      `shareset:${String(userId)}:${String(vaultId)}:${String(shareSetId)}:${Number(vaultKeyVersion)}:${String(shareTargetType)}:${Number(releaseKekVersion || 0)}`
    );
  }

  async function requireInitializedVault(userId) {
    const vault = await Vault.findOne({ userId });
    if (!vault) {
      throw new AppError(
        "Initialize your Digital Asset Vault before configuring key sharing or recovery thresholds.",
        404,
        { code: "VAULT_NOT_INITIALIZED" }
      );
    }
    return vault;
  }

  async function getOrCreateRecoveryConfig(userId, vaultId) {
    return RecoveryConfiguration.findOneAndUpdate(
      { ownerUserId: userId },
      {
        $setOnInsert: {
          ownerUserId: userId,
          vaultId,
        },
      },
      {
        upsert: true,
        returnDocument: "after",
        setDefaultsOnInsert: true,
      }
    );
  }

  async function getRecoveryConfiguration(req, res, next) {
    try {
      const vault = await requireInitializedVault(req.user._id);
      const config = await getOrCreateRecoveryConfig(req.user._id, vault._id);

      const [
        activeShareSet,
        activeEmergencyShareSet,
        recentShareSets,
        eligibleContacts,
      ] = await Promise.all([
        KeyShareSet.findOne({
          ownerUserId: req.user._id,
          status: "active",
          $or: [
            { shareTargetType: "vault_master_key" },
            { shareTargetType: { $exists: false } },
          ],
        }),
        KeyShareSet.findOne({
          ownerUserId: req.user._id,
          status: "active",
          shareTargetType: "emergency_release_kek",
        }),
        KeyShareSet.find({ ownerUserId: req.user._id })
          .sort({ createdAt: -1 })
          .limit(12),
        TrustedContact.find({
          ownerUserId: req.user._id,
          status: "active",
          role: "recovery_participant",
        }).sort({ displayName: 1 }),
      ]);

      const eligibleUserIds = eligibleContacts.map((c) => c.contactUserId);
      const activeKeys = await RecipientPublicKey.find({
        userId: { $in: eligibleUserIds },
        status: "active",
      });
      const keyByUserId = new Map(
        activeKeys.map((k) => [String(k.userId), k.toPublicDirectoryObject()])
      );

      const eligibleParticipants = eligibleContacts.map((contact) => {
        const pubKey = keyByUserId.get(String(contact.contactUserId)) || null;
        return {
          id: String(contact._id),
          contactUserId: String(contact.contactUserId),
          displayName: contact.displayName,
          contactEmail: contact.contactEmail,
          relationship: contact.relationship,
          verifiedAt: contact.verifiedAt,
          hasActiveKey: Boolean(pubKey),
          recipientKey: pubKey,
        };
      });

      return res.status(200).json({
        success: true,
        configuration: config.toSafeObject(),
        vault: {
          vaultId: String(vault._id),
          keyVersion: vault.keyVersion,
          encryptionSchemaVersion: vault.encryptionSchemaVersion || 1,
          releaseKekVersion: vault.releaseKekVersion || 0,
          releaseKekRotationRequired: Boolean(vault.releaseKekRotationRequired),
          hasReleaseKek: Boolean(vault.wrappedEmergencyReleaseKek),
        },
        eligibleParticipants,
        activeShareSet: activeShareSet ? activeShareSet.toSafeObject() : null,
        activeEmergencyShareSet: activeEmergencyShareSet
          ? activeEmergencyShareSet.toSafeObject()
          : null,
        recentShareSets: recentShareSets.map((s) => s.toSafeObject()),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function updateRecoveryConfiguration(req, res, next) {
    try {
      const vault = await requireInitializedVault(req.user._id);
      const config = await getOrCreateRecoveryConfig(req.user._id, vault._id);

      const {
        requiredThreshold,
        totalParticipants,
        participantContactIds = [],
      } = req.body;

      if (participantContactIds.length > 0) {
        const contacts = await TrustedContact.find({
          _id: { $in: participantContactIds },
          ownerUserId: req.user._id,
          status: "active",
          role: "recovery_participant",
        });

        if (contacts.length !== participantContactIds.length) {
          return next(
            new AppError(
              "All selected participants must be active, accepted Recovery Participants.",
              400,
              { code: "PARTICIPANT_NOT_ELIGIBLE" }
            )
          );
        }

        const keyCount = await RecipientPublicKey.countDocuments({
          userId: { $in: contacts.map((c) => c.contactUserId) },
          status: "active",
        });

        if (keyCount !== contacts.length) {
          return next(
            new AppError(
              "Every selected Recovery Participant must register and verify their recipient public key before being assigned.",
              400,
              { code: "PARTICIPANT_MISSING_KEY" }
            )
          );
        }
      }

      const prevIds = (config.participantContactIds || []).map((id) =>
        String(id)
      );
      const nextIds = participantContactIds.map((id) => String(id));
      const changedConfig =
        config.requiredThreshold !== requiredThreshold ||
        config.totalParticipants !== totalParticipants ||
        prevIds.length !== nextIds.length ||
        prevIds.some((id, idx) => id !== nextIds[idx]);

      config.requiredThreshold = requiredThreshold;
      config.totalParticipants = totalParticipants;
      config.participantContactIds = participantContactIds;
      config.lastConfiguredAt = new Date();
      await config.save();

      let invalidatedSet = null;
      if (changedConfig) {
        invalidatedSet = await invalidateActiveShareSet({
          ownerUserId: req.user._id,
          actorUserId: req.user._id,
          actorRole: "owner",
          statusToSet: "superseded",
          reason: `Recovery configuration updated (${requiredThreshold}-of-${totalParticipants}); regenerate shares.`,
        });
      }

      await recordPhase5AuditEvent({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        eventType: "RECOVERY_THRESHOLD_CHANGED",
        outcome: "success",
        details: `Configured ${requiredThreshold}-of-${totalParticipants} threshold across ${participantContactIds.length} assigned participants.`,
      });

      const refreshed = await RecoveryConfiguration.findById(config._id);

      return res.status(200).json({
        success: true,
        message: invalidatedSet
          ? `Recovery configuration updated to ${requiredThreshold}-of-${totalParticipants}. Previous share set invalidated; generate a fresh share set.`
          : `Recovery configuration updated (${requiredThreshold}-of-${totalParticipants}).`,
        configuration: refreshed.toSafeObject(),
        shareSetInvalidated: Boolean(invalidatedSet),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function prepareShareSet(req, res, next) {
    try {
      const vault = await requireInitializedVault(req.user._id);
      const rawTarget = req.body?.shareTargetType;
      const shareTargetType =
        rawTarget === undefined ? "vault_master_key" : rawTarget;

      if (
        !["vault_master_key", "emergency_release_kek"].includes(shareTargetType)
      ) {
        return next(
          new AppError("Unsupported shareTargetType.", 400, {
            code: "INVALID_SHARE_TARGET_TYPE",
          })
        );
      }

      if (shareTargetType === "emergency_release_kek") {
        if (!vault.wrappedEmergencyReleaseKek || !vault.releaseKekVersion) {
          return next(
            new AppError(
              "Initialize your Emergency ReleaseKEK before generating emergency recovery shares.",
              400,
              { code: "RELEASE_KEK_NOT_INITIALIZED" }
            )
          );
        }
        if (vault.releaseKekRotationRequired) {
          return next(
            new AppError(
              "Rotate your Emergency ReleaseKEK and re-sync asset grants before generating new emergency recovery shares.",
              409,
              { code: "RELEASE_KEK_ROTATION_REQUIRED" }
            )
          );
        }
      }

      const releaseKekVersion =
        shareTargetType === "emergency_release_kek"
          ? vault.releaseKekVersion
          : null;
      const shareSetId = new mongoose.Types.ObjectId().toString();
      const userIdStr = String(req.user._id);
      const vaultIdStr = String(vault._id);

      const allocationToken = shareSetAllocationSignature(
        userIdStr,
        vaultIdStr,
        shareSetId,
        vault.keyVersion,
        shareTargetType,
        releaseKekVersion || 0
      );

      return res.status(200).json({
        success: true,
        allocation: {
          shareSetId,
          vaultId: vaultIdStr,
          ownerUserId: userIdStr,
          vaultKeyVersion: vault.keyVersion,
          shareTargetType,
          releaseKekVersion,
          encryptionVersion:
            shareTargetType === "emergency_release_kek" ? 2 : 1,
          allocationToken,
        },
      });
    } catch (error) {
      return next(error);
    }
  }

  async function createShareSet(req, res, next) {
    try {
      const vault = await requireInitializedVault(req.user._id);
      const {
        shareSetId,
        allocationToken,
        threshold,
        vaultKeyVersion,
        shareTargetType = "vault_master_key",
        releaseKekVersion = null,
        shares,
      } = req.body;

      if (vaultKeyVersion !== vault.keyVersion) {
        return next(
          new AppError(
            "Vault key version changed. Reload vault envelope and retry share generation.",
            409,
            { code: "VAULT_KEY_VERSION_CONFLICT" }
          )
        );
      }

      if (shareTargetType === "emergency_release_kek") {
        if (!vault.wrappedEmergencyReleaseKek || !vault.releaseKekVersion) {
          return next(
            new AppError(
              "Emergency ReleaseKEK is not initialized.",
              400,
              { code: "RELEASE_KEK_NOT_INITIALIZED" }
            )
          );
        }
        if (vault.releaseKekRotationRequired) {
          return next(
            new AppError(
              "Rotate ReleaseKEK after scope exclusions before creating emergency shares.",
              409,
              { code: "RELEASE_KEK_ROTATION_REQUIRED" }
            )
          );
        }
        if (releaseKekVersion !== vault.releaseKekVersion) {
          return next(
            new AppError(
              "ReleaseKEK version mismatch. Reload and retry share generation.",
              409,
              { code: "RELEASE_KEK_VERSION_CONFLICT" }
            )
          );
        }
      }

      const expectedSig = shareSetAllocationSignature(
        req.user._id,
        vault._id,
        shareSetId,
        vault.keyVersion,
        shareTargetType,
        shareTargetType === "emergency_release_kek" ? vault.releaseKekVersion : 0
      );
      if (!timingSafeEqualHex(allocationToken, expectedSig)) {
        return next(
          new AppError(
            "Invalid or expired share-set allocation for AAD binding.",
            403,
            { code: "INVALID_SHARE_SET_ALLOCATION" }
          )
        );
      }

      const duplicate = await KeyShareSet.exists({ _id: shareSetId });
      if (duplicate) {
        return next(
          new AppError("Share-set allocation identifier has already been used.", 409, {
            code: "SHARE_SET_ALREADY_EXISTS",
          })
        );
      }

      const requestedContactIds = shares.map((s) => s.trustedContactId);
      const eligibleContacts = await TrustedContact.find({
        _id: { $in: requestedContactIds },
        ownerUserId: req.user._id,
        status: "active",
        role: "recovery_participant",
      });

      if (eligibleContacts.length !== shares.length) {
        return next(
          new AppError(
            "Every share recipient must be an active, verified Recovery Participant owned by this account.",
            400,
            { code: "INVALID_PARTICIPANT_ROLE_OR_STATUS" }
          )
        );
      }

      const contactById = new Map(
        eligibleContacts.map((c) => [String(c._id), c])
      );

      const activeKeys = await RecipientPublicKey.find({
        userId: { $in: eligibleContacts.map((c) => c.contactUserId) },
        status: "active",
      });
      const keyByUserId = new Map(activeKeys.map((k) => [String(k.userId), k]));

      const participantRefs = [];
      const shareDocs = [];

      for (const share of shares) {
        const contact = contactById.get(String(share.trustedContactId));
        const recKey = keyByUserId.get(String(contact.contactUserId));
        if (!recKey) {
          return next(
            new AppError(
              `Participant ${contact.displayName} has no active verified recipient public key.`,
              400,
              { code: "RECIPIENT_KEY_STALE_OR_MISSING" }
            )
          );
        }

        if (
          recKey.keyVersion !== share.recipientKeyVersion ||
          recKey.keyFingerprint !==
            share.recipientKeyFingerprint.trim().toLowerCase()
        ) {
          return next(
            new AppError(
              `Recipient key for ${contact.displayName} changed or mismatched. Refresh participant keys and retry.`,
              409,
              { code: "RECIPIENT_KEY_VERSION_MISMATCH" }
            )
          );
        }

        participantRefs.push({
          trustedContactId: contact._id,
          contactUserId: contact.contactUserId,
          shareIndex: share.shareIndex,
          recipientKeyVersion: recKey.keyVersion,
          recipientKeyFingerprint: recKey.keyFingerprint,
        });

        shareDocs.push({
          ownerUserId: req.user._id,
          vaultId: vault._id,
          shareSetId,
          trustedContactId: contact._id,
          recipientUserId: contact.contactUserId,
          recipientPublicKeyId: recKey._id,
          recipientKeyVersion: recKey.keyVersion,
          recipientKeyFingerprint: recKey.keyFingerprint,
          vaultKeyVersion: vault.keyVersion,
          shareTargetType,
          releaseKekVersion:
            shareTargetType === "emergency_release_kek"
              ? vault.releaseKekVersion
              : null,
          shareIndex: share.shareIndex,
          ephemeralPublicKeySpkiB64: share.ephemeralPublicKeySpkiB64,
          encryptedShareCiphertext: share.encryptedShareCiphertext,
          encryptionIV: share.encryptionIV,
          encryptionAlgorithm: "ECDH-P256+HKDF-SHA256+AES-256-GCM",
          encryptionVersion: shareTargetType === "emergency_release_kek" ? 2 : 1,
          status: "active",
        });
      }

      const now = new Date();
      const targetMatch =
        shareTargetType === "emergency_release_kek"
          ? { shareTargetType: "emergency_release_kek" }
          : {
              $or: [
                { shareTargetType: "vault_master_key" },
                { shareTargetType: { $exists: false } },
              ],
            };
      const priorActive = await KeyShareSet.findOne({
        ownerUserId: req.user._id,
        status: "active",
        ...targetMatch,
      });
      if (priorActive) {
        priorActive.status = "superseded";
        priorActive.revocationReason = `Superseded by new ${threshold}-of-${shares.length} (${shareTargetType}) share set.`;
        priorActive.revokedAt = now;
        await priorActive.save();

        await EncryptedKeyShare.updateMany(
          { shareSetId: priorActive._id, status: "active" },
          { $set: { status: "superseded", revokedAt: now } }
        );
      }

      const createdSet = await KeyShareSet.create({
        _id: shareSetId,
        ownerUserId: req.user._id,
        vaultId: vault._id,
        vaultKeyVersion: vault.keyVersion,
        shareTargetType,
        releaseKekVersion:
          shareTargetType === "emergency_release_kek"
            ? vault.releaseKekVersion
            : null,
        threshold,
        totalShares: shares.length,
        participantRefs,
        status: "active",
      });

      const createdShares = await EncryptedKeyShare.insertMany(shareDocs);

      const configSet =
        shareTargetType === "emergency_release_kek"
          ? {
              activeEmergencyShareSetId: createdSet._id,
              emergencyNeedsRegeneration: false,
            }
          : {
              activeShareSetId: createdSet._id,
              needsRegeneration: false,
            };

      await RecoveryConfiguration.findOneAndUpdate(
        { ownerUserId: req.user._id },
        {
          $set: {
            vaultId: vault._id,
            requiredThreshold: threshold,
            totalParticipants: shares.length,
            participantContactIds: eligibleContacts.map((c) => c._id),
            ...configSet,
            lastConfiguredAt: now,
          },
        },
        { upsert: true, returnDocument: "after" }
      );

      await recordPhase5AuditEvent({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        eventType: "SHARE_SET_GENERATED",
        targetShareSetId: createdSet._id,
        outcome: "success",
        details: `Generated ${threshold}-of-${shares.length} ${shareTargetType} share set (vault key v${vault.keyVersion}${shareTargetType === "emergency_release_kek" ? `, ReleaseKEK v${vault.releaseKekVersion}` : ""}).`,
      });

      return res.status(201).json({
        success: true,
        message: `Generated and stored ${threshold}-of-${shares.length} encrypted recovery key shares.`,
        shareSet: createdSet.toSafeObject(),
        shareStatuses: createdShares.map((s) => s.toOwnerStatusObject()),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function listShareSets(req, res, next) {
    try {
      await requireInitializedVault(req.user._id);

      const shareSets = await KeyShareSet.find({
        ownerUserId: req.user._id,
      }).sort({ createdAt: -1 });

      return res.status(200).json({
        success: true,
        shareSets: shareSets.map((s) => s.toSafeObject()),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function revokeShareSet(req, res, next) {
    try {
      await requireInitializedVault(req.user._id);

      const { shareSetId } = req.params;
      if (!isValidObjectId(shareSetId)) {
        return next(
          new AppError("Invalid share-set identifier.", 400, {
            code: "INVALID_SHARE_SET_ID",
          })
        );
      }

      const shareSet = await KeyShareSet.findOne({
        _id: shareSetId,
        ownerUserId: req.user._id,
      });

      if (!shareSet) {
        return next(
          new AppError("Share set not found.", 404, {
            code: "SHARE_SET_NOT_FOUND",
          })
        );
      }

      if (shareSet.status !== "active") {
        return next(
          new AppError(
            `Share set is already ${shareSet.status}.`,
            400,
            { code: "SHARE_SET_NOT_ACTIVE" }
          )
        );
      }

      await invalidateActiveShareSet({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        shareTargetType: shareSet.shareTargetType || "vault_master_key",
        reason: "Share set manually revoked by vault owner.",
      });

      const updated = await KeyShareSet.findById(shareSet._id);

      return res.status(200).json({
        success: true,
        message:
          "Active share set revoked. Previously distributed shares are marked invalid for recovery until you generate a fresh share set.",
        shareSet: updated.toSafeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function listMyEncryptedShares(req, res, next) {
    try {
      const shares = await EncryptedKeyShare.find({
        recipientUserId: req.user._id,
        status: "active",
      }).sort({ createdAt: -1 });

      const contactIds = shares.map((s) => s.trustedContactId);
      const setIds = shares.map((s) => s.shareSetId);

      const [contacts, shareSets] = await Promise.all([
        TrustedContact.find({
          _id: { $in: contactIds },
          contactUserId: req.user._id,
          status: "active",
          role: "recovery_participant",
        }),
        KeyShareSet.find({
          _id: { $in: setIds },
          status: "active",
        }),
      ]);

      const validContactSet = new Set(contacts.map((c) => String(c._id)));
      const validShareSet = new Set(shareSets.map((s) => String(s._id)));

      const eligibleShares = shares
        .filter(
          (s) =>
            validContactSet.has(String(s.trustedContactId)) &&
            validShareSet.has(String(s.shareSetId))
        )
        .map((s) => s.toRecipientObject());

      return res.status(200).json({
        success: true,
        shares: eligibleShares,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function getMyEncryptedShare(req, res, next) {
    try {
      const { shareId } = req.params;
      if (!isValidObjectId(shareId)) {
        return next(
          new AppError("Invalid encrypted share identifier.", 400, {
            code: "INVALID_SHARE_ID",
          })
        );
      }

      const share = await EncryptedKeyShare.findOne({
        _id: shareId,
        recipientUserId: req.user._id,
      });

      if (!share) {
        return next(
          new AppError("Encrypted key share not found.", 404, {
            code: "SHARE_NOT_FOUND",
          })
        );
      }

      const [contact, shareSet] = await Promise.all([
        TrustedContact.findOne({
          _id: share.trustedContactId,
          ownerUserId: share.ownerUserId,
          contactUserId: req.user._id,
          status: "active",
          role: "recovery_participant",
        }),
        KeyShareSet.findOne({
          _id: share.shareSetId,
          ownerUserId: share.ownerUserId,
          status: "active",
        }),
      ]);

      if (!contact) {
        return next(
          new AppError(
            "You are not an active Recovery Participant for this vault.",
            403,
            { code: "SHARE_ACCESS_DENIED" }
          )
        );
      }

      if (share.status !== "active" || !shareSet) {
        return next(
          new AppError(
            "This share set has been revoked or superseded and is no longer active.",
            403,
            { code: "SHARE_SET_INACTIVE" }
          )
        );
      }

      return res.status(200).json({
        success: true,
        share: share.toRecipientObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  return {
    getRecoveryConfiguration,
    updateRecoveryConfiguration,
    prepareShareSet,
    createShareSet,
    listShareSets,
    revokeShareSet,
    listMyEncryptedShares,
    getMyEncryptedShare,
  };
}
