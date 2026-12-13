import DigitalAsset from "../models/DigitalAsset.js";
import EmergencyAccessPolicy from "../models/EmergencyAccessPolicy.js";
import EmergencyAssetKeyGrant from "../models/EmergencyAssetKeyGrant.js";
import Vault from "../models/Vault.js";
import VaultFile from "../models/VaultFile.js";
import { recordPhase5AuditEvent } from "../services/auditLogService.js";
import { isAssetPermittedByPolicy } from "../services/emergencyAccessService.js";
import { AppError } from "../utils/AppError.js";
import { signAllocationPayload, timingSafeEqualHex } from "../utils/crypto.js";
import { isValidObjectId } from "../utils/validators.js";
import { getDecodedBase64ByteLength } from "../utils/vaultValidators.js";
import { VAULT_ALLOWED_MIME_TYPES } from "../config/security.js";

/**
 * Factory creating crash-safe, idempotent v1 -> v2 (Per-Asset DEK + ReleaseKEK)
 * client-side vault migration endpoints. Never removes v1 data until the replacement
 * v2 asset & files are persisted, verified by the owner browser, and confirmed.
 */
export function createVaultMigrationController({ securityConfig, vaultStorage }) {
  function prepareTokenSignature(userId, assetId, assetVersion) {
    return signAllocationPayload(
      securityConfig.sessionSecret,
      `migrate-prepare:${String(userId)}:${String(assetId)}:${Number(assetVersion)}`
    );
  }

  function confirmTokenSignature(userId, assetId, assetVersion) {
    return signAllocationPayload(
      securityConfig.sessionSecret,
      `migrate-confirm:${String(userId)}:${String(assetId)}:${Number(assetVersion)}`
    );
  }

  async function getMigrationStatus(req, res, next) {
    try {
      const vault = await Vault.findOne({ userId: req.user._id });
      if (!vault) {
        return next(
          new AppError(
            "Initialize your Digital Asset Vault before checking migration status.",
            404,
            { code: "VAULT_NOT_INITIALIZED" }
          )
        );
      }

      const assets = await DigitalAsset.find({ userId: req.user._id })
        .select("+pendingMigrationFiles")
        .sort({ createdAt: 1 });

      let v1RemainingCount = 0;
      let committedUnverifiedCount = 0;
      let v2VerifiedCount = 0;

      const assetSummaries = assets.map((asset) => {
        const formatVer = asset.keyFormatVersion || 1;
        const mState = asset.migrationState || "none";
        if (formatVer !== 2) {
          v1RemainingCount += 1;
        } else if (mState === "committed_unverified") {
          committedUnverifiedCount += 1;
        } else {
          v2VerifiedCount += 1;
        }

        return {
          id: String(asset._id),
          category: asset.category,
          assetVersion: asset.assetVersion,
          keyFormatVersion: formatVer,
          dekVersion: asset.dekVersion || 1,
          migrationState: mState,
          migrationVerifiedAt: asset.migrationVerifiedAt || null,
          fileCount: Array.isArray(asset.fileReferences)
            ? asset.fileReferences.length
            : 0,
          stagedFilesCount: Array.isArray(asset.pendingMigrationFiles)
            ? asset.pendingMigrationFiles.length
            : 0,
        };
      });

      const migrationComplete = Boolean(
        vault.wrappedEmergencyReleaseKek &&
          v1RemainingCount === 0 &&
          committedUnverifiedCount === 0
      );

      return res.status(200).json({
        success: true,
        vault: {
          encryptionSchemaVersion: vault.encryptionSchemaVersion || 1,
          hasReleaseKek: Boolean(vault.wrappedEmergencyReleaseKek),
          releaseKekVersion: vault.releaseKekVersion || 0,
          releaseKekRotationRequired: Boolean(vault.releaseKekRotationRequired),
        },
        totalAssets: assets.length,
        v1RemainingCount,
        committedUnverifiedCount,
        v2VerifiedCount,
        migrationComplete,
        assets: assetSummaries,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function prepareAssetMigration(req, res, next) {
    try {
      const { assetId } = req.params;
      if (!isValidObjectId(assetId)) {
        return next(
          new AppError("Invalid asset identifier.", 400, {
            code: "INVALID_ASSET_ID",
          })
        );
      }

      const [vault, asset] = await Promise.all([
        Vault.findOne({ userId: req.user._id }),
        DigitalAsset.findOne({
          _id: assetId,
          userId: req.user._id,
        })
          .select("+pendingMigrationFiles")
          .populate("fileReferences"),
      ]);

      if (!vault) {
        return next(
          new AppError("Vault not initialized.", 404, {
            code: "VAULT_NOT_INITIALIZED",
          })
        );
      }
      if (!asset) {
        return next(
          new AppError("Digital asset not found.", 404, {
            code: "ASSET_NOT_FOUND",
          })
        );
      }

      if (
        asset.keyFormatVersion === 2 &&
        asset.migrationState === "migrated"
      ) {
        return res.status(200).json({
          success: true,
          alreadyMigrated: true,
          asset: asset.toSafeObject(),
        });
      }

      if (
        asset.keyFormatVersion === 2 &&
        asset.migrationState === "committed_unverified"
      ) {
        const confirmToken = confirmTokenSignature(
          req.user._id,
          asset._id,
          asset.assetVersion
        );
        return res.status(200).json({
          success: true,
          alreadyCommittedNeedsVerify: true,
          confirmToken,
          asset: asset.toSafeObject(),
        });
      }

      if (
        req.body?.expectedAssetVersion !== undefined &&
        asset.assetVersion !== req.body.expectedAssetVersion
      ) {
        return next(
          new AppError("Asset version mismatch. Reload before migrating.", 409, {
            code: "ASSET_VERSION_CONFLICT",
          })
        );
      }

      if (asset.migrationState === "none") {
        asset.migrationState = "in_progress";
        await asset.save();
      }

      const migrationToken = prepareTokenSignature(
        req.user._id,
        asset._id,
        asset.assetVersion
      );

      return res.status(200).json({
        success: true,
        alreadyMigrated: false,
        alreadyCommittedNeedsVerify: false,
        migrationToken,
        nextAssetVersion: asset.assetVersion + 1,
        nextDekVersion: 1,
        stagedFileIds: (asset.pendingMigrationFiles || []).map((f) =>
          String(f.sourceFileId)
        ),
        asset: asset.toSafeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function stageFileMigration(req, res, next) {
    let storageKeyWritten = null;

    try {
      const { assetId, fileId } = req.params;
      if (!isValidObjectId(assetId) || !isValidObjectId(fileId)) {
        return next(
          new AppError("Invalid asset or file identifier.", 400, {
            code: "INVALID_IDENTIFIER",
          })
        );
      }

      if (!req.file || !Buffer.isBuffer(req.file.buffer)) {
        return next(
          new AppError("Encrypted file payload is required.", 400, {
            code: "MISSING_ENCRYPTED_FILE",
          })
        );
      }

      if (req.file.buffer.length < 17) {
        return next(
          new AppError("Encrypted file payload too small.", 400, {
            code: "INVALID_ENCRYPTED_FILE",
          })
        );
      }

      if (req.file.buffer.length > securityConfig.vault.maxEncryptedFileBytes) {
        return next(
          new AppError("Encrypted file exceeds size limit.", 413, {
            code: "FILE_TOO_LARGE",
          })
        );
      }

      const {
        migrationToken,
        encryptedFileName,
        fileNameIV,
        encryptionIV,
        mimeType,
      } = req.body || {};

      const asset = await DigitalAsset.findOne({
        _id: assetId,
        userId: req.user._id,
      }).select("+pendingMigrationFiles");

      if (!asset) {
        return next(
          new AppError("Digital asset not found.", 404, {
            code: "ASSET_NOT_FOUND",
          })
        );
      }

      if (asset.keyFormatVersion === 2) {
        return next(
          new AppError("Asset is already committed to v2.", 409, {
            code: "ASSET_ALREADY_V2",
          })
        );
      }

      const expectedToken = prepareTokenSignature(
        req.user._id,
        asset._id,
        asset.assetVersion
      );
      if (!timingSafeEqualHex(migrationToken, expectedToken)) {
        return next(
          new AppError("Invalid or stale migration token.", 403, {
            code: "INVALID_MIGRATION_TOKEN",
          })
        );
      }

      const ownsFile = (asset.fileReferences || []).some(
        (id) => String(id) === String(fileId)
      );
      if (!ownsFile) {
        return next(
          new AppError("Attachment does not belong to this asset.", 404, {
            code: "FILE_NOT_FOUND",
          })
        );
      }

      const nameLen = getDecodedBase64ByteLength(encryptedFileName);
      const nameIvLen = getDecodedBase64ByteLength(fileNameIV);
      const dataIvLen = getDecodedBase64ByteLength(encryptionIV);
      if (
        nameLen === null ||
        nameLen < 17 ||
        nameLen > 4096 ||
        nameIvLen !== 12 ||
        dataIvLen !== 12 ||
        fileNameIV === encryptionIV ||
        typeof mimeType !== "string" ||
        !VAULT_ALLOWED_MIME_TYPES.includes(mimeType.trim())
      ) {
        return next(
          new AppError("Invalid migrated file encryption metadata.", 400, {
            code: "INVALID_FILE_METADATA",
          })
        );
      }

      const storageKey = vaultStorage.createStorageKey(req.user._id);
      await vaultStorage.saveEncryptedObject({
        storageKey,
        ciphertextBuffer: req.file.buffer,
      });
      storageKeyWritten = storageKey;

      const priorStaged = (asset.pendingMigrationFiles || []).find(
        (f) => String(f.sourceFileId) === String(fileId)
      );

      asset.pendingMigrationFiles = [
        ...(asset.pendingMigrationFiles || []).filter(
          (f) => String(f.sourceFileId) !== String(fileId)
        ),
        {
          sourceFileId: fileId,
          encryptedFileLocation: storageKey,
          encryptedFileName,
          fileNameIV,
          encryptionIV,
          mimeType: mimeType.trim(),
          encryptedSize: req.file.buffer.length,
        },
      ];
      asset.migrationState = "in_progress";
      await asset.save();

      if (priorStaged?.encryptedFileLocation) {
        await vaultStorage
          .deleteEncryptedObject({
            storageKey: priorStaged.encryptedFileLocation,
          })
          .catch(() => {});
      }

      return res.status(200).json({
        success: true,
        message: "Replacement v2 encrypted attachment staged cleanly.",
        fileId: String(fileId),
        stagedCount: asset.pendingMigrationFiles.length,
      });
    } catch (error) {
      if (storageKeyWritten) {
        await vaultStorage
          .deleteEncryptedObject({ storageKey: storageKeyWritten })
          .catch(() => {});
      }
      return next(error);
    }
  }

  async function commitAssetMigration(req, res, next) {
    try {
      const { assetId } = req.params;
      if (!isValidObjectId(assetId)) {
        return next(
          new AppError("Invalid asset identifier.", 400, {
            code: "INVALID_ASSET_ID",
          })
        );
      }

      const [vault, asset, policy] = await Promise.all([
        Vault.findOne({ userId: req.user._id }),
        DigitalAsset.findOne({
          _id: assetId,
          userId: req.user._id,
        }).select("+pendingMigrationFiles"),
        EmergencyAccessPolicy.findOne({ ownerUserId: req.user._id }),
      ]);

      if (!vault) {
        return next(
          new AppError("Vault not initialized.", 404, {
            code: "VAULT_NOT_INITIALIZED",
          })
        );
      }
      if (!asset) {
        return next(
          new AppError("Digital asset not found.", 404, {
            code: "ASSET_NOT_FOUND",
          })
        );
      }
      if (asset.keyFormatVersion === 2) {
        return next(
          new AppError(
            "Asset has already been migrated to format v2.",
            409,
            { code: "ASSET_ALREADY_V2" }
          )
        );
      }

      const {
        migrationToken,
        expectedAssetVersion,
        category,
        encryptedTitle,
        titleIV,
        encryptedPayload,
        encryptionIV,
        ownerWrappedDek,
        ownerDekIv,
        ownerDekVaultKeyVersion,
        dekVersion = 1,
        emergencyGrant = null,
      } = req.body;

      if (asset.assetVersion !== expectedAssetVersion) {
        return next(
          new AppError(
            "Asset version changed concurrently. Refresh and retry migration.",
            409,
            { code: "ASSET_VERSION_CONFLICT" }
          )
        );
      }

      const expectedToken = prepareTokenSignature(
        req.user._id,
        asset._id,
        expectedAssetVersion
      );
      if (!timingSafeEqualHex(migrationToken, expectedToken)) {
        return next(
          new AppError("Invalid or stale migration token.", 403, {
            code: "INVALID_MIGRATION_TOKEN",
          })
        );
      }

      const fileRefs = (asset.fileReferences || []).map((id) => String(id));
      const stagedByFileId = new Map(
        (asset.pendingMigrationFiles || []).map((entry) => [
          String(entry.sourceFileId),
          entry,
        ])
      );

      for (const fId of fileRefs) {
        if (!stagedByFileId.has(fId)) {
          return next(
            new AppError(
              "All attached encrypted documents must be staged as v2 before committing migration.",
              400,
              { code: "MISSING_STAGED_FILES" }
            )
          );
        }
      }

      // Snapshot original v1 asset + attachment ciphertexts BEFORE committing v2 replacement
      // so failed verification or rollback can restore original v1 records losslessly.
      const existingFileDocs =
        fileRefs.length > 0
          ? await VaultFile.find({
              _id: { $in: fileRefs },
              assetId: asset._id,
              userId: req.user._id,
            }).select("+encryptedFileLocation")
          : [];
      const existingFileMap = new Map(
        existingFileDocs.map((f) => [String(f._id), f])
      );
      const legacyBackup = {
        category: asset.category,
        encryptedTitle: asset.encryptedTitle,
        titleIV: asset.titleIV,
        encryptedPayload: asset.encryptedPayload,
        encryptionIV: asset.encryptionIV,
        encryptionVersion: asset.encryptionVersion || 1,
        keyFormatVersion: asset.keyFormatVersion || 1,
        assetVersion: asset.assetVersion,
        files: existingFileDocs.map((f) => ({
          fileId: String(f._id),
          encryptedFileLocation: f.encryptedFileLocation,
          encryptedFileName: f.encryptedFileName,
          fileNameIV: f.fileNameIV,
          encryptionIV: f.encryptionIV,
          encryptionVersion: f.encryptionVersion || 1,
          keyFormatVersion: f.keyFormatVersion || 1,
          dekVersion: f.dekVersion || 1,
          mimeType: f.mimeType,
          encryptedSize: f.encryptedSize,
        })),
      };

      // Atomically commit v2 ciphertext + owner DEK envelope first BEFORE touching v1 storage files
      const committedAsset = await DigitalAsset.findOneAndUpdate(
        {
          _id: asset._id,
          userId: req.user._id,
          assetVersion: expectedAssetVersion,
          keyFormatVersion: { $ne: 2 },
        },
        {
          $set: {
            category,
            encryptedTitle,
            titleIV,
            encryptedPayload,
            encryptionIV,
            encryptionVersion: 2,
            keyFormatVersion: 2,
            ownerWrappedDek,
            ownerDekIv,
            ownerDekVaultKeyVersion,
            dekVersion,
            migrationState: "committed_unverified",
            pendingMigrationBackup: legacyBackup,
          },
          $inc: { assetVersion: 1 },
        },
        { returnDocument: "after" }
      );

      if (!committedAsset) {
        return next(
          new AppError(
            "Concurrent migration detected. Reload migration status.",
            409,
            { code: "MIGRATION_CONFLICT" }
          )
        );
      }

      // Swap VaultFile records to new v2 encrypted locations while retaining legacyFileLocation for rollback/verification safety
      for (const fId of fileRefs) {
        const staged = stagedByFileId.get(fId);
        const existingFile = existingFileMap.get(String(fId));
        if (existingFile) {
          existingFile.legacyFileLocation = existingFile.encryptedFileLocation;
          existingFile.encryptedFileLocation = staged.encryptedFileLocation;
          existingFile.encryptedFileName = staged.encryptedFileName;
          existingFile.fileNameIV = staged.fileNameIV;
          existingFile.encryptionIV = staged.encryptionIV;
          existingFile.encryptionVersion = 2;
          existingFile.keyFormatVersion = 2;
          existingFile.dekVersion = dekVersion;
          existingFile.mimeType = staged.mimeType;
          existingFile.encryptedSize = staged.encryptedSize;
          await existingFile.save();
        }
      }

      if (
        emergencyGrant &&
        vault.wrappedEmergencyReleaseKek &&
        !vault.releaseKekRotationRequired &&
        policy &&
        isAssetPermittedByPolicy(committedAsset, policy) &&
        emergencyGrant.releaseKekVersion === vault.releaseKekVersion &&
        emergencyGrant.policyVersion === (policy.policyVersion || 1) &&
        (emergencyGrant.dekVersion || dekVersion) === dekVersion &&
        emergencyGrant.wrappingIV !== ownerDekIv
      ) {
        await EmergencyAssetKeyGrant.updateMany(
          {
            ownerUserId: req.user._id,
            assetId: committedAsset._id,
            status: "active",
          },
          {
            $set: {
              status: "superseded",
              revokedAt: new Date(),
              revocationReason: "Replaced during v2 migration commit.",
            },
          }
        );
        await EmergencyAssetKeyGrant.create({
          ownerUserId: req.user._id,
          vaultId: vault._id,
          assetId: committedAsset._id,
          releaseKekVersion: vault.releaseKekVersion,
          policyVersion: policy.policyVersion || 1,
          dekVersion,
          wrappedAssetDek: emergencyGrant.wrappedAssetDek,
          wrappingIV: emergencyGrant.wrappingIV,
          encryptionVersion: 2,
          status: "active",
        });
      }

      const populated = await DigitalAsset.findById(
        committedAsset._id
      ).populate("fileReferences");

      const confirmToken = confirmTokenSignature(
        req.user._id,
        committedAsset._id,
        committedAsset.assetVersion
      );

      return res.status(200).json({
        success: true,
        message:
          "v2 encrypted asset committed. Verify client-side decryption before finalizing.",
        confirmToken,
        asset: populated.toSafeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function confirmAssetMigration(req, res, next) {
    try {
      const { assetId } = req.params;
      if (!isValidObjectId(assetId)) {
        return next(
          new AppError("Invalid asset identifier.", 400, {
            code: "INVALID_ASSET_ID",
          })
        );
      }

      const asset = await DigitalAsset.findOne({
        _id: assetId,
        userId: req.user._id,
      }).select("+pendingMigrationFiles");

      if (!asset) {
        return next(
          new AppError("Digital asset not found.", 404, {
            code: "ASSET_NOT_FOUND",
          })
        );
      }

      if (asset.keyFormatVersion !== 2) {
        return next(
          new AppError(
            "Asset has not been committed to v2 yet.",
            409,
            { code: "ASSET_NOT_COMMITTED_V2" }
          )
        );
      }

      if (asset.migrationState === "migrated") {
        return res.status(200).json({
          success: true,
          message: "Asset migration already verified and confirmed.",
          asset: asset.toSafeObject(),
        });
      }

      const expectedConfirmToken = confirmTokenSignature(
        req.user._id,
        asset._id,
        asset.assetVersion
      );
      if (!timingSafeEqualHex(req.body?.migrationToken, expectedConfirmToken)) {
        return next(
          new AppError("Invalid verification confirmation token.", 403, {
            code: "INVALID_MIGRATION_TOKEN",
          })
        );
      }

      const legacyFiles = await VaultFile.find({
        assetId: asset._id,
        userId: req.user._id,
        legacyFileLocation: { $ne: null },
      }).select("+legacyFileLocation");

      for (const f of legacyFiles) {
        if (f.legacyFileLocation) {
          await vaultStorage
            .deleteEncryptedObject({ storageKey: f.legacyFileLocation })
            .catch(() => {});
          f.legacyFileLocation = null;
          await f.save();
        }
      }

      asset.migrationState = "migrated";
      asset.migrationVerifiedAt = new Date();
      asset.pendingMigrationFiles = [];
      asset.pendingMigrationBackup = null;
      await asset.save();

      await Vault.updateOne(
        { userId: req.user._id },
        { $set: { encryptionSchemaVersion: 2 } }
      );

      await recordPhase5AuditEvent({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        eventType: "VAULT_ASSET_MIGRATED_V2",
        outcome: "success",
        details: `Verified and migrated digital asset (${asset.category}) to v2 per-asset DEK encryption.`,
      });

      const refreshed = await DigitalAsset.findById(asset._id).populate(
        "fileReferences"
      );

      return res.status(200).json({
        success: true,
        message: "Asset migration verified and legacy ciphertext cleaned up.",
        asset: refreshed.toSafeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  /**
   * Restores original v1 ciphertext & file pointers cleanly if client post-commit
   * verification fails prior to /confirm. Never leaves an unverified corrupted asset behind.
   */
  async function rollbackAssetMigration(req, res, next) {
    try {
      const { assetId } = req.params;
      if (!isValidObjectId(assetId)) {
        return next(
          new AppError("Invalid asset identifier.", 400, {
            code: "INVALID_ASSET_ID",
          })
        );
      }

      const asset = await DigitalAsset.findOne({
        _id: assetId,
        userId: req.user._id,
      }).select("+pendingMigrationFiles +pendingMigrationBackup");

      if (!asset) {
        return next(
          new AppError("Digital asset not found.", 404, {
            code: "ASSET_NOT_FOUND",
          })
        );
      }

      if (asset.migrationState !== "committed_unverified" || !asset.pendingMigrationBackup) {
        return next(
          new AppError(
            "Rollback is only available for committed-but-unverified migrations with preserved v1 backup.",
            409,
            { code: "ROLLBACK_NOT_AVAILABLE" }
          )
        );
      }

      const expectedConfirmToken = confirmTokenSignature(
        req.user._id,
        asset._id,
        asset.assetVersion
      );
      if (!timingSafeEqualHex(req.body?.migrationToken, expectedConfirmToken)) {
        return next(
          new AppError("Invalid verification rollback token.", 403, {
            code: "INVALID_MIGRATION_TOKEN",
          })
        );
      }

      const backup = asset.pendingMigrationBackup;
      const v2KeysToDelete = new Set();

      for (const staged of asset.pendingMigrationFiles || []) {
        if (staged.encryptedFileLocation) {
          v2KeysToDelete.add(staged.encryptedFileLocation);
        }
      }

      for (const fileSnap of backup.files || []) {
        const fDoc = await VaultFile.findOne({
          _id: fileSnap.fileId,
          assetId: asset._id,
          userId: req.user._id,
        }).select("+encryptedFileLocation +legacyFileLocation");
        if (fDoc) {
          if (
            fDoc.encryptedFileLocation &&
            fDoc.encryptedFileLocation !== fileSnap.encryptedFileLocation
          ) {
            v2KeysToDelete.add(fDoc.encryptedFileLocation);
          }
          fDoc.encryptedFileLocation = fileSnap.encryptedFileLocation;
          fDoc.legacyFileLocation = null;
          fDoc.encryptedFileName = fileSnap.encryptedFileName;
          fDoc.fileNameIV = fileSnap.fileNameIV;
          fDoc.encryptionIV = fileSnap.encryptionIV;
          fDoc.encryptionVersion = fileSnap.encryptionVersion || 1;
          fDoc.keyFormatVersion = fileSnap.keyFormatVersion || 1;
          fDoc.dekVersion = fileSnap.dekVersion || 1;
          fDoc.mimeType = fileSnap.mimeType;
          fDoc.encryptedSize = fileSnap.encryptedSize;
          await fDoc.save();
        }
      }

      await DigitalAsset.updateOne(
        { _id: asset._id, userId: req.user._id },
        {
          $set: {
            category: backup.category,
            encryptedTitle: backup.encryptedTitle,
            titleIV: backup.titleIV,
            encryptedPayload: backup.encryptedPayload,
            encryptionIV: backup.encryptionIV,
            encryptionVersion: backup.encryptionVersion || 1,
            keyFormatVersion: backup.keyFormatVersion || 1,
            ownerWrappedDek: null,
            ownerDekIv: null,
            ownerDekVaultKeyVersion: null,
            dekVersion: 1,
            assetVersion: backup.assetVersion,
            migrationState: "none",
            pendingMigrationFiles: [],
            pendingMigrationBackup: null,
          },
        }
      );

      await EmergencyAssetKeyGrant.deleteMany({
        ownerUserId: req.user._id,
        assetId: asset._id,
      });

      for (const storageKey of v2KeysToDelete) {
        await vaultStorage.deleteEncryptedObject({ storageKey }).catch(() => {});
      }

      const restored = await DigitalAsset.findById(asset._id).populate("fileReferences");
      return res.status(200).json({
        success: true,
        message: "Verification failed; original v1 asset & attachments restored losslessly.",
        asset: restored.toSafeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  return {
    getMigrationStatus,
    prepareAssetMigration,
    stageFileMigration,
    commitAssetMigration,
    confirmAssetMigration,
    rollbackAssetMigration,
  };
}
