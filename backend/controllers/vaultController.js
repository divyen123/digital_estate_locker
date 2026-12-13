import DigitalAsset from "../models/DigitalAsset.js";
import EmergencyAssetKeyGrant from "../models/EmergencyAssetKeyGrant.js";
import Vault from "../models/Vault.js";
import { recordPhase5AuditEvent } from "../services/auditLogService.js";
import { reevaluateActiveRequestsForOwner } from "../services/emergencyAccessService.js";
import { invalidateActiveShareSet } from "../services/phase5LifecycleService.js";
import { AppError } from "../utils/AppError.js";

/**
 * Factory creating Digital Asset Vault configuration, key-envelope, and lock handlers.
 * Never receives, decrypts, or persists raw VMK bytes or vault passphrases.
 */
export function createVaultController() {
  async function getVaultStatus(req, res, next) {
    try {
      const vault = await Vault.findOne({ userId: req.user._id });
      const appLockEnabled = Boolean(req.appLock?.enabled);

      if (!vault) {
        return res.status(200).json({
          success: true,
          initialized: false,
          appLockEnabled,
          vaultSummary: null,
        });
      }

      const [totalAssets, v1RemainingCount, v2MigratedCount, categoryGroups] =
        await Promise.all([
          DigitalAsset.countDocuments({ userId: req.user._id }),
          DigitalAsset.countDocuments({
            userId: req.user._id,
            keyFormatVersion: { $ne: 2 },
          }),
          DigitalAsset.countDocuments({
            userId: req.user._id,
            keyFormatVersion: 2,
          }),
          DigitalAsset.aggregate([
            { $match: { userId: req.user._id } },
            { $group: { _id: "$category", count: { $sum: 1 } } },
          ]),
        ]);

      const categoryCounts = Object.fromEntries(
        categoryGroups.map((row) => [row._id, row.count])
      );

      return res.status(200).json({
        success: true,
        initialized: true,
        appLockEnabled,
        vaultSummary: {
          keyVersion: vault.keyVersion,
          encryptionAlgorithm: vault.encryptionAlgorithm,
          encryptionVersion: vault.encryptionVersion,
          encryptionSchemaVersion: vault.encryptionSchemaVersion || 1,
          releaseKekVersion: vault.releaseKekVersion || 0,
          releaseKekRotationRequired: Boolean(vault.releaseKekRotationRequired),
          kdfAlgorithm: vault.kdfAlgorithm,
          totalAssets,
          v1RemainingCount,
          v2MigratedCount,
          categoryCounts,
          createdAt: vault.createdAt,
          updatedAt: vault.updatedAt,
        },
      });
    } catch (error) {
      return next(error);
    }
  }

  async function setupVault(req, res, next) {
    try {
      const existing = await Vault.findOne({ userId: req.user._id });
      if (existing) {
        return next(
          new AppError("Digital Asset Vault has already been initialized.", 409, {
            code: "VAULT_ALREADY_EXISTS",
          })
        );
      }

      const {
        wrappedMasterKey,
        wrappingSalt,
        wrappingIV,
        kdfParameters,
      } = req.body;

      let vault;
      try {
        vault = await Vault.create({
          userId: req.user._id,
          wrappedMasterKey,
          wrappingSalt,
          wrappingIV,
          kdfAlgorithm: "argon2id",
          kdfParameters: {
            memoryCost: kdfParameters.memoryCost,
            timeCost: kdfParameters.timeCost,
            parallelism: kdfParameters.parallelism,
            hashLength: kdfParameters.hashLength || 32,
          },
          encryptionAlgorithm: "AES-256-GCM",
          encryptionVersion: 1,
          keyVersion: 1,
        });
      } catch (err) {
        if (err?.code === 11000) {
          return next(
            new AppError(
              "Digital Asset Vault has already been initialized.",
              409,
              { code: "VAULT_ALREADY_EXISTS" }
            )
          );
        }
        throw err;
      }

      return res.status(201).json({
        success: true,
        message: "Encrypted Digital Asset Vault initialized.",
        envelope: vault.toSafeEnvelope(),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function getKeyEnvelope(req, res, next) {
    try {
      const vault = await Vault.findOne({ userId: req.user._id });
      if (!vault) {
        return next(
          new AppError(
            "Digital Asset Vault has not been set up for this account yet.",
            404,
            { code: "VAULT_NOT_INITIALIZED" }
          )
        );
      }

      return res.status(200).json({
        success: true,
        envelope: vault.toSafeEnvelope(),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function updateKeyEnvelope(req, res, next) {
    try {
      const vault = await Vault.findOne({ userId: req.user._id });
      if (!vault) {
        return next(
          new AppError(
            "Digital Asset Vault has not been set up for this account yet.",
            404,
            { code: "VAULT_NOT_INITIALIZED" }
          )
        );
      }

      const {
        wrappedMasterKey,
        wrappingSalt,
        wrappingIV,
        kdfParameters,
        expectedKeyVersion,
      } = req.body;

      if (vault.keyVersion !== expectedKeyVersion) {
        return next(
          new AppError(
            "Key envelope version conflict. Reload the latest key envelope and retry.",
            409,
            { code: "KEY_VERSION_CONFLICT" }
          )
        );
      }

      if (wrappingSalt === vault.wrappingSalt || wrappingIV === vault.wrappingIV) {
        return next(
          new AppError(
            "Changing the vault passphrase requires a fresh KDF salt and fresh AES-GCM IV.",
            400,
            { code: "FRESH_SALT_AND_IV_REQUIRED" }
          )
        );
      }

      const updated = await Vault.findOneAndUpdate(
        {
          _id: vault._id,
          userId: req.user._id,
          keyVersion: expectedKeyVersion,
        },
        {
          $set: {
            wrappedMasterKey,
            wrappingSalt,
            wrappingIV,
            kdfAlgorithm: "argon2id",
            kdfParameters: {
              memoryCost: kdfParameters.memoryCost,
              timeCost: kdfParameters.timeCost,
              parallelism: kdfParameters.parallelism,
              hashLength: kdfParameters.hashLength || 32,
            },
          },
          $inc: { keyVersion: 1 },
        },
        { returnDocument: "after" }
      );

      if (!updated) {
        return next(
          new AppError(
            "Key envelope was updated concurrently. Refresh and retry.",
            409,
            { code: "KEY_VERSION_CONFLICT" }
          )
        );
      }

      return res.status(200).json({
        success: true,
        message: "Vault key envelope updated cleanly for the new passphrase.",
        envelope: updated.toSafeEnvelope(),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function lockVault(_req, res) {
    return res.status(200).json({
      success: true,
      message: "Vault locked. Account session remains active.",
    });
  }

  async function upsertReleaseKek(req, res, next) {
    try {
      const vault = await Vault.findOne({ userId: req.user._id });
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
      } = req.body;

      const currentVersion = vault.releaseKekVersion || 0;
      if (
        expectedReleaseKekVersion !== undefined &&
        currentVersion !== expectedReleaseKekVersion
      ) {
        return next(
          new AppError(
            "ReleaseKEK version conflict. Reload vault key status and retry.",
            409,
            { code: "RELEASE_KEK_VERSION_CONFLICT" }
          )
        );
      }

      if (releaseKekIv === vault.releaseKekIv) {
        return next(
          new AppError("A fresh 96-bit releaseKekIv is required.", 400, {
            code: "FRESH_IV_REQUIRED",
          })
        );
      }

      const nextVersion = currentVersion + 1;
      const updated = await Vault.findOneAndUpdate(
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

      if (!updated) {
        return next(
          new AppError("ReleaseKEK updated concurrently. Reload and retry.", 409, {
            code: "RELEASE_KEK_VERSION_CONFLICT",
          })
        );
      }

      if (currentVersion > 0) {
        await Promise.all([
          EmergencyAssetKeyGrant.updateMany(
            {
              ownerUserId: req.user._id,
              status: "active",
              releaseKekVersion: { $lt: nextVersion },
            },
            {
              $set: {
                status: "superseded",
                revokedAt: new Date(),
                revocationReason: `Superseded by ReleaseKEK v${nextVersion}.`,
              },
            }
          ),
          invalidateActiveShareSet({
            ownerUserId: req.user._id,
            actorUserId: req.user._id,
            actorRole: "owner",
            shareTargetType: "emergency_release_kek",
            statusToSet: "superseded",
            reason: `ReleaseKEK rotated to v${nextVersion}; regenerate emergency recovery shares.`,
          }),
        ]);
        await reevaluateActiveRequestsForOwner(req.user._id, {
          actorUserId: req.user._id,
          reason: `ReleaseKEK rotated to v${nextVersion}.`,
        });
      }

      await recordPhase5AuditEvent({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        eventType:
          currentVersion === 0
            ? "RELEASE_KEK_INITIALIZED"
            : "RELEASE_KEK_ROTATED",
        outcome: "success",
        details: `Emergency ReleaseKEK ${currentVersion === 0 ? "initialized" : "rotated"} to v${nextVersion}.`,
      });

      return res.status(200).json({
        success: true,
        message:
          currentVersion === 0
            ? "Emergency ReleaseKEK initialized under your Vault Master Key."
            : `Emergency ReleaseKEK rotated to v${nextVersion}. Sync grants and regenerate emergency share sets.`,
        envelope: updated.toSafeEnvelope(),
      });
    } catch (error) {
      return next(error);
    }
  }

  return {
    getVaultStatus,
    setupVault,
    getKeyEnvelope,
    updateKeyEnvelope,
    upsertReleaseKek,
    lockVault,
  };
}
