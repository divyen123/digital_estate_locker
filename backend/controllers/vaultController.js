import DigitalAsset from "../models/DigitalAsset.js";
import Vault from "../models/Vault.js";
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

      const [totalAssets, categoryGroups] = await Promise.all([
        DigitalAsset.countDocuments({ userId: req.user._id }),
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
          kdfAlgorithm: vault.kdfAlgorithm,
          totalAssets,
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

  return {
    getVaultStatus,
    setupVault,
    getKeyEnvelope,
    updateKeyEnvelope,
    lockVault,
  };
}
