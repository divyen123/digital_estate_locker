import mongoose from "mongoose";
import DigitalAsset, {
  DIGITAL_ASSET_CATEGORIES,
} from "../models/DigitalAsset.js";
import Vault from "../models/Vault.js";
import VaultFile from "../models/VaultFile.js";
import { AppError } from "../utils/AppError.js";
import { signAllocationPayload, timingSafeEqualHex } from "../utils/crypto.js";
import { validateEncryptedFileMetadata } from "../utils/vaultValidators.js";
import { isValidObjectId } from "../utils/validators.js";

const MAX_FILES_PER_ASSET = 20;

/**
 * Factory creating Digital Asset & encrypted document CRUD handlers.
 * Enforces owner isolation, pre-allocated server AAD identifiers, and zero plaintext handling.
 */
export function createAssetController({ securityConfig, vaultStorage }) {
  function assetAllocationSignature(userId, assetId) {
    return signAllocationPayload(
      securityConfig.sessionSecret,
      `asset:${String(userId)}:${String(assetId)}`
    );
  }

  function fileAllocationSignature(userId, assetId, fileId) {
    return signAllocationPayload(
      securityConfig.sessionSecret,
      `file:${String(userId)}:${String(assetId)}:${String(fileId)}`
    );
  }

  async function requireInitializedVault(userId) {
    const exists = await Vault.exists({ userId });
    if (!exists) {
      throw new AppError(
        "Initialize your encrypted Digital Asset Vault before adding or managing assets.",
        404,
        { code: "VAULT_NOT_INITIALIZED" }
      );
    }
  }

  async function prepareAsset(req, res, next) {
    try {
      await requireInitializedVault(req.user._id);
      const assetId = new mongoose.Types.ObjectId().toString();
      const userId = String(req.user._id);
      const allocationToken = assetAllocationSignature(userId, assetId);

      return res.status(200).json({
        success: true,
        allocation: {
          assetId,
          userId,
          assetVersion: 1,
          encryptionVersion: 1,
          allocationToken,
        },
      });
    } catch (error) {
      return next(error);
    }
  }

  async function createAsset(req, res, next) {
    try {
      await requireInitializedVault(req.user._id);

      const {
        assetId,
        allocationToken,
        category,
        encryptedTitle,
        titleIV,
        encryptedPayload,
        encryptionIV,
      } = req.body;

      const expectedSig = assetAllocationSignature(req.user._id, assetId);
      if (!timingSafeEqualHex(allocationToken, expectedSig)) {
        return next(
          new AppError(
            "Invalid or expired server asset allocation for AAD binding.",
            403,
            { code: "INVALID_ASSET_ALLOCATION" }
          )
        );
      }

      const duplicate = await DigitalAsset.exists({ _id: assetId });
      if (duplicate) {
        return next(
          new AppError("Asset allocation has already been used.", 409, {
            code: "ASSET_ALREADY_EXISTS",
          })
        );
      }

      const asset = await DigitalAsset.create({
        _id: assetId,
        userId: req.user._id,
        category,
        encryptedTitle,
        titleIV,
        encryptedPayload,
        encryptionIV,
        encryptionVersion: 1,
        assetVersion: 1,
        fileReferences: [],
      });

      return res.status(201).json({
        success: true,
        message: "Encrypted digital asset saved.",
        asset: asset.toSafeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function listAssets(req, res, next) {
    try {
      await requireInitializedVault(req.user._id);

      const categoryFilter = req.query?.category;
      if (
        categoryFilter !== undefined &&
        categoryFilter !== "" &&
        categoryFilter !== "all" &&
        !DIGITAL_ASSET_CATEGORIES.includes(categoryFilter)
      ) {
        return next(
          new AppError("Invalid category filter.", 400, {
            code: "INVALID_CATEGORY",
          })
        );
      }

      const page = Math.max(1, Number.parseInt(req.query?.page, 10) || 1);
      const rawLimit = Number.parseInt(req.query?.limit, 10) || 20;
      const limit = Math.min(50, Math.max(1, rawLimit));
      const skip = (page - 1) * limit;

      const filter = { userId: req.user._id };
      if (
        categoryFilter &&
        categoryFilter !== "all" &&
        DIGITAL_ASSET_CATEGORIES.includes(categoryFilter)
      ) {
        filter.category = categoryFilter;
      }

      const [assets, total, categoryGroups, totalAll] = await Promise.all([
        DigitalAsset.find(filter)
          .sort({ updatedAt: -1 })
          .skip(skip)
          .limit(limit)
          .populate("fileReferences"),
        DigitalAsset.countDocuments(filter),
        DigitalAsset.aggregate([
          { $match: { userId: req.user._id } },
          { $group: { _id: "$category", count: { $sum: 1 } } },
        ]),
        DigitalAsset.countDocuments({ userId: req.user._id }),
      ]);

      const categorySummary = Object.fromEntries(
        categoryGroups.map((row) => [row._id, row.count])
      );

      return res.status(200).json({
        success: true,
        assets: assets.map((asset) => asset.toSafeObject()),
        pagination: {
          page,
          limit,
          total,
          totalPages: Math.max(1, Math.ceil(total / limit)),
        },
        summary: {
          totalAssets: totalAll,
          categoryCounts: categorySummary,
        },
      });
    } catch (error) {
      return next(error);
    }
  }

  async function getAsset(req, res, next) {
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
      }).populate("fileReferences");

      if (!asset) {
        return next(
          new AppError("Digital asset not found.", 404, {
            code: "ASSET_NOT_FOUND",
          })
        );
      }

      return res.status(200).json({
        success: true,
        asset: asset.toSafeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function updateAsset(req, res, next) {
    try {
      const { assetId } = req.params;
      if (!isValidObjectId(assetId)) {
        return next(
          new AppError("Invalid asset identifier.", 400, {
            code: "INVALID_ASSET_ID",
          })
        );
      }

      const {
        category,
        encryptedTitle,
        titleIV,
        encryptedPayload,
        encryptionIV,
        expectedAssetVersion,
      } = req.body;

      const updated = await DigitalAsset.findOneAndUpdate(
        {
          _id: assetId,
          userId: req.user._id,
          assetVersion: expectedAssetVersion,
        },
        {
          $set: {
            category,
            encryptedTitle,
            titleIV,
            encryptedPayload,
            encryptionIV,
            encryptionVersion: 1,
          },
          $inc: { assetVersion: 1 },
        },
        { returnDocument: "after" }
      ).populate("fileReferences");

      if (!updated) {
        const existsForOwner = await DigitalAsset.exists({
          _id: assetId,
          userId: req.user._id,
        });
        if (!existsForOwner) {
          return next(
            new AppError("Digital asset not found.", 404, {
              code: "ASSET_NOT_FOUND",
            })
          );
        }
        return next(
          new AppError(
            "Asset version mismatch. Reload the latest encrypted record before editing.",
            409,
            { code: "ASSET_VERSION_CONFLICT" }
          )
        );
      }

      return res.status(200).json({
        success: true,
        message: "Encrypted digital asset updated.",
        asset: updated.toSafeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function deleteAsset(req, res, next) {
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
      });
      if (!asset) {
        return next(
          new AppError("Digital asset not found.", 404, {
            code: "ASSET_NOT_FOUND",
          })
        );
      }

      const files = await VaultFile.find({
        assetId: asset._id,
        userId: req.user._id,
      }).select("+encryptedFileLocation");

      await Promise.all(
        files.map((file) =>
          vaultStorage.deleteEncryptedObject({
            storageKey: file.encryptedFileLocation,
          })
        )
      );

      await VaultFile.deleteMany({
        assetId: asset._id,
        userId: req.user._id,
      });
      await DigitalAsset.deleteOne({
        _id: asset._id,
        userId: req.user._id,
      });

      return res.status(200).json({
        success: true,
        message: "Digital asset and encrypted attachments removed.",
      });
    } catch (error) {
      return next(error);
    }
  }

  async function prepareFileUpload(req, res, next) {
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
      });
      if (!asset) {
        return next(
          new AppError("Digital asset not found.", 404, {
            code: "ASSET_NOT_FOUND",
          })
        );
      }

      if (
        Array.isArray(asset.fileReferences) &&
        asset.fileReferences.length >= MAX_FILES_PER_ASSET
      ) {
        return next(
          new AppError(
            `Maximum attachment limit (${MAX_FILES_PER_ASSET} files per asset) reached.`,
            400,
            { code: "MAX_FILES_REACHED" }
          )
        );
      }

      const fileId = new mongoose.Types.ObjectId().toString();
      const userId = String(req.user._id);
      const allocationToken = fileAllocationSignature(userId, assetId, fileId);

      return res.status(200).json({
        success: true,
        allocation: {
          fileId,
          assetId,
          userId,
          encryptionVersion: 1,
          maxPlaintextFileBytes: securityConfig.vault.maxPlaintextFileBytes,
          allowedMimeTypes: securityConfig.vault.allowedMimeTypes,
          allocationToken,
        },
      });
    } catch (error) {
      return next(error);
    }
  }

  async function uploadEncryptedFile(req, res, next) {
    let storageKeyWritten = null;

    try {
      const { assetId } = req.params;
      if (!isValidObjectId(assetId)) {
        return next(
          new AppError("Invalid asset identifier.", 400, {
            code: "INVALID_ASSET_ID",
          })
        );
      }

      if (!req.file || !Buffer.isBuffer(req.file.buffer)) {
        return next(
          new AppError("Encrypted file binary payload is required.", 400, {
            code: "MISSING_ENCRYPTED_FILE",
          })
        );
      }

      if (req.file.buffer.length < 17) {
        return next(
          new AppError("Encrypted file payload is too small or empty.", 400, {
            code: "INVALID_ENCRYPTED_FILE",
          })
        );
      }

      if (req.file.buffer.length > securityConfig.vault.maxEncryptedFileBytes) {
        return next(
          new AppError(
            "Encrypted file exceeds the maximum allowed size limit.",
            413,
            { code: "FILE_TOO_LARGE" }
          )
        );
      }

      const metadataErrors = validateEncryptedFileMetadata(req.body || {});
      if (Object.keys(metadataErrors).length > 0) {
        return next(
          new AppError(Object.values(metadataErrors)[0], 400, {
            code: "VALIDATION_ERROR",
            errors: metadataErrors,
          })
        );
      }

      const {
        fileId,
        allocationToken,
        encryptedFileName,
        fileNameIV,
        encryptionIV,
        mimeType,
      } = req.body;

      const expectedSig = fileAllocationSignature(
        req.user._id,
        assetId,
        fileId
      );
      if (!timingSafeEqualHex(allocationToken, expectedSig)) {
        return next(
          new AppError(
            "Invalid or expired server file allocation for AAD binding.",
            403,
            { code: "INVALID_FILE_ALLOCATION" }
          )
        );
      }

      const asset = await DigitalAsset.findOne({
        _id: assetId,
        userId: req.user._id,
      });
      if (!asset) {
        return next(
          new AppError("Digital asset not found.", 404, {
            code: "ASSET_NOT_FOUND",
          })
        );
      }

      const duplicateFile = await VaultFile.exists({ _id: fileId });
      if (duplicateFile) {
        return next(
          new AppError("File allocation identifier already used.", 409, {
            code: "FILE_ALREADY_EXISTS",
          })
        );
      }

      const storageKey = vaultStorage.createStorageKey(req.user._id);
      await vaultStorage.saveEncryptedObject({
        storageKey,
        ciphertextBuffer: req.file.buffer,
      });
      storageKeyWritten = storageKey;

      const createdFile = await VaultFile.create({
        _id: fileId,
        userId: req.user._id,
        assetId: asset._id,
        encryptedFileLocation: storageKey,
        encryptedFileName,
        fileNameIV,
        encryptionIV,
        encryptionVersion: 1,
        mimeType: mimeType.trim(),
        encryptedSize: req.file.buffer.length,
      });

      await DigitalAsset.updateOne(
        { _id: asset._id, userId: req.user._id },
        { $addToSet: { fileReferences: createdFile._id } }
      );

      return res.status(201).json({
        success: true,
        message: "Encrypted document stored safely.",
        file: createdFile.toSafeObject(),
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

  async function downloadEncryptedFile(req, res, next) {
    try {
      const { assetId, fileId } = req.params;
      if (!isValidObjectId(assetId) || !isValidObjectId(fileId)) {
        return next(
          new AppError("Invalid asset or file identifier.", 400, {
            code: "INVALID_IDENTIFIER",
          })
        );
      }

      const fileRecord = await VaultFile.findOne({
        _id: fileId,
        assetId,
        userId: req.user._id,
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
        'attachment; filename="encrypted-vault-object.bin"'
      );
      res.setHeader("X-File-Encryption-IV", fileRecord.encryptionIV);
      res.setHeader("X-File-Name-IV", fileRecord.fileNameIV);
      res.setHeader("X-Encrypted-File-Name", fileRecord.encryptedFileName);
      res.setHeader("X-File-Mime-Type", fileRecord.mimeType);
      res.setHeader(
        "X-Encryption-Version",
        String(fileRecord.encryptionVersion)
      );

      return res.status(200).send(ciphertextBuffer);
    } catch (error) {
      return next(error);
    }
  }

  async function deleteEncryptedFile(req, res, next) {
    try {
      const { assetId, fileId } = req.params;
      if (!isValidObjectId(assetId) || !isValidObjectId(fileId)) {
        return next(
          new AppError("Invalid asset or file identifier.", 400, {
            code: "INVALID_IDENTIFIER",
          })
        );
      }

      const fileRecord = await VaultFile.findOne({
        _id: fileId,
        assetId,
        userId: req.user._id,
      }).select("+encryptedFileLocation");

      if (!fileRecord) {
        return next(
          new AppError("Encrypted document not found.", 404, {
            code: "FILE_NOT_FOUND",
          })
        );
      }

      await DigitalAsset.updateOne(
        { _id: assetId, userId: req.user._id },
        { $pull: { fileReferences: fileRecord._id } }
      );
      await VaultFile.deleteOne({ _id: fileRecord._id, userId: req.user._id });
      await vaultStorage.deleteEncryptedObject({
        storageKey: fileRecord.encryptedFileLocation,
      });

      return res.status(200).json({
        success: true,
        message: "Encrypted attachment removed.",
      });
    } catch (error) {
      return next(error);
    }
  }

  return {
    prepareAsset,
    createAsset,
    listAssets,
    getAsset,
    updateAsset,
    deleteAsset,
    prepareFileUpload,
    uploadEncryptedFile,
    downloadEncryptedFile,
    deleteEncryptedFile,
  };
}
