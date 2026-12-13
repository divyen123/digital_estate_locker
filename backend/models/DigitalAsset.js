import mongoose from "mongoose";

export const DIGITAL_ASSET_CATEGORIES = [
  "Personal Documents",
  "Financial Information",
  "Insurance",
  "Bank and Financial Accounts",
  "Online Accounts",
  "Subscriptions",
  "Cloud Storage",
  "Social Media",
  "Domain and Hosting",
  "Recovery Instructions",
  "Digital Memories",
  "Other",
];

const pendingMigrationFileSchema = new mongoose.Schema(
  {
    sourceFileId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "VaultFile",
      required: true,
    },
    encryptedFileLocation: {
      type: String,
      required: true,
    },
    encryptedFileName: {
      type: String,
      required: true,
    },
    fileNameIV: {
      type: String,
      required: true,
    },
    encryptionIV: {
      type: String,
      required: true,
    },
    mimeType: {
      type: String,
      required: true,
    },
    encryptedSize: {
      type: Number,
      required: true,
      min: 17,
    },
  },
  { _id: false }
);

const digitalAssetSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    category: {
      type: String,
      enum: DIGITAL_ASSET_CATEGORIES,
      required: true,
      index: true,
    },
    encryptedTitle: {
      type: String,
      required: true,
    },
    titleIV: {
      type: String,
      required: true,
    },
    encryptedPayload: {
      type: String,
      required: true,
    },
    encryptionIV: {
      type: String,
      required: true,
    },
    encryptionVersion: {
      type: Number,
      default: 1,
      required: true,
    },
    keyFormatVersion: {
      type: Number,
      enum: [1, 2],
      default: 1,
      required: true,
      index: true,
    },
    ownerWrappedDek: {
      type: String,
      default: null,
    },
    ownerDekIv: {
      type: String,
      default: null,
    },
    ownerDekVaultKeyVersion: {
      type: Number,
      default: null,
    },
    dekVersion: {
      type: Number,
      default: 1,
      min: 1,
    },
    migrationState: {
      type: String,
      enum: ["none", "in_progress", "committed_unverified", "migrated"],
      default: "none",
      required: true,
    },
    migrationVerifiedAt: {
      type: Date,
      default: null,
    },
    pendingMigrationFiles: {
      type: [pendingMigrationFileSchema],
      default: [],
      select: false,
    },
    pendingMigrationBackup: {
      type: mongoose.Schema.Types.Mixed,
      default: null,
      select: false,
    },
    assetVersion: {
      type: Number,
      default: 1,
      required: true,
      min: 1,
    },
    fileReferences: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: "VaultFile",
      },
    ],
  },
  {
    timestamps: true,
  }
);

digitalAssetSchema.index({ userId: 1, updatedAt: -1 });
digitalAssetSchema.index({ userId: 1, category: 1, updatedAt: -1 });
digitalAssetSchema.index({ userId: 1, keyFormatVersion: 1, migrationState: 1 });

digitalAssetSchema.methods.toSafeObject = function toSafeObject() {
  const populatedFiles = Array.isArray(this.fileReferences)
    ? this.fileReferences
        .filter(Boolean)
        .map((ref) =>
          typeof ref.toSafeObject === "function"
            ? ref.toSafeObject()
            : { id: String(ref) }
        )
    : [];

  return {
    id: String(this._id),
    userId: String(this.userId),
    category: this.category,
    encryptedTitle: this.encryptedTitle,
    titleIV: this.titleIV,
    encryptedPayload: this.encryptedPayload,
    encryptionIV: this.encryptionIV,
    encryptionVersion: this.encryptionVersion,
    keyFormatVersion: this.keyFormatVersion || 1,
    ownerWrappedDek: this.ownerWrappedDek || null,
    ownerDekIv: this.ownerDekIv || null,
    ownerDekVaultKeyVersion: this.ownerDekVaultKeyVersion || null,
    dekVersion: this.dekVersion || 1,
    migrationState: this.migrationState || "none",
    migrationVerifiedAt: this.migrationVerifiedAt || null,
    assetVersion: this.assetVersion,
    fileReferences: populatedFiles,
    createdAt: this.createdAt,
    updatedAt: this.updatedAt,
  };
};

digitalAssetSchema.methods.toEmergencyRecoveryObject =
  function toEmergencyRecoveryObject() {
    const populatedFiles = Array.isArray(this.fileReferences)
      ? this.fileReferences
          .filter(Boolean)
          .map((ref) =>
            typeof ref.toSafeObject === "function"
              ? ref.toSafeObject()
              : { id: String(ref) }
          )
      : [];

    return {
      id: String(this._id),
      userId: String(this.userId),
      category: this.category,
      encryptedTitle: this.encryptedTitle,
      titleIV: this.titleIV,
      encryptedPayload: this.encryptedPayload,
      encryptionIV: this.encryptionIV,
      encryptionVersion: this.encryptionVersion,
      keyFormatVersion: this.keyFormatVersion || 1,
      dekVersion: this.dekVersion || 1,
      assetVersion: this.assetVersion,
      fileReferences: populatedFiles,
      createdAt: this.createdAt,
      updatedAt: this.updatedAt,
    };
  };

const DigitalAsset = mongoose.model("DigitalAsset", digitalAssetSchema);

export default DigitalAsset;
