import mongoose from "mongoose";

const vaultFileSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    assetId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "DigitalAsset",
      required: true,
      index: true,
    },
    encryptedFileLocation: {
      type: String,
      required: true,
      select: false,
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
    },
    dekVersion: {
      type: Number,
      default: 1,
      min: 1,
    },
    legacyFileLocation: {
      type: String,
      default: null,
      select: false,
    },
    mimeType: {
      type: String,
      required: true,
    },
    encryptedSize: {
      type: Number,
      required: true,
      min: 17, // minimum 1 byte plaintext + 16-byte AES-GCM authentication tag
    },
  },
  {
    timestamps: true,
  }
);

vaultFileSchema.index({ userId: 1, assetId: 1, createdAt: -1 });

vaultFileSchema.methods.toSafeObject = function toSafeObject() {
  return {
    id: String(this._id),
    userId: String(this.userId),
    assetId: String(this.assetId),
    encryptedFileName: this.encryptedFileName,
    fileNameIV: this.fileNameIV,
    encryptionIV: this.encryptionIV,
    encryptionVersion: this.encryptionVersion,
    keyFormatVersion: this.keyFormatVersion || 1,
    dekVersion: this.dekVersion || 1,
    mimeType: this.mimeType,
    encryptedSize: this.encryptedSize,
    createdAt: this.createdAt,
  };
};

const VaultFile = mongoose.model("VaultFile", vaultFileSchema);

export default VaultFile;
