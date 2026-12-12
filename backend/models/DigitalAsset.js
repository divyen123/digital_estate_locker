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
    assetVersion: this.assetVersion,
    fileReferences: populatedFiles,
    createdAt: this.createdAt,
    updatedAt: this.updatedAt,
  };
};

const DigitalAsset = mongoose.model("DigitalAsset", digitalAssetSchema);

export default DigitalAsset;
