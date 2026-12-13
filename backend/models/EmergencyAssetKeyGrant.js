import mongoose from "mongoose";

export const GRANT_STATUSES = ["active", "superseded", "revoked"];

const emergencyAssetKeyGrantSchema = new mongoose.Schema(
  {
    ownerUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    vaultId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Vault",
      required: true,
    },
    assetId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "DigitalAsset",
      required: true,
      index: true,
    },
    releaseKekVersion: {
      type: Number,
      required: true,
      min: 1,
    },
    policyVersion: {
      type: Number,
      required: true,
      min: 1,
    },
    dekVersion: {
      type: Number,
      required: true,
      min: 1,
    },
    wrappedAssetDek: {
      type: String,
      required: true,
    },
    wrappingIV: {
      type: String,
      required: true,
    },
    encryptionAlgorithm: {
      type: String,
      enum: ["AES-256-GCM"],
      default: "AES-256-GCM",
      required: true,
    },
    encryptionVersion: {
      type: Number,
      default: 2,
      required: true,
    },
    status: {
      type: String,
      enum: GRANT_STATUSES,
      default: "active",
      required: true,
      index: true,
    },
    revocationReason: {
      type: String,
      default: null,
      maxlength: 250,
    },
    revokedAt: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
  }
);

emergencyAssetKeyGrantSchema.index(
  { ownerUserId: 1, assetId: 1 },
  {
    name: "uniq_active_emergency_grant_per_asset",
    unique: true,
    partialFilterExpression: { status: "active" },
  }
);
emergencyAssetKeyGrantSchema.index({
  ownerUserId: 1,
  status: 1,
  releaseKekVersion: 1,
  policyVersion: 1,
});

emergencyAssetKeyGrantSchema.methods.toSafeObject = function toSafeObject() {
  return {
    id: String(this._id),
    ownerUserId: String(this.ownerUserId),
    vaultId: String(this.vaultId),
    assetId: String(this.assetId),
    releaseKekVersion: this.releaseKekVersion,
    policyVersion: this.policyVersion,
    dekVersion: this.dekVersion,
    wrappedAssetDek: this.wrappedAssetDek,
    wrappingIV: this.wrappingIV,
    encryptionAlgorithm: this.encryptionAlgorithm,
    encryptionVersion: this.encryptionVersion,
    status: this.status,
    revocationReason: this.revocationReason,
    revokedAt: this.revokedAt,
    createdAt: this.createdAt,
    updatedAt: this.updatedAt,
  };
};

const EmergencyAssetKeyGrant = mongoose.model(
  "EmergencyAssetKeyGrant",
  emergencyAssetKeyGrantSchema
);

export default EmergencyAssetKeyGrant;
