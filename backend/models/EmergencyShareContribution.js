import mongoose from "mongoose";

const emergencyShareContributionSchema = new mongoose.Schema(
  {
    requestId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "EmergencyAccessRequest",
      required: true,
      index: true,
    },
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
    shareSetId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "KeyShareSet",
      required: true,
      index: true,
    },
    vaultKeyVersion: {
      type: Number,
      required: true,
      min: 1,
    },
    shareTargetType: {
      type: String,
      enum: ["emergency_release_kek"],
      default: "emergency_release_kek",
      required: true,
    },
    releaseKekVersion: {
      type: Number,
      required: true,
      min: 1,
    },
    contributorContactId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "TrustedContact",
      required: true,
    },
    contributorUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },
    sourceShareId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "EncryptedKeyShare",
      required: true,
    },
    shareIndex: {
      type: Number,
      required: true,
      min: 1,
    },
    targetRecipientUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },
    targetRecipientKeyId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "RecipientPublicKey",
      required: true,
    },
    targetRecipientKeyVersion: {
      type: Number,
      required: true,
      min: 1,
    },
    targetRecipientKeyFingerprint: {
      type: String,
      required: true,
    },
    ephemeralPublicKeySpkiB64: {
      type: String,
      required: true,
    },
    encryptedContributionCiphertext: {
      type: String,
      required: true,
    },
    encryptionIV: {
      type: String,
      required: true,
    },
    encryptionAlgorithm: {
      type: String,
      enum: ["ECDH-P256+HKDF-SHA256+AES-256-GCM"],
      default: "ECDH-P256+HKDF-SHA256+AES-256-GCM",
      required: true,
    },
    encryptionVersion: {
      type: Number,
      default: 1,
      required: true,
    },
    contributedAt: {
      type: Date,
      required: true,
      default: Date.now,
    },
  },
  {
    timestamps: true,
  }
);

emergencyShareContributionSchema.index(
  { requestId: 1, contributorUserId: 1 },
  { unique: true }
);
emergencyShareContributionSchema.index(
  { requestId: 1, shareIndex: 1 },
  { unique: true }
);
emergencyShareContributionSchema.index({
  requestId: 1,
  shareSetId: 1,
  targetRecipientUserId: 1,
});

emergencyShareContributionSchema.methods.toSafeSummary =
  function toSafeSummary({ contributorName = null } = {}) {
    return {
      id: String(this._id),
      requestId: String(this.requestId),
      shareSetId: String(this.shareSetId),
      vaultKeyVersion: this.vaultKeyVersion,
      shareTargetType: this.shareTargetType || "emergency_release_kek",
      releaseKekVersion: this.releaseKekVersion,
      contributorContactId: String(this.contributorContactId),
      contributorUserId: String(this.contributorUserId),
      contributorName: contributorName || undefined,
      shareIndex: this.shareIndex,
      targetRecipientUserId: String(this.targetRecipientUserId),
      targetRecipientKeyVersion: this.targetRecipientKeyVersion,
      targetRecipientKeyFingerprint: this.targetRecipientKeyFingerprint,
      contributedAt: this.contributedAt,
    };
  };

emergencyShareContributionSchema.methods.toTargetPayload =
  function toTargetPayload() {
    return {
      id: String(this._id),
      requestId: String(this.requestId),
      ownerUserId: String(this.ownerUserId),
      vaultId: String(this.vaultId),
      shareSetId: String(this.shareSetId),
      vaultKeyVersion: this.vaultKeyVersion,
      shareTargetType: this.shareTargetType || "emergency_release_kek",
      releaseKekVersion: this.releaseKekVersion,
      contributorUserId: String(this.contributorUserId),
      shareIndex: this.shareIndex,
      targetRecipientUserId: String(this.targetRecipientUserId),
      targetRecipientKeyVersion: this.targetRecipientKeyVersion,
      targetRecipientKeyFingerprint: this.targetRecipientKeyFingerprint,
      ephemeralPublicKeySpkiB64: this.ephemeralPublicKeySpkiB64,
      encryptedContributionCiphertext: this.encryptedContributionCiphertext,
      encryptionIV: this.encryptionIV,
      encryptionAlgorithm: this.encryptionAlgorithm,
      encryptionVersion: this.encryptionVersion,
      contributedAt: this.contributedAt,
    };
  };

const EmergencyShareContribution = mongoose.model(
  "EmergencyShareContribution",
  emergencyShareContributionSchema
);

export default EmergencyShareContribution;
