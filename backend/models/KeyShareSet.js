import mongoose from "mongoose";

const participantRefSchema = new mongoose.Schema(
  {
    trustedContactId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "TrustedContact",
      required: true,
    },
    contactUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },
    shareIndex: {
      type: Number,
      required: true,
      min: 1,
    },
    recipientKeyVersion: {
      type: Number,
      required: true,
      min: 1,
    },
    recipientKeyFingerprint: {
      type: String,
      required: true,
    },
  },
  { _id: false }
);

const keyShareSetSchema = new mongoose.Schema(
  {
    ownerUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },
    vaultId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Vault",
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
      enum: ["vault_master_key", "emergency_release_kek"],
      default: "vault_master_key",
      required: true,
      index: true,
    },
    releaseKekVersion: {
      type: Number,
      default: null,
      min: 1,
    },
    threshold: {
      type: Number,
      required: true,
      min: 2,
    },
    totalShares: {
      type: Number,
      required: true,
      min: 2,
    },
    participantRefs: {
      type: [participantRefSchema],
      default: [],
    },
    status: {
      type: String,
      enum: ["active", "superseded", "revoked"],
      required: true,
      default: "active",
      index: true,
    },
    revocationReason: {
      type: String,
      default: null,
      maxlength: 200,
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

keyShareSetSchema.index(
  { ownerUserId: 1, shareTargetType: 1 },
  {
    name: "uniq_active_share_set_per_owner_target",
    unique: true,
    partialFilterExpression: { status: "active" },
  }
);
keyShareSetSchema.index({ ownerUserId: 1, createdAt: -1 });

keyShareSetSchema.methods.toSafeObject = function toSafeObject() {
  return {
    id: String(this._id),
    ownerUserId: String(this.ownerUserId),
    vaultId: String(this.vaultId),
    vaultKeyVersion: this.vaultKeyVersion,
    shareTargetType: this.shareTargetType || "vault_master_key",
    releaseKekVersion: this.releaseKekVersion || null,
    threshold: this.threshold,
    totalShares: this.totalShares,
    participantRefs: Array.isArray(this.participantRefs)
      ? this.participantRefs.map((ref) => ({
          trustedContactId: String(ref.trustedContactId),
          contactUserId: String(ref.contactUserId),
          shareIndex: ref.shareIndex,
          recipientKeyVersion: ref.recipientKeyVersion,
          recipientKeyFingerprint: ref.recipientKeyFingerprint,
        }))
      : [],
    status: this.status,
    revocationReason: this.revocationReason,
    revokedAt: this.revokedAt,
    createdAt: this.createdAt,
    updatedAt: this.updatedAt,
  };
};

const KeyShareSet = mongoose.model("KeyShareSet", keyShareSetSchema);

export default KeyShareSet;
