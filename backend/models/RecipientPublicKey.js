import mongoose from "mongoose";

const recipientPublicKeySchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },
    keyAlgorithm: {
      type: String,
      enum: ["ECDH-P256"],
      default: "ECDH-P256",
      required: true,
    },
    publicKeySpkiB64: {
      type: String,
      required: true,
    },
    keyFingerprint: {
      type: String,
      required: true,
      index: true,
    },
    wrappedPrivateKey: {
      type: String,
      required: true,
    },
    wrappingSalt: {
      type: String,
      required: true,
    },
    wrappingIV: {
      type: String,
      required: true,
    },
    kdfAlgorithm: {
      type: String,
      enum: ["argon2id"],
      default: "argon2id",
      required: true,
    },
    kdfParameters: {
      memoryCost: { type: Number, required: true, min: 16384, max: 262144 },
      timeCost: { type: Number, required: true, min: 2, max: 16 },
      parallelism: { type: Number, required: true, min: 1, max: 8 },
      hashLength: { type: Number, required: true, default: 32 },
    },
    keyVersion: {
      type: Number,
      required: true,
      min: 1,
      default: 1,
    },
    possessionVerifiedAt: {
      type: Date,
      required: true,
    },
    status: {
      type: String,
      enum: ["active", "superseded", "revoked"],
      default: "active",
      required: true,
      index: true,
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

recipientPublicKeySchema.index(
  { userId: 1 },
  {
    name: "uniq_active_recipient_key_per_user",
    unique: true,
    partialFilterExpression: { status: "active" },
  }
);
recipientPublicKeySchema.index({ userId: 1, keyVersion: -1 });

recipientPublicKeySchema.methods.toPublicDirectoryObject =
  function toPublicDirectoryObject() {
    return {
      id: String(this._id),
      userId: String(this.userId),
      keyAlgorithm: this.keyAlgorithm,
      publicKeySpkiB64: this.publicKeySpkiB64,
      keyFingerprint: this.keyFingerprint,
      keyVersion: this.keyVersion,
      possessionVerifiedAt: this.possessionVerifiedAt,
      status: this.status,
      createdAt: this.createdAt,
    };
  };

recipientPublicKeySchema.methods.toOwnerEnvelopeObject =
  function toOwnerEnvelopeObject() {
    return {
      id: String(this._id),
      userId: String(this.userId),
      keyAlgorithm: this.keyAlgorithm,
      publicKeySpkiB64: this.publicKeySpkiB64,
      keyFingerprint: this.keyFingerprint,
      wrappedPrivateKey: this.wrappedPrivateKey,
      wrappingSalt: this.wrappingSalt,
      wrappingIV: this.wrappingIV,
      kdfAlgorithm: this.kdfAlgorithm,
      kdfParameters: {
        memoryCost: this.kdfParameters.memoryCost,
        timeCost: this.kdfParameters.timeCost,
        parallelism: this.kdfParameters.parallelism,
        hashLength: this.kdfParameters.hashLength,
      },
      keyVersion: this.keyVersion,
      possessionVerifiedAt: this.possessionVerifiedAt,
      status: this.status,
      createdAt: this.createdAt,
      updatedAt: this.updatedAt,
    };
  };

const RecipientPublicKey = mongoose.model(
  "RecipientPublicKey",
  recipientPublicKeySchema
);

export default RecipientPublicKey;
