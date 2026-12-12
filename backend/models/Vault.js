import mongoose from "mongoose";

const vaultSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      unique: true,
    },
    wrappedMasterKey: {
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
    encryptionAlgorithm: {
      type: String,
      enum: ["AES-256-GCM"],
      default: "AES-256-GCM",
      required: true,
    },
    encryptionVersion: {
      type: Number,
      default: 1,
      required: true,
    },
    keyVersion: {
      type: Number,
      default: 1,
      required: true,
      min: 1,
    },
  },
  {
    timestamps: true,
  }
);

vaultSchema.methods.toSafeEnvelope = function toSafeEnvelope() {
  return {
    userId: String(this.userId),
    wrappedMasterKey: this.wrappedMasterKey,
    wrappingSalt: this.wrappingSalt,
    wrappingIV: this.wrappingIV,
    kdfAlgorithm: this.kdfAlgorithm,
    kdfParameters: {
      memoryCost: this.kdfParameters.memoryCost,
      timeCost: this.kdfParameters.timeCost,
      parallelism: this.kdfParameters.parallelism,
      hashLength: this.kdfParameters.hashLength,
    },
    encryptionAlgorithm: this.encryptionAlgorithm,
    encryptionVersion: this.encryptionVersion,
    keyVersion: this.keyVersion,
    createdAt: this.createdAt,
    updatedAt: this.updatedAt,
  };
};

const Vault = mongoose.model("Vault", vaultSchema);

export default Vault;
