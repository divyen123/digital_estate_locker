import mongoose from "mongoose";

const passkeyCredentialSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    credentialId: {
      type: String,
      required: true,
      unique: true,
    },
    publicKey: {
      type: Buffer,
      required: true,
      select: false,
    },
    counter: {
      type: Number,
      required: true,
      default: 0,
      min: 0,
    },
    transports: {
      type: [String],
      default: [],
    },
    credentialDeviceType: {
      type: String,
      enum: ["singleDevice", "multiDevice"],
      default: "singleDevice",
    },
    credentialBackedUp: {
      type: Boolean,
      default: false,
    },
    aaguid: {
      type: String,
      default: "00000000-0000-0000-0000-000000000000",
    },
    friendlyName: {
      type: String,
      required: true,
      trim: true,
      minlength: 1,
      maxlength: 80,
    },
    attachmentType: {
      type: String,
      enum: ["platform", "cross-platform", "unknown"],
      default: "platform",
    },
    lastUsedAt: {
      type: Date,
      default: null,
    },
    revokedAt: {
      type: Date,
      default: null,
      index: true,
    },
  },
  {
    timestamps: true,
  }
);

passkeyCredentialSchema.index({ userId: 1, revokedAt: 1 });

passkeyCredentialSchema.methods.toSafeObject = function toSafeObject() {
  return {
    id: String(this._id),
    credentialId: this.credentialId,
    friendlyName: this.friendlyName,
    credentialDeviceType: this.credentialDeviceType,
    credentialBackedUp: this.credentialBackedUp,
    transports: Array.isArray(this.transports) ? this.transports : [],
    attachmentType: this.attachmentType,
    aaguid: this.aaguid,
    lastUsedAt: this.lastUsedAt,
    createdAt: this.createdAt,
  };
};

const PasskeyCredential = mongoose.model(
  "PasskeyCredential",
  passkeyCredentialSchema
);

export default PasskeyCredential;
