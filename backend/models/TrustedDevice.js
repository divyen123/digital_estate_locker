import mongoose from "mongoose";

const trustedDeviceSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    deviceTokenHash: {
      type: String,
      required: true,
      unique: true,
      select: false,
    },
    deviceName: {
      type: String,
      required: true,
      trim: true,
      maxlength: 120,
    },
    userAgent: {
      type: String,
      default: "Unknown browser",
      maxlength: 300,
    },
    ipAddress: {
      type: String,
      default: "unknown",
      maxlength: 64,
    },
    lastUsedAt: {
      type: Date,
      default: Date.now,
    },
    expiresAt: {
      type: Date,
      required: true,
    },
    revokedAt: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
    toJSON: {
      transform(_doc, ret) {
        delete ret.deviceTokenHash;
        delete ret.__v;
        return ret;
      },
    },
  }
);

trustedDeviceSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });
trustedDeviceSchema.index({ userId: 1, revokedAt: 1, expiresAt: 1 });

const TrustedDevice = mongoose.model("TrustedDevice", trustedDeviceSchema);

export default TrustedDevice;
