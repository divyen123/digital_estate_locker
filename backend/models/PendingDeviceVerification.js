import mongoose from "mongoose";

const pendingDeviceVerificationSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    challengeTokenHash: {
      type: String,
      required: true,
      unique: true,
    },
    otpHash: {
      type: String,
      required: true,
    },
    attempts: {
      type: Number,
      default: 0,
      min: 0,
    },
    maxAttempts: {
      type: Number,
      default: 5,
    },
    resendCount: {
      type: Number,
      default: 0,
      min: 0,
    },
    lastSentAt: {
      type: Date,
      default: Date.now,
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
    expiresAt: {
      type: Date,
      required: true,
    },
    consumedAt: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
  }
);

pendingDeviceVerificationSchema.index(
  { expiresAt: 1 },
  { expireAfterSeconds: 0 }
);

const PendingDeviceVerification = mongoose.model(
  "PendingDeviceVerification",
  pendingDeviceVerificationSchema
);

export default PendingDeviceVerification;
