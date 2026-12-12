import mongoose from "mongoose";
import { APP_LOCK_DEFAULT_INACTIVITY_SECONDS } from "../config/security.js";

const appUnlockGrantSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    sessionBindingHash: {
      type: String,
      required: true,
      index: true,
    },
    tokenHash: {
      type: String,
      required: true,
      unique: true,
      select: false,
    },
    unlockMethod: {
      type: String,
      enum: ["webauthn", "pin", "setup"],
      required: true,
    },
    inactivityTimeoutMs: {
      type: Number,
      required: true,
      default: APP_LOCK_DEFAULT_INACTIVITY_SECONDS * 1000,
    },
    lastActivityAt: {
      type: Date,
      required: true,
      default: Date.now,
    },
    expiresAt: {
      type: Date,
      required: true,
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

// Asynchronous TTL cleanup; requireAppUnlock enforces expiresAt, lastActivityAt, and revokedAt directly.
appUnlockGrantSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });
appUnlockGrantSchema.index({
  userId: 1,
  sessionBindingHash: 1,
  revokedAt: 1,
});

const AppUnlockGrant = mongoose.model("AppUnlockGrant", appUnlockGrantSchema);

export default AppUnlockGrant;
