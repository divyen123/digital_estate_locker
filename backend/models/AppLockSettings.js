import mongoose from "mongoose";
import {
  APP_LOCK_DEFAULT_INACTIVITY_SECONDS,
  APP_LOCK_MAX_INACTIVITY_SECONDS,
  APP_LOCK_MIN_INACTIVITY_SECONDS,
} from "../config/security.js";

const appLockSettingsSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      unique: true,
    },
    enabled: {
      type: Boolean,
      default: false,
    },
    lockOnReopen: {
      type: Boolean,
      default: true,
    },
    lockOnInactivity: {
      type: Boolean,
      default: true,
    },
    inactivityTimeoutSeconds: {
      type: Number,
      default: APP_LOCK_DEFAULT_INACTIVITY_SECONDS,
      min: APP_LOCK_MIN_INACTIVITY_SECONDS,
      max: APP_LOCK_MAX_INACTIVITY_SECONDS,
    },
    primaryMethod: {
      type: String,
      enum: ["webauthn", "pin"],
      default: "webauthn",
    },
    fallbackMethod: {
      type: String,
      enum: ["pin"],
      default: "pin",
    },
    freshPageLoadLocked: {
      type: Boolean,
      default: true,
    },
    browserRefreshLocked: {
      type: Boolean,
      default: true,
    },
    manualLockSupported: {
      type: Boolean,
      default: true,
    },
    webauthnUserId: {
      type: String,
      required: true,
    },
    pinHash: {
      type: String,
      default: null,
      select: false,
    },
    pinFailedAttempts: {
      type: Number,
      default: 0,
      min: 0,
    },
    pinLockedUntil: {
      type: Date,
      default: null,
    },
    pinUpdatedAt: {
      type: Date,
      default: null,
    },
    lastConfiguredAt: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
  }
);

const AppLockSettings = mongoose.model(
  "AppLockSettings",
  appLockSettingsSchema
);

export default AppLockSettings;
