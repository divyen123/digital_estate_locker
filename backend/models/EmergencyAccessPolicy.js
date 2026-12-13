import mongoose from "mongoose";
import {
  EMERGENCY_ACCESS_DEFAULT_APPROVAL_THRESHOLD,
  EMERGENCY_ACCESS_DEFAULT_WAITING_DAYS,
  EMERGENCY_ACCESS_MAX_APPROVAL_THRESHOLD,
  EMERGENCY_ACCESS_MIN_APPROVAL_THRESHOLD,
  EMERGENCY_ACCESS_RELEASE_MODES,
  EMERGENCY_ACCESS_WAITING_PERIODS_DAYS,
} from "../config/security.js";
import { DIGITAL_ASSET_CATEGORIES } from "./DigitalAsset.js";

const releaseScopeSchema = new mongoose.Schema(
  {
    mode: {
      type: String,
      enum: EMERGENCY_ACCESS_RELEASE_MODES,
      required: true,
      default: "selected_categories",
    },
    allowedCategories: {
      type: [
        {
          type: String,
          enum: DIGITAL_ASSET_CATEGORIES,
        },
      ],
      default: [],
    },
    allowedAssetIds: {
      type: [
        {
          type: mongoose.Schema.Types.ObjectId,
          ref: "DigitalAsset",
        },
      ],
      default: [],
    },
    excludedAssetIds: {
      type: [
        {
          type: mongoose.Schema.Types.ObjectId,
          ref: "DigitalAsset",
        },
      ],
      default: [],
    },
  },
  { _id: false }
);

const notificationPrefsSchema = new mongoose.Schema(
  {
    emailOwnerOnRequest: { type: Boolean, default: true },
    emailContactsOnRequest: { type: Boolean, default: true },
    emailOnVerificationChange: { type: Boolean, default: true },
    emailOnWaitingStart: { type: Boolean, default: true },
    emailOnRecoveryAuthorized: { type: Boolean, default: true },
    emailOnCancelOrDispute: { type: Boolean, default: true },
  },
  { _id: false }
);

const emergencyAccessPolicySchema = new mongoose.Schema(
  {
    ownerUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      unique: true,
    },
    enabled: {
      type: Boolean,
      required: true,
      default: false,
    },
    eligibleContactIds: {
      type: [
        {
          type: mongoose.Schema.Types.ObjectId,
          ref: "TrustedContact",
        },
      ],
      default: [],
    },
    designatedVerifierContactIds: {
      type: [
        {
          type: mongoose.Schema.Types.ObjectId,
          ref: "TrustedContact",
        },
      ],
      default: [],
    },
    approvalThreshold: {
      type: Number,
      required: true,
      default: EMERGENCY_ACCESS_DEFAULT_APPROVAL_THRESHOLD,
      min: EMERGENCY_ACCESS_MIN_APPROVAL_THRESHOLD,
      max: EMERGENCY_ACCESS_MAX_APPROVAL_THRESHOLD,
    },
    requireIndependentVerification: {
      type: Boolean,
      required: true,
      default: true,
    },
    waitingPeriodDays: {
      type: Number,
      enum: EMERGENCY_ACCESS_WAITING_PERIODS_DAYS,
      required: true,
      default: EMERGENCY_ACCESS_DEFAULT_WAITING_DAYS,
    },
    allowDuplicateActiveRequests: {
      type: Boolean,
      required: true,
      default: false,
    },
    notificationPreferences: {
      type: notificationPrefsSchema,
      default: () => ({
        emailOwnerOnRequest: true,
        emailContactsOnRequest: true,
        emailOnVerificationChange: true,
        emailOnWaitingStart: true,
        emailOnRecoveryAuthorized: true,
        emailOnCancelOrDispute: true,
      }),
    },
    releaseScope: {
      type: releaseScopeSchema,
      default: () => ({
        mode: "selected_categories",
        allowedCategories: [],
        allowedAssetIds: [],
        excludedAssetIds: [],
      }),
    },
    recoveryInstructions: {
      type: String,
      default: "",
      trim: true,
      maxlength: 1000,
    },
    lastConfiguredAt: {
      type: Date,
      default: Date.now,
    },
    policyVersion: {
      type: Number,
      default: 1,
      min: 1,
      required: true,
    },
  },
  {
    timestamps: true,
  }
);

emergencyAccessPolicySchema.index({ enabled: 1, eligibleContactIds: 1 });

emergencyAccessPolicySchema.methods.toSafeObject = function toSafeObject() {
  return {
    id: String(this._id),
    ownerUserId: String(this.ownerUserId),
    enabled: Boolean(this.enabled),
    eligibleContactIds: Array.isArray(this.eligibleContactIds)
      ? this.eligibleContactIds.map((id) => String(id))
      : [],
    designatedVerifierContactIds: Array.isArray(this.designatedVerifierContactIds)
      ? this.designatedVerifierContactIds.map((id) => String(id))
      : [],
    approvalThreshold: this.approvalThreshold,
    requireIndependentVerification: true,
    waitingPeriodDays: this.waitingPeriodDays,
    allowDuplicateActiveRequests: Boolean(this.allowDuplicateActiveRequests),
    notificationPreferences: {
      emailOwnerOnRequest: Boolean(
        this.notificationPreferences?.emailOwnerOnRequest ?? true
      ),
      emailContactsOnRequest: Boolean(
        this.notificationPreferences?.emailContactsOnRequest ?? true
      ),
      emailOnVerificationChange: Boolean(
        this.notificationPreferences?.emailOnVerificationChange ?? true
      ),
      emailOnWaitingStart: Boolean(
        this.notificationPreferences?.emailOnWaitingStart ?? true
      ),
      emailOnRecoveryAuthorized: Boolean(
        this.notificationPreferences?.emailOnRecoveryAuthorized ?? true
      ),
      emailOnCancelOrDispute: Boolean(
        this.notificationPreferences?.emailOnCancelOrDispute ?? true
      ),
    },
    releaseScope: {
      mode: this.releaseScope?.mode || "selected_categories",
      allowedCategories: Array.isArray(this.releaseScope?.allowedCategories)
        ? [...this.releaseScope.allowedCategories]
        : [],
      allowedAssetIds: Array.isArray(this.releaseScope?.allowedAssetIds)
        ? this.releaseScope.allowedAssetIds.map((id) => String(id))
        : [],
      excludedAssetIds: Array.isArray(this.releaseScope?.excludedAssetIds)
        ? this.releaseScope.excludedAssetIds.map((id) => String(id))
        : [],
    },
    recoveryInstructions: this.recoveryInstructions || "",
    policyVersion: this.policyVersion || 1,
    lastConfiguredAt: this.lastConfiguredAt,
    createdAt: this.createdAt,
    updatedAt: this.updatedAt,
  };
};

const EmergencyAccessPolicy = mongoose.model(
  "EmergencyAccessPolicy",
  emergencyAccessPolicySchema
);

export default EmergencyAccessPolicy;
