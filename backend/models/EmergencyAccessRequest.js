import mongoose from "mongoose";
import {
  EMERGENCY_ACCESS_CLAIMED_TYPES,
  EMERGENCY_ACCESS_VERIFICATION_METHODS,
} from "../config/security.js";

export const EMERGENCY_REQUEST_STATUSES = [
  "pending_review",
  "waiting_period",
  "recovery_authorized",
  "rejected",
  "disputed",
  "cancelled",
];

export const ACTIVE_EMERGENCY_REQUEST_STATUSES = [
  "pending_review",
  "waiting_period",
  "recovery_authorized",
];

const verificationSchema = new mongoose.Schema(
  {
    status: {
      type: String,
      enum: ["pending", "verified", "rejected"],
      required: true,
      default: "pending",
    },
    outcome: {
      type: String,
      enum: ["pending", "passed", "failed"],
      required: true,
      default: "pending",
    },
    method: {
      type: String,
      enum: [...EMERGENCY_ACCESS_VERIFICATION_METHODS, null],
      default: null,
    },
    evidenceSummary: {
      type: String,
      default: "",
      trim: true,
      maxlength: 500,
    },
    reviewNotes: {
      type: String,
      default: "",
      trim: true,
      maxlength: 1000,
    },
    reviewerUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      default: null,
    },
    reviewerContactId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "TrustedContact",
      default: null,
    },
    reviewerRole: {
      type: String,
      enum: ["owner", "designated_verifier", "eligible_contact", null],
      default: null,
    },
    reviewedAt: {
      type: Date,
      default: null,
    },
    legallyConclusive: {
      type: Boolean,
      default: false,
      immutable: true,
    },
  },
  { _id: false }
);

const emergencyAccessRequestSchema = new mongoose.Schema(
  {
    ownerUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    policyId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "EmergencyAccessPolicy",
      required: true,
    },
    vaultId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Vault",
      required: true,
    },
    requesterContactId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "TrustedContact",
      required: true,
    },
    requesterUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    claimedEmergencyType: {
      type: String,
      enum: EMERGENCY_ACCESS_CLAIMED_TYPES,
      required: true,
    },
    reason: {
      type: String,
      required: true,
      trim: true,
      minlength: 10,
      maxlength: 1000,
    },
    supportingInfo: {
      type: String,
      default: "",
      trim: true,
      maxlength: 1500,
    },
    linkedEmergencyReviewId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "EmergencyReview",
      default: null,
    },
    status: {
      type: String,
      enum: EMERGENCY_REQUEST_STATUSES,
      required: true,
      default: "pending_review",
      index: true,
    },
    singleActiveLock: {
      type: String,
      default: null,
    },
    idempotencyKey: {
      type: String,
      default: null,
    },
    requiredApprovalThreshold: {
      type: Number,
      required: true,
      min: 1,
      max: 12,
    },
    waitingPeriodDays: {
      type: Number,
      required: true,
      min: 1,
      max: 30,
    },
    eligibleContactIdsSnapshot: {
      type: [
        {
          type: mongoose.Schema.Types.ObjectId,
          ref: "TrustedContact",
        },
      ],
      default: [],
    },
    verification: {
      type: verificationSchema,
      default: () => ({
        status: "pending",
        outcome: "pending",
        method: null,
        evidenceSummary: "",
        reviewNotes: "",
        reviewerUserId: null,
        reviewerContactId: null,
        reviewerRole: null,
        reviewedAt: null,
        legallyConclusive: false,
      }),
    },
    approvalsCount: {
      type: Number,
      default: 0,
      min: 0,
    },
    rejectionsCount: {
      type: Number,
      default: 0,
      min: 0,
    },
    boundShareSetId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "KeyShareSet",
      default: null,
    },
    boundShareTargetType: {
      type: String,
      enum: ["emergency_release_kek", null],
      default: null,
    },
    boundVaultKeyVersion: {
      type: Number,
      default: null,
    },
    boundReleaseKekVersion: {
      type: Number,
      default: null,
    },
    boundPolicyVersion: {
      type: Number,
      default: null,
    },
    waitingPeriodStartedAt: { type: Date, default: null },
    waitingPeriodEndsAt: { type: Date, default: null },
    waitingPeriodCompletedAt: { type: Date, default: null },
    recoveryAuthorizedAt: { type: Date, default: null },
    disputedByUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      default: null,
    },
    disputedByRole: {
      type: String,
      enum: ["owner", "contact", null],
      default: null,
    },
    disputeReason: { type: String, default: "", trim: true, maxlength: 500 },
    disputedAt: { type: Date, default: null },
    cancelledByUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      default: null,
    },
    cancellationReason: {
      type: String,
      default: "",
      trim: true,
      maxlength: 500,
    },
    cancelledAt: { type: Date, default: null },
    rejectedReason: { type: String, default: "", trim: true, maxlength: 500 },
    rejectedAt: { type: Date, default: null },
    processingLockUntil: { type: Date, default: null },
  },
  {
    timestamps: true,
  }
);

emergencyAccessRequestSchema.index(
  { ownerUserId: 1, singleActiveLock: 1 },
  {
    name: "uniq_single_active_emergency_request_per_owner",
    unique: true,
    partialFilterExpression: { singleActiveLock: { $type: "string" } },
  }
);
emergencyAccessRequestSchema.index(
  { requesterUserId: 1, idempotencyKey: 1 },
  {
    name: "uniq_emergency_request_idempotency",
    unique: true,
    partialFilterExpression: { idempotencyKey: { $type: "string" } },
  }
);
emergencyAccessRequestSchema.index({ ownerUserId: 1, status: 1, createdAt: -1 });
emergencyAccessRequestSchema.index({ status: 1, waitingPeriodEndsAt: 1 });
emergencyAccessRequestSchema.index({ eligibleContactIdsSnapshot: 1, status: 1 });

emergencyAccessRequestSchema.methods.toSafeObject = function toSafeObject({
  ownerName = null,
  requesterName = null,
  reviewerName = null,
} = {}) {
  return {
    id: String(this._id),
    ownerUserId: String(this.ownerUserId),
    ownerName: ownerName || undefined,
    policyId: String(this.policyId),
    vaultId: String(this.vaultId),
    requesterContactId: String(this.requesterContactId),
    requesterUserId: String(this.requesterUserId),
    requesterName: requesterName || undefined,
    claimedEmergencyType: this.claimedEmergencyType,
    reason: this.reason,
    supportingInfo: this.supportingInfo || "",
    linkedEmergencyReviewId: this.linkedEmergencyReviewId
      ? String(this.linkedEmergencyReviewId)
      : null,
    status: this.status,
    requiredApprovalThreshold: this.requiredApprovalThreshold,
    waitingPeriodDays: this.waitingPeriodDays,
    eligibleContactIdsSnapshot: Array.isArray(this.eligibleContactIdsSnapshot)
      ? this.eligibleContactIdsSnapshot.map((id) => String(id))
      : [],
    verification: {
      status: this.verification?.status || "pending",
      outcome: this.verification?.outcome || "pending",
      method: this.verification?.method || null,
      evidenceSummary: this.verification?.evidenceSummary || "",
      reviewNotes: this.verification?.reviewNotes || "",
      reviewerUserId: this.verification?.reviewerUserId
        ? String(this.verification.reviewerUserId)
        : null,
      reviewerContactId: this.verification?.reviewerContactId
        ? String(this.verification.reviewerContactId)
        : null,
      reviewerName: reviewerName || undefined,
      reviewerRole: this.verification?.reviewerRole || null,
      reviewedAt: this.verification?.reviewedAt || null,
      legallyConclusive: false,
    },
    approvalsCount: this.approvalsCount || 0,
    rejectionsCount: this.rejectionsCount || 0,
    boundShareSetId: this.boundShareSetId ? String(this.boundShareSetId) : null,
    boundShareTargetType: this.boundShareTargetType || null,
    boundVaultKeyVersion: this.boundVaultKeyVersion || null,
    boundReleaseKekVersion: this.boundReleaseKekVersion || null,
    boundPolicyVersion: this.boundPolicyVersion || null,
    waitingPeriodStartedAt: this.waitingPeriodStartedAt,
    waitingPeriodEndsAt: this.waitingPeriodEndsAt,
    waitingPeriodCompletedAt: this.waitingPeriodCompletedAt,
    recoveryAuthorizedAt: this.recoveryAuthorizedAt,
    disputedByUserId: this.disputedByUserId ? String(this.disputedByUserId) : null,
    disputedByRole: this.disputedByRole || null,
    disputeReason: this.disputeReason || "",
    disputedAt: this.disputedAt,
    cancelledByUserId: this.cancelledByUserId
      ? String(this.cancelledByUserId)
      : null,
    cancellationReason: this.cancellationReason || "",
    cancelledAt: this.cancelledAt,
    rejectedReason: this.rejectedReason || "",
    rejectedAt: this.rejectedAt,
    createdAt: this.createdAt,
    updatedAt: this.updatedAt,
  };
};

const EmergencyAccessRequest = mongoose.model(
  "EmergencyAccessRequest",
  emergencyAccessRequestSchema
);

export default EmergencyAccessRequest;
