import mongoose from "mongoose";

export const EMERGENCY_REVIEW_STATUSES = [
  "pending_emergency_review",
  "cancelled",
  "closed",
];

const eligibleContactSnapshotSchema = new mongoose.Schema(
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
    displayName: {
      type: String,
      required: true,
      trim: true,
      maxlength: 100,
    },
    role: {
      type: String,
      enum: ["trusted_contact", "recovery_participant", "emergency_contact"],
      required: true,
    },
    relationship: {
      type: String,
      default: "",
      trim: true,
      maxlength: 80,
    },
  },
  { _id: false }
);

const emergencyReviewSchema = new mongoose.Schema(
  {
    ownerUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    configurationId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "DeadMansSwitchConfiguration",
      required: true,
    },
    missedCheckInEventId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "MissedCheckInEvent",
      required: true,
      unique: true,
    },
    idempotencyKey: {
      type: String,
      required: true,
      unique: true,
      trim: true,
      maxlength: 160,
    },
    status: {
      type: String,
      enum: EMERGENCY_REVIEW_STATUSES,
      required: true,
      default: "pending_emergency_review",
      index: true,
    },
    reason: {
      type: String,
      required: true,
      trim: true,
      maxlength: 300,
      default:
        "Scheduled Dead-Man's Switch check-in missed and grace period expired without owner confirmation.",
    },
    missedCheckInAt: {
      type: Date,
      required: true,
    },
    gracePeriodStartedAt: {
      type: Date,
      required: true,
    },
    gracePeriodExpiredAt: {
      type: Date,
      required: true,
    },
    initiatedAt: {
      type: Date,
      required: true,
      default: Date.now,
    },
    ownerInstructionsSnapshot: {
      type: String,
      default: "",
      trim: true,
      maxlength: 1000,
    },
    eligibleContactsSnapshot: {
      type: [eligibleContactSnapshotSchema],
      default: [],
    },
    notificationsSentCount: {
      type: Number,
      default: 0,
      min: 0,
    },
    cancelledAt: {
      type: Date,
      default: null,
    },
    cancellationReason: {
      type: String,
      default: "",
      trim: true,
      maxlength: 300,
    },
    cancelledByUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      default: null,
    },
    closedAt: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
  }
);

emergencyReviewSchema.index({ ownerUserId: 1, status: 1, initiatedAt: -1 });
emergencyReviewSchema.index({
  "eligibleContactsSnapshot.contactUserId": 1,
  status: 1,
});

emergencyReviewSchema.methods.toOwnerObject = function toOwnerObject() {
  return {
    id: String(this._id),
    viewerRole: "owner",
    status: this.status,
    reason: this.reason,
    missedCheckInAt: this.missedCheckInAt,
    gracePeriodStartedAt: this.gracePeriodStartedAt,
    gracePeriodExpiredAt: this.gracePeriodExpiredAt,
    initiatedAt: this.initiatedAt,
    ownerInstructions: this.ownerInstructionsSnapshot || "",
    notificationsSentCount: this.notificationsSentCount || 0,
    notifiedContacts: (this.eligibleContactsSnapshot || []).map((c) => ({
      trustedContactId: String(c.trustedContactId),
      displayName: c.displayName,
      role: c.role,
      relationship: c.relationship || "",
    })),
    cancelledAt: this.cancelledAt,
    cancellationReason: this.cancellationReason || "",
    closedAt: this.closedAt,
    vaultAccessGranted: false,
    sharesReleased: false,
    createdAt: this.createdAt,
    updatedAt: this.updatedAt,
  };
};

emergencyReviewSchema.methods.toContactObject = function toContactObject({
  ownerName,
  contactEntry,
  myResponse = null,
}) {
  return {
    id: String(this._id),
    viewerRole: "trusted_contact",
    ownerName: ownerName || "Estate Owner",
    designatedRole: contactEntry?.role || "emergency_contact",
    relationship: contactEntry?.relationship || "",
    status: this.status,
    reason: this.reason,
    missedCheckInAt: this.missedCheckInAt,
    gracePeriodExpiredAt: this.gracePeriodExpiredAt,
    initiatedAt: this.initiatedAt,
    ownerInstructions: this.ownerInstructionsSnapshot || "",
    cancelledAt: this.cancelledAt,
    cancellationNotice:
      this.status === "cancelled"
        ? "The estate owner confirmed their status and cancelled this emergency review."
        : "",
    myResponse: myResponse || null,
    vaultAccessGranted: false,
    sharesReleased: false,
    vaultBoundaryNotice:
      "Emergency review confirms notification and allows acknowledgement only. It does NOT decrypt vault assets, reveal Shamir shares, or reconstruct the Vault Master Key.",
  };
};

const EmergencyReview = mongoose.model(
  "EmergencyReview",
  emergencyReviewSchema
);

export default EmergencyReview;
