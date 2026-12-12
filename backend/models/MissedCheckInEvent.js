import mongoose from "mongoose";

export const MISSED_CHECKIN_STATUSES = [
  "grace_active",
  "resolved_by_owner",
  "cancelled_by_owner",
  "escalated_to_review",
];

const missedCheckInEventSchema = new mongoose.Schema(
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
    scheduledDeadlineAt: {
      type: Date,
      required: true,
    },
    idempotencyKey: {
      type: String,
      required: true,
      unique: true,
      trim: true,
      maxlength: 160,
    },
    detectedAt: {
      type: Date,
      required: true,
      default: Date.now,
    },
    gracePeriodDays: {
      type: Number,
      required: true,
      min: 1,
    },
    gracePeriodEndsAt: {
      type: Date,
      required: true,
    },
    status: {
      type: String,
      enum: MISSED_CHECKIN_STATUSES,
      required: true,
      default: "grace_active",
      index: true,
    },
    resolvedAt: {
      type: Date,
      default: null,
    },
    emergencyReviewId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "EmergencyReview",
      default: null,
    },
    processingNotes: {
      type: String,
      default: "",
      trim: true,
      maxlength: 300,
    },
  },
  {
    timestamps: true,
  }
);

missedCheckInEventSchema.index({ ownerUserId: 1, detectedAt: -1 });
missedCheckInEventSchema.index({ status: 1, gracePeriodEndsAt: 1 });

missedCheckInEventSchema.methods.toSafeObject = function toSafeObject() {
  return {
    id: String(this._id),
    ownerUserId: String(this.ownerUserId),
    configurationId: String(this.configurationId),
    scheduledDeadlineAt: this.scheduledDeadlineAt,
    detectedAt: this.detectedAt,
    gracePeriodDays: this.gracePeriodDays,
    gracePeriodEndsAt: this.gracePeriodEndsAt,
    status: this.status,
    resolvedAt: this.resolvedAt,
    emergencyReviewId: this.emergencyReviewId
      ? String(this.emergencyReviewId)
      : null,
    processingNotes: this.processingNotes || "",
    createdAt: this.createdAt,
    updatedAt: this.updatedAt,
  };
};

const MissedCheckInEvent = mongoose.model(
  "MissedCheckInEvent",
  missedCheckInEventSchema
);

export default MissedCheckInEvent;
