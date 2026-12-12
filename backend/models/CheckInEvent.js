import mongoose from "mongoose";

export const CHECK_IN_TYPES = [
  "manual",
  "initial_enable",
  "grace_recovery",
  "review_cancellation",
];

const checkInEventSchema = new mongoose.Schema(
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
    checkInType: {
      type: String,
      enum: CHECK_IN_TYPES,
      required: true,
      default: "manual",
    },
    idempotencyKey: {
      type: String,
      default: null,
      trim: true,
      maxlength: 128,
    },
    checkedInAt: {
      type: Date,
      required: true,
      default: Date.now,
    },
    previousDueAt: {
      type: Date,
      default: null,
    },
    newDueAt: {
      type: Date,
      required: true,
    },
    clearedMissedEventId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "MissedCheckInEvent",
      default: null,
    },
    cancelledReviewId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "EmergencyReview",
      default: null,
    },
    deviceLabel: {
      type: String,
      default: "",
      trim: true,
      maxlength: 120,
    },
  },
  {
    timestamps: { createdAt: true, updatedAt: false },
  }
);

checkInEventSchema.index({ ownerUserId: 1, checkedInAt: -1 });
checkInEventSchema.index(
  { ownerUserId: 1, idempotencyKey: 1 },
  {
    unique: true,
    partialFilterExpression: { idempotencyKey: { $type: "string" } },
  }
);

checkInEventSchema.methods.toSafeObject = function toSafeObject() {
  return {
    id: String(this._id),
    ownerUserId: String(this.ownerUserId),
    configurationId: String(this.configurationId),
    checkInType: this.checkInType,
    checkedInAt: this.checkedInAt,
    previousDueAt: this.previousDueAt,
    newDueAt: this.newDueAt,
    clearedMissedEventId: this.clearedMissedEventId
      ? String(this.clearedMissedEventId)
      : null,
    cancelledReviewId: this.cancelledReviewId
      ? String(this.cancelledReviewId)
      : null,
    deviceLabel: this.deviceLabel || "",
    createdAt: this.createdAt,
  };
};

const CheckInEvent = mongoose.model("CheckInEvent", checkInEventSchema);

export default CheckInEvent;
