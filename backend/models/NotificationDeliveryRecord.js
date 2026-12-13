import mongoose from "mongoose";

export const NOTIFICATION_TYPES = [
  "upcoming_checkin_reminder",
  "missed_checkin_notice",
  "grace_period_reminder",
  "owner_emergency_review_notice",
  "contact_emergency_review_notice",
  "contact_review_cancelled_notice",
  "emergency_access_requested_owner",
  "emergency_access_requested_contact",
  "emergency_access_verification_updated",
  "emergency_access_waiting_started_owner",
  "emergency_access_waiting_started_contact",
  "emergency_access_authorized",
  "emergency_access_disputed",
  "emergency_access_cancelled",
];

export const NOTIFICATION_DELIVERY_STATUSES = [
  "pending",
  "sent",
  "failed",
  "suppressed_cancelled",
  "exhausted",
];

const notificationDeliveryRecordSchema = new mongoose.Schema(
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
      default: null,
    },
    recipientUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },
    recipientEmail: {
      type: String,
      required: true,
      trim: true,
      lowercase: true,
      maxlength: 254,
    },
    recipientRole: {
      type: String,
      enum: [
        "owner",
        "trusted_contact",
        "recovery_participant",
        "emergency_contact",
        "designated_verifier",
      ],
      required: true,
    },
    trustedContactId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "TrustedContact",
      default: null,
    },
    channel: {
      type: String,
      enum: ["email"],
      required: true,
      default: "email",
    },
    notificationType: {
      type: String,
      enum: NOTIFICATION_TYPES,
      required: true,
    },
    dedupKey: {
      type: String,
      required: true,
      unique: true,
      trim: true,
      maxlength: 220,
    },
    relatedMissedEventId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "MissedCheckInEvent",
      default: null,
    },
    relatedReviewId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "EmergencyReview",
      default: null,
    },
    relatedEmergencyRequestId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "EmergencyAccessRequest",
      default: null,
    },
    status: {
      type: String,
      enum: NOTIFICATION_DELIVERY_STATUSES,
      required: true,
      default: "pending",
      index: true,
    },
    attempts: {
      type: Number,
      default: 0,
      min: 0,
    },
    maxAttempts: {
      type: Number,
      default: 3,
      min: 1,
      max: 10,
    },
    nextAttemptAt: {
      type: Date,
      default: null,
    },
    sentAt: {
      type: Date,
      default: null,
    },
    lastErrorCode: {
      type: String,
      default: "",
      trim: true,
      maxlength: 80,
    },
  },
  {
    timestamps: true,
  }
);

notificationDeliveryRecordSchema.index({ status: 1, nextAttemptAt: 1 });
notificationDeliveryRecordSchema.index({ ownerUserId: 1, createdAt: -1 });
notificationDeliveryRecordSchema.index({
  relatedReviewId: 1,
  recipientUserId: 1,
  notificationType: 1,
});
notificationDeliveryRecordSchema.index({ relatedMissedEventId: 1, status: 1 });

notificationDeliveryRecordSchema.methods.toSafeObject = function toSafeObject() {
  return {
    id: String(this._id),
    recipientRole: this.recipientRole,
    recipientEmail: this.recipientEmail,
    trustedContactId: this.trustedContactId
      ? String(this.trustedContactId)
      : null,
    channel: this.channel,
    notificationType: this.notificationType,
    status: this.status,
    attempts: this.attempts,
    sentAt: this.sentAt,
    lastErrorCode: this.lastErrorCode || "",
    createdAt: this.createdAt,
  };
};

const NotificationDeliveryRecord = mongoose.model(
  "NotificationDeliveryRecord",
  notificationDeliveryRecordSchema
);

export default NotificationDeliveryRecord;
