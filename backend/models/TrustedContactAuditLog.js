import mongoose from "mongoose";

export const AUDIT_EVENT_TYPES = [
  "INVITATION_CREATED",
  "INVITATION_RESENT",
  "INVITATION_ACCEPTED",
  "INVITATION_DECLINED",
  "INVITATION_REVOKED",
  "INVITATION_EXPIRED",
  "CONTACT_REMOVED",
  "PERMISSION_CHANGED",
  "RECOVERY_THRESHOLD_CHANGED",
  "SHARE_SET_GENERATED",
  "SHARE_SET_REVOKED",
  "RECIPIENT_KEY_REGISTERED",
  "RECIPIENT_KEY_ROTATED",
  "DEAD_MANS_SWITCH_ENABLED",
  "DEAD_MANS_SWITCH_DISABLED",
  "DEAD_MANS_SWITCH_SETTINGS_UPDATED",
  "CHECK_IN_COMPLETED",
  "CHECK_IN_MISSED",
  "REMINDER_SCHEDULED",
  "REMINDER_DELIVERED",
  "REMINDER_FAILED",
  "GRACE_PERIOD_STARTED",
  "EMERGENCY_REVIEW_CREATED",
  "EMERGENCY_CONTACT_NOTIFIED",
  "EMERGENCY_CONTACT_ACKNOWLEDGED",
  "EMERGENCY_REVIEW_CANCELLED",
  "EMERGENCY_REVIEW_CLOSED",
  "EMERGENCY_POLICY_UPDATED",
  "EMERGENCY_REQUEST_CREATED",
  "EMERGENCY_REQUEST_VERIFIED",
  "EMERGENCY_REQUEST_VERIFICATION_REJECTED",
  "EMERGENCY_REQUEST_APPROVED",
  "EMERGENCY_REQUEST_REJECTED",
  "EMERGENCY_REQUEST_DISPUTED",
  "EMERGENCY_REQUEST_CANCELLED",
  "EMERGENCY_WAITING_PERIOD_STARTED",
  "EMERGENCY_WAITING_PERIOD_COMPLETED",
  "EMERGENCY_RECOVERY_AUTHORIZED",
  "EMERGENCY_SHARE_CONTRIBUTED",
  "EMERGENCY_VAULT_ACCESSED",
  "VAULT_ASSET_MIGRATED_V2",
  "RELEASE_KEK_INITIALIZED",
  "RELEASE_KEK_ROTATED",
  "EMERGENCY_GRANTS_SYNCED",
  "EMERGENCY_GRANT_REVOKED",
  "EMERGENCY_REQUEST_REEVALUATED",
];

const trustedContactAuditLogSchema = new mongoose.Schema(
  {
    ownerUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    actorUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },
    actorRole: {
      type: String,
      enum: ["owner", "contact", "recipient_user", "system"],
      required: true,
    },
    eventType: {
      type: String,
      enum: AUDIT_EVENT_TYPES,
      required: true,
    },
    targetContactId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "TrustedContact",
      default: null,
    },
    targetInvitationId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "ContactInvitation",
      default: null,
    },
    targetShareSetId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "KeyShareSet",
      default: null,
    },
    targetMissedCheckInId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "MissedCheckInEvent",
      default: null,
    },
    targetReviewId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "EmergencyReview",
      default: null,
    },
    targetEmergencyRequestId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "EmergencyAccessRequest",
      default: null,
    },
    outcome: {
      type: String,
      enum: ["success", "rejected"],
      default: "success",
      required: true,
    },
    details: {
      type: String,
      default: "",
      trim: true,
      maxlength: 300,
    },
  },
  {
    timestamps: { createdAt: true, updatedAt: false },
  }
);

trustedContactAuditLogSchema.index({ ownerUserId: 1, createdAt: -1 });

trustedContactAuditLogSchema.methods.toSafeObject = function toSafeObject() {
  return {
    id: String(this._id),
    ownerUserId: String(this.ownerUserId),
    actorUserId: String(this.actorUserId),
    actorRole: this.actorRole,
    eventType: this.eventType,
    targetContactId: this.targetContactId ? String(this.targetContactId) : null,
    targetInvitationId: this.targetInvitationId
      ? String(this.targetInvitationId)
      : null,
    targetShareSetId: this.targetShareSetId
      ? String(this.targetShareSetId)
      : null,
    targetMissedCheckInId: this.targetMissedCheckInId
      ? String(this.targetMissedCheckInId)
      : null,
    targetReviewId: this.targetReviewId ? String(this.targetReviewId) : null,
    targetEmergencyRequestId: this.targetEmergencyRequestId
      ? String(this.targetEmergencyRequestId)
      : null,
    outcome: this.outcome,
    details: this.details,
    createdAt: this.createdAt,
  };
};

const TrustedContactAuditLog = mongoose.model(
  "TrustedContactAuditLog",
  trustedContactAuditLogSchema
);

export default TrustedContactAuditLog;
