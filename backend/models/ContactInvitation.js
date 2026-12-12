import mongoose from "mongoose";

export const CONTACT_ROLES = [
  "trusted_contact",
  "recovery_participant",
  "emergency_contact",
];

export const INVITATION_STATUSES = [
  "pending",
  "accepted",
  "declined",
  "expired",
  "revoked",
];

const contactInvitationSchema = new mongoose.Schema(
  {
    ownerUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    invitedEmail: {
      type: String,
      required: true,
      trim: true,
      lowercase: true,
      maxlength: 254,
    },
    contactName: {
      type: String,
      required: true,
      trim: true,
      minlength: 2,
      maxlength: 100,
    },
    relationship: {
      type: String,
      default: "",
      trim: true,
      maxlength: 80,
    },
    personalNote: {
      type: String,
      default: "",
      trim: true,
      maxlength: 500,
    },
    assignedRole: {
      type: String,
      enum: CONTACT_ROLES,
      required: true,
      default: "trusted_contact",
    },
    status: {
      type: String,
      enum: INVITATION_STATUSES,
      required: true,
      default: "pending",
      index: true,
    },
    tokenHash: {
      type: String,
      default: null,
      select: false,
    },
    expiresAt: {
      type: Date,
      required: true,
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
    acceptedByUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      default: null,
    },
    respondedAt: {
      type: Date,
      default: null,
    },
    revokedAt: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
  }
);

contactInvitationSchema.index(
  { ownerUserId: 1, invitedEmail: 1 },
  {
    unique: true,
    partialFilterExpression: { status: "pending" },
  }
);
contactInvitationSchema.index(
  { tokenHash: 1 },
  {
    name: "uniq_pending_invitation_token_hash",
    unique: true,
    partialFilterExpression: { tokenHash: { $type: "string" } },
  }
);
contactInvitationSchema.index({ ownerUserId: 1, createdAt: -1 });
contactInvitationSchema.index({ invitedEmail: 1, status: 1 });

contactInvitationSchema.methods.toSafeObject = function toSafeObject() {
  const effectiveStatus =
    this.status === "pending" && this.expiresAt && this.expiresAt.getTime() <= Date.now()
      ? "expired"
      : this.status;

  return {
    id: String(this._id),
    ownerUserId: String(this.ownerUserId),
    invitedEmail: this.invitedEmail,
    contactName: this.contactName,
    relationship: this.relationship || "",
    personalNote: this.personalNote || "",
    assignedRole: this.assignedRole,
    status: effectiveStatus,
    expiresAt: this.expiresAt,
    resendCount: this.resendCount,
    lastSentAt: this.lastSentAt,
    respondedAt: this.respondedAt,
    revokedAt: this.revokedAt,
    createdAt: this.createdAt,
    updatedAt: this.updatedAt,
  };
};

const ContactInvitation = mongoose.model(
  "ContactInvitation",
  contactInvitationSchema
);

export default ContactInvitation;
