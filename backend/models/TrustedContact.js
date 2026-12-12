import mongoose from "mongoose";
import { CONTACT_ROLES } from "./ContactInvitation.js";

const trustedContactSchema = new mongoose.Schema(
  {
    ownerUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    contactUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    invitationId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "ContactInvitation",
      required: true,
    },
    displayName: {
      type: String,
      required: true,
      trim: true,
      minlength: 2,
      maxlength: 100,
    },
    contactEmail: {
      type: String,
      required: true,
      trim: true,
      lowercase: true,
      maxlength: 254,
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
    role: {
      type: String,
      enum: CONTACT_ROLES,
      required: true,
      default: "trusted_contact",
    },
    receiveEmergencyNotifications: {
      type: Boolean,
      default: null,
    },
    status: {
      type: String,
      enum: ["active", "removed"],
      required: true,
      default: "active",
      index: true,
    },
    verifiedAt: {
      type: Date,
      required: true,
      default: Date.now,
    },
    roleUpdatedAt: {
      type: Date,
      default: null,
    },
    removedAt: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
  }
);

trustedContactSchema.index(
  { ownerUserId: 1, contactUserId: 1 },
  {
    unique: true,
    partialFilterExpression: { status: "active" },
  }
);
trustedContactSchema.index({ ownerUserId: 1, status: 1, role: 1 });
trustedContactSchema.index({ contactUserId: 1, status: 1 });

trustedContactSchema.methods.toSafeObject = function toSafeObject() {
  return {
    id: String(this._id),
    ownerUserId: String(this.ownerUserId),
    contactUserId: String(this.contactUserId),
    invitationId: String(this.invitationId),
    displayName: this.displayName,
    contactEmail: this.contactEmail,
    relationship: this.relationship || "",
    personalNote: this.personalNote || "",
    role: this.role,
    receiveEmergencyNotifications: Boolean(
      this.receiveEmergencyNotifications === null ||
        this.receiveEmergencyNotifications === undefined
        ? this.role === "emergency_contact"
        : this.receiveEmergencyNotifications
    ),
    status: this.status,
    verifiedAt: this.verifiedAt,
    roleUpdatedAt: this.roleUpdatedAt,
    removedAt: this.removedAt,
    createdAt: this.createdAt,
    updatedAt: this.updatedAt,
  };
};

const TrustedContact = mongoose.model("TrustedContact", trustedContactSchema);

export default TrustedContact;
