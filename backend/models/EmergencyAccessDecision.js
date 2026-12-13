import mongoose from "mongoose";

export const EMERGENCY_DECISION_VALUES = ["approve", "reject"];

const emergencyAccessDecisionSchema = new mongoose.Schema(
  {
    requestId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "EmergencyAccessRequest",
      required: true,
      index: true,
    },
    ownerUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    trustedContactId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "TrustedContact",
      required: true,
    },
    voterUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },
    decision: {
      type: String,
      enum: EMERGENCY_DECISION_VALUES,
      required: true,
    },
    reason: {
      type: String,
      default: "",
      trim: true,
      maxlength: 500,
    },
    decidedAt: {
      type: Date,
      required: true,
      default: Date.now,
    },
  },
  {
    timestamps: true,
  }
);

emergencyAccessDecisionSchema.index(
  { requestId: 1, voterUserId: 1 },
  { unique: true }
);
emergencyAccessDecisionSchema.index(
  { requestId: 1, trustedContactId: 1 },
  { unique: true }
);

emergencyAccessDecisionSchema.methods.toSafeObject = function toSafeObject({
  voterName = null,
} = {}) {
  return {
    id: String(this._id),
    requestId: String(this.requestId),
    ownerUserId: String(this.ownerUserId),
    trustedContactId: String(this.trustedContactId),
    voterUserId: String(this.voterUserId),
    voterName: voterName || undefined,
    decision: this.decision,
    reason: this.reason || "",
    decidedAt: this.decidedAt,
    createdAt: this.createdAt,
  };
};

const EmergencyAccessDecision = mongoose.model(
  "EmergencyAccessDecision",
  emergencyAccessDecisionSchema
);

export default EmergencyAccessDecision;
