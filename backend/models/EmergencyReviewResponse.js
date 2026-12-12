import mongoose from "mongoose";

export const REVIEW_RESPONSE_TYPES = [
  "acknowledged",
  "status_note",
  "needs_assistance",
];

const emergencyReviewResponseSchema = new mongoose.Schema(
  {
    emergencyReviewId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "EmergencyReview",
      required: true,
      index: true,
    },
    ownerUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },
    responderUserId: {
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
    responseType: {
      type: String,
      enum: REVIEW_RESPONSE_TYPES,
      required: true,
      default: "acknowledged",
    },
    note: {
      type: String,
      default: "",
      trim: true,
      maxlength: 500,
    },
    respondedAt: {
      type: Date,
      required: true,
      default: Date.now,
    },
  },
  {
    timestamps: true,
  }
);

emergencyReviewResponseSchema.index(
  { emergencyReviewId: 1, responderUserId: 1 },
  { unique: true }
);

emergencyReviewResponseSchema.methods.toSafeObject = function toSafeObject() {
  return {
    id: String(this._id),
    emergencyReviewId: String(this.emergencyReviewId),
    trustedContactId: String(this.trustedContactId),
    responseType: this.responseType,
    note: this.note || "",
    respondedAt: this.respondedAt,
    updatedAt: this.updatedAt,
  };
};

const EmergencyReviewResponse = mongoose.model(
  "EmergencyReviewResponse",
  emergencyReviewResponseSchema
);

export default EmergencyReviewResponse;
