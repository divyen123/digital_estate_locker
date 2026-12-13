import mongoose from "mongoose";
import {
  RECOVERY_DEFAULT_PARTICIPANTS,
  RECOVERY_DEFAULT_THRESHOLD,
  RECOVERY_MAX_PARTICIPANTS,
  RECOVERY_MIN_THRESHOLD,
} from "../config/security.js";

const recoveryConfigurationSchema = new mongoose.Schema(
  {
    ownerUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      unique: true,
    },
    vaultId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Vault",
      required: true,
      unique: true,
    },
    requiredThreshold: {
      type: Number,
      required: true,
      default: RECOVERY_DEFAULT_THRESHOLD,
      min: RECOVERY_MIN_THRESHOLD,
      max: RECOVERY_MAX_PARTICIPANTS,
    },
    totalParticipants: {
      type: Number,
      required: true,
      default: RECOVERY_DEFAULT_PARTICIPANTS,
      min: RECOVERY_MIN_THRESHOLD,
      max: RECOVERY_MAX_PARTICIPANTS,
    },
    participantContactIds: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: "TrustedContact",
      },
    ],
    activeShareSetId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "KeyShareSet",
      default: null,
    },
    needsRegeneration: {
      type: Boolean,
      default: false,
    },
    activeEmergencyShareSetId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "KeyShareSet",
      default: null,
    },
    emergencyNeedsRegeneration: {
      type: Boolean,
      default: false,
    },
    lastConfiguredAt: {
      type: Date,
      default: Date.now,
    },
  },
  {
    timestamps: true,
  }
);

recoveryConfigurationSchema.methods.toSafeObject = function toSafeObject() {
  return {
    id: String(this._id),
    ownerUserId: String(this.ownerUserId),
    vaultId: String(this.vaultId),
    requiredThreshold: this.requiredThreshold,
    totalParticipants: this.totalParticipants,
    participantContactIds: Array.isArray(this.participantContactIds)
      ? this.participantContactIds.map((id) => String(id))
      : [],
    activeShareSetId: this.activeShareSetId ? String(this.activeShareSetId) : null,
    needsRegeneration: Boolean(this.needsRegeneration),
    activeEmergencyShareSetId: this.activeEmergencyShareSetId
      ? String(this.activeEmergencyShareSetId)
      : null,
    emergencyNeedsRegeneration: Boolean(this.emergencyNeedsRegeneration),
    lastConfiguredAt: this.lastConfiguredAt,
    createdAt: this.createdAt,
    updatedAt: this.updatedAt,
  };
};

const RecoveryConfiguration = mongoose.model(
  "RecoveryConfiguration",
  recoveryConfigurationSchema
);

export default RecoveryConfiguration;
