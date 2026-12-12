import mongoose from "mongoose";

const recipientKeyChallengeSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    publicKeySpkiB64: {
      type: String,
      required: true,
    },
    keyFingerprint: {
      type: String,
      required: true,
    },
    challengeSecretHash: {
      type: String,
      required: true,
      select: false,
    },
    expiresAt: {
      type: Date,
      required: true,
    },
    consumedAt: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
  }
);

recipientKeyChallengeSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });
recipientKeyChallengeSchema.index({ userId: 1, createdAt: -1 });

const RecipientKeyChallenge = mongoose.model(
  "RecipientKeyChallenge",
  recipientKeyChallengeSchema
);

export default RecipientKeyChallenge;
