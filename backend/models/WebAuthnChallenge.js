import mongoose from "mongoose";

const webAuthnChallengeSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    sessionBindingHash: {
      type: String,
      required: true,
      index: true,
    },
    challenge: {
      type: String,
      required: true,
    },
    type: {
      type: String,
      enum: ["registration", "authentication"],
      required: true,
    },
    expectedUserVerification: {
      type: String,
      enum: ["required", "preferred", "discouraged"],
      default: "required",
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

// Asynchronous TTL cleanup; application logic independently verifies expiresAt and consumedAt.
webAuthnChallengeSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });
webAuthnChallengeSchema.index({
  userId: 1,
  sessionBindingHash: 1,
  type: 1,
  createdAt: -1,
});

const WebAuthnChallenge = mongoose.model(
  "WebAuthnChallenge",
  webAuthnChallengeSchema
);

export default WebAuthnChallenge;
