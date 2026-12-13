import mongoose from "mongoose";

const encryptedKeyShareSchema = new mongoose.Schema(
  {
    ownerUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    vaultId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Vault",
      required: true,
    },
    shareSetId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "KeyShareSet",
      required: true,
      index: true,
    },
    trustedContactId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "TrustedContact",
      required: true,
    },
    recipientUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    recipientPublicKeyId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "RecipientPublicKey",
      required: true,
    },
    recipientKeyVersion: {
      type: Number,
      required: true,
      min: 1,
    },
    recipientKeyFingerprint: {
      type: String,
      required: true,
    },
    vaultKeyVersion: {
      type: Number,
      required: true,
      min: 1,
    },
    shareTargetType: {
      type: String,
      enum: ["vault_master_key", "emergency_release_kek"],
      default: "vault_master_key",
      required: true,
    },
    releaseKekVersion: {
      type: Number,
      default: null,
      min: 1,
    },
    shareIndex: {
      type: Number,
      required: true,
      min: 1,
    },
    ephemeralPublicKeySpkiB64: {
      type: String,
      required: true,
    },
    encryptedShareCiphertext: {
      type: String,
      required: true,
    },
    encryptionIV: {
      type: String,
      required: true,
    },
    encryptionAlgorithm: {
      type: String,
      enum: ["ECDH-P256+HKDF-SHA256+AES-256-GCM"],
      default: "ECDH-P256+HKDF-SHA256+AES-256-GCM",
      required: true,
    },
    encryptionVersion: {
      type: Number,
      default: 1,
      required: true,
    },
    status: {
      type: String,
      enum: ["active", "superseded", "revoked"],
      default: "active",
      required: true,
      index: true,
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

encryptedKeyShareSchema.index(
  { shareSetId: 1, recipientUserId: 1 },
  { unique: true }
);
encryptedKeyShareSchema.index({ shareSetId: 1, shareIndex: 1 }, { unique: true });
encryptedKeyShareSchema.index({ recipientUserId: 1, status: 1 });

encryptedKeyShareSchema.methods.toOwnerStatusObject =
  function toOwnerStatusObject() {
    return {
      id: String(this._id),
      shareSetId: String(this.shareSetId),
      trustedContactId: String(this.trustedContactId),
      recipientUserId: String(this.recipientUserId),
      recipientKeyVersion: this.recipientKeyVersion,
      recipientKeyFingerprint: this.recipientKeyFingerprint,
      vaultKeyVersion: this.vaultKeyVersion,
      shareTargetType: this.shareTargetType || "vault_master_key",
      releaseKekVersion: this.releaseKekVersion || null,
      shareIndex: this.shareIndex,
      encryptionAlgorithm: this.encryptionAlgorithm,
      encryptionVersion: this.encryptionVersion,
      status: this.status,
      revokedAt: this.revokedAt,
      createdAt: this.createdAt,
    };
  };

encryptedKeyShareSchema.methods.toRecipientObject =
  function toRecipientObject() {
    return {
      id: String(this._id),
      ownerUserId: String(this.ownerUserId),
      vaultId: String(this.vaultId),
      shareSetId: String(this.shareSetId),
      trustedContactId: String(this.trustedContactId),
      recipientUserId: String(this.recipientUserId),
      recipientPublicKeyId: String(this.recipientPublicKeyId),
      recipientKeyVersion: this.recipientKeyVersion,
      recipientKeyFingerprint: this.recipientKeyFingerprint,
      vaultKeyVersion: this.vaultKeyVersion,
      shareTargetType: this.shareTargetType || "vault_master_key",
      releaseKekVersion: this.releaseKekVersion || null,
      shareIndex: this.shareIndex,
      ephemeralPublicKeySpkiB64: this.ephemeralPublicKeySpkiB64,
      encryptedShareCiphertext: this.encryptedShareCiphertext,
      encryptionIV: this.encryptionIV,
      encryptionAlgorithm: this.encryptionAlgorithm,
      encryptionVersion: this.encryptionVersion,
      status: this.status,
      createdAt: this.createdAt,
    };
  };

const EncryptedKeyShare = mongoose.model(
  "EncryptedKeyShare",
  encryptedKeyShareSchema
);

export default EncryptedKeyShare;
