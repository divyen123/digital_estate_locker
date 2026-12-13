import crypto from "node:crypto";
import { RECIPIENT_KEY_CHALLENGE_TTL_MS } from "../config/security.js";
import KeyShareSet from "../models/KeyShareSet.js";
import RecipientKeyChallenge from "../models/RecipientKeyChallenge.js";
import RecipientPublicKey from "../models/RecipientPublicKey.js";
import TrustedContact from "../models/TrustedContact.js";
import { recordPhase5AuditEvent } from "../services/auditLogService.js";
import { reevaluateActiveRequestsForOwner } from "../services/emergencyAccessService.js";
import { invalidateActiveShareSet } from "../services/phase5LifecycleService.js";
import { AppError } from "../utils/AppError.js";
import { hashToken, timingSafeEqualHex } from "../utils/crypto.js";

function parseAndValidateEcdhP256Spki(spkiB64) {
  let spkiBuffer;
  try {
    spkiBuffer = Buffer.from(spkiB64, "base64");
    const pubKey = crypto.createPublicKey({
      key: spkiBuffer,
      format: "der",
      type: "spki",
    });

    if (
      pubKey.asymmetricKeyType !== "ec" ||
      pubKey.asymmetricKeyDetails?.namedCurve !== "prime256v1"
    ) {
      throw new Error("Invalid curve");
    }

    const keyFingerprint = crypto
      .createHash("sha256")
      .update(spkiBuffer)
      .digest("hex");

    return { pubKey, spkiBuffer, keyFingerprint };
  } catch {
    throw new AppError(
      "Public key must be a valid ECDH P-256 SPKI key.",
      400,
      { code: "INVALID_RECIPIENT_PUBLIC_KEY" }
    );
  }
}

/**
 * Factory creating verified Recipient Public Key registration, challenge-response
 * proof-of-possession, key directory, and key rotation handlers.
 */
export function createRecipientKeyController() {
  async function requestKeyChallenge(req, res, next) {
    try {
      const { publicKeySpkiB64 } = req.body;
      const { pubKey, keyFingerprint } =
        parseAndValidateEcdhP256Spki(publicKeySpkiB64);

      const latestKey = await RecipientPublicKey.findOne({
        userId: req.user._id,
      }).sort({ keyVersion: -1 });
      const nextKeyVersion = (latestKey?.keyVersion || 0) + 1;

      const userIdStr = String(req.user._id);
      const { publicKey: serverEphPub, privateKey: serverEphPriv } =
        crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });

      const sharedSecret = crypto.diffieHellman({
        privateKey: serverEphPriv,
        publicKey: pubKey,
      });

      const hkdfInfo = `DEP-KEY-POSSESSION-v1|${userIdStr}|${keyFingerprint}`;
      const derivedAesKey = crypto.hkdfSync(
        "sha256",
        sharedSecret,
        Buffer.alloc(0),
        Buffer.from(hkdfInfo, "utf8"),
        32
      );

      const challengeSecret = crypto.randomBytes(32);
      const iv = crypto.randomBytes(12);
      const aadText = `DEP-KEY-POSSESSION-AAD-v1|${userIdStr}|${keyFingerprint}`;

      const cipher = crypto.createCipheriv(
        "aes-256-gcm",
        Buffer.from(derivedAesKey),
        iv
      );
      cipher.setAAD(Buffer.from(aadText, "utf8"));
      const encrypted = Buffer.concat([
        cipher.update(challengeSecret),
        cipher.final(),
        cipher.getAuthTag(),
      ]);

      const challengeDoc = await RecipientKeyChallenge.create({
        userId: req.user._id,
        publicKeySpkiB64,
        keyFingerprint,
        challengeSecretHash: hashToken(challengeSecret.toString("hex")),
        expiresAt: new Date(Date.now() + RECIPIENT_KEY_CHALLENGE_TTL_MS),
      });

      const serverEphSpkiDer = serverEphPub.export({
        format: "der",
        type: "spki",
      });

      return res.status(201).json({
        success: true,
        challenge: {
          challengeId: String(challengeDoc._id),
          keyFingerprint,
          nextKeyVersion,
          serverEphemeralPublicKeySpkiB64: serverEphSpkiDer.toString("base64"),
          challengeIvB64: iv.toString("base64"),
          challengeCiphertextB64: encrypted.toString("base64"),
          hkdfInfo,
          aadText,
          expiresAt: challengeDoc.expiresAt,
        },
      });
    } catch (error) {
      return next(error);
    }
  }

  async function registerOrRotateKey(req, res, next) {
    try {
      const {
        challengeId,
        proofB64,
        publicKeySpkiB64,
        keyFingerprint,
        wrappedPrivateKey,
        wrappingSalt,
        wrappingIV,
        kdfParameters,
      } = req.body;

      const parsedKey = parseAndValidateEcdhP256Spki(publicKeySpkiB64);
      if (parsedKey.keyFingerprint !== keyFingerprint.trim().toLowerCase()) {
        return next(
          new AppError(
            "Public key fingerprint mismatch.",
            400,
            { code: "KEY_FINGERPRINT_MISMATCH" }
          )
        );
      }

      const now = new Date();
      const challenge = await RecipientKeyChallenge.findOneAndUpdate(
        {
          _id: challengeId,
          userId: req.user._id,
          keyFingerprint: parsedKey.keyFingerprint,
          publicKeySpkiB64,
          consumedAt: null,
          expiresAt: { $gt: now },
        },
        { $set: { consumedAt: now } },
        { returnDocument: "before" }
      ).select("+challengeSecretHash");

      if (!challenge) {
        return next(
          new AppError(
            "Key possession challenge is invalid, already used, or expired.",
            400,
            { code: "INVALID_KEY_CHALLENGE" }
          )
        );
      }

      const submittedProofHex = Buffer.from(proofB64, "base64").toString("hex");
      const submittedProofHash = hashToken(submittedProofHex);
      if (!timingSafeEqualHex(submittedProofHash, challenge.challengeSecretHash)) {
        return next(
          new AppError(
            "Key ownership proof failed verification.",
            403,
            { code: "KEY_POSSESSION_FAILED" }
          )
        );
      }

      const previousActive = await RecipientPublicKey.findOne({
        userId: req.user._id,
        status: "active",
      });
      const latestAny = await RecipientPublicKey.findOne({
        userId: req.user._id,
      }).sort({ keyVersion: -1 });

      const nextVersion = (latestAny?.keyVersion || 0) + 1;
      const isRotation = Boolean(latestAny);

      if (previousActive) {
        previousActive.status = "superseded";
        previousActive.revokedAt = now;
        await previousActive.save();
      }

      const createdKey = await RecipientPublicKey.create({
        userId: req.user._id,
        keyAlgorithm: "ECDH-P256",
        publicKeySpkiB64,
        keyFingerprint: parsedKey.keyFingerprint,
        wrappedPrivateKey,
        wrappingSalt,
        wrappingIV,
        kdfAlgorithm: "argon2id",
        kdfParameters: {
          memoryCost: kdfParameters.memoryCost,
          timeCost: kdfParameters.timeCost,
          parallelism: kdfParameters.parallelism,
          hashLength: kdfParameters.hashLength || 32,
        },
        keyVersion: nextVersion,
        possessionVerifiedAt: now,
        status: "active",
      });

      // Always audit on self; on rotation, invalidate active owner share sets relying on prior key
      await recordPhase5AuditEvent({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "recipient_user",
        eventType: isRotation
          ? "RECIPIENT_KEY_ROTATED"
          : "RECIPIENT_KEY_REGISTERED",
        outcome: "success",
        details: `Verified ECDH-P256 key v${nextVersion} (${parsedKey.keyFingerprint.slice(0, 16)}...)`,
      });

      if (isRotation) {
        const dependentSets = await KeyShareSet.find({
          status: "active",
          "participantRefs.contactUserId": req.user._id,
        });

        for (const shareSet of dependentSets) {
          await invalidateActiveShareSet({
            ownerUserId: shareSet.ownerUserId,
            actorUserId: req.user._id,
            actorRole: "recipient_user",
            shareTargetType: shareSet.shareTargetType || "vault_master_key",
            statusToSet: "superseded",
            reason: `Recovery participant ${req.user.email} rotated recipient public key to v${nextVersion}; regenerate shares.`,
          });
          if (shareSet.shareTargetType === "emergency_release_kek") {
            await reevaluateActiveRequestsForOwner(shareSet.ownerUserId, {
              actorUserId: req.user._id,
              reason: `Participant ${req.user.email} rotated public key.`,
            });
          }
          await recordPhase5AuditEvent({
            ownerUserId: shareSet.ownerUserId,
            actorUserId: req.user._id,
            actorRole: "recipient_user",
            eventType: "RECIPIENT_KEY_ROTATED",
            targetShareSetId: shareSet._id,
            outcome: "success",
            details: `Participant rotated encryption key to v${nextVersion}.`,
          });
        }
      }

      return res.status(201).json({
        success: true,
        message: isRotation
          ? `Recipient public key safely rotated to v${nextVersion}.`
          : `Verified recipient public key registered (v${nextVersion}).`,
        recipientKey: createdKey.toOwnerEnvelopeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function getMyRecipientKey(req, res, next) {
    try {
      const key = await RecipientPublicKey.findOne({
        userId: req.user._id,
        status: "active",
      });

      return res.status(200).json({
        success: true,
        recipientKey: key ? key.toOwnerEnvelopeObject() : null,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function getEligibleParticipantKeys(req, res, next) {
    try {
      const eligibleContacts = await TrustedContact.find({
        ownerUserId: req.user._id,
        status: "active",
        role: "recovery_participant",
      }).sort({ displayName: 1 });

      const contactUserIds = eligibleContacts.map((c) => c.contactUserId);
      const activeKeys = await RecipientPublicKey.find({
        userId: { $in: contactUserIds },
        status: "active",
      });

      const keysByUserId = new Map(
        activeKeys.map((k) => [String(k.userId), k.toPublicDirectoryObject()])
      );

      const participants = eligibleContacts.map((contact) => {
        const publicKey = keysByUserId.get(String(contact.contactUserId)) || null;
        return {
          contactId: String(contact._id),
          contactUserId: String(contact.contactUserId),
          displayName: contact.displayName,
          contactEmail: contact.contactEmail,
          relationship: contact.relationship,
          verifiedAt: contact.verifiedAt,
          hasActiveKey: Boolean(publicKey),
          recipientKey: publicKey,
        };
      });

      return res.status(200).json({
        success: true,
        participants,
      });
    } catch (error) {
      return next(error);
    }
  }

  return {
    requestKeyChallenge,
    registerOrRotateKey,
    getMyRecipientKey,
    getEligibleParticipantKeys,
  };
}
