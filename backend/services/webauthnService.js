import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import { APP_LOCK_CHALLENGE_TTL_MS } from "../config/security.js";
import PasskeyCredential from "../models/PasskeyCredential.js";
import WebAuthnChallenge from "../models/WebAuthnChallenge.js";
import { AppError } from "../utils/AppError.js";
import { hashToken } from "../utils/crypto.js";
import {
  getOrCreateAppLockSettings,
  issueAppUnlockGrant,
} from "./appLockService.js";

const CHALLENGE_TIMEOUT_MS = 60_000;

/**
 * Atomically consumes an unexpired, unused WebAuthn challenge bound to userId & sessionId.
 */
async function consumeWebAuthnChallenge({ userId, sessionId, type }) {
  const sessionBindingHash = hashToken(sessionId);
  const now = new Date();

  const latest = await WebAuthnChallenge.findOneAndUpdate(
    {
      userId,
      sessionBindingHash,
      type,
      consumedAt: null,
      expiresAt: { $gt: now },
    },
    { $set: { consumedAt: now } },
    {
      sort: { createdAt: -1 },
      returnDocument: "after",
    }
  );

  if (!latest) {
    throw new AppError(
      "Passkey verification challenge expired or already used. Please try again.",
      400,
      { code: "WEBAUTHN_CHALLENGE_INVALID" }
    );
  }

  return latest;
}

/**
 * Generates WebAuthn registration options requiring user verification for App Lock.
 */
export async function createPasskeyRegistrationOptions({
  user,
  sessionId,
  securityConfig,
  attachmentType = "platform",
}) {
  const settings = await getOrCreateAppLockSettings(user._id);
  const existingCredentials = await PasskeyCredential.find({
    userId: user._id,
    revokedAt: null,
  });

  const authenticatorSelection = {
    residentKey: "preferred",
    userVerification: "required",
  };
  if (attachmentType !== "any") {
    authenticatorSelection.authenticatorAttachment = "platform";
  }

  const options = await generateRegistrationOptions({
    rpName: securityConfig.webauthn.rpName,
    rpID: securityConfig.webauthn.rpID,
    userName: user.email,
    userDisplayName: user.name,
    userID: Buffer.from(settings.webauthnUserId, "base64url"),
    timeout: CHALLENGE_TIMEOUT_MS,
    attestationType: "none",
    excludeCredentials: existingCredentials.map((cred) => ({
      id: cred.credentialId,
      transports: cred.transports,
    })),
    authenticatorSelection,
  });

  const sessionBindingHash = hashToken(sessionId);
  await WebAuthnChallenge.deleteMany({
    userId: user._id,
    sessionBindingHash,
    type: "registration",
    consumedAt: null,
  });

  await WebAuthnChallenge.create({
    userId: user._id,
    sessionBindingHash,
    challenge: options.challenge,
    type: "registration",
    expectedUserVerification: "required",
    expiresAt: new Date(Date.now() + APP_LOCK_CHALLENGE_TTL_MS),
  });

  return options;
}

/**
 * Verifies WebAuthn registration response and stores only public key credential metadata.
 * Never persists biometric templates or raw authenticator private material.
 */
export async function verifyPasskeyRegistration({
  user,
  sessionId,
  response,
  securityConfig,
  friendlyName,
  autoEnable = true,
}) {
  const challengeDoc = await consumeWebAuthnChallenge({
    userId: user._id,
    sessionId,
    type: "registration",
  });

  let verification;
  try {
    verification = await verifyRegistrationResponse({
      response,
      expectedChallenge: challengeDoc.challenge,
      expectedOrigin: securityConfig.webauthn.expectedOrigins,
      expectedRPID: securityConfig.webauthn.rpID,
      requireUserPresence: true,
      requireUserVerification: true,
    });
  } catch (err) {
    throw new AppError(
      err?.message || "Passkey registration could not be verified.",
      400,
      { code: "WEBAUTHN_VERIFICATION_FAILED" }
    );
  }

  if (!verification.verified || !verification.registrationInfo) {
    throw new AppError("Passkey registration verification failed.", 400, {
      code: "WEBAUTHN_VERIFICATION_FAILED",
    });
  }

  const {
    aaguid,
    credential,
    credentialDeviceType,
    credentialBackedUp,
  } = verification.registrationInfo;

  const duplicate = await PasskeyCredential.findOne({
    credentialId: credential.id,
  });
  if (duplicate) {
    throw new AppError(
      "This passkey credential is already registered.",
      409,
      { code: "PASSKEY_ALREADY_EXISTS" }
    );
  }

  const attachment =
    response.authenticatorAttachment === "platform" ||
    response.authenticatorAttachment === "cross-platform"
      ? response.authenticatorAttachment
      : "unknown";

  const saved = await PasskeyCredential.create({
    userId: user._id,
    credentialId: credential.id,
    publicKey: Buffer.from(credential.publicKey),
    counter: credential.counter,
    transports: Array.isArray(credential.transports)
      ? credential.transports
      : [],
    credentialDeviceType: credentialDeviceType || "singleDevice",
    credentialBackedUp: Boolean(credentialBackedUp),
    aaguid: aaguid || "00000000-0000-0000-0000-000000000000",
    friendlyName: friendlyName?.trim() || "Device Passkey",
    attachmentType: attachment,
  });

  const settings = await getOrCreateAppLockSettings(user._id);
  const now = new Date();
  settings.lastConfiguredAt = now;
  if (autoEnable) {
    settings.enabled = true;
  }
  await settings.save();

  return {
    credential: saved.toSafeObject(),
    settings,
  };
}

/**
 * Generates WebAuthn authentication options for unlocking the app.
 */
export async function createPasskeyAuthenticationOptions({
  user,
  sessionId,
  securityConfig,
}) {
  const credentials = await PasskeyCredential.find({
    userId: user._id,
    revokedAt: null,
  });

  if (credentials.length === 0) {
    throw new AppError(
      "No active passkeys are registered on this account. Use your 6-digit PIN instead.",
      400,
      { code: "NO_PASSKEYS_REGISTERED" }
    );
  }

  const options = await generateAuthenticationOptions({
    rpID: securityConfig.webauthn.rpID,
    timeout: CHALLENGE_TIMEOUT_MS,
    allowCredentials: credentials.map((cred) => ({
      id: cred.credentialId,
      transports: cred.transports,
    })),
    userVerification: "required",
  });

  const sessionBindingHash = hashToken(sessionId);
  await WebAuthnChallenge.deleteMany({
    userId: user._id,
    sessionBindingHash,
    type: "authentication",
    consumedAt: null,
  });

  await WebAuthnChallenge.create({
    userId: user._id,
    sessionBindingHash,
    challenge: options.challenge,
    type: "authentication",
    expectedUserVerification: "required",
    expiresAt: new Date(Date.now() + APP_LOCK_CHALLENGE_TTL_MS),
  });

  return options;
}

/**
 * Verifies WebAuthn assertion, enforces credential ownership, UV, origin/RP ID,
 * and counter progression rules (safely supporting non-incrementing zero-counter passkeys),
 * then issues an AppUnlockGrant.
 */
export async function verifyPasskeyAuthenticationAndUnlock({
  user,
  sessionId,
  response,
  securityConfig,
}) {
  const challengeDoc = await consumeWebAuthnChallenge({
    userId: user._id,
    sessionId,
    type: "authentication",
  });

  const credential = await PasskeyCredential.findOne({
    userId: user._id,
    credentialId: response.id,
    revokedAt: null,
  }).select("+publicKey");

  if (!credential) {
    throw new AppError(
      "Presented passkey does not match an active credential for this account.",
      401,
      { code: "WEBAUTHN_CREDENTIAL_NOT_FOUND" }
    );
  }

  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: challengeDoc.challenge,
      expectedOrigin: securityConfig.webauthn.expectedOrigins,
      expectedRPID: securityConfig.webauthn.rpID,
      credential: {
        id: credential.credentialId,
        publicKey: new Uint8Array(credential.publicKey),
        counter: credential.counter,
        transports: credential.transports,
      },
      requireUserVerification: true,
    });
  } catch (err) {
    const isCounterError = /counter/i.test(err?.message || "");
    throw new AppError(
      err?.message || "Passkey unlock verification failed.",
      401,
      {
        code: isCounterError
          ? "WEBAUTHN_COUNTER_ERROR"
          : "WEBAUTHN_VERIFICATION_FAILED",
      }
    );
  }

  if (!verification.verified || !verification.authenticationInfo) {
    throw new AppError("Passkey unlock verification failed.", 401, {
      code: "WEBAUTHN_VERIFICATION_FAILED",
    });
  }

  const { newCounter, credentialDeviceType, credentialBackedUp } =
    verification.authenticationInfo;

  // Enforce counter strategy: passkeys with counter === 0 (non-incrementing providers)
  // are allowed at 0, whereas counters that previously incremented must strictly advance.
  if (credential.counter > 0 && newCounter <= credential.counter) {
    throw new AppError(
      "Passkey signature counter anomaly detected. Verification rejected.",
      401,
      { code: "WEBAUTHN_COUNTER_ERROR" }
    );
  }

  credential.counter = Math.max(credential.counter, newCounter);
  credential.lastUsedAt = new Date();
  if (credentialDeviceType) {
    credential.credentialDeviceType = credentialDeviceType;
  }
  credential.credentialBackedUp = Boolean(credentialBackedUp);
  await credential.save();

  const settings = await getOrCreateAppLockSettings(user._id);
  const unlockGrant = await issueAppUnlockGrant({
    userId: user._id,
    sessionId,
    unlockMethod: "webauthn",
    settings,
  });

  return {
    credential: credential.toSafeObject(),
    settings,
    ...unlockGrant,
  };
}
