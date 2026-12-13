import { combine, split } from "shamir-secret-sharing";
import { base64ToBytes, bytesToBase64 } from "./vaultKeyService";

export function buildShareHkdfInfo({
  shareSetId,
  shareIndex,
  recipientUserId,
  vaultKeyVersion,
  shareTargetType = "vault_master_key",
  releaseKekVersion = null,
}) {
  if (shareTargetType === "emergency_release_kek") {
    return new TextEncoder().encode(
      `DEP-SHAMIR-ECIES-v2|emergency_release_kek|${String(shareSetId)}|${Number(shareIndex)}|${String(recipientUserId)}|${Number(vaultKeyVersion)}|${Number(releaseKekVersion)}`
    );
  }
  return new TextEncoder().encode(
    `DEP-SHAMIR-ECIES-v1|${String(shareSetId)}|${Number(shareIndex)}|${String(recipientUserId)}|${Number(vaultKeyVersion)}`
  );
}

export function buildShareAad({
  vaultId,
  ownerUserId,
  recipientUserId,
  recipientKeyFingerprint,
  shareSetId,
  shareIndex,
  vaultKeyVersion,
  shareTargetType = "vault_master_key",
  releaseKekVersion = null,
  encryptionVersion = 1,
}) {
  if (shareTargetType === "emergency_release_kek") {
    return new TextEncoder().encode(
      `DEP-SHAMIR-SHARE-v2|emergency_release_kek|${String(vaultId)}|${String(ownerUserId)}|${String(recipientUserId)}|${String(recipientKeyFingerprint)}|${String(shareSetId)}|${Number(shareIndex)}|${Number(vaultKeyVersion)}|${Number(releaseKekVersion)}`
    );
  }
  return new TextEncoder().encode(
    `DEP-SHAMIR-SHARE-v${encryptionVersion}|${String(vaultId)}|${String(ownerUserId)}|${String(recipientUserId)}|${String(recipientKeyFingerprint)}|${String(shareSetId)}|${Number(shareIndex)}|${Number(vaultKeyVersion)}`
  );
}

/**
 * Splits a 256-bit secret key (either Emergency ReleaseKEK for Phase 7 emergency
 * inheritance, or legacy owner VMK) via Shamir's Secret Sharing and encrypts each share
 * individually for its verified recovery participant using ECIES.
 *
 * Raw secret key bytes and plaintext share arrays are zeroed immediately in memory.
 */
export async function splitAndEncryptKeyShares({
  secretKey,
  vmkKey,
  allocation,
  threshold,
  participants,
}) {
  const activeKey = secretKey || vmkKey;
  const shareTargetType = allocation?.shareTargetType || "vault_master_key";
  const releaseKekVersion = allocation?.releaseKekVersion || null;

  if (!activeKey) {
    throw new Error("Unlock your encrypted vault before generating key shares.");
  }
  if (!Array.isArray(participants) || participants.length < 2) {
    throw new Error("At least 2 verified recovery participants are required.");
  }
  if (threshold < 2 || threshold > participants.length) {
    throw new Error(
      "Threshold shares must be between 2 and the selected participant count."
    );
  }

  const rawSecretBuffer = await crypto.subtle.exportKey("raw", activeKey);
  const rawSecretBytes = new Uint8Array(rawSecretBuffer);

  let rawShares;
  try {
    rawShares = await split(rawSecretBytes, participants.length, threshold);
  } finally {
    rawSecretBytes.fill(0);
  }

  const encryptedShares = [];

  try {
    for (let idx = 0; idx < participants.length; idx += 1) {
      const participant = participants[idx];
      const recKey = participant.recipientKey;
      if (!recKey?.publicKeySpkiB64 || !recKey?.keyFingerprint) {
        throw new Error(
          `Participant ${participant.displayName} is missing a verified public key.`
        );
      }

      const shareIndex = idx + 1;
      const shareBytes = rawShares[idx];

      const recipientPubKey = await crypto.subtle.importKey(
        "spki",
        base64ToBytes(recKey.publicKeySpkiB64),
        { name: "ECDH", namedCurve: "P-256" },
        false,
        []
      );

      const ephKeyPair = await crypto.subtle.generateKey(
        { name: "ECDH", namedCurve: "P-256" },
        true,
        ["deriveBits"]
      );

      const ephSpkiBuffer = await crypto.subtle.exportKey(
        "spki",
        ephKeyPair.publicKey
      );
      const sharedBits = await crypto.subtle.deriveBits(
        { name: "ECDH", public: recipientPubKey },
        ephKeyPair.privateKey,
        256
      );

      const hkdfKey = await crypto.subtle.importKey(
        "raw",
        sharedBits,
        "HKDF",
        false,
        ["deriveKey"]
      );

      const aesShareKey = await crypto.subtle.deriveKey(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: new Uint8Array(0),
          info: buildShareHkdfInfo({
            shareSetId: allocation.shareSetId,
            shareIndex,
            recipientUserId: participant.contactUserId,
            vaultKeyVersion: allocation.vaultKeyVersion,
            shareTargetType,
            releaseKekVersion,
          }),
        },
        hkdfKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt"]
      );

      const iv = crypto.getRandomValues(new Uint8Array(12));
      const encVer = shareTargetType === "emergency_release_kek" ? 2 : 1;
      const aad = buildShareAad({
        vaultId: allocation.vaultId,
        ownerUserId: allocation.ownerUserId,
        recipientUserId: participant.contactUserId,
        recipientKeyFingerprint: recKey.keyFingerprint,
        shareSetId: allocation.shareSetId,
        shareIndex,
        vaultKeyVersion: allocation.vaultKeyVersion,
        shareTargetType,
        releaseKekVersion,
        encryptionVersion: encVer,
      });

      const ciphertextBuf = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad },
        aesShareKey,
        shareBytes
      );

      shareBytes.fill(0);

      encryptedShares.push({
        trustedContactId: participant.id,
        shareIndex,
        recipientKeyVersion: recKey.keyVersion,
        recipientKeyFingerprint: recKey.keyFingerprint,
        ephemeralPublicKeySpkiB64: bytesToBase64(new Uint8Array(ephSpkiBuffer)),
        encryptedShareCiphertext: bytesToBase64(new Uint8Array(ciphertextBuf)),
        encryptionIV: bytesToBase64(iv),
        encryptionVersion: encVer,
      });
    }
  } finally {
    for (const share of rawShares) {
      if (share instanceof Uint8Array) {
        share.fill(0);
      }
    }
  }

  return {
    shareSetId: allocation.shareSetId,
    allocationToken: allocation.allocationToken,
    threshold,
    vaultKeyVersion: allocation.vaultKeyVersion,
    shareTargetType,
    ...(shareTargetType === "emergency_release_kek"
      ? { releaseKekVersion }
      : {}),
    shares: encryptedShares,
  };
}

export const splitAndEncryptVmkShares = splitAndEncryptKeyShares;

export function buildContributionHkdfInfo({
  requestId,
  shareSetId,
  shareIndex,
  vaultKeyVersion,
  releaseKekVersion,
}) {
  return new TextEncoder().encode(
    `DEP-EMERGENCY-CONTRIB-ECIES-v2|${String(requestId)}|${String(shareSetId)}|${Number(shareIndex)}|${Number(vaultKeyVersion)}|${Number(releaseKekVersion)}`
  );
}

export function buildContributionAad({
  requestId,
  ownerUserId,
  vaultId,
  shareSetId,
  vaultKeyVersion,
  releaseKekVersion,
  shareIndex,
  contributorUserId,
  targetRecipientUserId,
  targetRecipientKeyFingerprint,
  encryptionVersion = 1,
}) {
  return new TextEncoder().encode(
    `DEP-EMERGENCY-CONTRIB-v2|emergency_release_kek|v${encryptionVersion}|${String(requestId)}|${String(ownerUserId)}|${String(vaultId)}|${String(shareSetId)}|${Number(vaultKeyVersion)}|${Number(releaseKekVersion)}|${Number(shareIndex)}|${String(contributorUserId)}|${String(targetRecipientUserId)}|${String(targetRecipientKeyFingerprint)}`
  );
}

async function deriveEcdhAesKey({
  ephemeralPublicKeySpkiB64,
  privateKey,
  infoBytes,
  usage,
}) {
  const peerPubKey = await crypto.subtle.importKey(
    "spki",
    base64ToBytes(ephemeralPublicKeySpkiB64),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );

  const sharedBits = await crypto.subtle.deriveBits(
    { name: "ECDH", public: peerPubKey },
    privateKey,
    256
  );

  const hkdfKey = await crypto.subtle.importKey(
    "raw",
    sharedBits,
    "HKDF",
    false,
    ["deriveKey"]
  );

  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: infoBytes,
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    [usage]
  );
}

/**
 * Decrypts the authenticated participant's own Phase 5 ECIES-encrypted Shamir share
 * into a transient Uint8Array in browser RAM using their unwrapped ECDH P-256 private key.
 */
export async function decryptAssignedEncryptedShare({ shareDoc, privateKey }) {
  const shareTargetType = shareDoc.shareTargetType || "vault_master_key";
  const releaseKekVersion = shareDoc.releaseKekVersion || null;
  const encVer =
    shareDoc.encryptionVersion ||
    (shareTargetType === "emergency_release_kek" ? 2 : 1);

  const aesKey = await deriveEcdhAesKey({
    ephemeralPublicKeySpkiB64: shareDoc.ephemeralPublicKeySpkiB64,
    privateKey,
    infoBytes: buildShareHkdfInfo({
      shareSetId: shareDoc.shareSetId,
      shareIndex: shareDoc.shareIndex,
      recipientUserId: shareDoc.recipientUserId,
      vaultKeyVersion: shareDoc.vaultKeyVersion,
      shareTargetType,
      releaseKekVersion,
    }),
    usage: "decrypt",
  });

  const plainBuf = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: base64ToBytes(shareDoc.encryptionIV),
      additionalData: buildShareAad({
        vaultId: shareDoc.vaultId,
        ownerUserId: shareDoc.ownerUserId,
        recipientUserId: shareDoc.recipientUserId,
        recipientKeyFingerprint: shareDoc.recipientKeyFingerprint,
        shareSetId: shareDoc.shareSetId,
        shareIndex: shareDoc.shareIndex,
        vaultKeyVersion: shareDoc.vaultKeyVersion,
        shareTargetType,
        releaseKekVersion,
        encryptionVersion: encVer,
      }),
    },
    aesKey,
    base64ToBytes(shareDoc.encryptedShareCiphertext)
  );

  return new Uint8Array(plainBuf);
}

/**
 * Unwraps the participant's own ReleaseKEK share locally and immediately re-encrypts
 * it to an authorized target recipient's verified ECDH P-256 public key.
 * Rejects legacy vault_master_key shares from entering emergency inheritance.
 */
export async function createEmergencyShareContributionPayload({
  requestId,
  sourceShareDoc,
  contributorPrivateKey,
  targetRecipient,
}) {
  if (sourceShareDoc?.shareTargetType !== "emergency_release_kek") {
    throw new Error(
      "Legacy global-VMK shares cannot be contributed to selective emergency recovery."
    );
  }
  const targetKeyDoc = targetRecipient?.recipientKey;
  if (!targetKeyDoc?.publicKeySpkiB64 || !targetKeyDoc?.keyFingerprint) {
    throw new Error("Target recovery recipient lacks an active public key.");
  }

  const shareBytes = await decryptAssignedEncryptedShare({
    shareDoc: sourceShareDoc,
    privateKey: contributorPrivateKey,
  });

  try {
    const targetPubKey = await crypto.subtle.importKey(
      "spki",
      base64ToBytes(targetKeyDoc.publicKeySpkiB64),
      { name: "ECDH", namedCurve: "P-256" },
      false,
      []
    );

    const ephKeyPair = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      true,
      ["deriveBits"]
    );
    const ephSpkiBuffer = await crypto.subtle.exportKey(
      "spki",
      ephKeyPair.publicKey
    );

    const sharedBits = await crypto.subtle.deriveBits(
      { name: "ECDH", public: targetPubKey },
      ephKeyPair.privateKey,
      256
    );
    const hkdfKey = await crypto.subtle.importKey(
      "raw",
      sharedBits,
      "HKDF",
      false,
      ["deriveKey"]
    );

    const aesKey = await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(0),
        info: buildContributionHkdfInfo({
          requestId,
          shareSetId: sourceShareDoc.shareSetId,
          shareIndex: sourceShareDoc.shareIndex,
          vaultKeyVersion: sourceShareDoc.vaultKeyVersion,
          releaseKekVersion: sourceShareDoc.releaseKekVersion,
        }),
      },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt"]
    );

    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aad = buildContributionAad({
      requestId,
      ownerUserId: sourceShareDoc.ownerUserId,
      vaultId: sourceShareDoc.vaultId,
      shareSetId: sourceShareDoc.shareSetId,
      vaultKeyVersion: sourceShareDoc.vaultKeyVersion,
      releaseKekVersion: sourceShareDoc.releaseKekVersion,
      shareIndex: sourceShareDoc.shareIndex,
      contributorUserId: sourceShareDoc.recipientUserId,
      targetRecipientUserId: targetRecipient.userId,
      targetRecipientKeyFingerprint: targetKeyDoc.keyFingerprint,
      encryptionVersion: 1,
    });

    const ciphertextBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      aesKey,
      shareBytes
    );

    return {
      sourceShareId: sourceShareDoc.id,
      targetRecipientUserId: targetRecipient.userId,
      shareIndex: sourceShareDoc.shareIndex,
      targetRecipientKeyVersion: targetKeyDoc.keyVersion,
      targetRecipientKeyFingerprint: targetKeyDoc.keyFingerprint,
      ephemeralPublicKeySpkiB64: bytesToBase64(new Uint8Array(ephSpkiBuffer)),
      encryptedContributionCiphertext: bytesToBase64(
        new Uint8Array(ciphertextBuf)
      ),
      encryptionIV: bytesToBase64(iv),
    };
  } finally {
    shareBytes.fill(0);
  }
}

/**
 * Unwraps >= threshold ECIES-encrypted contributions addressed to the authorized
 * recipient in browser RAM and runs Shamir combine() to reconstruct ONLY a non-extractable
 * Emergency ReleaseKEK (unwrapKey-only) — NEVER reconstructing or receiving the global VMK.
 */
export async function reconstructReleaseKekFromContributions({
  contributions,
  targetPrivateKey,
  shareSet,
}) {
  if (shareSet?.shareTargetType !== "emergency_release_kek") {
    throw new Error(
      "Emergency recovery strictly requires an emergency_release_kek share set."
    );
  }
  if (!Array.isArray(contributions) || contributions.length < shareSet.threshold) {
    throw new Error(
      `At least ${shareSet.threshold} distinct encrypted share contributions are required to reconstruct the Emergency ReleaseKEK.`
    );
  }

  const decryptedShares = [];
  let reconstructedBytes = null;

  try {
    for (const contrib of contributions.slice(0, shareSet.threshold)) {
      const aesKey = await deriveEcdhAesKey({
        ephemeralPublicKeySpkiB64: contrib.ephemeralPublicKeySpkiB64,
        privateKey: targetPrivateKey,
        infoBytes: buildContributionHkdfInfo({
          requestId: contrib.requestId,
          shareSetId: contrib.shareSetId,
          shareIndex: contrib.shareIndex,
          vaultKeyVersion: contrib.vaultKeyVersion,
          releaseKekVersion: contrib.releaseKekVersion,
        }),
        usage: "decrypt",
      });

      const plainBuf = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: base64ToBytes(contrib.encryptionIV),
          additionalData: buildContributionAad({
            requestId: contrib.requestId,
            ownerUserId: contrib.ownerUserId,
            vaultId: contrib.vaultId,
            shareSetId: contrib.shareSetId,
            vaultKeyVersion: contrib.vaultKeyVersion,
            releaseKekVersion: contrib.releaseKekVersion,
            shareIndex: contrib.shareIndex,
            contributorUserId: contrib.contributorUserId,
            targetRecipientUserId: contrib.targetRecipientUserId,
            targetRecipientKeyFingerprint: contrib.targetRecipientKeyFingerprint,
            encryptionVersion: contrib.encryptionVersion || 1,
          }),
        },
        aesKey,
        base64ToBytes(contrib.encryptedContributionCiphertext)
      );

      decryptedShares.push(new Uint8Array(plainBuf));
    }

    reconstructedBytes = await combine(decryptedShares);
    if (!(reconstructedBytes instanceof Uint8Array) || reconstructedBytes.length !== 32) {
      throw new Error(
        "Reconstructed Emergency ReleaseKEK length validation failed."
      );
    }

    return await crypto.subtle.importKey(
      "raw",
      reconstructedBytes,
      { name: "AES-GCM", length: 256 },
      false,
      ["unwrapKey"]
    );
  } finally {
    for (const share of decryptedShares) {
      if (share instanceof Uint8Array) {
        share.fill(0);
      }
    }
    if (reconstructedBytes instanceof Uint8Array) {
      reconstructedBytes.fill(0);
    }
  }
}

export const reconstructVmkFromEmergencyContributions =
  reconstructReleaseKekFromContributions;
