import { split } from "shamir-secret-sharing";
import { base64ToBytes, bytesToBase64 } from "./vaultKeyService";

export function buildShareHkdfInfo({
  shareSetId,
  shareIndex,
  recipientUserId,
  vaultKeyVersion,
}) {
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
  encryptionVersion = 1,
}) {
  return new TextEncoder().encode(
    `DEP-SHAMIR-SHARE-v${encryptionVersion}|${String(vaultId)}|${String(ownerUserId)}|${String(recipientUserId)}|${String(recipientKeyFingerprint)}|${String(shareSetId)}|${Number(shareIndex)}|${Number(vaultKeyVersion)}`
  );
}

/**
 * Splits the active RAM Vault Master Key via Shamir's Secret Sharing and encrypts
 * each resulting share individually for its verified recovery participant using
 * ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM with context-bound AAD.
 *
 * Raw VMK bytes and plaintext share arrays are zeroed immediately in memory after wrapping.
 */
export async function splitAndEncryptVmkShares({
  vmkKey,
  allocation,
  threshold,
  participants,
}) {
  if (!vmkKey) {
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

  const rawVmkBuffer = await crypto.subtle.exportKey("raw", vmkKey);
  const rawVmkBytes = new Uint8Array(rawVmkBuffer);

  let rawShares;
  try {
    rawShares = await split(rawVmkBytes, participants.length, threshold);
  } finally {
    rawVmkBytes.fill(0);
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
          }),
        },
        hkdfKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt"]
      );

      const iv = crypto.getRandomValues(new Uint8Array(12));
      const aad = buildShareAad({
        vaultId: allocation.vaultId,
        ownerUserId: allocation.ownerUserId,
        recipientUserId: participant.contactUserId,
        recipientKeyFingerprint: recKey.keyFingerprint,
        shareSetId: allocation.shareSetId,
        shareIndex,
        vaultKeyVersion: allocation.vaultKeyVersion,
        encryptionVersion: 1,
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
        encryptionVersion: 1,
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
    shares: encryptedShares,
  };
}
