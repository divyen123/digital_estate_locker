import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import argon2 from "argon2";
import MongoStore from "connect-mongo";
import mongoose from "mongoose";
import { combine, split } from "shamir-secret-sharing";
import { createApp } from "../app.js";
import AppLockSettings from "../models/AppLockSettings.js";
import AppUnlockGrant from "../models/AppUnlockGrant.js";
import ContactInvitation from "../models/ContactInvitation.js";
import DeadMansSwitchConfiguration from "../models/DeadMansSwitchConfiguration.js";
import DigitalAsset from "../models/DigitalAsset.js";
import EmergencyAccessDecision from "../models/EmergencyAccessDecision.js";
import EmergencyAccessPolicy from "../models/EmergencyAccessPolicy.js";
import EmergencyAccessRequest from "../models/EmergencyAccessRequest.js";
import EmergencyAssetKeyGrant from "../models/EmergencyAssetKeyGrant.js";
import EmergencyReview from "../models/EmergencyReview.js";
import EmergencyReviewResponse from "../models/EmergencyReviewResponse.js";
import EmergencyShareContribution from "../models/EmergencyShareContribution.js";
import EncryptedKeyShare from "../models/EncryptedKeyShare.js";
import KeyShareSet from "../models/KeyShareSet.js";
import MissedCheckInEvent from "../models/MissedCheckInEvent.js";
import NotificationDeliveryRecord from "../models/NotificationDeliveryRecord.js";
import RecipientPublicKey from "../models/RecipientPublicKey.js";
import RecoveryConfiguration from "../models/RecoveryConfiguration.js";
import TrustedContact from "../models/TrustedContact.js";
import TrustedContactAuditLog from "../models/TrustedContactAuditLog.js";
import User from "../models/User.js";
import Vault from "../models/Vault.js";
import VaultFile from "../models/VaultFile.js";
import { MS_PER_DAY } from "../services/deadMansSwitchService.js";
import { runDeadMansSwitchTick } from "../services/deadMansSwitchSchedulerService.js";
import { runEmergencyAccessTick } from "../services/emergencyAccessService.js";
import { ensureSessionIndexes } from "../services/sessionService.js";
import { createLocalVaultStorage } from "../services/vaultStorageService.js";

const subtle = crypto.webcrypto.subtle;

const TEST_KDF_PARAMS = {
  memoryCost: 16384,
  timeCost: 2,
  parallelism: 1,
  hashLength: 32,
};

function startLocalSmtpCatcher() {
  const messages = [];
  const sockets = new Set();

  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    let buffer = "";
    let inData = false;
    let currentData = "";
    let recipients = [];

    socket.write("220 localhost ESMTP Phase7Relay\r\n");

    socket.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      while (buffer.includes("\r\n") || buffer.includes("\n")) {
        const crlfIdx = buffer.indexOf("\r\n");
        const lfIdx = buffer.indexOf("\n");
        const splitIdx =
          crlfIdx !== -1 && (lfIdx === -1 || crlfIdx <= lfIdx)
            ? crlfIdx
            : lfIdx;
        const step = crlfIdx === splitIdx ? 2 : 1;
        const line = buffer.slice(0, splitIdx);
        buffer = buffer.slice(splitIdx + step);

        if (inData) {
          if (line === ".") {
            inData = false;
            messages.push({ recipients: [...recipients], raw: currentData });
            currentData = "";
            recipients = [];
            socket.write("250 2.0.0 OK queued\r\n");
          } else {
            currentData += `${line.replace(/^\.\./, ".")}\n`;
          }
          continue;
        }

        const upper = line.toUpperCase();
        if (upper.startsWith("EHLO") || upper.startsWith("HELO")) {
          socket.write("250-localhost\r\n250 OK\r\n");
        } else if (upper.startsWith("RCPT TO:")) {
          recipients.push(line.slice(8).trim());
          socket.write("250 OK\r\n");
        } else if (upper === "DATA") {
          inData = true;
          currentData = "";
          socket.write("354 End data with <CR><LF>.<CR><LF>\r\n");
        } else if (upper === "QUIT") {
          socket.write("221 2.0.0 Bye\r\n");
          socket.end();
        } else {
          socket.write("250 OK\r\n");
        }
      }
    });
  });

  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      resolve({
        port: server.address().port,
        messages,
        clear: () => {
          messages.length = 0;
        },
        close: () =>
          new Promise((res) => {
            for (const s of sockets) s.destroy();
            server.close(() => res());
          }),
      });
    });
  });
}

class BrowserClient {
  constructor(baseUrl) {
    this.baseUrl = baseUrl;
    this.cookies = new Map();
    this.csrfToken = null;
    this.unlockToken = null;
  }

  applySetCookies(headers) {
    const setCookies =
      typeof headers.getSetCookie === "function" ? headers.getSetCookie() : [];
    for (const entry of setCookies) {
      const [pair, ...attrs] = entry.split(";");
      const eqIdx = pair.indexOf("=");
      if (eqIdx === -1) continue;
      const name = pair.slice(0, eqIdx).trim();
      const value = pair.slice(eqIdx + 1).trim();

      const hasMaxAgeZero = attrs.some(
        (attr) => attr.trim().toLowerCase() === "max-age=0"
      );
      const hasPastExpires = attrs.some((attr) =>
        attr.trim().toLowerCase().startsWith("expires=thu, 01 jan 1970")
      );

      if (!value || hasMaxAgeZero || hasPastExpires) {
        this.cookies.delete(name);
        if (name === "dep.sid") this.csrfToken = null;
      } else {
        this.cookies.set(name, value);
      }
    }
  }

  async ensureCsrf() {
    if (!this.csrfToken) {
      const res = await this.request("GET", "/api/auth/csrf-token");
      this.csrfToken = res.body?.csrfToken || null;
    }
    return this.csrfToken;
  }

  async request(
    method,
    reqPath,
    { body, formData, headers = {}, includeUnlock = true } = {}
  ) {
    const upperMethod = method.toUpperCase();
    const isMutating = ["POST", "PUT", "PATCH", "DELETE"].includes(upperMethod);

    if (isMutating && !headers["X-CSRF-Token"]) {
      await this.ensureCsrf();
    }

    const finalHeaders = {
      Origin: "http://localhost:5173",
      "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/136.0",
      ...headers,
    };

    const cookieHeader = Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join("; ");
    if (cookieHeader) finalHeaders.Cookie = cookieHeader;
    if (isMutating && this.csrfToken && !finalHeaders["X-CSRF-Token"]) {
      finalHeaders["X-CSRF-Token"] = this.csrfToken;
    }
    if (
      includeUnlock &&
      this.unlockToken &&
      !finalHeaders["X-App-Unlock-Token"]
    ) {
      finalHeaders["X-App-Unlock-Token"] = this.unlockToken;
    }

    let payload;
    if (formData) {
      payload = formData;
    } else if (body !== undefined) {
      finalHeaders["Content-Type"] = "application/json";
      payload = JSON.stringify(body);
    }

    const response = await fetch(`${this.baseUrl}${reqPath}`, {
      method: upperMethod,
      headers: finalHeaders,
      body: payload,
    });

    this.applySetCookies(response.headers);
    const contentType = response.headers.get("content-type") || "";
    let parsedBody;
    if (contentType.includes("application/octet-stream")) {
      parsedBody = Buffer.from(await response.arrayBuffer());
    } else {
      const text = await response.text();
      try {
        parsedBody = text ? JSON.parse(text) : null;
      } catch {
        parsedBody = text;
      }
    }

    if (parsedBody?.csrfToken) {
      this.csrfToken = parsedBody.csrfToken;
    }

    if (response.status === 403 && parsedBody?.code === "EBADCSRFTOKEN") {
      this.csrfToken = null;
      await this.ensureCsrf();
      return this.request(method, reqPath, {
        body,
        formData,
        headers: { ...headers, "X-CSRF-Token": this.csrfToken },
        includeUnlock,
      });
    }

    return {
      status: response.status,
      headers: response.headers,
      body: parsedBody,
    };
  }
}

function decodeQuotedPrintable(raw) {
  return raw
    .replace(/=\r?\n/g, "")
    .replace(/=([0-9A-F]{2})/gi, (_, hex) =>
      String.fromCharCode(parseInt(hex, 16))
    );
}

function extractTokenFromEmail(raw, paramName = "token") {
  const decoded = decodeQuotedPrintable(raw);
  const regex = new RegExp(`${paramName}=([0-9a-f]{32,128})`, "i");
  const match = decoded.match(regex);
  return match ? match[1] : null;
}

function extractOtpFromEmail(raw) {
  const decoded = decodeQuotedPrintable(raw);
  const match = decoded.match(/verification code is:\s*(\d{6})/i);
  return match ? match[1] : null;
}

async function deriveArgon2WrappingKey(passphrase, saltBytes) {
  const rawHash = await argon2.hash(passphrase, {
    type: argon2.argon2id,
    salt: Buffer.from(saltBytes),
    memoryCost: TEST_KDF_PARAMS.memoryCost,
    timeCost: TEST_KDF_PARAMS.timeCost,
    parallelism: TEST_KDF_PARAMS.parallelism,
    hashLength: 32,
    raw: true,
  });
  return subtle.importKey(
    "raw",
    rawHash,
    { name: "AES-GCM", length: 256 },
    false,
    ["wrapKey", "unwrapKey"]
  );
}

async function setupVaultForClient(client, userId, vmkPassphrase) {
  const rawVmk = crypto.randomBytes(32);
  const vmkKey = await subtle.importKey(
    "raw",
    rawVmk,
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt", "wrapKey", "unwrapKey"]
  );

  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const kek = await deriveArgon2WrappingKey(vmkPassphrase, salt);
  const wrapped = await subtle.wrapKey("raw", vmkKey, kek, {
    name: "AES-GCM",
    iv,
    additionalData: Buffer.from(`DEP-VAULT-WRAP-v1|${userId}|1`, "utf8"),
  });

  const res = await client.request("POST", "/api/vault/setup", {
    body: {
      wrappedMasterKey: Buffer.from(wrapped).toString("base64"),
      wrappingSalt: salt.toString("base64"),
      wrappingIV: iv.toString("base64"),
      kdfAlgorithm: "argon2id",
      kdfParameters: TEST_KDF_PARAMS,
      encryptionAlgorithm: "AES-256-GCM",
      encryptionVersion: 1,
    },
  });
  assert.equal(res.status, 201);
  return { rawVmk: Uint8Array.from(rawVmk), vmkKey };
}

async function createEncryptedAssetRecord(
  client,
  userId,
  vmkKey,
  { category, title, fields = {} }
) {
  const prepRes = await client.request("POST", "/api/assets/prepare");
  assert.equal(prepRes.status, 200);
  const alloc = prepRes.body.allocation;

  const titleIv = crypto.randomBytes(12);
  const titleCipher = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: titleIv,
      additionalData: Buffer.from(
        `DEP-ASSET-TITLE-v1|${userId}|${alloc.assetId}|1`,
        "utf8"
      ),
    },
    vmkKey,
    Buffer.from(title, "utf8")
  );

  const payloadIv = crypto.randomBytes(12);
  const payloadCipher = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: payloadIv,
      additionalData: Buffer.from(
        `DEP-ASSET-PAYLOAD-v1|${userId}|${alloc.assetId}|1`,
        "utf8"
      ),
    },
    vmkKey,
    Buffer.from(
      JSON.stringify({ category, fields, updatedClientAt: new Date().toISOString() }),
      "utf8"
    )
  );

  const createRes = await client.request("POST", "/api/assets", {
    body: {
      assetId: alloc.assetId,
      allocationToken: alloc.allocationToken,
      category,
      encryptedTitle: Buffer.from(titleCipher).toString("base64"),
      titleIV: titleIv.toString("base64"),
      encryptedPayload: Buffer.from(payloadCipher).toString("base64"),
      encryptionIV: payloadIv.toString("base64"),
      encryptionVersion: 1,
    },
  });
  assert.equal(createRes.status, 201);
  return createRes.body.asset;
}

async function initializeReleaseKekForClient(
  client,
  userId,
  vmkKey,
  { vaultKeyVersion = 1, expectedReleaseKekVersion = 0 } = {}
) {
  const rawReleaseKek = crypto.randomBytes(32);
  const releaseKek = await subtle.importKey(
    "raw",
    rawReleaseKek,
    { name: "AES-GCM", length: 256 },
    true,
    ["wrapKey", "unwrapKey"]
  );
  const targetVersion = expectedReleaseKekVersion + 1;
  const iv = crypto.randomBytes(12);
  const aad = Buffer.from(
    `DEP-RELEASE-KEK-v1|${userId}|${targetVersion}|${vaultKeyVersion}`,
    "utf8"
  );
  const wrapped = await subtle.wrapKey("raw", releaseKek, vmkKey, {
    name: "AES-GCM",
    iv,
    additionalData: aad,
  });

  const res = await client.request("PUT", "/api/vault/release-kek", {
    body: {
      wrappedEmergencyReleaseKek: Buffer.from(wrapped).toString("base64"),
      releaseKekIv: iv.toString("base64"),
      releaseKekVaultKeyVersion: vaultKeyVersion,
      expectedReleaseKekVersion,
    },
  });
  assert.equal(res.status, 200);
  return {
    rawReleaseKek: Uint8Array.from(rawReleaseKek),
    releaseKek,
    releaseKekVersion: res.body.envelope.releaseKekVersion,
  };
}

async function createEncryptedAssetRecordV2(
  client,
  userId,
  vmkKey,
  { category, title, fields = {}, ownerDekVaultKeyVersion = 1 }
) {
  const prepRes = await client.request("POST", "/api/assets/prepare");
  assert.equal(prepRes.status, 200);
  const alloc = prepRes.body.allocation;

  const rawDek = crypto.randomBytes(32);
  const dekKey = await subtle.importKey(
    "raw",
    rawDek,
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );

  const ownerDekIv = crypto.randomBytes(12);
  const ownerWrappedDek = await subtle.wrapKey("raw", dekKey, vmkKey, {
    name: "AES-GCM",
    iv: ownerDekIv,
    additionalData: Buffer.from(
      `DEP-OWNER-DEK-v1|${userId}|${alloc.assetId}|1|${ownerDekVaultKeyVersion}`,
      "utf8"
    ),
  });

  const titleIv = crypto.randomBytes(12);
  const titleCipher = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: titleIv,
      additionalData: Buffer.from(
        `DEP-ASSET-TITLE-v2|${userId}|${alloc.assetId}|1`,
        "utf8"
      ),
    },
    dekKey,
    Buffer.from(title, "utf8")
  );

  const payloadIv = crypto.randomBytes(12);
  const payloadCipher = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: payloadIv,
      additionalData: Buffer.from(
        `DEP-ASSET-PAYLOAD-v2|${userId}|${alloc.assetId}|1`,
        "utf8"
      ),
    },
    dekKey,
    Buffer.from(
      JSON.stringify({ category, fields, updatedClientAt: new Date().toISOString() }),
      "utf8"
    )
  );

  const createRes = await client.request("POST", "/api/assets", {
    body: {
      assetId: alloc.assetId,
      allocationToken: alloc.allocationToken,
      category,
      encryptedTitle: Buffer.from(titleCipher).toString("base64"),
      titleIV: titleIv.toString("base64"),
      encryptedPayload: Buffer.from(payloadCipher).toString("base64"),
      encryptionIV: payloadIv.toString("base64"),
      encryptionVersion: 2,
      keyFormatVersion: 2,
      ownerWrappedDek: Buffer.from(ownerWrappedDek).toString("base64"),
      ownerDekIv: ownerDekIv.toString("base64"),
      ownerDekVaultKeyVersion,
      dekVersion: 1,
    },
  });
  assert.equal(createRes.status, 201);
  return {
    asset: createRes.body.asset,
    rawDek: Uint8Array.from(rawDek),
    dekKey,
  };
}

async function uploadEncryptedAssetFileRecordV2(
  client,
  userId,
  assetId,
  dekKey,
  { fileName, plaintextBytes, mimeType = "application/pdf" }
) {
  const prep = await client.request("POST", `/api/assets/${assetId}/files/prepare`);
  assert.equal(prep.status, 200);
  const alloc = prep.body.allocation;

  const nameIv = crypto.randomBytes(12);
  const encName = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: nameIv,
      additionalData: Buffer.from(
        `DEP-FILE-NAME-v2|${userId}|${assetId}|${alloc.fileId}`,
        "utf8"
      ),
    },
    dekKey,
    Buffer.from(fileName, "utf8")
  );

  const dataIv = crypto.randomBytes(12);
  const encData = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: dataIv,
      additionalData: Buffer.from(
        `DEP-FILE-DATA-v2|${userId}|${assetId}|${alloc.fileId}`,
        "utf8"
      ),
    },
    dekKey,
    plaintextBytes
  );

  const formData = new FormData();
  formData.append(
    "encryptedFile",
    new Blob([encData], { type: "application/octet-stream" }),
    "encrypted.bin"
  );
  formData.append("fileId", alloc.fileId);
  formData.append("allocationToken", alloc.allocationToken);
  formData.append("encryptedFileName", Buffer.from(encName).toString("base64"));
  formData.append("fileNameIV", nameIv.toString("base64"));
  formData.append("encryptionIV", dataIv.toString("base64"));
  formData.append("mimeType", mimeType);
  formData.append("encryptionVersion", "2");
  formData.append("keyFormatVersion", "2");
  formData.append("dekVersion", "1");

  const uploadRes = await client.request("POST", `/api/assets/${assetId}/files`, {
    formData,
  });
  assert.equal(uploadRes.status, 201);
  return uploadRes.body.file;
}

async function wrapAssetDekForEmergencyGrantClient({
  dekKey,
  releaseKek,
  ownerUserId,
  assetId,
  releaseKekVersion,
  policyVersion,
  dekVersion = 1,
}) {
  const iv = crypto.randomBytes(12);
  const aad = Buffer.from(
    `DEP-EMERGENCY-GRANT-v1|${ownerUserId}|${assetId}|${releaseKekVersion}|${policyVersion}|${dekVersion}`,
    "utf8"
  );
  const wrapped = await subtle.wrapKey("raw", dekKey, releaseKek, {
    name: "AES-GCM",
    iv,
    additionalData: aad,
  });
  return {
    assetId: String(assetId),
    releaseKekVersion,
    policyVersion,
    dekVersion,
    wrappedAssetDek: Buffer.from(wrapped).toString("base64"),
    wrappingIV: iv.toString("base64"),
  };
}

async function unwrapAssetDekFromEmergencyGrantClient({ grant, releaseKek }) {
  return subtle.unwrapKey(
    "raw",
    Buffer.from(grant.wrappedAssetDek, "base64"),
    releaseKek,
    {
      name: "AES-GCM",
      iv: Buffer.from(grant.wrappingIV, "base64"),
      additionalData: Buffer.from(
        `DEP-EMERGENCY-GRANT-v1|${grant.ownerUserId}|${grant.assetId}|${grant.releaseKekVersion}|${grant.policyVersion}|${grant.dekVersion || 1}`,
        "utf8"
      ),
    },
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
}

async function unwrapOwnerDekForClient({ asset, vmkKey, userId }) {
  return subtle.unwrapKey(
    "raw",
    Buffer.from(asset.ownerWrappedDek, "base64"),
    vmkKey,
    {
      name: "AES-GCM",
      iv: Buffer.from(asset.ownerDekIv, "base64"),
      additionalData: Buffer.from(
        `DEP-OWNER-DEK-v1|${userId}|${asset.id}|${asset.dekVersion || 1}|${asset.ownerDekVaultKeyVersion || 1}`,
        "utf8"
      ),
    },
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
}

async function decryptTitleAuto({ key, asset, ownerUserId }) {
  const ver = asset.encryptionVersion || (asset.keyFormatVersion === 2 ? 2 : 1);
  const plain = await subtle.decrypt(
    {
      name: "AES-GCM",
      iv: Buffer.from(asset.titleIV, "base64"),
      additionalData: Buffer.from(
        `DEP-ASSET-TITLE-v${ver}|${ownerUserId}|${asset.id}|${asset.assetVersion}`,
        "utf8"
      ),
    },
    key,
    Buffer.from(asset.encryptedTitle, "base64")
  );
  return Buffer.from(plain).toString("utf8");
}

async function decryptFileAuto({ key, fileMeta, buffer, ownerUserId, assetId }) {
  const ver = fileMeta.encryptionVersion || (fileMeta.keyFormatVersion === 2 ? 2 : 1);
  return subtle.decrypt(
    {
      name: "AES-GCM",
      iv: Buffer.from(fileMeta.encryptionIV, "base64"),
      additionalData: Buffer.from(
        `DEP-FILE-DATA-v${ver}|${ownerUserId}|${assetId}|${fileMeta.id}`,
        "utf8"
      ),
    },
    key,
    buffer
  );
}

async function uploadEncryptedAssetFileRecord(
  client,
  userId,
  assetId,
  vmkKey,
  { fileName, plaintextBytes, mimeType = "application/pdf" }
) {
  const prep = await client.request("POST", `/api/assets/${assetId}/files/prepare`);
  assert.equal(prep.status, 200);
  const alloc = prep.body.allocation;

  const nameIv = crypto.randomBytes(12);
  const encName = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: nameIv,
      additionalData: Buffer.from(
        `DEP-FILE-NAME-v1|${userId}|${assetId}|${alloc.fileId}`,
        "utf8"
      ),
    },
    vmkKey,
    Buffer.from(fileName, "utf8")
  );

  const dataIv = crypto.randomBytes(12);
  const encData = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: dataIv,
      additionalData: Buffer.from(
        `DEP-FILE-DATA-v1|${userId}|${assetId}|${alloc.fileId}`,
        "utf8"
      ),
    },
    vmkKey,
    plaintextBytes
  );

  const formData = new FormData();
  formData.append(
    "encryptedFile",
    new Blob([encData], { type: "application/octet-stream" }),
    "encrypted.bin"
  );
  formData.append("fileId", alloc.fileId);
  formData.append("allocationToken", alloc.allocationToken);
  formData.append(
    "encryptedFileName",
    Buffer.from(encName).toString("base64")
  );
  formData.append("fileNameIV", nameIv.toString("base64"));
  formData.append("encryptionIV", dataIv.toString("base64"));
  formData.append("mimeType", mimeType);

  const uploadRes = await client.request(
    "POST",
    `/api/assets/${assetId}/files`,
    { formData }
  );
  assert.equal(uploadRes.status, 201);
  return uploadRes.body.file;
}

async function registerVerifiedRecipientKey(
  client,
  userId,
  accountPassword,
  keyPassphrase
) {
  const keyPair = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  const spkiBytes = new Uint8Array(
    await subtle.exportKey("spki", keyPair.publicKey)
  );
  const publicKeySpkiB64 = Buffer.from(spkiBytes).toString("base64");
  const keyFingerprint = crypto
    .createHash("sha256")
    .update(spkiBytes)
    .digest("hex");

  const chalRes = await client.request("POST", "/api/keys/recipient/challenge", {
    body: { publicKeySpkiB64 },
  });
  assert.equal(chalRes.status, 201);
  const challenge = chalRes.body.challenge;

  const serverPub = await subtle.importKey(
    "spki",
    Buffer.from(challenge.serverEphemeralPublicKeySpkiB64, "base64"),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const sharedBits = await subtle.deriveBits(
    { name: "ECDH", public: serverPub },
    keyPair.privateKey,
    256
  );
  const hkdfBase = await subtle.importKey("raw", sharedBits, "HKDF", false, [
    "deriveKey",
  ]);
  const aesKey = await subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: Buffer.from(challenge.hkdfInfo, "utf8"),
    },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  const decryptedProof = await subtle.decrypt(
    {
      name: "AES-GCM",
      iv: Buffer.from(challenge.challengeIvB64, "base64"),
      additionalData: Buffer.from(challenge.aadText, "utf8"),
    },
    aesKey,
    Buffer.from(challenge.challengeCiphertextB64, "base64")
  );

  await client.request("POST", "/api/auth/reauthenticate", {
    body: { password: accountPassword },
  });

  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const kek = await deriveArgon2WrappingKey(keyPassphrase, salt);
  const wrappedPriv = await subtle.wrapKey("pkcs8", keyPair.privateKey, kek, {
    name: "AES-GCM",
    iv,
    additionalData: Buffer.from(
      `DEP-RECIPIENT-PRIVKEY-v1|${userId}|${challenge.nextKeyVersion}|${keyFingerprint}`,
      "utf8"
    ),
  });

  const regRes = await client.request("POST", "/api/keys/recipient", {
    body: {
      challengeId: challenge.challengeId,
      proofB64: Buffer.from(decryptedProof).toString("base64"),
      publicKeySpkiB64,
      keyFingerprint,
      wrappedPrivateKey: Buffer.from(wrappedPriv).toString("base64"),
      wrappingSalt: salt.toString("base64"),
      wrappingIV: iv.toString("base64"),
      kdfParameters: TEST_KDF_PARAMS,
    },
  });
  assert.equal(regRes.status, 201);

  return {
    privateKey: keyPair.privateKey,
    publicKeySpkiB64,
    keyFingerprint,
    recipientKeyDoc: regRes.body.recipientKey,
  };
}

async function encryptShareForParticipant({
  shareBytes,
  participantPublicKeySpkiB64,
  participantKeyFingerprint,
  recipientUserId,
  vaultId,
  ownerUserId,
  shareSetId,
  shareIndex,
  vaultKeyVersion,
  shareTargetType = "vault_master_key",
  releaseKekVersion = null,
}) {
  const recipientPub = await subtle.importKey(
    "spki",
    Buffer.from(participantPublicKeySpkiB64, "base64"),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const eph = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  const ephSpki = Buffer.from(
    await subtle.exportKey("spki", eph.publicKey)
  ).toString("base64");
  const sharedBits = await subtle.deriveBits(
    { name: "ECDH", public: recipientPub },
    eph.privateKey,
    256
  );
  const hkdfKey = await subtle.importKey("raw", sharedBits, "HKDF", false, [
    "deriveKey",
  ]);
  const infoStr =
    shareTargetType === "emergency_release_kek"
      ? `DEP-SHAMIR-ECIES-v2|${shareSetId}|${shareIndex}|${recipientUserId}|${vaultKeyVersion}|${releaseKekVersion || 0}`
      : `DEP-SHAMIR-ECIES-v1|${shareSetId}|${shareIndex}|${recipientUserId}|${vaultKeyVersion}`;
  const aesKey = await subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: Buffer.from(infoStr, "utf8"),
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );
  const iv = crypto.randomBytes(12);
  const aadStr =
    shareTargetType === "emergency_release_kek"
      ? `DEP-SHAMIR-SHARE-v2|${vaultId}|${ownerUserId}|${recipientUserId}|${participantKeyFingerprint}|${shareSetId}|${shareIndex}|${vaultKeyVersion}|${releaseKekVersion || 0}`
      : `DEP-SHAMIR-SHARE-v1|${vaultId}|${ownerUserId}|${recipientUserId}|${participantKeyFingerprint}|${shareSetId}|${shareIndex}|${vaultKeyVersion}`;
  const aad = Buffer.from(aadStr, "utf8");
  const ciphertext = await subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    aesKey,
    shareBytes
  );
  return {
    ephemeralPublicKeySpkiB64: ephSpki,
    encryptedShareCiphertext: Buffer.from(ciphertext).toString("base64"),
    encryptionIV: iv.toString("base64"),
  };
}

async function decryptShareFromRecipient({ shareDoc, privateKey }) {
  const ephPub = await subtle.importKey(
    "spki",
    Buffer.from(shareDoc.ephemeralPublicKeySpkiB64, "base64"),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const sharedBits = await subtle.deriveBits(
    { name: "ECDH", public: ephPub },
    privateKey,
    256
  );
  const hkdfKey = await subtle.importKey("raw", sharedBits, "HKDF", false, [
    "deriveKey",
  ]);
  const isEmergency = shareDoc.shareTargetType === "emergency_release_kek";
  const infoStr = isEmergency
    ? `DEP-SHAMIR-ECIES-v2|${shareDoc.shareSetId}|${shareDoc.shareIndex}|${shareDoc.recipientUserId}|${shareDoc.vaultKeyVersion}|${shareDoc.releaseKekVersion || 0}`
    : `DEP-SHAMIR-ECIES-v1|${shareDoc.shareSetId}|${shareDoc.shareIndex}|${shareDoc.recipientUserId}|${shareDoc.vaultKeyVersion}`;
  const aesKey = await subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: Buffer.from(infoStr, "utf8"),
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  const aadStr = isEmergency
    ? `DEP-SHAMIR-SHARE-v2|${shareDoc.vaultId}|${shareDoc.ownerUserId}|${shareDoc.recipientUserId}|${shareDoc.recipientKeyFingerprint}|${shareDoc.shareSetId}|${shareDoc.shareIndex}|${shareDoc.vaultKeyVersion}|${shareDoc.releaseKekVersion || 0}`
    : `DEP-SHAMIR-SHARE-v1|${shareDoc.vaultId}|${shareDoc.ownerUserId}|${shareDoc.recipientUserId}|${shareDoc.recipientKeyFingerprint}|${shareDoc.shareSetId}|${shareDoc.shareIndex}|${shareDoc.vaultKeyVersion}`;
  const plainBuf = await subtle.decrypt(
    {
      name: "AES-GCM",
      iv: Buffer.from(shareDoc.encryptionIV, "base64"),
      additionalData: Buffer.from(aadStr, "utf8"),
    },
    aesKey,
    Buffer.from(shareDoc.encryptedShareCiphertext, "base64")
  );
  return new Uint8Array(plainBuf);
}

async function createContributionCipher({
  requestId,
  sourceShareDoc,
  contributorPrivateKey,
  targetRecipient,
}) {
  const shareBytes = await decryptShareFromRecipient({
    shareDoc: sourceShareDoc,
    privateKey: contributorPrivateKey,
  });
  const targetPub = await subtle.importKey(
    "spki",
    Buffer.from(targetRecipient.recipientKey.publicKeySpkiB64, "base64"),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const eph = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  const ephSpki = Buffer.from(
    await subtle.exportKey("spki", eph.publicKey)
  ).toString("base64");
  const sharedBits = await subtle.deriveBits(
    { name: "ECDH", public: targetPub },
    eph.privateKey,
    256
  );
  const hkdfKey = await subtle.importKey("raw", sharedBits, "HKDF", false, [
    "deriveKey",
  ]);
  const isEmergency =
    sourceShareDoc.shareTargetType === "emergency_release_kek";
  const contribInfo = isEmergency
    ? `DEP-EMERGENCY-CONTRIB-ECIES-v2|${requestId}|${sourceShareDoc.shareSetId}|${sourceShareDoc.shareIndex}|${sourceShareDoc.vaultKeyVersion}|${sourceShareDoc.releaseKekVersion || 0}`
    : `DEP-EMERGENCY-CONTRIB-ECIES-v1|${requestId}|${sourceShareDoc.shareSetId}|${sourceShareDoc.shareIndex}|${sourceShareDoc.vaultKeyVersion}`;
  const aesKey = await subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: Buffer.from(contribInfo, "utf8"),
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );
  const iv = crypto.randomBytes(12);
  const aadStr = isEmergency
    ? `DEP-EMERGENCY-CONTRIB-v2|${requestId}|${sourceShareDoc.ownerUserId}|${sourceShareDoc.vaultId}|${sourceShareDoc.shareSetId}|${sourceShareDoc.vaultKeyVersion}|${sourceShareDoc.releaseKekVersion || 0}|${sourceShareDoc.shareIndex}|${sourceShareDoc.recipientUserId}|${targetRecipient.userId}|${targetRecipient.recipientKey.keyFingerprint}`
    : `DEP-EMERGENCY-CONTRIB-v1|${requestId}|${sourceShareDoc.ownerUserId}|${sourceShareDoc.vaultId}|${sourceShareDoc.shareSetId}|${sourceShareDoc.vaultKeyVersion}|${sourceShareDoc.shareIndex}|${sourceShareDoc.recipientUserId}|${targetRecipient.userId}|${targetRecipient.recipientKey.keyFingerprint}`;
  const aad = Buffer.from(aadStr, "utf8");
  const cipher = await subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    aesKey,
    shareBytes
  );
  return {
    sourceShareId: sourceShareDoc.id,
    targetRecipientUserId: targetRecipient.userId,
    shareIndex: sourceShareDoc.shareIndex,
    targetRecipientKeyVersion: targetRecipient.recipientKey.keyVersion,
    targetRecipientKeyFingerprint: targetRecipient.recipientKey.keyFingerprint,
    ephemeralPublicKeySpkiB64: ephSpki,
    encryptedContributionCiphertext: Buffer.from(cipher).toString("base64"),
    encryptionIV: iv.toString("base64"),
  };
}

async function combineContributionsClient({
  contributions,
  targetPrivateKey,
  threshold,
  shareTargetType = "emergency_release_kek",
  releaseKekVersion = 1,
}) {
  const shares = [];
  for (const contrib of contributions.slice(0, threshold)) {
    const ephPub = await subtle.importKey(
      "spki",
      Buffer.from(contrib.ephemeralPublicKeySpkiB64, "base64"),
      { name: "ECDH", namedCurve: "P-256" },
      false,
      []
    );
    const sharedBits = await subtle.deriveBits(
      { name: "ECDH", public: ephPub },
      targetPrivateKey,
      256
    );
    const hkdfKey = await subtle.importKey("raw", sharedBits, "HKDF", false, [
      "deriveKey",
    ]);
    const isEmergency = shareTargetType === "emergency_release_kek";
    const infoStr = isEmergency
      ? `DEP-EMERGENCY-CONTRIB-ECIES-v2|${contrib.requestId}|${contrib.shareSetId}|${contrib.shareIndex}|${contrib.vaultKeyVersion}|${contrib.releaseKekVersion || releaseKekVersion || 0}`
      : `DEP-EMERGENCY-CONTRIB-ECIES-v1|${contrib.requestId}|${contrib.shareSetId}|${contrib.shareIndex}|${contrib.vaultKeyVersion}`;
    const aesKey = await subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(0),
        info: Buffer.from(infoStr, "utf8"),
      },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
    const aadStr = isEmergency
      ? `DEP-EMERGENCY-CONTRIB-v2|${contrib.requestId}|${contrib.ownerUserId}|${contrib.vaultId}|${contrib.shareSetId}|${contrib.vaultKeyVersion}|${contrib.releaseKekVersion || releaseKekVersion || 0}|${contrib.shareIndex}|${contrib.contributorUserId}|${contrib.targetRecipientUserId}|${contrib.targetRecipientKeyFingerprint}`
      : `DEP-EMERGENCY-CONTRIB-v1|${contrib.requestId}|${contrib.ownerUserId}|${contrib.vaultId}|${contrib.shareSetId}|${contrib.vaultKeyVersion}|${contrib.shareIndex}|${contrib.contributorUserId}|${contrib.targetRecipientUserId}|${contrib.targetRecipientKeyFingerprint}`;
    const plain = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: Buffer.from(contrib.encryptionIV, "base64"),
        additionalData: Buffer.from(aadStr, "utf8"),
      },
      aesKey,
      Buffer.from(contrib.encryptedContributionCiphertext, "base64")
    );
    shares.push(new Uint8Array(plain));
  }
  const reconstructedBytes = await combine(shares);
  const key = await subtle.importKey(
    "raw",
    reconstructedBytes,
    { name: "AES-GCM", length: 256 },
    false,
    ["wrapKey", "unwrapKey"]
  );
  return {
    rawKey: reconstructedBytes,
    key,
    rawVmk: reconstructedBytes,
    vmkKey: key,
  };
}

describe("Phase 7 Emergency Access & Controlled Inheritance Suite", () => {
  const testDbUri =
    process.env.TEST_PHASE7_MONGODB_URI ||
    "mongodb://127.0.0.1:27017/digital_estate_planner_phase7_test";
  const accountPassword = "EstatePassword#2026";
  const vmkPassphrase = "OwnerVaultPassphrase!2026";

  const PRIVATE_SECRET_TITLE = "PRIVATE_OWNER_ONLY_KEY_TITLE_999";
  const PERMITTED_ASSET_TITLE = "PERMITTED_RECOVERY_DIRECTIVE_TITLE_111";
  const INSURANCE_ASSET_TITLE = "PERMITTED_INSURANCE_POLICY_TITLE_333";
  const OTHER_CATEGORY_TITLE = "EXCLUDED_CATEGORY_BANK_TITLE_222";
  const PRIVATE_ATTACHMENT_TEXT = Buffer.from(
    "%PDF-1.4\nPrivate will appendix DO NOT RELEASE",
    "utf8"
  );
  const PERMITTED_ATTACHMENT_TEXT = Buffer.from(
    "%PDF-1.4\nPermitted recovery letter content.",
    "utf8"
  );
  const INSURANCE_ATTACHMENT_TEXT = Buffer.from(
    "%PDF-1.4\nLife insurance beneficiary instructions.",
    "utf8"
  );

  let smtp;
  let tempStorageDir;
  let server;
  let baseUrl;
  let sessionStore;
  let cachedPasswordHash = null;
  let sharedEnv = null;
  let sharedWrongOwnerEnv = null;

  async function registerAndSignIn(
    name,
    email,
    { enableAppLock = true, pin = "482917", fastSeed = false } = {}
  ) {
    const client = new BrowserClient(baseUrl);
    smtp.clear();

    if (fastSeed && cachedPasswordHash) {
      await User.create({
        name,
        email: email.toLowerCase(),
        passwordHash: cachedPasswordHash,
        emailVerified: true,
        accountStatus: "active",
      });
    } else {
      const reg = await client.request("POST", "/api/auth/register", {
        body: {
          name,
          email,
          password: accountPassword,
          confirmPassword: accountPassword,
        },
      });
      assert.equal(reg.status, 201);

      const token = extractTokenFromEmail(smtp.messages[0].raw);
      assert.equal(
        (
          await client.request("POST", "/api/auth/verify-email", {
            body: { token },
          })
        ).status,
        200
      );
    }

    smtp.clear();
    assert.equal(
      (
        await client.request("POST", "/api/auth/login", {
          body: { email, password: accountPassword },
        })
      ).status,
      200
    );
    const otp = extractOtpFromEmail(smtp.messages[0].raw);
    assert.equal(
      (
        await client.request("POST", "/api/auth/verify-device", {
          body: { otp, trustDevice: true },
        })
      ).status,
      200
    );

    const me = await client.request("GET", "/api/auth/me");
    assert.equal(me.status, 200);

    if (enableAppLock) {
      await client.request("POST", "/api/auth/reauthenticate", {
        body: { password: accountPassword },
      });
      const pinRes = await client.request("POST", "/api/app-lock/pin/setup", {
        body: { pin, confirmPin: pin },
      });
      assert.equal(pinRes.status, 200);
      client.unlockToken = pinRes.body.unlockToken;
    }

    return { client, userId: me.body.user.id, email, name };
  }

  async function inviteAndAccept(ownerClient, contactClient, { email, name, role }) {
    smtp.clear();
    const inv = await ownerClient.request("POST", "/api/trusted-contacts/invitations", {
      body: {
        email,
        name,
        assignedRole: role,
        relationship: "Trusted Family",
      },
    });
    assert.equal(inv.status, 201);
    const token = extractTokenFromEmail(smtp.messages[0].raw);
    const acc = await contactClient.request("POST", "/api/trusted-contacts/invitations/accept", {
      body: { token },
    });
    assert.equal(acc.status, 200);
    const listRes = await ownerClient.request("GET", "/api/trusted-contacts");
    assert.equal(listRes.status, 200);
    const createdContact = (listRes.body.contacts || []).find(
      (c) => c.contactEmail === email.toLowerCase()
    );
    assert.ok(createdContact, `Expected contact ${email} in trusted contacts list`);
    return createdContact;
  }

  async function setupOwnerCircleAndShareSet(
    prefix,
    {
      createShareSet = true,
      createVaultAssets = true,
      needContactsCount = 5,
      skipExtras = false,
    } = {}
  ) {
    const owner = await registerAndSignIn(
      `${prefix} Owner`,
      `${prefix}.owner@example.com`,
      { enableAppLock: true, fastSeed: skipExtras }
    );
    const vaultInfo = await setupVaultForClient(
      owner.client,
      owner.userId,
      vmkPassphrase
    );
    const releaseKekInfo = await initializeReleaseKekForClient(
      owner.client,
      owner.userId,
      vaultInfo.vmkKey,
      { vaultKeyVersion: 1, expectedReleaseKekVersion: 0 }
    );

    let permittedAsset = null;
    let permittedDekKey = null;
    let permittedFile = null;
    let insuranceAsset = null;
    let insuranceDekKey = null;
    let insuranceFile = null;
    let privateExcludedAsset = null;
    let privateDekKey = null;
    let privateFile = null;
    let otherCategoryAsset = null;
    let otherCategoryDekKey = null;

    if (createVaultAssets) {
      const pWrap = await createEncryptedAssetRecordV2(
        owner.client,
        owner.userId,
        vaultInfo.vmkKey,
        {
          category: "Recovery Instructions",
          title: PERMITTED_ASSET_TITLE,
          fields: { notes: "Follow attorney estate instructions binder." },
        }
      );
      permittedAsset = pWrap.asset;
      permittedDekKey = pWrap.dekKey;
      permittedFile = await uploadEncryptedAssetFileRecordV2(
        owner.client,
        owner.userId,
        permittedAsset.id,
        permittedDekKey,
        {
          fileName: "estate_instructions.pdf",
          plaintextBytes: PERMITTED_ATTACHMENT_TEXT,
        }
      );

      const iWrap = await createEncryptedAssetRecordV2(
        owner.client,
        owner.userId,
        vaultInfo.vmkKey,
        {
          category: "Insurance",
          title: INSURANCE_ASSET_TITLE,
          fields: { provider: "Guardian Life #9001" },
        }
      );
      insuranceAsset = iWrap.asset;
      insuranceDekKey = iWrap.dekKey;
      insuranceFile = await uploadEncryptedAssetFileRecordV2(
        owner.client,
        owner.userId,
        insuranceAsset.id,
        insuranceDekKey,
        {
          fileName: "life_insurance.pdf",
          plaintextBytes: INSURANCE_ATTACHMENT_TEXT,
        }
      );

      const privWrap = await createEncryptedAssetRecordV2(
        owner.client,
        owner.userId,
        vaultInfo.vmkKey,
        {
          category: "Recovery Instructions",
          title: PRIVATE_SECRET_TITLE,
          fields: { notes: "Private owner-only secret note." },
        }
      );
      privateExcludedAsset = privWrap.asset;
      privateDekKey = privWrap.dekKey;
      privateFile = await uploadEncryptedAssetFileRecordV2(
        owner.client,
        owner.userId,
        privateExcludedAsset.id,
        privateDekKey,
        {
          fileName: "private_appendix.pdf",
          plaintextBytes: PRIVATE_ATTACHMENT_TEXT,
        }
      );

      const otherWrap = await createEncryptedAssetRecordV2(
        owner.client,
        owner.userId,
        vaultInfo.vmkKey,
        {
          category: "Bank and Financial Accounts",
          title: OTHER_CATEGORY_TITLE,
          fields: { institution: "Private Swiss Bank" },
        }
      );
      otherCategoryAsset = otherWrap.asset;
      otherCategoryDekKey = otherWrap.dekKey;
    }

    let requester = null;
    let reqContact = null;
    if (!skipExtras) {
      requester = await registerAndSignIn(
        `${prefix} Requester`,
        `${prefix}.req@example.com`
      );
      if (createShareSet) {
        await registerVerifiedRecipientKey(
          requester.client,
          requester.userId,
          accountPassword,
          "ReqKeyPass!2026"
        );
      }
      reqContact = await inviteAndAccept(owner.client, requester.client, {
        email: requester.email,
        name: requester.name,
        role: "emergency_contact",
      });
    }

    const participants = [];
    for (let i = 1; i <= needContactsCount; i += 1) {
      const pUser = await registerAndSignIn(
        `${prefix} Part${i}`,
        `${prefix}.part${i}@example.com`,
        { enableAppLock: false, fastSeed: true }
      );
      const pKey = createShareSet
        ? await registerVerifiedRecipientKey(
            pUser.client,
            pUser.userId,
            accountPassword,
            `PartKey${i}!2026`
          )
        : {};
      const pContact = await inviteAndAccept(owner.client, pUser.client, {
        email: pUser.email,
        name: pUser.name,
        role: "recovery_participant",
      });
      participants.push({
        ...pUser,
        ...pKey,
        contact: pContact,
      });
    }

    let ineligibleContactUser = null;
    let ineligibleContact = null;
    let outsider = null;

    if (!skipExtras) {
      ineligibleContactUser = await registerAndSignIn(
        `${prefix} Ineligible`,
        `${prefix}.ineligible@example.com`,
        { enableAppLock: false, fastSeed: true }
      );
      ineligibleContact = await inviteAndAccept(
        owner.client,
        ineligibleContactUser.client,
        {
          email: ineligibleContactUser.email,
          name: ineligibleContactUser.name,
          role: "trusted_contact",
        }
      );

      outsider = await registerAndSignIn(
        `${prefix} Outsider`,
        `${prefix}.outsider@example.com`,
        { enableAppLock: false, fastSeed: true }
      );
    }

    let shareSet = null;
    if (createShareSet) {
      const threshold = Math.min(3, participants.length);
      await owner.client.request("POST", "/api/auth/reauthenticate", {
        body: { password: accountPassword },
      });
      assert.equal(
        (
          await owner.client.request("PUT", "/api/recovery/configuration", {
            body: {
              requiredThreshold: threshold,
              totalParticipants: participants.length,
              participantContactIds: participants.map((p) => p.contact.id),
            },
          })
        ).status,
        200
      );

      const prepSet = await owner.client.request(
        "POST",
        "/api/recovery/share-sets/prepare",
        { body: { shareTargetType: "emergency_release_kek" } }
      );
      assert.equal(prepSet.status, 200);
      const alloc = prepSet.body.allocation;
      assert.equal(alloc.shareTargetType, "emergency_release_kek");
      assert.equal(alloc.releaseKekVersion, releaseKekInfo.releaseKekVersion);
      const rawShares = await split(
        releaseKekInfo.rawReleaseKek,
        participants.length,
        threshold
      );

      const shareEntries = [];
      for (let idx = 0; idx < participants.length; idx += 1) {
        const p = participants[idx];
        const shareIndex = idx + 1;
        const enc = await encryptShareForParticipant({
          shareBytes: rawShares[idx],
          participantPublicKeySpkiB64: p.publicKeySpkiB64,
          participantKeyFingerprint: p.keyFingerprint,
          recipientUserId: p.userId,
          vaultId: alloc.vaultId,
          ownerUserId: owner.userId,
          shareSetId: alloc.shareSetId,
          shareIndex,
          vaultKeyVersion: alloc.vaultKeyVersion,
          shareTargetType: alloc.shareTargetType,
          releaseKekVersion: alloc.releaseKekVersion,
        });
        shareEntries.push({
          trustedContactId: p.contact.id,
          shareIndex,
          recipientKeyVersion: p.recipientKeyDoc.keyVersion,
          recipientKeyFingerprint: p.keyFingerprint,
          encryptionVersion: alloc.shareTargetType === "emergency_release_kek" ? 2 : 1,
          ...enc,
        });
      }

      const createSetRes = await owner.client.request(
        "POST",
        "/api/recovery/share-sets",
        {
          body: {
            shareSetId: alloc.shareSetId,
            allocationToken: alloc.allocationToken,
            threshold,
            vaultKeyVersion: alloc.vaultKeyVersion,
            shareTargetType: "emergency_release_kek",
            releaseKekVersion: alloc.releaseKekVersion,
            shares: shareEntries,
          },
        }
      );
      assert.equal(createSetRes.status, 201);
      shareSet = createSetRes.body.shareSet;
    }

    return {
      owner,
      vaultInfo,
      releaseKekInfo,
      shareSet,
      requester: requester ? { ...requester, contact: reqContact } : null,
      participants,
      ineligibleContactUser: ineligibleContactUser
        ? {
            ...ineligibleContactUser,
            contact: ineligibleContact,
          }
        : null,
      outsider,
      assets: {
        permittedAsset,
        permittedDekKey,
        permittedFile,
        insuranceAsset,
        insuranceDekKey,
        insuranceFile,
        privateExcludedAsset,
        privateDekKey,
        privateFile,
        otherCategoryAsset,
        otherCategoryDekKey,
      },
    };
  }

  before(async () => {
    smtp = await startLocalSmtpCatcher();
    tempStorageDir = await fs.mkdtemp(path.join(os.tmpdir(), "dep-phase7-test-"));

    process.env.NODE_ENV = "test";
    process.env.SESSION_SECRET = crypto.randomBytes(32).toString("hex");
    process.env.FRONTEND_URL = "http://localhost:5173";
    process.env.WEBAUTHN_RP_ID = "localhost";
    process.env.WEBAUTHN_ORIGIN = "http://localhost:5173";
    process.env.SMTP_HOST = "127.0.0.1";
    process.env.SMTP_PORT = String(smtp.port);
    process.env.SMTP_SECURE = "false";
    process.env.SMTP_USER = "";
    process.env.SMTP_PASS = "";
    process.env.EMAIL_FROM = "Digital Estate Test <no-reply@localhost>";

    await mongoose.connect(testDbUri, { serverSelectionTimeoutMS: 5000 });
    await mongoose.connection.db.dropDatabase();
    await Promise.all([
      User.syncIndexes(),
      AppLockSettings.syncIndexes(),
      AppUnlockGrant.syncIndexes(),
      Vault.syncIndexes(),
      DigitalAsset.syncIndexes(),
      VaultFile.syncIndexes(),
      ContactInvitation.syncIndexes(),
      TrustedContact.syncIndexes(),
      RecipientPublicKey.syncIndexes(),
      RecoveryConfiguration.syncIndexes(),
      KeyShareSet.syncIndexes(),
      EncryptedKeyShare.syncIndexes(),
      TrustedContactAuditLog.syncIndexes(),
      DeadMansSwitchConfiguration.syncIndexes(),
      MissedCheckInEvent.syncIndexes(),
      EmergencyReview.syncIndexes(),
      EmergencyReviewResponse.syncIndexes(),
      NotificationDeliveryRecord.syncIndexes(),
      EmergencyAccessPolicy.syncIndexes(),
      EmergencyAccessRequest.syncIndexes(),
      EmergencyAccessDecision.syncIndexes(),
      EmergencyShareContribution.syncIndexes(),
      ensureSessionIndexes(),
    ]);

    sessionStore = MongoStore.create({
      client: mongoose.connection.getClient(),
      collectionName: "sessions",
      stringify: false,
      autoRemove: "disabled",
    });

    const app = createApp({
      sessionStore,
      vaultStorage: createLocalVaultStorage(tempStorageDir),
      rateLimitOverrides: {
        registerMax: 200,
        loginMax: 200,
        verifyEmailMax: 200,
        otpVerifyMax: 200,
        reauthMax: 200,
        contactInviteMax: 200,
        invitationRespondMax: 200,
        keyManagementMax: 200,
        securityManagementMax: 200,
        vaultMax: 400,
        vaultUploadMax: 200,
        emergencyPolicyMax: 200,
        emergencyRequestMax: 200,
        emergencyDecisionMax: 200,
        emergencyRecoveryMax: 200,
        deadMansSwitchMax: 200,
        checkInMax: 200,
        emergencyReviewMax: 200,
      },
    });

    server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;

    cachedPasswordHash = await argon2.hash(accountPassword, {
      type: argon2.argon2id,
      memoryCost: 65536,
      timeCost: 3,
      parallelism: 1,
    });

    sharedEnv = await setupOwnerCircleAndShareSet("alpha");
    sharedWrongOwnerEnv = await setupOwnerCircleAndShareSet("beta", {
      createShareSet: true,
      createVaultAssets: false,
      needContactsCount: 2,
      skipExtras: true,
    });
  });

  async function resetRequestStateForOwner(ownerUserId) {
    await Promise.all([
      EmergencyAccessRequest.deleteMany({ ownerUserId }),
      EmergencyAccessDecision.deleteMany({ ownerUserId }),
      EmergencyShareContribution.deleteMany({ ownerUserId }),
      EmergencyAssetKeyGrant.deleteMany({ ownerUserId }),
      EmergencyAccessPolicy.deleteMany({ ownerUserId }),
      DeadMansSwitchConfiguration.deleteMany({ ownerUserId }),
      MissedCheckInEvent.deleteMany({ ownerUserId }),
      EmergencyReview.deleteMany({ ownerUserId }),
      EmergencyReviewResponse.deleteMany({ ownerUserId }),
    ]);
  }

  after(async () => {
    if (server) {
      server.closeIdleConnections?.();
      await new Promise((resolve) => server.close(resolve));
    }
    if (sessionStore && typeof sessionStore.close === "function") {
      await sessionStore.close();
    }
    await mongoose.connection.dropDatabase().catch(() => {});
    await mongoose.disconnect().catch(() => {});
    if (smtp) await smtp.close();
    if (tempStorageDir) {
      await fs.rm(tempStorageDir, { recursive: true, force: true });
    }
  });

  it("enforces policy configuration rules, prevents unauthorized modification, and rejects self/duplicate/ineligible actions", async () => {
    const env = sharedEnv;
    await resetRequestStateForOwner(env.owner.userId);

    // 2. Unauthorized policy modification by contact & outsider rejected
    assert.equal(
      (
        await env.requester.client.request("GET", "/api/emergency-access/policy")
      ).status,
      200
    ); // Reads requester's OWN empty policy, never owner's
    const contactPolicyPut = await env.requester.client.request(
      "PUT",
      "/api/emergency-access/policy",
      {
        body: {
          enabled: false,
          approvalThreshold: 1,
        },
      }
    );
    // Note: requester has their own account without recent auth or can only edit their own policy,
    // never env.owner's policy! Confirm env.owner's policy remains disabled and untouched:
    const ownerPolInitial = await env.owner.client.request(
      "GET",
      "/api/emergency-access/policy"
    );
    assert.equal(ownerPolInitial.status, 200);
    assert.equal(ownerPolInitial.body.policy.enabled, false);
    assert.ok([200, 403].includes(contactPolicyPut.status));

    // Cannot bypass independent verification
    await env.owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const noVerifyRes = await env.owner.client.request(
      "PUT",
      "/api/emergency-access/policy",
      {
        body: {
          requireIndependentVerification: false,
        },
      }
    );
    assert.equal(noVerifyRes.status, 400);

    // Enabling with approvalThreshold=2 and only 2 contacts fails (requester cannot self-approve -> needs 3)
    const insufficientRes = await env.owner.client.request(
      "PUT",
      "/api/emergency-access/policy",
      {
        body: {
          enabled: true,
          approvalThreshold: 2,
          eligibleContactIds: [
            env.requester.contact.id,
            env.participants[0].contact.id,
          ],
        },
      }
    );
    assert.equal(insufficientRes.status, 400);
    assert.equal(insufficientRes.body.code, "INSUFFICIENT_ELIGIBLE_CONTACTS");

    // Disabled policy rejects emergency request creation
    assert.equal(
      (
        await env.requester.client.request(
          "POST",
          "/api/emergency-access/requests",
          {
            body: {
              ownerUserId: env.owner.userId,
              claimedEmergencyType: "incapacity",
              reason: "Emergency request while policy still disabled.",
            },
          }
        )
      ).status,
      403
    );

    // 1. Valid policy creation/update with separate approval threshold (2) from Shamir (3-of-5)
    const updatePolRes = await env.owner.client.request(
      "PUT",
      "/api/emergency-access/policy",
      {
        body: {
          enabled: true,
          eligibleContactIds: [
            env.requester.contact.id,
            ...env.participants.slice(0, 2).map((p) => p.contact.id),
          ],
          designatedVerifierContactIds: [env.participants[2].contact.id],
          approvalThreshold: 2,
          waitingPeriodDays: 7,
          allowDuplicateActiveRequests: false,
          releaseScope: {
            mode: "selected_categories",
            allowedCategories: ["Recovery Instructions"],
            excludedAssetIds: [env.assets.privateExcludedAsset.id],
          },
          recoveryInstructions:
            "Use Estate Binder Shelf 2 for probate counsel details.",
        },
      }
    );
    assert.equal(updatePolRes.status, 200);
    assert.equal(updatePolRes.body.policy.enabled, true);
    assert.equal(updatePolRes.body.policy.approvalThreshold, 2);

    // 5. Ineligible contact & unrelated outsider rejected when requesting
    assert.equal(
      (
        await env.ineligibleContactUser.client.request(
          "POST",
          "/api/emergency-access/requests",
          {
            body: {
              ownerUserId: env.owner.userId,
              claimedEmergencyType: "incapacity",
              reason: "Ineligible contact attempt must be rejected.",
            },
          }
        )
      ).status,
      403
    );
    assert.equal(
      (
        await env.outsider.client.request(
          "POST",
          "/api/emergency-access/requests",
          {
            body: {
              ownerUserId: env.owner.userId,
              claimedEmergencyType: "death",
              reason: "Unrelated outsider attempt must be rejected.",
            },
          }
        )
      ).status,
      403
    );

    // 3 & 4. Valid request + concurrent duplicate rejection
    smtp.clear();
    const idem = `idem_race_${Date.now()}`;
    const [r1, r2] = await Promise.all([
      env.requester.client.request("POST", "/api/emergency-access/requests", {
        body: {
          ownerUserId: env.owner.userId,
          claimedEmergencyType: "incapacity",
          reason: "Owner unresponsive following medical emergency notice.",
          supportingInfo: "Family hospital admission reference #A-771.",
          idempotencyKey: idem,
        },
      }),
      env.requester.client.request("POST", "/api/emergency-access/requests", {
        body: {
          ownerUserId: env.owner.userId,
          claimedEmergencyType: "incapacity",
          reason: "Concurrent duplicate request submission test.",
        },
      }),
    ]);

    const statuses = [r1.status, r2.status].sort((a, b) => a - b);
    assert.deepEqual(statuses, [201, 409]);
    const activeReq = (r1.status === 201 ? r1 : r2).body.request;
    assert.equal(activeReq.status, "pending_review");
    assert.equal(activeReq.verification.status, "pending");

    // 6. Requester self-verification and self-approval strictly rejected
    const selfVerify = await env.requester.client.request(
      "POST",
      `/api/emergency-access/requests/${activeReq.id}/verification`,
      {
        body: {
          method: "manual_document_review",
          outcome: "passed",
          evidenceSummary: "Attempting self-verification should fail.",
        },
      }
    );
    assert.equal(selfVerify.status, 403);
    assert.equal(selfVerify.body.code, "SELF_VERIFICATION_FORBIDDEN");

    const selfApprove = await env.requester.client.request(
      "POST",
      `/api/emergency-access/requests/${activeReq.id}/decisions`,
      {
        body: { decision: "approve", reason: "Self approval attempt" },
      }
    );
    assert.equal(selfApprove.status, 403);
    assert.equal(selfApprove.body.code, "SELF_APPROVAL_FORBIDDEN");

    // 7. Concurrent duplicate contact approval rejection (race protection)
    const [d1, d2] = await Promise.all([
      env.participants[0].client.request(
        "POST",
        `/api/emergency-access/requests/${activeReq.id}/decisions`,
        { body: { decision: "approve", reason: "Concurrent approve 1" } }
      ),
      env.participants[0].client.request(
        "POST",
        `/api/emergency-access/requests/${activeReq.id}/decisions`,
        { body: { decision: "approve", reason: "Concurrent approve 2" } }
      ),
    ]);
    assert.deepEqual([d1.status, d2.status].sort((a, b) => a - b), [200, 409]);
  });

  it("enforces Dead-Man's Switch decoupling, independent verification failure, owner cancellation, disputes, and delayed scheduler safety", async () => {
    const env = sharedEnv;
    await resetRequestStateForOwner(env.owner.userId);

    await env.owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    assert.equal(
      (
        await env.owner.client.request("PUT", "/api/emergency-access/policy", {
          body: {
            enabled: true,
            eligibleContactIds: [
              env.requester.contact.id,
              env.participants[0].contact.id,
              env.participants[1].contact.id,
            ],
            designatedVerifierContactIds: [env.participants[2].contact.id],
            approvalThreshold: 2,
            waitingPeriodDays: 7,
            allowDuplicateActiveRequests: false,
            releaseScope: {
              mode: "selected_categories",
              allowedCategories: ["Recovery Instructions"],
            },
          },
        })
      ).status,
      200
    );

    // 9A. Prove Dead-Man's Switch missed check-in & acknowledged EmergencyReview NEVER verifies or unlocks emergency access
    assert.equal(
      (await env.owner.client.request("POST", "/api/dead-mans-switch/enable"))
        .status,
      200
    );
    const pastTime = new Date(Date.now() - 40 * MS_PER_DAY);
    await DeadMansSwitchConfiguration.updateOne(
      { ownerUserId: env.owner.userId },
      { $set: { nextCheckInDueAt: pastTime } }
    );
    await runDeadMansSwitchTick({
      now: new Date(pastTime.getTime() + 1000),
    });
    await runDeadMansSwitchTick({
      now: new Date(pastTime.getTime() + 20 * MS_PER_DAY),
    });
    const dmsReviews = await EmergencyReview.find({
      ownerUserId: env.owner.userId,
    });
    assert.equal(dmsReviews.length, 1);

    // Acknowledge EmergencyReview as emergency contact
    assert.equal(
      (
        await env.requester.client.request(
          "POST",
          `/api/emergency-reviews/${dmsReviews[0]._id}/respond`,
          { body: { responseType: "acknowledged", note: "Review ack" } }
        )
      ).status,
      200
    );

    // Submit EmergencyAccessRequest — still starts strictly pending_review / verification pending!
    const req1Res = await env.requester.client.request(
      "POST",
      "/api/emergency-access/requests",
      {
        body: {
          ownerUserId: env.owner.userId,
          claimedEmergencyType: "incapacity",
          reason: "Dead man's switch alert noticed by contact.",
        },
      }
    );
    assert.equal(req1Res.status, 201);
    const req1 = req1Res.body.request;
    assert.equal(req1.verification.status, "pending");
    assert.ok(req1.linkedEmergencyReviewId);

    // Both approvals pass threshold, YET waiting period does NOT start without independent verification!
    assert.equal(
      (
        await env.participants[0].client.request(
          "POST",
          `/api/emergency-access/requests/${req1.id}/decisions`,
          { body: { decision: "approve" } }
        )
      ).status,
      200
    );
    const secondApprove = await env.participants[1].client.request(
      "POST",
      `/api/emergency-access/requests/${req1.id}/decisions`,
      { body: { decision: "approve" } }
    );
    assert.equal(secondApprove.status, 200);
    assert.equal(secondApprove.body.request.status, "pending_review");
    assert.equal(
      (
        await env.participants[0].client.request(
          "GET",
          `/api/emergency-access/requests/${req1.id}/recovery/my-share`
        )
      ).status,
      403
    );

    // 9B. Non-designated verifier rejected, designated verifier marks FAILED -> rejects request
    assert.equal(
      (
        await env.participants[0].client.request(
          "POST",
          `/api/emergency-access/requests/${req1.id}/verification`,
          {
            body: {
              method: "manual_document_review",
              outcome: "passed",
              evidenceSummary: "Non-designated verifier cannot pass check.",
            },
          }
        )
      ).status,
      403
    );
    const failVerifyRes = await env.participants[2].client.request(
      "POST",
      `/api/emergency-access/requests/${req1.id}/verification`,
      {
        body: {
          method: "manual_document_review",
          outcome: "failed",
          evidenceSummary: "Confirmed owner contacted bank directly today.",
        },
      }
    );
    assert.equal(failVerifyRes.status, 200);
    assert.equal(failVerifyRes.body.request.status, "rejected");

    // 11. New request -> verified + approved -> waiting_period -> owner cancels -> delayed tick cannot reactivate!
    const req2Res = await env.requester.client.request(
      "POST",
      "/api/emergency-access/requests",
      {
        body: {
          ownerUserId: env.owner.userId,
          claimedEmergencyType: "incapacity",
          reason: "Second request verifying owner cancellation safeguard.",
        },
      }
    );
    assert.equal(req2Res.status, 201);
    const req2 = req2Res.body.request;

    await env.participants[2].client.request(
      "POST",
      `/api/emergency-access/requests/${req2.id}/verification`,
      {
        body: {
          method: "trusted_verifier_review",
          outcome: "passed",
          evidenceSummary: "Spoke with family counsel notice #202.",
        },
      }
    );
    await env.participants[0].client.request(
      "POST",
      `/api/emergency-access/requests/${req2.id}/decisions`,
      { body: { decision: "approve" } }
    );
    const waitingRes = await env.participants[1].client.request(
      "POST",
      `/api/emergency-access/requests/${req2.id}/decisions`,
      { body: { decision: "approve" } }
    );
    assert.equal(waitingRes.body.request.status, "waiting_period");

    // Before waiting ends, recovery is strictly blocked
    assert.equal(
      (
        await env.participants[0].client.request(
          "GET",
          `/api/emergency-access/requests/${req2.id}/recovery/my-share`
        )
      ).status,
      403
    );

    // Owner cancels cleanly
    await env.owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const cancelRes = await env.owner.client.request(
      "POST",
      `/api/emergency-access/requests/${req2.id}/cancel`,
      { body: { reason: "I am healthy and travelling." } }
    );
    assert.equal(cancelRes.status, 200);
    assert.equal(cancelRes.body.request.status, "cancelled");

    // Simulate future scheduler sweep 30 days later — cancelled request MUST remain cancelled!
    await runEmergencyAccessTick({
      now: new Date(Date.now() + 30 * MS_PER_DAY),
    });
    const req2Reloaded = await EmergencyAccessRequest.findById(req2.id);
    assert.equal(req2Reloaded.status, "cancelled");
    assert.equal(
      (
        await env.participants[0].client.request(
          "GET",
          `/api/emergency-access/requests/${req2.id}/recovery/my-share`
        )
      ).status,
      409
    );

    // 12. Disputed request stops active recovery workflow
    const req3Res = await env.requester.client.request(
      "POST",
      "/api/emergency-access/requests",
      {
        body: {
          ownerUserId: env.owner.userId,
          claimedEmergencyType: "death",
          reason: "Third request verifying suspicious flag/dispute lock.",
        },
      }
    );
    assert.equal(req3Res.status, 201);
    const req3 = req3Res.body.request;
    const disputeRes = await env.participants[1].client.request(
      "POST",
      `/api/emergency-access/requests/${req3.id}/dispute`,
      { body: { reason: "Conflicting caller claim looks suspicious." } }
    );
    assert.equal(disputeRes.status, 200);
    assert.equal(disputeRes.body.request.status, "disputed");
    assert.equal(
      (
        await env.participants[0].client.request(
          "GET",
          `/api/emergency-access/requests/${req3.id}/recovery/my-share`
        )
      ).status,
      409
    );
  });

  it("rejects revoked/wrong-owner shares, enforces full waiting + Shamir 3-of-5 recovery, filters private assets, audits everything, and leaks zero secrets", async () => {
    const envA = sharedEnv;
    const envB = sharedWrongOwnerEnv;
    await resetRequestStateForOwner(envA.owner.userId);

    await envA.owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
      assert.equal(
        (
          await envA.owner.client.request("PUT", "/api/emergency-access/policy", {
            body: {
              enabled: true,
              eligibleContactIds: [
                envA.requester.contact.id,
                ...envA.participants.map((p) => p.contact.id),
              ],
              designatedVerifierContactIds: [envA.participants[4].contact.id],
              approvalThreshold: 2,
              waitingPeriodDays: 7,
              releaseScope: {
                mode: "selected_categories",
                allowedCategories: ["Recovery Instructions", "Insurance"],
                excludedAssetIds: [envA.assets.privateExcludedAsset.id],
              },
              recoveryInstructions:
                "Call Estate Counsel LLP (ext 401) for physical vault access.",
            },
          })
        ).status,
        200
      );

      const overviewAfterPol = await envA.owner.client.request(
        "GET",
        "/api/emergency-access/policy"
      );
      assert.equal(overviewAfterPol.status, 200);
      const currentPolVer = overviewAfterPol.body.policy.policyVersion;

      // Sync DEK grants strictly for the two permitted v2 assets
      const permittedPairs = [
        [envA.assets.permittedAsset, envA.assets.permittedDekKey],
        [envA.assets.insuranceAsset, envA.assets.insuranceDekKey],
      ];
      const grantsToSync = [];
      for (const [assetObj, dekKey] of permittedPairs) {
        grantsToSync.push(
          await wrapAssetDekForEmergencyGrantClient({
            dekKey,
            releaseKek: envA.releaseKekInfo.releaseKek,
            ownerUserId: envA.owner.userId,
            assetId: assetObj.id,
            releaseKekVersion: envA.releaseKekInfo.releaseKekVersion,
            policyVersion: currentPolVer,
            dekVersion: assetObj.dekVersion || 1,
          })
        );
      }

      // Server MUST reject creating a grant for an excluded/non-permitted asset!
      const badExcludedGrantAttempt = await envA.owner.client.request(
        "POST",
        "/api/emergency-access/grants/sync",
        {
          body: {
            releaseKekVersion: envA.releaseKekInfo.releaseKekVersion,
            policyVersion: currentPolVer,
            grants: [
              ...grantsToSync,
              await wrapAssetDekForEmergencyGrantClient({
                dekKey: envA.assets.privateDekKey,
                releaseKek: envA.releaseKekInfo.releaseKek,
                ownerUserId: envA.owner.userId,
                assetId: envA.assets.privateExcludedAsset.id,
                releaseKekVersion: envA.releaseKekInfo.releaseKekVersion,
                policyVersion: currentPolVer,
              }),
            ],
          },
        }
      );
      assert.equal(badExcludedGrantAttempt.status, 400);
      assert.equal(
        badExcludedGrantAttempt.body.code,
        "GRANT_FOR_EXCLUDED_ASSET_FORBIDDEN"
      );

      assert.equal(
        (
          await envA.owner.client.request("POST", "/api/emergency-access/grants/sync", {
            body: {
              releaseKekVersion: envA.releaseKekInfo.releaseKekVersion,
              policyVersion: currentPolVer,
              grants: grantsToSync,
            },
          })
        ).status,
        200
      );

    const createReq = await envA.requester.client.request(
      "POST",
      "/api/emergency-access/requests",
      {
        body: {
          ownerUserId: envA.owner.userId,
          claimedEmergencyType: "incapacity",
          reason: "Confirmed long-term medical incapacitation; attorney notified.",
        },
      }
    );
    assert.equal(createReq.status, 201);
    const reqId = createReq.body.request.id;

    // Independent verification PASSES + 2 distinct approvals -> enters waiting period
    assert.equal(
      (
        await envA.participants[4].client.request(
          "POST",
          `/api/emergency-access/requests/${reqId}/verification`,
          {
            body: {
              method: "legal_notice_review",
              outcome: "passed",
              evidenceSummary: "Verified physician incapacity letter reference #8812.",
            },
          }
        )
      ).status,
      200
    );
    assert.equal(
      (
        await envA.participants[0].client.request(
          "POST",
          `/api/emergency-access/requests/${reqId}/decisions`,
          { body: { decision: "approve" } }
        )
      ).status,
      200
    );
    const quorumRes = await envA.participants[1].client.request(
      "POST",
      `/api/emergency-access/requests/${reqId}/decisions`,
      { body: { decision: "approve" } }
    );
    assert.equal(quorumRes.status, 200);
    assert.equal(quorumRes.body.request.status, "waiting_period");

    // 10. Waiting period blocked before expiry even after approvals & verification
    assert.equal(
      (
        await envA.participants[0].client.request(
          "GET",
          `/api/emergency-access/requests/${reqId}/recovery/my-share`
        )
      ).status,
      403
    );

    // 13. Advance waitingPeriodEndsAt past current server time cleanly & let scheduler tick authorize recovery
    const simulatedPastStart = new Date(Date.now() - 8 * MS_PER_DAY);
    const simulatedPastEnd = new Date(Date.now() - 5 * 60 * 1000);
    await EmergencyAccessRequest.updateOne(
      { _id: reqId },
      {
        $set: {
          waitingPeriodStartedAt: simulatedPastStart,
          waitingPeriodEndsAt: simulatedPastEnd,
        },
      }
    );
    await runEmergencyAccessTick({ now: new Date() });
    const detailAfterWait = await envA.requester.client.request(
      "GET",
      `/api/emergency-access/requests/${reqId}`
    );
    assert.equal(detailAfterWait.status, 200);
    assert.equal(detailAfterWait.body.request.status, "recovery_authorized");

    // 14. Wrong-owner share (participant 0 from envB tries contributing envB's share into envA's request)
    const p0BSharesRes = await envB.participants[0].client.request(
      "GET",
      "/api/recovery/shares/my"
    );
    assert.equal(p0BSharesRes.status, 200);
    const wrongOwnerShareDoc = p0BSharesRes.body.shares[0];

    const myShareA0 = await envA.participants[0].client.request(
      "GET",
      `/api/emergency-access/requests/${reqId}/recovery/my-share`
    );
    assert.equal(myShareA0.status, 200);
    const targetRequesterInfo = myShareA0.body.eligibleTargetRecipients.find(
      (t) => t.userId === envA.requester.userId
    );
    assert.ok(targetRequesterInfo);

    const wrongContribPayload = await createContributionCipher({
      requestId: reqId,
      sourceShareDoc: wrongOwnerShareDoc,
      contributorPrivateKey: envB.participants[0].privateKey,
      targetRecipient: targetRequesterInfo,
    });
    const wrongOwnerAttempt = await envA.participants[0].client.request(
      "POST",
      `/api/emergency-access/requests/${reqId}/recovery/contribute`,
      { body: wrongContribPayload }
    );
    assert.equal(wrongOwnerAttempt.status, 403);
    assert.equal(wrongOwnerAttempt.body.code, "WRONG_OWNER_SHARE_REJECTED");

    // 15 & 16. Shamir 3-of-5 recovery + insufficient (<3) rejection + duplicate share rejection
    const c0 = await createContributionCipher({
      requestId: reqId,
      sourceShareDoc: myShareA0.body.myShare,
      contributorPrivateKey: envA.participants[0].privateKey,
      targetRecipient: targetRequesterInfo,
    });
    assert.equal(
      (
        await envA.participants[0].client.request(
          "POST",
          `/api/emergency-access/requests/${reqId}/recovery/contribute`,
          { body: c0 }
        )
      ).status,
      201
    );

    // Same participant cannot contribute twice (race/multi-share guard)
    const [dupA, dupB] = await Promise.all([
      envA.participants[0].client.request(
        "POST",
        `/api/emergency-access/requests/${reqId}/recovery/contribute`,
        { body: c0 }
      ),
      envA.participants[0].client.request(
        "POST",
        `/api/emergency-access/requests/${reqId}/recovery/contribute`,
        { body: c0 }
      ),
    ]);
    assert.equal(dupA.status, 409);
    assert.equal(dupB.status, 409);

    // Contribute 2nd share (only 2/3 -> unlock-package strictly rejected!)
    const myShareA1 = await envA.participants[1].client.request(
      "GET",
      `/api/emergency-access/requests/${reqId}/recovery/my-share`
    );
    assert.equal(
      (
        await envA.participants[1].client.request(
          "POST",
          `/api/emergency-access/requests/${reqId}/recovery/contribute`,
          {
            body: await createContributionCipher({
              requestId: reqId,
              sourceShareDoc: myShareA1.body.myShare,
              contributorPrivateKey: envA.participants[1].privateKey,
              targetRecipient: targetRequesterInfo,
            }),
          }
        )
      ).status,
      201
    );
    const belowThresholdUnlock = await envA.requester.client.request(
      "POST",
      `/api/emergency-access/requests/${reqId}/recovery/unlock-package`
    );
    assert.equal(belowThresholdUnlock.status, 403);
    assert.equal(belowThresholdUnlock.body.code, "INSUFFICIENT_RECOVERY_SHARES");

    // Contribute 3rd share -> threshold 3-of-5 reached!
    const myShareA2 = await envA.participants[2].client.request(
      "GET",
      `/api/emergency-access/requests/${reqId}/recovery/my-share`
    );
    assert.equal(
      (
        await envA.participants[2].client.request(
          "POST",
          `/api/emergency-access/requests/${reqId}/recovery/contribute`,
          {
            body: await createContributionCipher({
              requestId: reqId,
              sourceShareDoc: myShareA2.body.myShare,
              contributorPrivateKey: envA.participants[2].privateKey,
              targetRecipient: targetRequesterInfo,
            }),
          }
        )
      ).status,
      201
    );

    // Unrelated / ineligible accounts remain strictly rejected from recovery endpoints!
    assert.equal(
      (
        await envA.outsider.client.request(
          "POST",
          `/api/emergency-access/requests/${reqId}/recovery/unlock-package`
        )
      ).status,
      403
    );
    assert.equal(
      (
        await envA.ineligibleContactUser.client.request(
          "POST",
          `/api/emergency-access/requests/${reqId}/recovery/unlock-package`
        )
      ).status,
      403
    );

    // Authorized recipient retrieves policy-filtered recovery package -> reconstructs ReleaseKEK (NOT global VMK)
    const pkgRes = await envA.requester.client.request(
      "POST",
      `/api/emergency-access/requests/${reqId}/recovery/unlock-package`
    );
    assert.equal(pkgRes.status, 200);
    assert.equal(pkgRes.body.shareSet.shareTargetType, "emergency_release_kek");
    assert.equal(pkgRes.body.permittedGrants.length, 2);
    assert.equal(pkgRes.body.permittedAssets.length, 2);
    assert.equal(pkgRes.body.policyReleaseSummary.privateWithheldCount, 2);

    // Owner global DEK wrappers must NEVER appear on emergency recovery asset payloads
    for (const returnedAsset of pkgRes.body.permittedAssets) {
      assert.equal(returnedAsset.ownerWrappedDek, undefined);
      assert.equal(returnedAsset.ownerDekIv, undefined);
    }

    // Confirm excluded/private asset and other-category asset NEVER appeared in permittedAssets or permittedGrants
    const returnedAssetIds = new Set(
      pkgRes.body.permittedAssets.map((a) => a.id)
    );
    const returnedGrantIds = new Set(
      pkgRes.body.permittedGrants.map((g) => g.assetId)
    );
    assert.equal(returnedAssetIds.has(envA.assets.permittedAsset.id), true);
    assert.equal(returnedAssetIds.has(envA.assets.insuranceAsset.id), true);
    assert.equal(returnedAssetIds.has(envA.assets.privateExcludedAsset.id), false);
    assert.equal(returnedAssetIds.has(envA.assets.otherCategoryAsset.id), false);
    assert.equal(returnedGrantIds.has(envA.assets.privateExcludedAsset.id), false);
    assert.equal(returnedGrantIds.has(envA.assets.otherCategoryAsset.id), false);

    // Unwrap requester's private key & run Shamir combine -> reconstruct exact ReleaseKEK (NOT VMK!)
    const requesterKeyEntry = await RecipientPublicKey.findOne({
      userId: envA.requester.userId,
      status: "active",
    });
    const kek = await deriveArgon2WrappingKey(
      "ReqKeyPass!2026",
      Buffer.from(requesterKeyEntry.wrappingSalt, "base64")
    );
    const reqPrivKey = await subtle.unwrapKey(
      "pkcs8",
      Buffer.from(requesterKeyEntry.wrappedPrivateKey, "base64"),
      kek,
      {
        name: "AES-GCM",
        iv: Buffer.from(requesterKeyEntry.wrappingIV, "base64"),
        additionalData: Buffer.from(
          `DEP-RECIPIENT-PRIVKEY-v1|${envA.requester.userId}|${requesterKeyEntry.keyVersion}|${requesterKeyEntry.keyFingerprint}`,
          "utf8"
        ),
      },
      { name: "ECDH", namedCurve: "P-256" },
      false,
      ["deriveBits"]
    );

    const { rawKey: combinedReleaseKekBytes, key: recoveredReleaseKek } =
      await combineContributionsClient({
        contributions: pkgRes.body.contributions,
        targetPrivateKey: reqPrivKey,
        threshold: pkgRes.body.shareSet.threshold,
        shareTargetType: "emergency_release_kek",
        releaseKekVersion: pkgRes.body.shareSet.releaseKekVersion,
      });
    assert.deepEqual(
      Buffer.from(combinedReleaseKekBytes),
      Buffer.from(envA.releaseKekInfo.rawReleaseKek)
    );
    assert.notDeepEqual(
      Buffer.from(combinedReleaseKekBytes),
      Buffer.from(envA.vaultInfo.rawVmk)
    );

    const grantByAssetId = new Map(
      pkgRes.body.permittedGrants.map((g) => [g.assetId, g])
    );
    const recoveredPermittedDek = await unwrapAssetDekFromEmergencyGrantClient({
      grant: grantByAssetId.get(envA.assets.permittedAsset.id),
      releaseKek: recoveredReleaseKek,
    });
    const assetRec = pkgRes.body.permittedAssets.find(
      (a) => a.id === envA.assets.permittedAsset.id
    );
    assert.equal(
      await decryptTitleAuto({
        key: recoveredPermittedDek,
        asset: assetRec,
        ownerUserId: pkgRes.body.ownerUserId,
      }),
      PERMITTED_ASSET_TITLE
    );

    const recoveredInsuranceDek = await unwrapAssetDekFromEmergencyGrantClient({
      grant: grantByAssetId.get(envA.assets.insuranceAsset.id),
      releaseKek: recoveredReleaseKek,
    });
    const insRec = pkgRes.body.permittedAssets.find(
      (a) => a.id === envA.assets.insuranceAsset.id
    );
    assert.equal(
      await decryptTitleAuto({
        key: recoveredInsuranceDek,
        asset: insRec,
        ownerUserId: pkgRes.body.ownerUserId,
      }),
      INSURANCE_ASSET_TITLE
    );

    // CRYPTOGRAPHIC ASSET ISOLATION PROOF:
    // Even with full DB ciphertext + ownerWrappedDek, ReleaseKEK CANNOT unwrap or decrypt excluded assets!
    const rawExcludedAsset = await DigitalAsset.findById(
      envA.assets.privateExcludedAsset.id
    );
    const rawOtherCatAsset = await DigitalAsset.findById(
      envA.assets.otherCategoryAsset.id
    );
    assert.equal(
      await EmergencyAssetKeyGrant.exists({
        ownerUserId: envA.owner.userId,
        assetId: rawExcludedAsset._id,
        status: "active",
      }),
      null
    );
    assert.equal(
      await EmergencyAssetKeyGrant.exists({
        ownerUserId: envA.owner.userId,
        assetId: rawOtherCatAsset._id,
        status: "active",
      }),
      null
    );

    await assert.rejects(() =>
      subtle.unwrapKey(
        "raw",
        Buffer.from(rawExcludedAsset.ownerWrappedDek, "base64"),
        recoveredReleaseKek,
        {
          name: "AES-GCM",
          iv: Buffer.from(rawExcludedAsset.ownerDekIv, "base64"),
          additionalData: Buffer.from(
            `DEP-OWNER-DEK-v1|${envA.owner.userId}|${rawExcludedAsset._id}|${rawExcludedAsset.dekVersion}|${rawExcludedAsset.ownerDekVaultKeyVersion}`,
            "utf8"
          ),
        },
        { name: "AES-GCM", length: 256 },
        false,
        ["decrypt"]
      )
    );
    await assert.rejects(() =>
      decryptTitleAuto({
        key: recoveredPermittedDek,
        asset: { ...rawExcludedAsset.toSafeObject(), id: String(rawExcludedAsset._id) },
        ownerUserId: envA.owner.userId,
      })
    );

    // Owner using global VMK decrypts BOTH permitted AND excluded assets cleanly!
    const ownerExcludedDek = await unwrapOwnerDekForClient({
      asset: { ...rawExcludedAsset.toSafeObject(), id: String(rawExcludedAsset._id) },
      vmkKey: envA.vaultInfo.vmkKey,
      userId: envA.owner.userId,
    });
    assert.equal(
      await decryptTitleAuto({
        key: ownerExcludedDek,
        asset: { ...rawExcludedAsset.toSafeObject(), id: String(rawExcludedAsset._id) },
        ownerUserId: envA.owner.userId,
      }),
      PRIVATE_SECRET_TITLE
    );

    // Download & decrypt permitted file using permitted DEK (NOT global VMK)
    const permFileDownload = await envA.requester.client.request(
      "GET",
      `/api/emergency-access/requests/${reqId}/vault/assets/${envA.assets.permittedAsset.id}/files/${envA.assets.permittedFile.id}`
    );
    assert.equal(permFileDownload.status, 200);
    const decFile = await decryptFileAuto({
      key: recoveredPermittedDek,
      fileMeta: envA.assets.permittedFile,
      buffer: permFileDownload.body,
      ownerUserId: pkgRes.body.ownerUserId,
      assetId: envA.assets.permittedAsset.id,
    });
    assert.deepEqual(Buffer.from(decFile), PERMITTED_ATTACHMENT_TEXT);

    // Download & decrypt insurance file using insurance DEK (NOT global VMK)
    const insFileDownload = await envA.requester.client.request(
      "GET",
      `/api/emergency-access/requests/${reqId}/vault/assets/${envA.assets.insuranceAsset.id}/files/${envA.assets.insuranceFile.id}`
    );
    assert.equal(insFileDownload.status, 200);
    const decInsFile = await decryptFileAuto({
      key: recoveredInsuranceDek,
      fileMeta: envA.assets.insuranceFile,
      buffer: insFileDownload.body,
      ownerUserId: pkgRes.body.ownerUserId,
      assetId: envA.assets.insuranceAsset.id,
    });
    assert.deepEqual(Buffer.from(decInsFile), INSURANCE_ATTACHMENT_TEXT);

    // Direct attempt to download excluded/private asset file MUST fail 403!
    const privFileAttempt = await envA.requester.client.request(
      "GET",
      `/api/emergency-access/requests/${reqId}/vault/assets/${envA.assets.privateExcludedAsset.id}/files/${envA.assets.privateFile.id}`
    );
    assert.equal(privFileAttempt.status, 403);
    assert.equal(privFileAttempt.body.code, "ASSET_NOT_PERMITTED_BY_POLICY");

    // 13 (part 2). Revoking active share set invalidates bound recovery immediately!
    await envA.owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    assert.equal(
      (
        await envA.owner.client.request(
          "POST",
          `/api/recovery/share-sets/${envA.shareSet.id}/revoke`
        )
      ).status,
      200
    );
    const postRevokeUnlock = await envA.requester.client.request(
      "POST",
      `/api/emergency-access/requests/${reqId}/recovery/unlock-package`
    );
    assert.equal(postRevokeUnlock.status, 409);

    const postRevokeContribute = await envA.participants[3].client.request(
      "POST",
      `/api/emergency-access/requests/${reqId}/recovery/contribute`,
      { body: c0 }
    );
    assert.equal(postRevokeContribute.status, 409);

    // 17 & 18. Audit logs + zero secret leakage audit (DB, API, emails)
    const auditTypes = new Set(
      (
        await TrustedContactAuditLog.find({ ownerUserId: envA.owner.userId })
      ).map((l) => l.eventType)
    );
    for (const expectedEvent of [
      "EMERGENCY_POLICY_UPDATED",
      "EMERGENCY_REQUEST_CREATED",
      "EMERGENCY_REQUEST_VERIFIED",
      "EMERGENCY_REQUEST_APPROVED",
      "EMERGENCY_WAITING_PERIOD_STARTED",
      "EMERGENCY_WAITING_PERIOD_COMPLETED",
      "EMERGENCY_RECOVERY_AUTHORIZED",
      "EMERGENCY_SHARE_CONTRIBUTED",
      "EMERGENCY_VAULT_ACCESSED",
    ]) {
      assert.ok(auditTypes.has(expectedEvent), `Missing audit event: ${expectedEvent}`);
    }

    const vmkHex = Buffer.from(envA.vaultInfo.rawVmk).toString("hex");
    const vmkB64 = Buffer.from(envA.vaultInfo.rawVmk).toString("base64");
    const relKekB64 = Buffer.from(envA.releaseKekInfo.rawReleaseKek).toString("base64");
    const allEmailDump = smtp.messages.map((m) => m.raw).join("\n");
    assert.equal(allEmailDump.includes(vmkHex), false);
    assert.equal(allEmailDump.includes(vmkB64), false);
    assert.equal(allEmailDump.includes(relKekB64), false);
    assert.equal(allEmailDump.includes(vmkPassphrase), false);
    assert.equal(allEmailDump.includes(PRIVATE_SECRET_TITLE), false);
    assert.equal(allEmailDump.includes(PERMITTED_ASSET_TITLE), false);

    const dbRequestsText = JSON.stringify(
      await EmergencyAccessRequest.find({ ownerUserId: envA.owner.userId }).lean()
    );
    const dbContribsText = JSON.stringify(
      await EmergencyShareContribution.find({
        ownerUserId: envA.owner.userId,
      }).lean()
    );
    const dbGrantsText = JSON.stringify(
      await EmergencyAssetKeyGrant.find({
        ownerUserId: envA.owner.userId,
      }).lean()
    );
    assert.equal(dbRequestsText.includes(vmkB64), false);
    assert.equal(dbRequestsText.includes(relKekB64), false);
    assert.equal(dbContribsText.includes(vmkB64), false);
    assert.equal(dbContribsText.includes(relKekB64), false);
    assert.equal(dbContribsText.includes(PRIVATE_SECRET_TITLE), false);
    assert.equal(dbGrantsText.includes(vmkB64), false);
    assert.equal(dbGrantsText.includes(relKekB64), false);
    assert.equal(dbGrantsText.includes(PRIVATE_SECRET_TITLE), false);
  });

  it("enforces simultaneous dual-request isolation, Audit Findings 2-4 re-evaluation & waiting extension, ReleaseKEK rotation on exclusion, superseded shares, and contact removal", async () => {
    const env = sharedEnv;
    await resetRequestStateForOwner(env.owner.userId);

    async function regenerateActiveShareSet(
      participantsSubset = env.participants,
      {
        rawReleaseKek = env.releaseKekInfo.rawReleaseKek,
        releaseKekVersion = env.releaseKekInfo.releaseKekVersion,
      } = {}
    ) {
      const threshold = Math.min(3, participantsSubset.length);
      await env.owner.client.request("POST", "/api/auth/reauthenticate", {
        body: { password: accountPassword },
      });
      assert.equal(
        (
          await env.owner.client.request("PUT", "/api/recovery/configuration", {
            body: {
              requiredThreshold: threshold,
              totalParticipants: participantsSubset.length,
              participantContactIds: participantsSubset.map((p) => p.contact.id),
            },
          })
        ).status,
        200
      );
      const prepSet = await env.owner.client.request(
        "POST",
        "/api/recovery/share-sets/prepare",
        { body: { shareTargetType: "emergency_release_kek" } }
      );
      assert.equal(prepSet.status, 200);
      const alloc = prepSet.body.allocation;
      assert.equal(alloc.releaseKekVersion, releaseKekVersion);
      const rawShares = await split(
        rawReleaseKek,
        participantsSubset.length,
        threshold
      );
      const shareEntries = [];
      for (let idx = 0; idx < participantsSubset.length; idx += 1) {
        const p = participantsSubset[idx];
        const shareIndex = idx + 1;
        const enc = await encryptShareForParticipant({
          shareBytes: rawShares[idx],
          participantPublicKeySpkiB64: p.publicKeySpkiB64,
          participantKeyFingerprint: p.keyFingerprint,
          recipientUserId: p.userId,
          vaultId: alloc.vaultId,
          ownerUserId: env.owner.userId,
          shareSetId: alloc.shareSetId,
          shareIndex,
          vaultKeyVersion: alloc.vaultKeyVersion,
          shareTargetType: alloc.shareTargetType,
          releaseKekVersion: alloc.releaseKekVersion,
        });
        shareEntries.push({
          trustedContactId: p.contact.id,
          shareIndex,
          recipientKeyVersion: p.recipientKeyDoc.keyVersion,
          recipientKeyFingerprint: p.keyFingerprint,
          encryptionVersion: alloc.shareTargetType === "emergency_release_kek" ? 2 : 1,
          ...enc,
        });
      }
      const created = await env.owner.client.request(
        "POST",
        "/api/recovery/share-sets",
        {
          body: {
            shareSetId: alloc.shareSetId,
            allocationToken: alloc.allocationToken,
            threshold,
            vaultKeyVersion: alloc.vaultKeyVersion,
            shareTargetType: "emergency_release_kek",
            releaseKekVersion: alloc.releaseKekVersion,
            shares: shareEntries,
          },
        }
      );
      assert.equal(created.status, 201);
      return created.body.shareSet;
    }

    // Regenerate fresh Emergency ShareSet v2 cleanly after Test 3 revoked v1
    await regenerateActiveShareSet(env.participants);

    // Enable policy with waitingPeriodDays = 1 + Insurance + Recovery Instructions
    await env.owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const initialPolicyRes = await env.owner.client.request(
      "PUT",
      "/api/emergency-access/policy",
      {
        body: {
          enabled: true,
          eligibleContactIds: [
            env.requester.contact.id,
            env.participants[0].contact.id,
            env.participants[1].contact.id,
            env.participants[2].contact.id,
          ],
          designatedVerifierContactIds: [env.participants[3].contact.id],
          approvalThreshold: 1,
          waitingPeriodDays: 1,
          allowDuplicateActiveRequests: true,
          releaseScope: {
            mode: "selected_categories",
            allowedCategories: ["Recovery Instructions", "Insurance"],
            excludedAssetIds: [env.assets.privateExcludedAsset.id],
          },
          recoveryInstructions: "REDACTED_UNTIL_AUTHORIZED_SECRET_NOTE",
        },
      }
    );
    assert.equal(initialPolicyRes.status, 200);
    const initialPolicyVer = initialPolicyRes.body.policy.policyVersion;

    // Sync active DEK grants for permittedAsset + insuranceAsset
    const syncPreRes = await env.owner.client.request(
      "POST",
      "/api/emergency-access/grants/sync",
      {
        body: {
          releaseKekVersion: env.releaseKekInfo.releaseKekVersion,
          policyVersion: initialPolicyVer,
          grants: [
            await wrapAssetDekForEmergencyGrantClient({
              dekKey: env.assets.permittedDekKey,
              releaseKek: env.releaseKekInfo.releaseKek,
              ownerUserId: env.owner.userId,
              assetId: env.assets.permittedAsset.id,
              releaseKekVersion: env.releaseKekInfo.releaseKekVersion,
              policyVersion: initialPolicyVer,
            }),
            await wrapAssetDekForEmergencyGrantClient({
              dekKey: env.assets.insuranceDekKey,
              releaseKek: env.releaseKekInfo.releaseKek,
              ownerUserId: env.owner.userId,
              assetId: env.assets.insuranceAsset.id,
              releaseKekVersion: env.releaseKekInfo.releaseKekVersion,
              policyVersion: initialPolicyVer,
            }),
          ],
        },
      }
    );
    assert.equal(syncPreRes.status, 200);

    // 1. Simultaneous dual emergency requests must remain isolated
    const [reqARes, reqBRes] = await Promise.all([
      env.requester.client.request("POST", "/api/emergency-access/requests", {
        body: {
          ownerUserId: env.owner.userId,
          claimedEmergencyType: "incapacity",
          reason: "Simultaneous request A from primary emergency contact.",
        },
      }),
      env.participants[0].client.request("POST", "/api/emergency-access/requests", {
        body: {
          ownerUserId: env.owner.userId,
          claimedEmergencyType: "death",
          reason: "Simultaneous request B from alternate eligible contact.",
        },
      }),
    ]);
    assert.equal(reqARes.status, 201);
    assert.equal(reqBRes.status, 201);
    const reqAId = reqARes.body.request.id;
    const reqBId = reqBRes.body.request.id;

    // Authorize Request A only -> Request B must remain strictly pending_review & blocked across all 4 recovery endpoints
    assert.equal(
      (
        await env.participants[3].client.request(
          "POST",
          `/api/emergency-access/requests/${reqAId}/verification`,
          {
            body: {
              method: "manual_document_review",
              outcome: "passed",
              evidenceSummary: "Verified notice for Request A only.",
            },
          }
        )
      ).status,
      200
    );
    assert.equal(
      (
        await env.participants[1].client.request(
          "POST",
          `/api/emergency-access/requests/${reqAId}/decisions`,
          { body: { decision: "approve" } }
        )
      ).status,
      200
    );
    await EmergencyAccessRequest.updateOne(
      { _id: reqAId },
      {
        $set: {
          waitingPeriodStartedAt: new Date(Date.now() - 8 * MS_PER_DAY),
          waitingPeriodEndsAt: new Date(Date.now() - 60 * 1000),
        },
      }
    );
    await runEmergencyAccessTick({ now: new Date() });

    const reqAMyShare = await env.participants[0].client.request(
      "GET",
      `/api/emergency-access/requests/${reqAId}/recovery/my-share`
    );
    assert.equal(reqAMyShare.status, 200);
    const reqATarget = reqAMyShare.body.eligibleTargetRecipients.find(
      (t) => t.userId === env.requester.userId
    );
    assert.ok(reqATarget);

    const contribForA = await createContributionCipher({
      requestId: reqAId,
      sourceShareDoc: reqAMyShare.body.myShare,
      contributorPrivateKey: env.participants[0].privateKey,
      targetRecipient: reqATarget,
    });
    assert.equal(
      (
        await env.participants[0].client.request(
          "POST",
          `/api/emergency-access/requests/${reqAId}/recovery/contribute`,
          { body: contribForA }
        )
      ).status,
      201
    );

    // Audit Finding 4: pending_review Request B must redact recoveryInstructions and disallow share/unlock UI flags
    const preAuthDetail = await env.requester.client.request(
      "GET",
      `/api/emergency-access/requests/${reqBId}`
    );
    assert.equal(preAuthDetail.status, 200);
    assert.equal(preAuthDetail.body.policySummary.recoveryInstructions, "");
    assert.equal(preAuthDetail.body.permissions.canContributeShare, false);
    assert.equal(preAuthDetail.body.permissions.canUnlockRecoveryVault, false);

    // Every recovery endpoint must reject pending Request B independently!
    assert.equal(
      (
        await env.participants[0].client.request(
          "GET",
          `/api/emergency-access/requests/${reqBId}/recovery/my-share`
        )
      ).status,
      403
    );
    assert.equal(
      (
        await env.participants[0].client.request(
          "POST",
          `/api/emergency-access/requests/${reqBId}/recovery/contribute`,
          { body: contribForA }
        )
      ).status,
      403
    );
    assert.equal(
      (
        await env.requester.client.request(
          "POST",
          `/api/emergency-access/requests/${reqBId}/recovery/unlock-package`
        )
      ).status,
      403
    );
    assert.equal(
      (
        await env.requester.client.request(
          "GET",
          `/api/emergency-access/requests/${reqBId}/vault/assets/${env.assets.permittedAsset.id}/files/${env.assets.permittedFile.id}`
        )
      ).status,
      403
    );

    // Owner cancels already-authorized Request A -> all 4 recovery endpoints immediately return 409
    await env.owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    assert.equal(
      (
        await env.owner.client.request(
          "POST",
          `/api/emergency-access/requests/${reqAId}/cancel`,
          { body: { reason: "Cancelling authorized Request A cleanly." } }
        )
      ).status,
      200
    );
    assert.equal(
      (
        await env.participants[1].client.request(
          "GET",
          `/api/emergency-access/requests/${reqAId}/recovery/my-share`
        )
      ).status,
      409
    );
    assert.equal(
      (
        await env.participants[1].client.request(
          "POST",
          `/api/emergency-access/requests/${reqAId}/recovery/contribute`,
          { body: contribForA }
        )
      ).status,
      409
    );
    assert.equal(
      (
        await env.requester.client.request(
          "POST",
          `/api/emergency-access/requests/${reqAId}/recovery/unlock-package`
        )
      ).status,
      409
    );
    assert.equal(
      (
        await env.requester.client.request(
          "GET",
          `/api/emergency-access/requests/${reqAId}/vault/assets/${env.assets.permittedAsset.id}/files/${env.assets.permittedFile.id}`
        )
      ).status,
      409
    );

    // 2. Policy tightening re-evaluation on active Request B
    assert.equal(
      (
        await env.participants[3].client.request(
          "POST",
          `/api/emergency-access/requests/${reqBId}/verification`,
          {
            body: {
              method: "trusted_verifier_review",
              outcome: "passed",
              evidenceSummary: "Verified request B for policy re-evaluation test.",
            },
          }
        )
      ).status,
      200
    );
    assert.equal(
      (
        await env.participants[1].client.request(
          "POST",
          `/api/emergency-access/requests/${reqBId}/decisions`,
          { body: { decision: "approve" } }
        )
      ).status,
      200
    );
    await EmergencyAccessRequest.updateOne(
      { _id: reqBId },
      {
        $set: {
          waitingPeriodStartedAt: new Date(Date.now() - 2 * MS_PER_DAY),
          waitingPeriodEndsAt: new Date(Date.now() - 60 * 1000),
        },
      }
    );
    await runEmergencyAccessTick({ now: new Date() });

    // Audit Finding 2: Extending waitingPeriodDays from 1 -> 30 demotes Request B back to waiting_period
    await env.owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    assert.equal(
      (
        await env.owner.client.request("PUT", "/api/emergency-access/policy", {
          body: { waitingPeriodDays: 30 },
        })
      ).status,
      200
    );
    const extendedDetail = await env.requester.client.request(
      "GET",
      `/api/emergency-access/requests/${reqBId}`
    );
    assert.equal(extendedDetail.status, 200);
    assert.equal(extendedDetail.body.request.status, "waiting_period");
    assert.equal(extendedDetail.body.permissions.canContributeShare, false);

    // Re-advance Request B past 30-day window & authorize
    await EmergencyAccessRequest.updateOne(
      { _id: reqBId },
      {
        $set: {
          waitingPeriodStartedAt: new Date(Date.now() - 31 * MS_PER_DAY),
          waitingPeriodEndsAt: new Date(Date.now() - 60 * 1000),
        },
      }
    );
    await runEmergencyAccessTick({ now: new Date() });

    // Audit Finding 3: Removing original verifier (p3) from designatedVerifierContactIds invalidates verification
    await env.owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    assert.equal(
      (
        await env.owner.client.request("PUT", "/api/emergency-access/policy", {
          body: { designatedVerifierContactIds: [env.participants[2].contact.id] },
        })
      ).status,
      200
    );
    const postVerifierChange = await env.requester.client.request(
      "GET",
      `/api/emergency-access/requests/${reqBId}`
    );
    assert.equal(postVerifierChange.status, 200);
    assert.equal(postVerifierChange.body.request.status, "pending_review");
    assert.equal(postVerifierChange.body.request.verification.status, "pending");

    // Restore designatedVerifier + re-verify with p3 + lower waiting back to 7d + re-authorize cleanly
    assert.equal(
      (
        await env.owner.client.request("PUT", "/api/emergency-access/policy", {
          body: {
            designatedVerifierContactIds: [env.participants[3].contact.id],
            waitingPeriodDays: 7,
          },
        })
      ).status,
      200
    );
    assert.equal(
      (
        await env.participants[3].client.request(
          "POST",
          `/api/emergency-access/requests/${reqBId}/verification`,
          {
            body: {
              method: "trusted_verifier_review",
              outcome: "passed",
              evidenceSummary: "Re-verified after designated verifier restoration.",
            },
          }
        )
      ).status,
      200
    );
    await EmergencyAccessRequest.updateOne(
      { _id: reqBId },
      {
        $set: {
          waitingPeriodStartedAt: new Date(Date.now() - 31 * MS_PER_DAY),
          waitingPeriodEndsAt: new Date(Date.now() - 60 * 1000),
        },
      }
    );
    await runEmergencyAccessTick({ now: new Date() });

    // 2A. Raising approvalThreshold from 1 -> 2 blocks Request B recovery across endpoints
    await env.owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    assert.equal(
      (
        await env.owner.client.request("PUT", "/api/emergency-access/policy", {
          body: { approvalThreshold: 2 },
        })
      ).status,
      200
    );
    const raisedBlocked = await env.participants[1].client.request(
      "GET",
      `/api/emergency-access/requests/${reqBId}/recovery/my-share`
    );
    assert.equal(raisedBlocked.status, 403);
    assert.equal(raisedBlocked.body.code, "APPROVAL_THRESHOLD_NOT_MET");

    // 2B. Restoring threshold=1 but removing approver (p1) from eligibleContactIds drops live approval count -> blocked
    assert.equal(
      (
        await env.owner.client.request("PUT", "/api/emergency-access/policy", {
          body: {
            approvalThreshold: 1,
            eligibleContactIds: [
              env.requester.contact.id,
              env.participants[0].contact.id,
              env.participants[2].contact.id,
            ],
          },
        })
      ).status,
      200
    );
    const removedVoterBlocked = await env.participants[2].client.request(
      "GET",
      `/api/emergency-access/requests/${reqBId}/recovery/my-share`
    );
    assert.equal(removedVoterBlocked.status, 403);
    assert.equal(removedVoterBlocked.body.code, "APPROVAL_THRESHOLD_NOT_MET");

    // 2C. Disabling policy immediately blocks active authorized Request B across endpoints
    assert.equal(
      (
        await env.owner.client.request("PUT", "/api/emergency-access/policy", {
          body: {
            enabled: false,
            eligibleContactIds: [
              env.requester.contact.id,
              env.participants[0].contact.id,
              env.participants[1].contact.id,
              env.participants[2].contact.id,
            ],
          },
        })
      ).status,
      200
    );
    const disabledBlocked = await env.participants[1].client.request(
      "GET",
      `/api/emergency-access/requests/${reqBId}/recovery/my-share`
    );
    assert.equal(disabledBlocked.status, 403);
    assert.equal(disabledBlocked.body.code, "EMERGENCY_POLICY_DISABLED");

    // 3. Re-enable, restore p1's approval (wiped cleanly when p1 was temporarily removed in 2B),
    // sync grants, and advance past the monotonic 30d deadline -> recovery_authorized
    const reenableRes = await env.owner.client.request(
      "PUT",
      "/api/emergency-access/policy",
      { body: { enabled: true } }
    );
    assert.equal(reenableRes.status, 200);
    assert.equal(
      (
        await env.participants[1].client.request(
          "POST",
          `/api/emergency-access/requests/${reqBId}/decisions`,
          { body: { decision: "approve" } }
        )
      ).status,
      200
    );
    await EmergencyAccessRequest.updateOne(
      { _id: reqBId },
      {
        $set: {
          waitingPeriodStartedAt: new Date(Date.now() - 31 * MS_PER_DAY),
          waitingPeriodEndsAt: new Date(Date.now() - 60 * 1000),
        },
      }
    );
    await runEmergencyAccessTick({ now: new Date() });
    assert.equal(
      (
        await env.owner.client.request("POST", "/api/emergency-access/grants/sync", {
          body: {
            releaseKekVersion: env.releaseKekInfo.releaseKekVersion,
            policyVersion: reenableRes.body.policy.policyVersion,
            grants: [
              await wrapAssetDekForEmergencyGrantClient({
                dekKey: env.assets.permittedDekKey,
                releaseKek: env.releaseKekInfo.releaseKek,
                ownerUserId: env.owner.userId,
                assetId: env.assets.permittedAsset.id,
                releaseKekVersion: env.releaseKekInfo.releaseKekVersion,
                policyVersion: reenableRes.body.policy.policyVersion,
              }),
              await wrapAssetDekForEmergencyGrantClient({
                dekKey: env.assets.insuranceDekKey,
                releaseKek: env.releaseKekInfo.releaseKek,
                ownerUserId: env.owner.userId,
                assetId: env.assets.insuranceAsset.id,
                releaseKekVersion: env.releaseKekInfo.releaseKekVersion,
                policyVersion: reenableRes.body.policy.policyVersion,
              }),
            ],
          },
        })
      ).status,
      200
    );

    const sB1Meta = await env.participants[1].client.request(
      "GET",
      `/api/emergency-access/requests/${reqBId}/recovery/my-share`
    );
    const sB2Meta = await env.participants[2].client.request(
      "GET",
      `/api/emergency-access/requests/${reqBId}/recovery/my-share`
    );
    const sB4Meta = await env.participants[4].client.request(
      "GET",
      `/api/emergency-access/requests/${reqBId}/recovery/my-share`
    );
    assert.equal(sB1Meta.status, 200);
    assert.equal(sB2Meta.status, 200);
    assert.equal(sB4Meta.status, 200);
    const targetB = sB1Meta.body.eligibleTargetRecipients.find(
      (t) => t.userId === env.requester.userId
    );
    for (const [client, meta, privKey] of [
      [env.participants[1].client, sB1Meta.body.myShare, env.participants[1].privateKey],
      [env.participants[2].client, sB2Meta.body.myShare, env.participants[2].privateKey],
      [env.participants[4].client, sB4Meta.body.myShare, env.participants[4].privateKey],
    ]) {
      const payload = await createContributionCipher({
        requestId: reqBId,
        sourceShareDoc: meta,
        contributorPrivateKey: privKey,
        targetRecipient: targetB,
      });
      assert.equal(
        (
          await client.request(
            "POST",
            `/api/emergency-access/requests/${reqBId}/recovery/contribute`,
            { body: payload }
          )
        ).status,
        201
      );
    }

    const pkgBRes = await env.requester.client.request(
      "POST",
      `/api/emergency-access/requests/${reqBId}/recovery/unlock-package`
    );
    assert.equal(pkgBRes.status, 200);
    assert.equal(pkgBRes.body.permittedAssets.length, 2);

    const requesterKeyEntry = await RecipientPublicKey.findOne({
      userId: env.requester.userId,
      status: "active",
    });
    const kek = await deriveArgon2WrappingKey(
      "ReqKeyPass!2026",
      Buffer.from(requesterKeyEntry.wrappingSalt, "base64")
    );
    const reqPrivKey = await subtle.unwrapKey(
      "pkcs8",
      Buffer.from(requesterKeyEntry.wrappedPrivateKey, "base64"),
      kek,
      {
        name: "AES-GCM",
        iv: Buffer.from(requesterKeyEntry.wrappingIV, "base64"),
        additionalData: Buffer.from(
          `DEP-RECIPIENT-PRIVKEY-v1|${env.requester.userId}|${requesterKeyEntry.keyVersion}|${requesterKeyEntry.keyFingerprint}`,
          "utf8"
        ),
      },
      { name: "ECDH", namedCurve: "P-256" },
      false,
      ["deriveBits"]
    );
    const { key: recoveredReleaseKekB } = await combineContributionsClient({
      contributions: pkgBRes.body.contributions,
      targetPrivateKey: reqPrivKey,
      threshold: pkgBRes.body.shareSet.threshold,
      shareTargetType: "emergency_release_kek",
      releaseKekVersion: pkgBRes.body.shareSet.releaseKekVersion,
    });
    const rawExcludedAsset = await DigitalAsset.findById(
      env.assets.privateExcludedAsset.id
    );
    await assert.rejects(() =>
      subtle.unwrapKey(
        "raw",
        Buffer.from(rawExcludedAsset.ownerWrappedDek, "base64"),
        recoveredReleaseKekB,
        {
          name: "AES-GCM",
          iv: Buffer.from(rawExcludedAsset.ownerDekIv, "base64"),
          additionalData: Buffer.from(
            `DEP-OWNER-DEK-v1|${env.owner.userId}|${rawExcludedAsset._id}|${rawExcludedAsset.dekVersion}|${rawExcludedAsset.ownerDekVaultKeyVersion}`,
            "utf8"
          ),
        },
        { name: "AES-GCM", length: 256 },
        false,
        ["decrypt"]
      )
    );

    // 3B. Excluding previously permitted insuranceAsset revokes its grant, marks releaseKekRotationRequired,
    // invalidates active Emergency ShareSet, and blocks old recovery attempts!
    const oldShareV2 = sB4Meta.body.myShare;
    await env.owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const excludeInsRes = await env.owner.client.request(
      "PUT",
      "/api/emergency-access/policy",
      {
        body: {
          releaseScope: {
            mode: "selected_categories",
            allowedCategories: ["Recovery Instructions"],
            excludedAssetIds: [env.assets.privateExcludedAsset.id],
          },
        },
      }
    );
    assert.equal(excludeInsRes.status, 200);
    assert.equal(excludeInsRes.body.releaseKekRotationRequired, true);
    assert.equal(
      await EmergencyAssetKeyGrant.exists({
        ownerUserId: env.owner.userId,
        assetId: env.assets.insuranceAsset.id,
        status: "active",
      }),
      null
    );

    const supersededBlocked = await env.requester.client.request(
      "POST",
      `/api/emergency-access/requests/${reqBId}/recovery/unlock-package`
    );
    assert.equal(supersededBlocked.status, 409);

    // Rotate ReleaseKEK v1 -> v2 wrapping ONLY permittedAsset (insuranceAsset remains omitted!)
    const rawReleaseKekV2 = crypto.randomBytes(32);
    const releaseKekV2 = await subtle.importKey(
      "raw",
      rawReleaseKekV2,
      { name: "AES-GCM", length: 256 },
      true,
      ["wrapKey", "unwrapKey"]
    );
    const relKekV2Iv = crypto.randomBytes(12);
    const wrappedRelV2 = await subtle.wrapKey(
      "raw",
      releaseKekV2,
      env.vaultInfo.vmkKey,
      {
        name: "AES-GCM",
        iv: relKekV2Iv,
        additionalData: Buffer.from(
          `DEP-RELEASE-KEK-v1|${env.owner.userId}|2|1`,
          "utf8"
        ),
      }
    );
    const rotateRes = await env.owner.client.request(
      "POST",
      "/api/emergency-access/release-key/rotate",
      {
        body: {
          wrappedEmergencyReleaseKek: Buffer.from(wrappedRelV2).toString("base64"),
          releaseKekIv: relKekV2Iv.toString("base64"),
          releaseKekVaultKeyVersion: 1,
          expectedReleaseKekVersion: 1,
          policyVersion: excludeInsRes.body.policy.policyVersion,
          grants: [
            await wrapAssetDekForEmergencyGrantClient({
              dekKey: env.assets.permittedDekKey,
              releaseKek: releaseKekV2,
              ownerUserId: env.owner.userId,
              assetId: env.assets.permittedAsset.id,
              releaseKekVersion: 2,
              policyVersion: excludeInsRes.body.policy.policyVersion,
            }),
          ],
        },
      }
    );
    assert.equal(rotateRes.status, 200);
    assert.equal(rotateRes.body.envelope.releaseKekVersion, 2);

    // 4. Superseded ShareSet generation for ReleaseKEK v2
    await regenerateActiveShareSet(env.participants, {
      rawReleaseKek: Uint8Array.from(rawReleaseKekV2),
      releaseKekVersion: 2,
    });

    // Create fresh reqC bound to ReleaseKEK v2 ShareSet; verify old ReleaseKEK v1 share is rejected AND insuranceAsset stays excluded!
    const reqCRes = await env.requester.client.request(
      "POST",
      "/api/emergency-access/requests",
      {
        body: {
          ownerUserId: env.owner.userId,
          claimedEmergencyType: "incapacity",
          reason: "Request C bound to ReleaseKEK v2 verifying grant rotation & old share rejection.",
        },
      }
    );
    assert.equal(reqCRes.status, 201);
    const reqCId = reqCRes.body.request.id;
    assert.equal(
      (
        await env.participants[3].client.request(
          "POST",
          `/api/emergency-access/requests/${reqCId}/verification`,
          {
            body: {
              method: "legal_notice_review",
              outcome: "passed",
              evidenceSummary: "Verified Request C.",
            },
          }
        )
      ).status,
      200
    );
    assert.equal(
      (
        await env.participants[1].client.request(
          "POST",
          `/api/emergency-access/requests/${reqCId}/decisions`,
          { body: { decision: "approve" } }
        )
      ).status,
      200
    );
    await EmergencyAccessRequest.updateOne(
      { _id: reqCId },
      {
        $set: {
          waitingPeriodStartedAt: new Date(Date.now() - 8 * MS_PER_DAY),
          waitingPeriodEndsAt: new Date(Date.now() - 60 * 1000),
        },
      }
    );
    await runEmergencyAccessTick({ now: new Date() });

    const oldV2Contrib = await createContributionCipher({
      requestId: reqCId,
      sourceShareDoc: oldShareV2,
      contributorPrivateKey: env.participants[4].privateKey,
      targetRecipient: targetB,
    });
    const staleContributeRes = await env.participants[4].client.request(
      "POST",
      `/api/emergency-access/requests/${reqCId}/recovery/contribute`,
      { body: oldV2Contrib }
    );
    assert.equal(staleContributeRes.status, 409);
    assert.equal(staleContributeRes.body.code, "EXPIRED_OR_REVOKED_SHARE_SET");

    // Complete Request C recovery with 3 fresh v2 shares -> ONLY permittedAsset granted; newly excluded insuranceAsset omitted & undecryptable
    const reqCS0 = await env.participants[0].client.request(
      "GET",
      `/api/emergency-access/requests/${reqCId}/recovery/my-share`
    );
    const reqCS1 = await env.participants[1].client.request(
      "GET",
      `/api/emergency-access/requests/${reqCId}/recovery/my-share`
    );
    const reqCS2 = await env.participants[2].client.request(
      "GET",
      `/api/emergency-access/requests/${reqCId}/recovery/my-share`
    );
    for (const [cClient, cMeta, cPriv] of [
      [env.participants[0].client, reqCS0.body.myShare, env.participants[0].privateKey],
      [env.participants[1].client, reqCS1.body.myShare, env.participants[1].privateKey],
      [env.participants[2].client, reqCS2.body.myShare, env.participants[2].privateKey],
    ]) {
      assert.equal(
        (
          await cClient.request(
            "POST",
            `/api/emergency-access/requests/${reqCId}/recovery/contribute`,
            {
              body: await createContributionCipher({
                requestId: reqCId,
                sourceShareDoc: cMeta,
                contributorPrivateKey: cPriv,
                targetRecipient: targetB,
              }),
            }
          )
        ).status,
        201
      );
    }
    const pkgCRes = await env.requester.client.request(
      "POST",
      `/api/emergency-access/requests/${reqCId}/recovery/unlock-package`
    );
    assert.equal(pkgCRes.status, 200);
    assert.equal(pkgCRes.body.shareSet.releaseKekVersion, 2);
    assert.equal(pkgCRes.body.permittedGrants.length, 1);
    assert.equal(
      pkgCRes.body.permittedGrants[0].assetId,
      env.assets.permittedAsset.id
    );
    assert.equal(
      pkgCRes.body.permittedAssets.some((a) => a.id === env.assets.insuranceAsset.id),
      false
    );
    // Owner with global VMK still reads newly excluded insuranceAsset without issue
    assert.equal(
      await decryptTitleAuto({
        key: env.assets.insuranceDekKey,
        asset: env.assets.insuranceAsset,
        ownerUserId: env.owner.userId,
      }),
      INSURANCE_ASSET_TITLE
    );

    // 5. Revoking/removing a contact revokes active ShareSet and blocks participant from recovery
    await env.owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const delContactRes = await env.owner.client.request(
      "DELETE",
      `/api/trusted-contacts/${env.participants[4].contact.id}`
    );
    assert.equal(delContactRes.status, 200);
    assert.equal(delContactRes.body.shareSetInvalidated, true);

    assert.equal(
      (
        await env.participants[4].client.request(
          "GET",
          `/api/emergency-access/requests/${reqCId}/recovery/my-share`
        )
      ).status,
      409
    );
    const revokedSetCheck = await env.participants[1].client.request(
      "GET",
      `/api/emergency-access/requests/${reqCId}/recovery/my-share`
    );
    assert.equal(revokedSetCheck.status, 409);
    assert.equal(revokedSetCheck.body.code, "SHARE_SET_NOT_ACTIVE");
  });

  it("supports mixed v1/v2 owner vault, passphrase rotation, interrupted crash-safe v1->v2 migration, deleted asset cleanup, and rejects legacy VMK share sets", async () => {
    const owner = await registerAndSignIn(
      "Gamma Owner",
      "gamma.owner@example.com",
      { enableAppLock: true, fastSeed: true }
    );
    const vaultInfo = await setupVaultForClient(
      owner.client,
      owner.userId,
      vmkPassphrase
    );

    // Mixed vault: create one legacy v1 asset + v1 file, AND one v2 asset + v2 file
    const v1Asset = await createEncryptedAssetRecord(
      owner.client,
      owner.userId,
      vaultInfo.vmkKey,
      {
        category: "Insurance",
        title: "GAMMA_V1_LEGACY_POLICY",
        fields: { provider: "Legacy Assurance" },
      }
    );
    const v1File = await uploadEncryptedAssetFileRecord(
      owner.client,
      owner.userId,
      v1Asset.id,
      vaultInfo.vmkKey,
      {
        fileName: "legacy_policy.pdf",
        plaintextBytes: INSURANCE_ATTACHMENT_TEXT,
      }
    );

    const v2Wrap = await createEncryptedAssetRecordV2(
      owner.client,
      owner.userId,
      vaultInfo.vmkKey,
      {
        category: "Recovery Instructions",
        title: "GAMMA_V2_MODERN_DIRECTIVE",
        fields: { notes: "Modern DEK-protected note." },
      }
    );

    // Owner passphrase rotation bumps Vault.keyVersion 1 -> 2 while keeping BOTH v1 and v2 assets decryptable
    await owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const newSalt = crypto.randomBytes(16);
    const newIv = crypto.randomBytes(12);
    const newKek = await deriveArgon2WrappingKey("RotatedOwnerPass#2027", newSalt);
    const rewrappedVmk = await subtle.wrapKey("raw", vaultInfo.vmkKey, newKek, {
      name: "AES-GCM",
      iv: newIv,
      additionalData: Buffer.from(`DEP-VAULT-WRAP-v1|${owner.userId}|2`, "utf8"),
    });
    const passRotateRes = await owner.client.request("PUT", "/api/vault/key-envelope", {
      body: {
        wrappedMasterKey: Buffer.from(rewrappedVmk).toString("base64"),
        wrappingSalt: newSalt.toString("base64"),
        wrappingIV: newIv.toString("base64"),
        kdfAlgorithm: "argon2id",
        kdfParameters: TEST_KDF_PARAMS,
        expectedKeyVersion: 1,
      },
    });
    assert.equal(passRotateRes.status, 200);
    assert.equal(passRotateRes.body.envelope.keyVersion, 2);

    // Owner still decrypts v1 asset + file and v2 asset cleanly using same VMK
    const v1Fetched = await owner.client.request("GET", `/api/assets/${v1Asset.id}`);
    assert.equal(
      await decryptTitleAuto({
        key: vaultInfo.vmkKey,
        asset: v1Fetched.body.asset,
        ownerUserId: owner.userId,
      }),
      "GAMMA_V1_LEGACY_POLICY"
    );
    const v2Fetched = await owner.client.request("GET", `/api/assets/${v2Wrap.asset.id}`);
    const unwrappedV2Dek = await unwrapOwnerDekForClient({
      asset: v2Fetched.body.asset,
      vmkKey: vaultInfo.vmkKey,
      userId: owner.userId,
    });
    assert.equal(
      await decryptTitleAuto({
        key: unwrappedV2Dek,
        asset: v2Fetched.body.asset,
        ownerUserId: owner.userId,
      }),
      "GAMMA_V2_MODERN_DIRECTIVE"
    );

    // Initialize ReleaseKEK (vault keyVersion is now 2) + verify migration status counts
    const relInfo = await initializeReleaseKekForClient(
      owner.client,
      owner.userId,
      vaultInfo.vmkKey,
      { vaultKeyVersion: 2, expectedReleaseKekVersion: 0 }
    );
    const migStatus = await owner.client.request("GET", "/api/vault/migration/status");
    assert.equal(migStatus.status, 200);
    assert.equal(migStatus.body.v1RemainingCount, 1);
    assert.equal(migStatus.body.v2VerifiedCount, 1);
    assert.equal(migStatus.body.migrationComplete, false);

    // Execute staged v1->v2 migration with simulated crash BEFORE /confirm
    const prepMig = await owner.client.request(
      "POST",
      `/api/vault/migration/assets/${v1Asset.id}/prepare`,
      { body: { expectedAssetVersion: v1Asset.assetVersion } }
    );
    assert.equal(prepMig.status, 200);
    assert.ok(prepMig.body.migrationToken);

    const migDekRaw = crypto.randomBytes(32);
    const migDek = await subtle.importKey(
      "raw",
      migDekRaw,
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt", "decrypt"]
    );
    const stgNameIv = crypto.randomBytes(12);
    const stgNameCipher = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: stgNameIv,
        additionalData: Buffer.from(
          `DEP-FILE-NAME-v2|${owner.userId}|${v1Asset.id}|${v1File.id}`,
          "utf8"
        ),
      },
      migDek,
      Buffer.from("legacy_policy.pdf", "utf8")
    );
    const stgDataIv = crypto.randomBytes(12);
    const stgDataCipher = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: stgDataIv,
        additionalData: Buffer.from(
          `DEP-FILE-DATA-v2|${owner.userId}|${v1Asset.id}|${v1File.id}`,
          "utf8"
        ),
      },
      migDek,
      INSURANCE_ATTACHMENT_TEXT
    );
    const stgForm = new FormData();
    stgForm.append("migrationToken", prepMig.body.migrationToken);
    stgForm.append(
      "encryptedFile",
      new Blob([stgDataCipher], { type: "application/octet-stream" }),
      "mig.enc"
    );
    stgForm.append("encryptedFileName", Buffer.from(stgNameCipher).toString("base64"));
    stgForm.append("fileNameIV", stgNameIv.toString("base64"));
    stgForm.append("encryptionIV", stgDataIv.toString("base64"));
    stgForm.append("mimeType", "application/pdf");

    const stgRes = await owner.client.request(
      "POST",
      `/api/vault/migration/assets/${v1Asset.id}/stage-file/${v1File.id}`,
      { formData: stgForm }
    );
    assert.equal(stgRes.status, 200);

    const nextVer = prepMig.body.nextAssetVersion;
    const ownerWrapIv = crypto.randomBytes(12);
    const wrappedMigDek = await subtle.wrapKey("raw", migDek, vaultInfo.vmkKey, {
      name: "AES-GCM",
      iv: ownerWrapIv,
      additionalData: Buffer.from(
        `DEP-OWNER-DEK-v1|${owner.userId}|${v1Asset.id}|1|2`,
        "utf8"
      ),
    });
    const mTitleIv = crypto.randomBytes(12);
    const mTitleCipher = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: mTitleIv,
        additionalData: Buffer.from(
          `DEP-ASSET-TITLE-v2|${owner.userId}|${v1Asset.id}|${nextVer}`,
          "utf8"
        ),
      },
      migDek,
      Buffer.from("GAMMA_V1_LEGACY_POLICY", "utf8")
    );
    const mPayIv = crypto.randomBytes(12);
    const mPayCipher = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: mPayIv,
        additionalData: Buffer.from(
          `DEP-ASSET-PAYLOAD-v2|${owner.userId}|${v1Asset.id}|${nextVer}`,
          "utf8"
        ),
      },
      migDek,
      Buffer.from(
        JSON.stringify({ category: "Insurance", fields: { provider: "Legacy Assurance" } }),
        "utf8"
      )
    );

    const commitRes = await owner.client.request(
      "POST",
      `/api/vault/migration/assets/${v1Asset.id}/commit`,
      {
        body: {
          migrationToken: prepMig.body.migrationToken,
          expectedAssetVersion: v1Asset.assetVersion,
          category: "Insurance",
          encryptedTitle: Buffer.from(mTitleCipher).toString("base64"),
          titleIV: mTitleIv.toString("base64"),
          encryptedPayload: Buffer.from(mPayCipher).toString("base64"),
          encryptionIV: mPayIv.toString("base64"),
          ownerWrappedDek: Buffer.from(wrappedMigDek).toString("base64"),
          ownerDekIv: ownerWrapIv.toString("base64"),
          ownerDekVaultKeyVersion: 2,
          dekVersion: 1,
        },
      }
    );
    assert.equal(commitRes.status, 200);
    assert.equal(commitRes.body.asset.migrationState, "committed_unverified");

    // Simulate interrupted resume: status shows committedUnverifiedCount === 1; prepare returns confirmToken
    const statusMid = await owner.client.request("GET", "/api/vault/migration/status");
    assert.equal(statusMid.body.committedUnverifiedCount, 1);

    const resumePrep = await owner.client.request(
      "POST",
      `/api/vault/migration/assets/${v1Asset.id}/prepare`
    );
    assert.equal(resumePrep.status, 200);
    assert.equal(resumePrep.body.alreadyCommittedNeedsVerify, true);

    const confirmRes = await owner.client.request(
      "POST",
      `/api/vault/migration/assets/${v1Asset.id}/confirm`,
      { body: { migrationToken: resumePrep.body.confirmToken } }
    );
    assert.equal(confirmRes.status, 200);
    assert.equal(confirmRes.body.asset.migrationState, "migrated");

    // Verify migrated file decrypts with the migrated per-asset DEK cleanly!
    const dlMigratedFile = await owner.client.request(
      "GET",
      `/api/assets/${v1Asset.id}/files/${v1File.id}`
    );
    assert.equal(dlMigratedFile.status, 200);
    const decMigratedBytes = await decryptFileAuto({
      key: migDek,
      fileMeta: { ...v1File, encryptionIV: stgDataIv.toString("base64"), encryptionVersion: 2, keyFormatVersion: 2 },
      buffer: dlMigratedFile.body,
      ownerUserId: owner.userId,
      assetId: v1Asset.id,
    });
    assert.deepEqual(Buffer.from(decMigratedBytes), INSURANCE_ATTACHMENT_TEXT);

    // Enable policy granting v2Wrap.asset, verify deleting asset cleans up grant + policy references
    const partA = await registerAndSignIn("Gamma PartA", "gamma.parta@example.com", {
      enableAppLock: false,
      fastSeed: true,
    });
    const partB = await registerAndSignIn("Gamma PartB", "gamma.partb@example.com", {
      enableAppLock: false,
      fastSeed: true,
    });
    const pKeyA = await registerVerifiedRecipientKey(
      partA.client,
      partA.userId,
      accountPassword,
      "GammaKeyA!2026"
    );
    const pKeyB = await registerVerifiedRecipientKey(
      partB.client,
      partB.userId,
      accountPassword,
      "GammaKeyB!2026"
    );
    const gContA = await inviteAndAccept(owner.client, partA.client, {
      email: partA.email,
      name: partA.name,
      role: "recovery_participant",
    });
    const gContB = await inviteAndAccept(owner.client, partB.client, {
      email: partB.email,
      name: partB.name,
      role: "recovery_participant",
    });

    await owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const gPolRes = await owner.client.request("PUT", "/api/emergency-access/policy", {
      body: {
        enabled: true,
        eligibleContactIds: [gContA.id, gContB.id],
        approvalThreshold: 1,
        waitingPeriodDays: 1,
        releaseScope: {
          mode: "selected_assets",
          allowedAssetIds: [v2Wrap.asset.id],
        },
      },
    });
    assert.equal(gPolRes.status, 200);
    assert.equal(
      (
        await owner.client.request("POST", "/api/emergency-access/grants/sync", {
          body: {
            releaseKekVersion: relInfo.releaseKekVersion,
            policyVersion: gPolRes.body.policy.policyVersion,
            grants: [
              await wrapAssetDekForEmergencyGrantClient({
                dekKey: v2Wrap.dekKey,
                releaseKek: relInfo.releaseKek,
                ownerUserId: owner.userId,
                assetId: v2Wrap.asset.id,
                releaseKekVersion: relInfo.releaseKekVersion,
                policyVersion: gPolRes.body.policy.policyVersion,
              }),
            ],
          },
        })
      ).status,
      200
    );

    assert.equal(
      (await owner.client.request("DELETE", `/api/assets/${v2Wrap.asset.id}`)).status,
      200
    );
    assert.equal(
      await EmergencyAssetKeyGrant.exists({
        ownerUserId: owner.userId,
        assetId: v2Wrap.asset.id,
      }),
      null
    );
    const updatedGammaPol = await EmergencyAccessPolicy.findOne({ ownerUserId: owner.userId });
    assert.equal(
      updatedGammaPol.releaseScope.allowedAssetIds.some(
        (id) => String(id) === String(v2Wrap.asset.id)
      ),
      false
    );

    // Phase 7 recovery strictly rejects legacy "vault_master_key" share sets!
    assert.equal(
      (
        await owner.client.request("PUT", "/api/recovery/configuration", {
          body: {
            requiredThreshold: 2,
            totalParticipants: 2,
            participantContactIds: [gContA.id, gContB.id],
          },
        })
      ).status,
      200
    );
    const legacyPrep = await owner.client.request(
      "POST",
      "/api/recovery/share-sets/prepare"
    );
    assert.equal(legacyPrep.status, 200);
    const legacyShares = await split(vaultInfo.rawVmk, 2, 2);
    const legEntries = [];
    for (let i = 0; i < 2; i += 1) {
      const pInfo = i === 0 ? { ...partA, ...pKeyA, contact: gContA } : { ...partB, ...pKeyB, contact: gContB };
      const enc = await encryptShareForParticipant({
        shareBytes: legacyShares[i],
        participantPublicKeySpkiB64: pInfo.publicKeySpkiB64,
        participantKeyFingerprint: pInfo.keyFingerprint,
        recipientUserId: pInfo.userId,
        vaultId: legacyPrep.body.allocation.vaultId,
        ownerUserId: owner.userId,
        shareSetId: legacyPrep.body.allocation.shareSetId,
        shareIndex: i + 1,
        vaultKeyVersion: legacyPrep.body.allocation.vaultKeyVersion,
      });
      legEntries.push({
        trustedContactId: pInfo.contact.id,
        shareIndex: i + 1,
        recipientKeyVersion: pInfo.recipientKeyDoc.keyVersion,
        recipientKeyFingerprint: pInfo.keyFingerprint,
        encryptionVersion: 1,
        ...enc,
      });
    }
    assert.equal(
      (
        await owner.client.request("POST", "/api/recovery/share-sets", {
          body: {
            shareSetId: legacyPrep.body.allocation.shareSetId,
            allocationToken: legacyPrep.body.allocation.allocationToken,
            threshold: 2,
            vaultKeyVersion: legacyPrep.body.allocation.vaultKeyVersion,
            shares: legEntries,
          },
        })
      ).status,
      201
    );

    // Submit & authorize a request when ONLY legacy VMK share set exists (no emergency_release_kek share set) -> must be rejected!
    const gReqRes = await partA.client.request(
      "POST",
      "/api/emergency-access/requests",
      {
        body: {
          ownerUserId: owner.userId,
          claimedEmergencyType: "death",
          reason: "Testing legacy VMK share set rejection in Phase 7.",
        },
      }
    );
    assert.equal(gReqRes.status, 201);
    const gReqId = gReqRes.body.request.id;
    assert.equal(
      (
        await partB.client.request(
          "POST",
          `/api/emergency-access/requests/${gReqId}/verification`,
          {
            body: {
              method: "legal_notice_review",
              outcome: "passed",
              evidenceSummary: "Verified death certificate.",
            },
          }
        )
      ).status,
      200
    );
    assert.equal(
      (
        await partB.client.request(
          "POST",
          `/api/emergency-access/requests/${gReqId}/decisions`,
          { body: { decision: "approve" } }
        )
      ).status,
      200
    );
    await EmergencyAccessRequest.updateOne(
      { _id: gReqId },
      {
        $set: {
          waitingPeriodStartedAt: new Date(Date.now() - 2 * MS_PER_DAY),
          waitingPeriodEndsAt: new Date(Date.now() - 60 * 1000),
        },
      }
    );
    await runEmergencyAccessTick({ now: new Date() });

    const legacyRejectedShare = await partA.client.request(
      "GET",
      `/api/emergency-access/requests/${gReqId}/recovery/my-share`
    );
    assert.equal(legacyRejectedShare.status, 409);
    assert.equal(
      legacyRejectedShare.body.code,
      "LEGACY_VMK_SHARE_SET_FORBIDDEN"
    );
  });

  it("passes adversarial Final Security Audits 1-6: migration rollback, grant tampering, lifecycle replacement, concurrent races, Phase 5 dual-target isolation, and zero-leakage crypto checks", async () => {
    const dOwner = await registerAndSignIn(
      "Delta Owner",
      "delta.owner@example.com",
      { enableAppLock: true, fastSeed: true }
    );
    const dVault = await setupVaultForClient(
      dOwner.client,
      dOwner.userId,
      vmkPassphrase
    );
    const dReq = await registerAndSignIn(
      "Delta Req",
      "delta.req@example.com",
      { enableAppLock: false, fastSeed: true }
    );
    const dReqKey = await registerVerifiedRecipientKey(
      dReq.client,
      dReq.userId,
      accountPassword,
      "DeltaReqPass!2026"
    );
    const dP1 = await registerAndSignIn("Delta P1", "delta.p1@example.com", {
      enableAppLock: false,
      fastSeed: true,
    });
    const dP1Key = await registerVerifiedRecipientKey(
      dP1.client,
      dP1.userId,
      accountPassword,
      "DeltaP1Pass!2026"
    );
    const dP2 = await registerAndSignIn("Delta P2", "delta.p2@example.com", {
      enableAppLock: false,
      fastSeed: true,
    });
    const dP2Key = await registerVerifiedRecipientKey(
      dP2.client,
      dP2.userId,
      accountPassword,
      "DeltaP2Pass!2026"
    );

    const cReq = await inviteAndAccept(dOwner.client, dReq.client, {
      email: dReq.email,
      name: dReq.name,
      role: "emergency_contact",
    });
    const cP1 = await inviteAndAccept(dOwner.client, dP1.client, {
      email: dP1.email,
      name: dP1.name,
      role: "recovery_participant",
    });
    const cP2 = await inviteAndAccept(dOwner.client, dP2.client, {
      email: dP2.email,
      name: dP2.name,
      role: "recovery_participant",
    });

    const dRel1 = await initializeReleaseKekForClient(
      dOwner.client,
      dOwner.userId,
      dVault.vmkKey,
      { vaultKeyVersion: 1, expectedReleaseKekVersion: 0 }
    );

    // Audit 1: Legacy v1 asset + file rollback protection & failed verification safety
    const dV1Asset = await createEncryptedAssetRecord(
      dOwner.client,
      dOwner.userId,
      dVault.vmkKey,
      {
        category: "Insurance",
        title: "DELTA_V1_ORIGINAL_SAFE_TITLE",
        fields: { policyRef: "DEL-100" },
      }
    );
    const dV1FileBytes = Buffer.from("%PDF-1.4\nOriginal v1 attachment bytes intact.", "utf8");
    const dV1File = await uploadEncryptedAssetFileRecord(
      dOwner.client,
      dOwner.userId,
      dV1Asset.id,
      dVault.vmkKey,
      { fileName: "orig_v1.pdf", plaintextBytes: dV1FileBytes }
    );

    // 1A: v1 asset cannot receive emergency grants
    await dOwner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const enableBlockedV1 = await dOwner.client.request(
      "PUT",
      "/api/emergency-access/policy",
      {
        body: {
          enabled: true,
          eligibleContactIds: [cReq.id, cP1.id, cP2.id],
          approvalThreshold: 1,
          waitingPeriodDays: 1,
          releaseScope: { mode: "selected_categories", allowedCategories: ["Insurance"] },
        },
      }
    );
    assert.equal(enableBlockedV1.status, 409);
    assert.equal(enableBlockedV1.body.code, "LEGACY_ASSETS_MIGRATION_REQUIRED");

    const v1GrantRejected = await dOwner.client.request(
      "POST",
      "/api/emergency-access/grants/sync",
      {
        body: {
          releaseKekVersion: dRel1.releaseKekVersion,
          policyVersion: 1,
          grants: [
            await wrapAssetDekForEmergencyGrantClient({
              dekKey: await subtle.importKey(
                "raw",
                crypto.randomBytes(32),
                { name: "AES-GCM", length: 256 },
                true,
                ["encrypt", "decrypt"]
              ),
              releaseKek: dRel1.releaseKek,
              ownerUserId: dOwner.userId,
              assetId: dV1Asset.id,
              releaseKekVersion: dRel1.releaseKekVersion,
              policyVersion: 1,
            }),
          ],
        },
      }
    );
    assert.equal(v1GrantRejected.status, 409);
    assert.equal(v1GrantRejected.body.code, "LEGACY_ASSETS_MIGRATION_REQUIRED");

    // 1B: Corrupt migration commit -> client verification fails -> /rollback restores EXACT v1 ciphertext & file!
    const badPrep = await dOwner.client.request(
      "POST",
      `/api/vault/migration/assets/${dV1Asset.id}/prepare`,
      { body: { expectedAssetVersion: dV1Asset.assetVersion } }
    );
    assert.equal(badPrep.status, 200);

    const wrongDek = await subtle.importKey(
      "raw",
      crypto.randomBytes(32),
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt", "decrypt"]
    );
    const badNameIv = crypto.randomBytes(12);
    const badDataIv = crypto.randomBytes(12);
    const badForm = new FormData();
    badForm.append("migrationToken", badPrep.body.migrationToken);
    badForm.append(
      "encryptedFile",
      new Blob([crypto.randomBytes(40)], { type: "application/octet-stream" }),
      "bad.enc"
    );
    badForm.append(
      "encryptedFileName",
      crypto.randomBytes(32).toString("base64")
    );
    badForm.append("fileNameIV", badNameIv.toString("base64"));
    badForm.append("encryptionIV", badDataIv.toString("base64"));
    badForm.append("mimeType", "application/pdf");
    assert.equal(
      (
        await dOwner.client.request(
          "POST",
          `/api/vault/migration/assets/${dV1Asset.id}/stage-file/${dV1File.id}`,
          { formData: badForm }
        )
      ).status,
      200
    );

    const badWrapIv = crypto.randomBytes(12);
    const badWrapKey = await subtle.importKey(
      "raw",
      crypto.randomBytes(32),
      { name: "AES-GCM", length: 256 },
      false,
      ["wrapKey"]
    );
    const badWrappedDek = await subtle.wrapKey("raw", wrongDek, badWrapKey, {
      name: "AES-GCM",
      iv: badWrapIv,
    });
    const badCommit = await dOwner.client.request(
      "POST",
      `/api/vault/migration/assets/${dV1Asset.id}/commit`,
      {
        body: {
          migrationToken: badPrep.body.migrationToken,
          expectedAssetVersion: dV1Asset.assetVersion,
          category: "Insurance",
          encryptedTitle: crypto.randomBytes(36).toString("base64"),
          titleIV: crypto.randomBytes(12).toString("base64"),
          encryptedPayload: crypto.randomBytes(64).toString("base64"),
          encryptionIV: crypto.randomBytes(12).toString("base64"),
          ownerWrappedDek: Buffer.from(badWrappedDek).toString("base64"),
          ownerDekIv: badWrapIv.toString("base64"),
          ownerDekVaultKeyVersion: 1,
          dekVersion: 1,
        },
      }
    );
    assert.equal(badCommit.status, 200);
    assert.equal(badCommit.body.asset.migrationState, "committed_unverified");

    // Client attempts decrypt -> fails! Rolls back cleanly:
    const rbRes = await dOwner.client.request(
      "POST",
      `/api/vault/migration/assets/${dV1Asset.id}/rollback`,
      { body: { migrationToken: badCommit.body.confirmToken } }
    );
    assert.equal(rbRes.status, 200);
    assert.equal(rbRes.body.asset.keyFormatVersion, 1);
    assert.equal(rbRes.body.asset.migrationState, "none");
    assert.equal(
      await decryptTitleAuto({
        key: dVault.vmkKey,
        asset: rbRes.body.asset,
        ownerUserId: dOwner.userId,
      }),
      "DELTA_V1_ORIGINAL_SAFE_TITLE"
    );
    const dlRestoredV1 = await dOwner.client.request(
      "GET",
      `/api/assets/${dV1Asset.id}/files/${dV1File.id}`
    );
    assert.equal(dlRestoredV1.status, 200);
    const restoredFileBytes = await decryptFileAuto({
      key: dVault.vmkKey,
      fileMeta: rbRes.body.asset.fileReferences[0],
      buffer: dlRestoredV1.body,
      ownerUserId: dOwner.userId,
      assetId: dV1Asset.id,
    });
    assert.deepEqual(Buffer.from(restoredFileBytes), dV1FileBytes);

    // Repeated rollback returns 409 cleanly
    assert.equal(
      (
        await dOwner.client.request(
          "POST",
          `/api/vault/migration/assets/${dV1Asset.id}/rollback`,
          { body: { migrationToken: badCommit.body.confirmToken } }
        )
      ).status,
      409
    );

    // Complete genuine v1 -> v2 migration cleanly for dV1Asset
    const goodPrep = await dOwner.client.request(
      "POST",
      `/api/vault/migration/assets/${dV1Asset.id}/prepare`
    );
    const migDekRaw = crypto.randomBytes(32);
    const migDek = await subtle.importKey(
      "raw",
      migDekRaw,
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt", "decrypt"]
    );
    const gFnIv = crypto.randomBytes(12);
    const gFdIv = crypto.randomBytes(12);
    const gFnC = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: gFnIv,
        additionalData: Buffer.from(
          `DEP-FILE-NAME-v2|${dOwner.userId}|${dV1Asset.id}|${dV1File.id}`,
          "utf8"
        ),
      },
      migDek,
      Buffer.from("orig_v1.pdf", "utf8")
    );
    const gFdC = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: gFdIv,
        additionalData: Buffer.from(
          `DEP-FILE-DATA-v2|${dOwner.userId}|${dV1Asset.id}|${dV1File.id}`,
          "utf8"
        ),
      },
      migDek,
      dV1FileBytes
    );
    const gStgForm = new FormData();
    gStgForm.append("migrationToken", goodPrep.body.migrationToken);
    gStgForm.append("encryptedFile", new Blob([gFdC]), "mig.enc");
    gStgForm.append("encryptedFileName", Buffer.from(gFnC).toString("base64"));
    gStgForm.append("fileNameIV", gFnIv.toString("base64"));
    gStgForm.append("encryptionIV", gFdIv.toString("base64"));
    gStgForm.append("mimeType", "application/pdf");
    assert.equal(
      (
        await dOwner.client.request(
          "POST",
          `/api/vault/migration/assets/${dV1Asset.id}/stage-file/${dV1File.id}`,
          { formData: gStgForm }
        )
      ).status,
      200
    );
    const gWrapIv = crypto.randomBytes(12);
    const gWrapC = await subtle.wrapKey("raw", migDek, dVault.vmkKey, {
      name: "AES-GCM",
      iv: gWrapIv,
      additionalData: Buffer.from(
        `DEP-OWNER-DEK-v1|${dOwner.userId}|${dV1Asset.id}|1|1`,
        "utf8"
      ),
    });
    const gTIv = crypto.randomBytes(12);
    const gPIv = crypto.randomBytes(12);
    const gNV = goodPrep.body.nextAssetVersion;
    const gTC = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: gTIv,
        additionalData: Buffer.from(
          `DEP-ASSET-TITLE-v2|${dOwner.userId}|${dV1Asset.id}|${gNV}`,
          "utf8"
        ),
      },
      migDek,
      Buffer.from("DELTA_V1_ORIGINAL_SAFE_TITLE", "utf8")
    );
    const gPC = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: gPIv,
        additionalData: Buffer.from(
          `DEP-ASSET-PAYLOAD-v2|${dOwner.userId}|${dV1Asset.id}|${gNV}`,
          "utf8"
        ),
      },
      migDek,
      Buffer.from(JSON.stringify({ category: "Insurance", fields: { policyRef: "DEL-100" } }), "utf8")
    );
    const gCommit = await dOwner.client.request(
      "POST",
      `/api/vault/migration/assets/${dV1Asset.id}/commit`,
      {
        body: {
          migrationToken: goodPrep.body.migrationToken,
          expectedAssetVersion: dV1Asset.assetVersion,
          category: "Insurance",
          encryptedTitle: Buffer.from(gTC).toString("base64"),
          titleIV: gTIv.toString("base64"),
          encryptedPayload: Buffer.from(gPC).toString("base64"),
          encryptionIV: gPIv.toString("base64"),
          ownerWrappedDek: Buffer.from(gWrapC).toString("base64"),
          ownerDekIv: gWrapIv.toString("base64"),
          ownerDekVaultKeyVersion: 1,
          dekVersion: 1,
        },
      }
    );
    assert.equal(gCommit.status, 200);
    assert.equal(
      (
        await dOwner.client.request(
          "POST",
          `/api/vault/migration/assets/${dV1Asset.id}/confirm`,
          { body: { migrationToken: gCommit.body.confirmToken } }
        )
      ).status,
      200
    );

    // Create 2 more v2 assets (distinct DEKs — Audit 6)
    const dExcludedWrap = await createEncryptedAssetRecordV2(
      dOwner.client,
      dOwner.userId,
      dVault.vmkKey,
      { category: "Bank and Financial Accounts", title: "DELTA_PRIVATE_EXCLUDED" }
    );
    const dTempWrap = await createEncryptedAssetRecordV2(
      dOwner.client,
      dOwner.userId,
      dVault.vmkKey,
      { category: "Insurance", title: "DELTA_TEMP_PERMITTED_FOR_RACE" }
    );
    assert.notDeepEqual(Buffer.from(dExcludedWrap.rawDek), Buffer.from(dTempWrap.rawDek));

    // Audit 2: Unauthorized Grant Attacks (excluded asset, foreign asset, stale policyVersion, stale releaseKekVersion, forged dekVersion, malformed ciphertext)
    const dPolRes = await dOwner.client.request("PUT", "/api/emergency-access/policy", {
      body: {
        enabled: true,
        eligibleContactIds: [cReq.id, cP1.id, cP2.id],
        approvalThreshold: 1,
        waitingPeriodDays: 1,
        releaseScope: {
          mode: "selected_categories",
          allowedCategories: ["Insurance"],
          excludedAssetIds: [dExcludedWrap.asset.id],
        },
      },
    });
    assert.equal(dPolRes.status, 200);
    const dPolVer = dPolRes.body.policy.policyVersion;

    const validGrant1 = await wrapAssetDekForEmergencyGrantClient({
      dekKey: migDek,
      releaseKek: dRel1.releaseKek,
      ownerUserId: dOwner.userId,
      assetId: dV1Asset.id,
      releaseKekVersion: 1,
      policyVersion: dPolVer,
    });

    // Foreign user asset ID -> 404
    const foreignAssetId = sharedEnv.assets.permittedAsset.id;
    assert.equal(
      (
        await dOwner.client.request("POST", "/api/emergency-access/grants/sync", {
          body: {
            releaseKekVersion: 1,
            policyVersion: dPolVer,
            grants: [{ ...validGrant1, assetId: foreignAssetId }],
          },
        })
      ).status,
      404
    );
    // Forged dekVersion mismatch -> 409 ASSET_DEK_VERSION_MISMATCH
    const forgedDekVerRes = await dOwner.client.request(
      "POST",
      "/api/emergency-access/grants/sync",
      {
        body: {
          releaseKekVersion: 1,
          policyVersion: dPolVer,
          grants: [{ ...validGrant1, dekVersion: 99 }],
        },
      }
    );
    assert.equal(forgedDekVerRes.status, 409);
    assert.equal(forgedDekVerRes.body.code, "ASSET_DEK_VERSION_MISMATCH");
    // Stale policyVersion -> 409 POLICY_VERSION_CONFLICT
    assert.equal(
      (
        await dOwner.client.request("POST", "/api/emergency-access/grants/sync", {
          body: { releaseKekVersion: 1, policyVersion: dPolVer - 1, grants: [validGrant1] },
        })
      ).status,
      409
    );
    // Stale releaseKekVersion -> 409 RELEASE_KEK_VERSION_CONFLICT
    assert.equal(
      (
        await dOwner.client.request("POST", "/api/emergency-access/grants/sync", {
          body: { releaseKekVersion: 99, policyVersion: dPolVer, grants: [validGrant1] },
        })
      ).status,
      409
    );
    // Malformed short ciphertext -> 400 VALIDATION_ERROR
    assert.equal(
      (
        await dOwner.client.request("POST", "/api/emergency-access/grants/sync", {
          body: {
            releaseKekVersion: 1,
            policyVersion: dPolVer,
            grants: [{ ...validGrant1, wrappedAssetDek: "AAAA" }],
          },
        })
      ).status,
      400
    );

    // Audit 4A: Simultaneous Asset Deletion + Grant Sync MUST leave zero orphaned grants for deleted asset!
    const tempGrant = await wrapAssetDekForEmergencyGrantClient({
      dekKey: dTempWrap.dekKey,
      releaseKek: dRel1.releaseKek,
      ownerUserId: dOwner.userId,
      assetId: dTempWrap.asset.id,
      releaseKekVersion: 1,
      policyVersion: dPolVer,
    });
    const [raceSync, raceDel] = await Promise.all([
      dOwner.client.request("POST", "/api/emergency-access/grants/sync", {
        body: { releaseKekVersion: 1, policyVersion: dPolVer, grants: [validGrant1, tempGrant] },
      }),
      dOwner.client.request("DELETE", `/api/assets/${dTempWrap.asset.id}`),
    ]);
    assert.equal(raceDel.status, 200);
    assert.ok([200, 404, 409].includes(raceSync.status));
    assert.equal(
      await EmergencyAssetKeyGrant.exists({ ownerUserId: dOwner.userId, assetId: dTempWrap.asset.id }),
      null
    );
    // Re-sync cleanly for dV1Asset alone
    assert.equal(
      (
        await dOwner.client.request("POST", "/api/emergency-access/grants/sync", {
          body: { releaseKekVersion: 1, policyVersion: dPolVer, grants: [validGrant1] },
        })
      ).status,
      200
    );

    // Audit 5: Phase 5 Dual-Target Isolation (vault_master_key AND emergency_release_kek both active simultaneously!)
    await dOwner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    assert.equal(
      (
        await dOwner.client.request("PUT", "/api/recovery/configuration", {
          body: { requiredThreshold: 2, totalParticipants: 2, participantContactIds: [cP1.id, cP2.id] },
        })
      ).status,
      200
    );

    async function uploadShareSetForTarget(targetType, secretBytes, relVer = null) {
      const pSet = await dOwner.client.request(
        "POST",
        "/api/recovery/share-sets/prepare",
        { body: { shareTargetType: targetType } }
      );
      assert.equal(pSet.status, 200);
      const a = pSet.body.allocation;
      const shs = await split(secretBytes, 2, 2);
      const recs = [];
      for (let i = 0; i < 2; i += 1) {
        const pu = i === 0 ? { ...dP1, ...dP1Key, contact: cP1 } : { ...dP2, ...dP2Key, contact: cP2 };
        const enc = await encryptShareForParticipant({
          shareBytes: shs[i],
          participantPublicKeySpkiB64: pu.publicKeySpkiB64,
          participantKeyFingerprint: pu.keyFingerprint,
          recipientUserId: pu.userId,
          vaultId: a.vaultId,
          ownerUserId: dOwner.userId,
          shareSetId: a.shareSetId,
          shareIndex: i + 1,
          vaultKeyVersion: a.vaultKeyVersion,
          shareTargetType: targetType,
          releaseKekVersion: relVer,
        });
        recs.push({
          trustedContactId: pu.contact.id,
          shareIndex: i + 1,
          recipientKeyVersion: pu.recipientKeyDoc.keyVersion,
          recipientKeyFingerprint: pu.keyFingerprint,
          encryptionVersion: targetType === "emergency_release_kek" ? 2 : 1,
          ...enc,
        });
      }
      const cSet = await dOwner.client.request("POST", "/api/recovery/share-sets", {
        body: {
          shareSetId: a.shareSetId,
          allocationToken: a.allocationToken,
          threshold: 2,
          vaultKeyVersion: a.vaultKeyVersion,
          shareTargetType: targetType,
          ...(targetType === "emergency_release_kek" ? { releaseKekVersion: relVer } : {}),
          shares: recs,
        },
      });
      assert.equal(cSet.status, 201);
      return cSet.body.shareSet;
    }

    const legacySet = await uploadShareSetForTarget("vault_master_key", dVault.rawVmk);
    const emergencySet1 = await uploadShareSetForTarget("emergency_release_kek", dRel1.rawReleaseKek, 1);
    assert.notEqual(legacySet.id, emergencySet1.id);

    // Owner rotates Vault Passphrase (Vault.keyVersion 1 -> 2) WHILE emergencySet1 is active -> recovery MUST keep working!
    await dOwner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const dNewSalt = crypto.randomBytes(16);
    const dNewIv = crypto.randomBytes(12);
    const dNewKek = await deriveArgon2WrappingKey("RotatedDeltaPass#2027", dNewSalt);
    const dNewWrap = await subtle.wrapKey("raw", dVault.vmkKey, dNewKek, {
      name: "AES-GCM",
      iv: dNewIv,
      additionalData: Buffer.from(`DEP-VAULT-WRAP-v1|${dOwner.userId}|2`, "utf8"),
    });
    assert.equal(
      (
        await dOwner.client.request("PUT", "/api/vault/key-envelope", {
          body: {
            wrappedMasterKey: Buffer.from(dNewWrap).toString("base64"),
            wrappingSalt: dNewSalt.toString("base64"),
            wrappingIV: dNewIv.toString("base64"),
            kdfAlgorithm: "argon2id",
            kdfParameters: TEST_KDF_PARAMS,
            expectedKeyVersion: 1,
          },
        })
      ).status,
      200
    );

    // Submit & authorize Emergency Request, also test Phase 5 VMK share confusion injection rejection!
    const dReqRes = await dReq.client.request("POST", "/api/emergency-access/requests", {
      body: { ownerUserId: dOwner.userId, claimedEmergencyType: "incapacity", reason: "Delta audit recovery test." },
    });
    assert.equal(dReqRes.status, 201);
    const dReqId = dReqRes.body.request.id;
    assert.equal(
      (
        await dP2.client.request("POST", `/api/emergency-access/requests/${dReqId}/verification`, {
          body: { method: "legal_notice_review", outcome: "passed", evidenceSummary: "Verified notice." },
        })
      ).status,
      200
    );
    assert.equal(
      (
        await dP1.client.request("POST", `/api/emergency-access/requests/${dReqId}/decisions`, {
          body: { decision: "approve" },
        })
      ).status,
      200
    );
    await EmergencyAccessRequest.updateOne(
      { _id: dReqId },
      { $set: { waitingPeriodStartedAt: new Date(Date.now() - 2 * MS_PER_DAY), waitingPeriodEndsAt: new Date(Date.now() - 60000) } }
    );
    await runEmergencyAccessTick({ now: new Date() });

    // API confusion probe: P1 tries injecting legacy vault_master_key share into Phase 7 contribute -> 409!
    const p1SharesAll = await dP1.client.request("GET", "/api/recovery/shares/my");
    assert.equal(p1SharesAll.status, 200);
    const p1LegacyShare = p1SharesAll.body.shares.find((s) => s.shareTargetType === "vault_master_key");
    const dMyShareP1 = await dP1.client.request("GET", `/api/emergency-access/requests/${dReqId}/recovery/my-share`);
    assert.equal(dMyShareP1.status, 200);
    const dTargetReq = dMyShareP1.body.eligibleTargetRecipients.find((t) => t.userId === dReq.userId);
    const confusedContrib = await createContributionCipher({
      requestId: dReqId,
      sourceShareDoc: p1LegacyShare,
      contributorPrivateKey: dP1Key.privateKey,
      targetRecipient: dTargetReq,
    });
    assert.equal(
      (
        await dP1.client.request("POST", `/api/emergency-access/requests/${dReqId}/recovery/contribute`, {
          body: confusedContrib,
        })
      ).status,
      409
    );

    // Audit 4B: Simultaneous ReleaseKEK rotation vs Share Contribution -> either cleanly rejects 409 OR deletes stale contribution!
    const validContrib1 = await createContributionCipher({
      requestId: dReqId,
      sourceShareDoc: dMyShareP1.body.myShare,
      contributorPrivateKey: dP1Key.privateKey,
      targetRecipient: dTargetReq,
    });
    const dRel2Raw = crypto.randomBytes(32);
    const dRel2Key = await subtle.importKey("raw", dRel2Raw, { name: "AES-GCM", length: 256 }, true, ["wrapKey", "unwrapKey"]);
    const dRel2Iv = crypto.randomBytes(12);
    const dRel2Wrapped = await subtle.wrapKey("raw", dRel2Key, dVault.vmkKey, {
      name: "AES-GCM",
      iv: dRel2Iv,
      additionalData: Buffer.from(`DEP-RELEASE-KEK-v1|${dOwner.userId}|2|2`, "utf8"),
    });
    const dRel2Grant1 = await wrapAssetDekForEmergencyGrantClient({
      dekKey: migDek,
      releaseKek: dRel2Key,
      ownerUserId: dOwner.userId,
      assetId: dV1Asset.id,
      releaseKekVersion: 2,
      policyVersion: dPolVer,
    });
    const [raceRotate, raceContrib] = await Promise.all([
      dOwner.client.request("POST", "/api/emergency-access/release-key/rotate", {
        body: {
          wrappedEmergencyReleaseKek: Buffer.from(dRel2Wrapped).toString("base64"),
          releaseKekIv: dRel2Iv.toString("base64"),
          releaseKekVaultKeyVersion: 2,
          expectedReleaseKekVersion: 1,
          policyVersion: dPolVer,
          grants: [dRel2Grant1],
        },
      }),
      dP1.client.request("POST", `/api/emergency-access/requests/${dReqId}/recovery/contribute`, {
        body: validContrib1,
      }),
    ]);
    assert.equal(raceRotate.status, 200);
    assert.ok([201, 409].includes(raceContrib.status));
    // Zero stale v1 contributions remain attached after rotation:
    assert.equal(
      await EmergencyShareContribution.exists({ requestId: dReqId, shareSetId: emergencySet1.id }),
      null
    );

    // Regenerate emergency ShareSet v2 for ReleaseKEK v2 (after Vault Passphrase rotation bumped keyVersion to 2!)
    await dOwner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    await uploadShareSetForTarget("emergency_release_kek", Uint8Array.from(dRel2Raw), 2);
    // Requests bound to superseded emergencySet1 remain strictly rejected even after emergencySet2 is created:
    const m1StaleReq = await dP1.client.request("GET", `/api/emergency-access/requests/${dReqId}/recovery/my-share`);
    assert.equal(m1StaleReq.status, 409);
    assert.equal(m1StaleReq.body.code, "SHARE_SET_REVOKED_OR_CHANGED");

    // Audit 5: Confirm Phase 5 owner recovery ("vault_master_key") still reconstructs exact owner VMK independently!
    const [p1LegDoc, p2LegDoc] = await Promise.all([
      dP1.client.request("GET", "/api/recovery/shares/my"),
      dP2.client.request("GET", "/api/recovery/shares/my"),
    ]);
    const p1LegShare = p1LegDoc.body.shares.find((s) => s.shareTargetType === "vault_master_key");
    const p2LegShare = p2LegDoc.body.shares.find((s) => s.shareTargetType === "vault_master_key");
    assert.ok(p1LegShare && p2LegShare);
    const recOwnerVmk = await combine([
      await decryptShareFromRecipient({ shareDoc: p1LegShare, privateKey: dP1Key.privateKey }),
      await decryptShareFromRecipient({ shareDoc: p2LegShare, privateKey: dP2Key.privateKey }),
    ]);
    assert.deepEqual(Buffer.from(recOwnerVmk), Buffer.from(dVault.rawVmk));

    // Owner cancels superseded dReqId; requester opens fresh dReq2 bound to ReleaseKEK v2 + emergencySet2
    assert.equal(
      (
        await dOwner.client.request("POST", `/api/emergency-access/requests/${dReqId}/cancel`, {
          body: { reason: "Cancelling stale share-set request cleanly." },
        })
      ).status,
      200
    );
    const dReq2Res = await dReq.client.request("POST", "/api/emergency-access/requests", {
      body: { ownerUserId: dOwner.userId, claimedEmergencyType: "incapacity", reason: "Fresh v2 request after rotation." },
    });
    assert.equal(dReq2Res.status, 201);
    const dReq2Id = dReq2Res.body.request.id;
    assert.equal(
      (
        await dP2.client.request("POST", `/api/emergency-access/requests/${dReq2Id}/verification`, {
          body: { method: "legal_notice_review", outcome: "passed", evidenceSummary: "Verified notice v2." },
        })
      ).status,
      200
    );
    assert.equal(
      (
        await dP1.client.request("POST", `/api/emergency-access/requests/${dReq2Id}/decisions`, {
          body: { decision: "approve" },
        })
      ).status,
      200
    );

    // Audit 4C: Simultaneous Waiting-Period extension via policy update vs expired waiting-period tick!
    await EmergencyAccessRequest.updateOne(
      { _id: dReq2Id },
      { $set: { waitingPeriodStartedAt: new Date(Date.now() - 2 * MS_PER_DAY), waitingPeriodEndsAt: new Date(Date.now() - 5000) } }
    );
    const [extPolicyRes] = await Promise.all([
      dOwner.client.request("PUT", "/api/emergency-access/policy", {
        body: {
          enabled: true,
          eligibleContactIds: [cReq.id, cP1.id, cP2.id],
          approvalThreshold: 1,
          waitingPeriodDays: 7,
          releaseScope: {
            mode: "selected_categories",
            allowedCategories: ["Insurance"],
            excludedAssetIds: [dExcludedWrap.asset.id],
          },
        },
      }),
      runEmergencyAccessTick({ now: new Date() }),
    ]);
    assert.equal(extPolicyRes.status, 200);
    const updatedPolVer = extPolicyRes.body.policy.policyVersion;
    const dRel2GrantSynced = await wrapAssetDekForEmergencyGrantClient({
      dekKey: migDek,
      releaseKek: dRel2Key,
      ownerUserId: dOwner.userId,
      assetId: dV1Asset.id,
      releaseKekVersion: 2,
      policyVersion: updatedPolVer,
    });
    assert.equal(
      (
        await dOwner.client.request("POST", "/api/emergency-access/grants/sync", {
          body: { releaseKekVersion: 2, policyVersion: updatedPolVer, grants: [dRel2GrantSynced] },
        })
      ).status,
      200
    );
    const afterWaitRace = await EmergencyAccessRequest.findById(dReq2Id);
    assert.ok(["waiting_period", "recovery_authorized"].includes(afterWaitRace.status));
    if (afterWaitRace.status === "waiting_period") {
      assert.ok(afterWaitRace.waitingPeriodEndsAt.getTime() > Date.now() + 2 * MS_PER_DAY);
      await EmergencyAccessRequest.updateOne(
        { _id: dReq2Id },
        {
          $set: {
            waitingPeriodStartedAt: new Date(Date.now() - 8 * MS_PER_DAY),
            waitingPeriodEndsAt: new Date(Date.now() - 5000),
          },
        }
      );
      await runEmergencyAccessTick({ now: new Date() });
    }

    const m1v2 = await dP1.client.request("GET", `/api/emergency-access/requests/${dReq2Id}/recovery/my-share`);
    const m2v2 = await dP2.client.request("GET", `/api/emergency-access/requests/${dReq2Id}/recovery/my-share`);
    assert.equal(m1v2.status, 200, `m1v2 failed: ${JSON.stringify(m1v2.body)}`);
    assert.equal(m2v2.status, 200, `m2v2 failed: ${JSON.stringify(m2v2.body)}`);
    for (const [cClient, shDoc, priv] of [
      [dP1.client, m1v2.body.myShare, dP1Key.privateKey],
      [dP2.client, m2v2.body.myShare, dP2Key.privateKey],
    ]) {
      assert.equal(
        (
          await cClient.request("POST", `/api/emergency-access/requests/${dReq2Id}/recovery/contribute`, {
            body: await createContributionCipher({
              requestId: dReq2Id,
              sourceShareDoc: shDoc,
              contributorPrivateKey: priv,
              targetRecipient: dTargetReq,
            }),
          })
        ).status,
        201
      );
    }

    // Unlock works cleanly even after Vault Passphrase rotation (`Vault.keyVersion === 2`)!
    const dPkgRes = await dReq.client.request(
      "POST",
      `/api/emergency-access/requests/${dReq2Id}/recovery/unlock-package`
    );
    assert.equal(dPkgRes.status, 200);
    assert.equal(dPkgRes.body.permittedGrants.length, 1);

    // Audit 3: File attachment replacement & DEK rotation revocation check + v2->v1 downgrade block
    assert.equal(
      (
        await dOwner.client.request("DELETE", `/api/assets/${dV1Asset.id}/files/${dV1File.id}`)
      ).status,
      200
    );
    const repBytes = Buffer.from("%PDF-1.4\nReplacement v2 attachment verified.", "utf8");
    const repFile = await uploadEncryptedAssetFileRecordV2(
      dOwner.client,
      dOwner.userId,
      dV1Asset.id,
      migDek,
      { fileName: "replacement_v2.pdf", plaintextBytes: repBytes }
    );
    const dlRepEmerg = await dReq.client.request(
      "GET",
      `/api/emergency-access/requests/${dReq2Id}/vault/assets/${dV1Asset.id}/files/${repFile.id}`
    );
    assert.equal(dlRepEmerg.status, 200);
    const { key: recoveredRel2 } = await combineContributionsClient({
      contributions: dPkgRes.body.contributions,
      targetPrivateKey: dReqKey.privateKey,
      threshold: 2,
      shareTargetType: "emergency_release_kek",
      releaseKekVersion: 2,
    });
    const decMigDek = await unwrapAssetDekFromEmergencyGrantClient({
      grant: dPkgRes.body.permittedGrants[0],
      releaseKek: recoveredRel2,
    });
    assert.deepEqual(
      Buffer.from(
        await decryptFileAuto({
          key: decMigDek,
          fileMeta: repFile,
          buffer: dlRepEmerg.body,
          ownerUserId: dOwner.userId,
          assetId: dV1Asset.id,
        })
      ),
      repBytes
    );
    // Reject downgrade v2 -> v1
    const v2Cur = (await dOwner.client.request("GET", `/api/assets/${dV1Asset.id}`)).body.asset;
    const downgradeAttempt = await dOwner.client.request("PUT", `/api/assets/${dV1Asset.id}`, {
      body: {
        category: "Insurance",
        encryptedTitle: v2Cur.encryptedTitle,
        titleIV: v2Cur.titleIV,
        encryptedPayload: v2Cur.encryptedPayload,
        encryptionIV: v2Cur.encryptionIV,
        keyFormatVersion: 1,
        expectedAssetVersion: v2Cur.assetVersion,
      },
    });
    assert.equal(downgradeAttempt.status, 400);
    assert.equal(downgradeAttempt.body.code, "ASSET_FORMAT_DOWNGRADE_FORBIDDEN");
    // Audit 4D + Audit 3: Policy scope narrowing -> widening preserves releaseKekRotationRequired,
    // and simultaneous ShareSet regeneration vs unlock-package either succeeds atomically or rejects 409!
    const [regenRace, unlockRace] = await Promise.all([
      uploadShareSetForTarget("emergency_release_kek", Uint8Array.from(dRel2Raw), 2),
      dReq.client.request("POST", `/api/emergency-access/requests/${dReq2Id}/recovery/unlock-package`),
    ]);
    assert.ok(regenRace.id);
    assert.ok([200, 409].includes(unlockRace.status));
    const narrowRes = await dOwner.client.request("PUT", "/api/emergency-access/policy", {
      body: {
        enabled: true,
        eligibleContactIds: [cReq.id, cP1.id, cP2.id],
        approvalThreshold: 1,
        waitingPeriodDays: 7,
        releaseScope: {
          mode: "selected_categories",
          allowedCategories: ["Bank and Financial Accounts"],
          excludedAssetIds: [dExcludedWrap.asset.id, dV1Asset.id],
        },
      },
    });
    assert.equal(narrowRes.status, 200);
    const widenRes = await dOwner.client.request("PUT", "/api/emergency-access/policy", {
      body: {
        enabled: true,
        eligibleContactIds: [cReq.id, cP1.id, cP2.id],
        approvalThreshold: 1,
        waitingPeriodDays: 7,
        releaseScope: {
          mode: "selected_categories",
          allowedCategories: ["Insurance"],
          excludedAssetIds: [dExcludedWrap.asset.id],
        },
      },
    });
    assert.equal(widenRes.status, 200);
    const overviewAfterNarrowWiden = await dOwner.client.request("GET", "/api/emergency-access/policy");
    assert.equal(overviewAfterNarrowWiden.body.vaultEncryption.releaseKekRotationRequired, true);
    const blockedAfterNarrow = await dReq.client.request(
      "POST",
      `/api/emergency-access/requests/${dReq2Id}/recovery/unlock-package`
    );
    assert.equal(blockedAfterNarrow.status, 409);
    assert.ok(
      ["RELEASE_KEK_ROTATION_REQUIRED", "SHARE_SET_REVOKED_OR_CHANGED"].includes(
        blockedAfterNarrow.body.code
      )
    );
    // Audit 6: Confirm owner VMK CANNOT unwrap EmergencyAssetKeyGrant directly, and ReleaseKEK CANNOT unwrap ownerWrappedDek
    await assert.rejects(() =>
      unwrapAssetDekFromEmergencyGrantClient({
        grant: dPkgRes.body.permittedGrants[0],
        releaseKek: dVault.vmkKey,
      })
    );
    await assert.rejects(() =>
      unwrapOwnerDekForClient({
        asset: dExcludedWrap.asset,
        vmkKey: recoveredRel2,
        userId: dOwner.userId,
      })
    );
  });
});
