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
import EncryptedKeyShare from "../models/EncryptedKeyShare.js";
import KeyShareSet from "../models/KeyShareSet.js";
import RecipientKeyChallenge from "../models/RecipientKeyChallenge.js";
import RecipientPublicKey from "../models/RecipientPublicKey.js";
import RecoveryConfiguration from "../models/RecoveryConfiguration.js";
import TrustedContact from "../models/TrustedContact.js";
import TrustedContactAuditLog from "../models/TrustedContactAuditLog.js";
import User from "../models/User.js";
import Vault from "../models/Vault.js";
import { ensureSessionIndexes } from "../services/sessionService.js";
import { createLocalVaultStorage } from "../services/vaultStorageService.js";

const subtle = crypto.webcrypto.subtle;

const TEST_KDF_PARAMS = {
  memoryCost: 65536,
  timeCost: 3,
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

    socket.write("220 localhost ESMTP Phase5Relay\r\n");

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
            messages.push({ raw: currentData });
            currentData = "";
            socket.write("250 2.0.0 OK queued\r\n");
          } else {
            currentData += `${line.replace(/^\.\./, ".")}\n`;
          }
          continue;
        }

        const upper = line.toUpperCase();
        if (upper.startsWith("EHLO") || upper.startsWith("HELO")) {
          socket.write("250-localhost\r\n250 OK\r\n");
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
  constructor(
    baseUrl,
    userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/136.0"
  ) {
    this.baseUrl = baseUrl;
    this.userAgent = userAgent;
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
        if (name === "dep.sid") {
          this.csrfToken = null;
        }
      } else {
        this.cookies.set(name, value);
      }
    }
  }

  getCookieHeader() {
    return Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join("; ");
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
    { body, headers = {}, includeUnlock = true } = {}
  ) {
    const upperMethod = method.toUpperCase();
    const isMutating = ["POST", "PUT", "PATCH", "DELETE"].includes(upperMethod);

    if (isMutating && !headers["X-CSRF-Token"]) {
      await this.ensureCsrf();
    }

    const finalHeaders = {
      Origin: "http://localhost:5173",
      "User-Agent": this.userAgent,
      ...headers,
    };

    const cookieHeader = this.getCookieHeader();
    if (cookieHeader) {
      finalHeaders.Cookie = cookieHeader;
    }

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
    if (body !== undefined) {
      finalHeaders["Content-Type"] = "application/json";
      payload = JSON.stringify(body);
    }

    const response = await fetch(`${this.baseUrl}${reqPath}`, {
      method: upperMethod,
      headers: finalHeaders,
      body: payload,
    });

    this.applySetCookies(response.headers);
    const text = await response.text();
    let parsedBody;
    try {
      parsedBody = text ? JSON.parse(text) : null;
    } catch {
      parsedBody = text;
    }

    if (parsedBody?.csrfToken) {
      this.csrfToken = parsedBody.csrfToken;
    }

    if (response.status === 403 && parsedBody?.code === "EBADCSRFTOKEN") {
      this.csrfToken = null;
      await this.ensureCsrf();
      return this.request(method, reqPath, {
        body,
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
  return raw.replace(/=\r?\n/g, "").replace(/=([0-9A-F]{2})/gi, (_, hex) =>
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
    ["encrypt", "decrypt"]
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
    keyPair,
    privateKey: keyPair.privateKey,
    publicKeySpkiB64,
    keyFingerprint,
    recipientKeyDoc: regRes.body.recipientKey,
  };
}

function buildShareHkdfInfo({
  shareSetId,
  shareIndex,
  recipientUserId,
  vaultKeyVersion,
}) {
  return Buffer.from(
    `DEP-SHAMIR-ECIES-v1|${shareSetId}|${shareIndex}|${recipientUserId}|${vaultKeyVersion}`,
    "utf8"
  );
}

function buildShareAad({
  vaultId,
  ownerUserId,
  recipientUserId,
  recipientKeyFingerprint,
  shareSetId,
  shareIndex,
  vaultKeyVersion,
  encryptionVersion = 1,
}) {
  return Buffer.from(
    `DEP-SHAMIR-SHARE-v${encryptionVersion}|${vaultId}|${ownerUserId}|${recipientUserId}|${recipientKeyFingerprint}|${shareSetId}|${shareIndex}|${vaultKeyVersion}`,
    "utf8"
  );
}

async function splitAndEncryptTestVmk({
  rawVmkBytes,
  allocation,
  threshold,
  participants,
}) {
  const shares = await split(rawVmkBytes, participants.length, threshold);
  const encryptedShares = [];

  for (let i = 0; i < participants.length; i += 1) {
    const p = participants[i];
    const shareIndex = i + 1;

    const recipientPub = await subtle.importKey(
      "spki",
      Buffer.from(p.recipientKey.publicKeySpkiB64, "base64"),
      { name: "ECDH", namedCurve: "P-256" },
      false,
      []
    );

    const eph = await subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      true,
      ["deriveBits"]
    );
    const ephSpki = Buffer.from(await subtle.exportKey("spki", eph.publicKey));
    const sharedBits = await subtle.deriveBits(
      { name: "ECDH", public: recipientPub },
      eph.privateKey,
      256
    );
    const hkdfKey = await subtle.importKey("raw", sharedBits, "HKDF", false, [
      "deriveKey",
    ]);
    const aesKey = await subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(0),
        info: buildShareHkdfInfo({
          shareSetId: allocation.shareSetId,
          shareIndex,
          recipientUserId: p.contactUserId,
          vaultKeyVersion: allocation.vaultKeyVersion,
        }),
      },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt"]
    );

    const iv = crypto.randomBytes(12);
    const aad = buildShareAad({
      vaultId: allocation.vaultId,
      ownerUserId: allocation.ownerUserId,
      recipientUserId: p.contactUserId,
      recipientKeyFingerprint: p.recipientKey.keyFingerprint,
      shareSetId: allocation.shareSetId,
      shareIndex,
      vaultKeyVersion: allocation.vaultKeyVersion,
      encryptionVersion: 1,
    });

    const ciphertext = await subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      aesKey,
      shares[i]
    );

    encryptedShares.push({
      trustedContactId: p.id,
      shareIndex,
      recipientKeyVersion: p.recipientKey.keyVersion,
      recipientKeyFingerprint: p.recipientKey.keyFingerprint,
      ephemeralPublicKeySpkiB64: ephSpki.toString("base64"),
      encryptedShareCiphertext: Buffer.from(ciphertext).toString("base64"),
      encryptionIV: iv.toString("base64"),
      encryptionVersion: 1,
    });
  }

  return {
    rawShares: shares,
    payload: {
      shareSetId: allocation.shareSetId,
      allocationToken: allocation.allocationToken,
      threshold,
      vaultKeyVersion: allocation.vaultKeyVersion,
      shares: encryptedShares,
    },
  };
}

async function decryptShareForRecipient({
  shareDoc,
  recipientPrivateKey,
  overrideAad = null,
}) {
  const ephPub = await subtle.importKey(
    "spki",
    Buffer.from(shareDoc.ephemeralPublicKeySpkiB64, "base64"),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const sharedBits = await subtle.deriveBits(
    { name: "ECDH", public: ephPub },
    recipientPrivateKey,
    256
  );
  const hkdfKey = await subtle.importKey("raw", sharedBits, "HKDF", false, [
    "deriveKey",
  ]);
  const aesKey = await subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: buildShareHkdfInfo({
        shareSetId: shareDoc.shareSetId,
        shareIndex: shareDoc.shareIndex,
        recipientUserId: shareDoc.recipientUserId,
        vaultKeyVersion: shareDoc.vaultKeyVersion,
      }),
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );

  const aad =
    overrideAad ||
    buildShareAad({
      vaultId: shareDoc.vaultId,
      ownerUserId: shareDoc.ownerUserId,
      recipientUserId: shareDoc.recipientUserId,
      recipientKeyFingerprint: shareDoc.recipientKeyFingerprint,
      shareSetId: shareDoc.shareSetId,
      shareIndex: shareDoc.shareIndex,
      vaultKeyVersion: shareDoc.vaultKeyVersion,
      encryptionVersion: shareDoc.encryptionVersion,
    });

  const plainBuf = await subtle.decrypt(
    {
      name: "AES-GCM",
      iv: Buffer.from(shareDoc.encryptionIV, "base64"),
      additionalData: aad,
    },
    aesKey,
    Buffer.from(shareDoc.encryptedShareCiphertext, "base64")
  );
  return new Uint8Array(plainBuf);
}

describe("Phase 5 Trusted Contacts & Secure Key Sharing Suite", () => {
  const testDbUri =
    process.env.TEST_PHASE5_MONGODB_URI ||
    "mongodb://127.0.0.1:27017/digital_estate_planner_phase5_test";
  const accountPassword = "EstatePassword#2026";

  let smtp;
  let tempStorageDir;
  let server;
  let baseUrl;
  let sessionStore;

  async function registerAndSignInUser(
    name,
    email,
    { enableAppLock = true, pin = "482917" } = {}
  ) {
    const client = new BrowserClient(baseUrl);
    smtp.clear();

    const regRes = await client.request("POST", "/api/auth/register", {
      body: {
        name,
        email,
        password: accountPassword,
        confirmPassword: accountPassword,
      },
    });
    assert.equal(regRes.status, 201);

    const verifyToken = extractTokenFromEmail(smtp.messages[0].raw);
    const verifyRes = await client.request("POST", "/api/auth/verify-email", {
      body: { token: verifyToken },
    });
    assert.equal(verifyRes.status, 200);

    smtp.clear();
    const loginRes = await client.request("POST", "/api/auth/login", {
      body: { email, password: accountPassword },
    });
    assert.equal(loginRes.status, 200);
    const otp = extractOtpFromEmail(smtp.messages[0].raw);
    const otpRes = await client.request("POST", "/api/auth/verify-device", {
      body: { otp, trustDevice: true },
    });
    assert.equal(otpRes.status, 200);

    const meRes = await client.request("GET", "/api/auth/me");
    assert.equal(meRes.status, 200);

    if (enableAppLock) {
      const reauthRes = await client.request("POST", "/api/auth/reauthenticate", {
        body: { password: accountPassword },
      });
      assert.equal(reauthRes.status, 200);

      const pinRes = await client.request("POST", "/api/app-lock/pin/setup", {
        body: { pin, confirmPin: pin },
      });
      assert.equal(pinRes.status, 200);
      client.unlockToken = pinRes.body.unlockToken;
    }

    return { client, userId: meRes.body.user.id, email, name };
  }

  async function inviteAndAccept({ ownerClient, recipientClient, email, name, role, relationship = "Trusted Family" }) {
    smtp.clear();
    const inviteRes = await ownerClient.request(
      "POST",
      "/api/trusted-contacts/invitations",
      {
        body: {
          email,
          name,
          relationship,
          personalNote: "Please confirm your estate contact designation.",
          assignedRole: role,
        },
      }
    );
    assert.equal(inviteRes.status, 201);
    const inviteToken = extractTokenFromEmail(smtp.messages[0].raw);
    assert.ok(inviteToken);

    const acceptRes = await recipientClient.request(
      "POST",
      "/api/trusted-contacts/invitations/accept",
      { body: { token: inviteToken } }
    );
    assert.equal(acceptRes.status, 200);
    return { inviteId: inviteRes.body.invitation.id, inviteToken };
  }

  before(async () => {
    smtp = await startLocalSmtpCatcher();
    tempStorageDir = await fs.mkdtemp(
      path.join(os.tmpdir(), "dep-phase5-vault-")
    );

    process.env.NODE_ENV = "test";
    process.env.FRONTEND_URL = "http://localhost:5173";
    process.env.WEBAUTHN_RP_ID = "localhost";
    process.env.WEBAUTHN_RP_NAME = "Digital Estate Planner";
    process.env.WEBAUTHN_ORIGIN = "http://localhost:5173";
    process.env.SESSION_SECRET =
      "test-session-secret-phase5-with-strong-entropy-0123456789abcdef";
    process.env.SMTP_HOST = "127.0.0.1";
    process.env.SMTP_PORT = String(smtp.port);
    process.env.SMTP_SECURE = "false";
    process.env.SMTP_USER = "";
    process.env.SMTP_PASS = "";
    process.env.EMAIL_FROM = "Digital Estate Phase 5 Test <no-reply@localhost>";

    await mongoose.connect(testDbUri, { serverSelectionTimeoutMS: 5000 });
    await mongoose.connection.db.dropDatabase();
    await Promise.all([
      User.syncIndexes(),
      AppLockSettings.syncIndexes(),
      AppUnlockGrant.syncIndexes(),
      Vault.syncIndexes(),
      ContactInvitation.syncIndexes(),
      TrustedContact.syncIndexes(),
      RecipientPublicKey.syncIndexes(),
      RecipientKeyChallenge.syncIndexes(),
      RecoveryConfiguration.syncIndexes(),
      KeyShareSet.syncIndexes(),
      EncryptedKeyShare.syncIndexes(),
      TrustedContactAuditLog.syncIndexes(),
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
        securityManagementMax: 500,
        pinVerifyMax: 200,
        pinManageMax: 200,
        reauthMax: 200,
        vaultMax: 500,
        contactInviteMax: 200,
        invitationRespondMax: 200,
        keyManagementMax: 500,
      },
    });

    server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(async () => {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    if (sessionStore) {
      await sessionStore.close().catch(() => {});
    }
    if (mongoose.connection.readyState === 1) {
      await mongoose.connection.db.dropDatabase().catch(() => {});
      await mongoose.disconnect();
    }
    if (smtp) {
      await smtp.close();
    }
    if (tempStorageDir) {
      await fs
        .rm(tempStorageDir, { recursive: true, force: true })
        .catch(() => {});
    }
  });

  it("enforces invitation lifecycle security, expiration, token single-use, email matching, and permission boundaries", async () => {
    const owner = await registerAndSignInUser("Alice Owner", "alice.p5@example.com");
    const bob = await registerAndSignInUser("Bob Trustee", "bob.p5@example.com", {
      enableAppLock: false,
    });
    const wrongUser = await registerAndSignInUser(
      "Charlie Wrong",
      "charlie.p5@example.com",
      { enableAppLock: false }
    );

    // Self-invitation rejected
    const selfRes = await owner.client.request(
      "POST",
      "/api/trusted-contacts/invitations",
      {
        body: {
          email: "alice.p5@example.com",
          name: "Myself",
          assignedRole: "trusted_contact",
        },
      }
    );
    assert.equal(selfRes.status, 400);
    assert.equal(selfRes.body.code, "CANNOT_INVITE_SELF");

    // Invalid email & unregistered user rejected
    const badEmailRes = await owner.client.request(
      "POST",
      "/api/trusted-contacts/invitations",
      {
        body: {
          email: "not-an-email",
          name: "Bad",
          assignedRole: "trusted_contact",
        },
      }
    );
    assert.equal(badEmailRes.status, 400);

    const unregisteredRes = await owner.client.request(
      "POST",
      "/api/trusted-contacts/invitations",
      {
        body: {
          email: "nobody@example.com",
          name: "Ghost User",
          assignedRole: "trusted_contact",
        },
      }
    );
    assert.equal(unregisteredRes.status, 400);
    assert.equal(unregisteredRes.body.code, "INVITATION_TARGET_INELIGIBLE");

    // Valid invitation -> stores only SHA-256 hash in MongoDB
    smtp.clear();
    const invRes = await owner.client.request(
      "POST",
      "/api/trusted-contacts/invitations",
      {
        body: {
          email: "bob.p5@example.com",
          name: "Bob Trustee",
          relationship: "Brother",
          personalNote: "Primary family trustee",
          assignedRole: "trusted_contact",
        },
      }
    );
    assert.equal(invRes.status, 201);
    const invToken1 = extractTokenFromEmail(smtp.messages[0].raw);
    assert.ok(invToken1);

    const dbInvite = await ContactInvitation.findById(invRes.body.invitation.id)
      .select("+tokenHash")
      .lean();
    assert.ok(dbInvite.tokenHash);
    assert.notEqual(dbInvite.tokenHash, invToken1);

    // Duplicate pending invitation rejected
    const dupRes = await owner.client.request(
      "POST",
      "/api/trusted-contacts/invitations",
      {
        body: {
          email: "bob.p5@example.com",
          name: "Bob Duplicate",
          assignedRole: "trusted_contact",
        },
      }
    );
    assert.equal(dupRes.status, 409);
    assert.equal(dupRes.body.code, "INVITATION_ALREADY_EXISTS");

    // Wrong account cannot inspect or accept Bob's invitation
    const wrongInspect = await wrongUser.client.request(
      "POST",
      "/api/trusted-contacts/invitations/inspect",
      { body: { token: invToken1 } }
    );
    assert.equal(wrongInspect.status, 403);
    assert.equal(wrongInspect.body.code, "INVITATION_EMAIL_MISMATCH");
    assert.equal(wrongInspect.body.invitation, undefined);

    const wrongAccept = await wrongUser.client.request(
      "POST",
      "/api/trusted-contacts/invitations/accept",
      { body: { token: invToken1 } }
    );
    assert.equal(wrongAccept.status, 403);

    // Unauthorized user cannot revoke Bob's invitation
    const unauthRevoke = await wrongUser.client.request(
      "POST",
      `/api/trusted-contacts/invitations/${invRes.body.invitation.id}/revoke`
    );
    assert.ok([403, 404].includes(unauthRevoke.status));

    // Expire invitation -> fails cleanly -> resend issues fresh token & revokes old token
    await ContactInvitation.updateOne(
      { _id: invRes.body.invitation.id },
      { $set: { expiresAt: new Date(Date.now() - 60_000) } }
    );
    const expiredAccept = await bob.client.request(
      "POST",
      "/api/trusted-contacts/invitations/accept",
      { body: { token: invToken1 } }
    );
    assert.equal(expiredAccept.status, 404);
    assert.equal(expiredAccept.body.code, "INVITATION_INVALID_OR_EXPIRED");

    smtp.clear();
    const resendRes = await owner.client.request(
      "POST",
      `/api/trusted-contacts/invitations/${invRes.body.invitation.id}/resend`
    );
    assert.equal(resendRes.status, 200);
    const invToken2 = extractTokenFromEmail(smtp.messages[0].raw);
    assert.ok(invToken2);
    assert.notEqual(invToken2, invToken1);

    // Bob inspects & accepts with fresh token -> owner notification email sent -> token single-use prevents replay
    smtp.clear();
    const okInspect = await bob.client.request(
      "POST",
      "/api/trusted-contacts/invitations/inspect",
      { body: { token: invToken2 } }
    );
    assert.equal(okInspect.status, 200);
    assert.equal(okInspect.body.invitation.ownerName, "Alice Owner");

    const okAccept = await bob.client.request(
      "POST",
      "/api/trusted-contacts/invitations/accept",
      { body: { token: invToken2 } }
    );
    assert.equal(okAccept.status, 200);
    assert.ok(smtp.messages.length >= 1);

    const replayAccept = await bob.client.request(
      "POST",
      "/api/trusted-contacts/invitations/accept",
      { body: { token: invToken2 } }
    );
    assert.equal(replayAccept.status, 404);

    // Permission boundaries: owner views/edits role, contact cannot self-elevate role, unrelated user cannot view
    const ownerContacts = await owner.client.request("GET", "/api/trusted-contacts");
    assert.equal(ownerContacts.status, 200);
    assert.equal(ownerContacts.body.contacts.length, 1);
    const bobContactId = ownerContacts.body.contacts[0].id;

    const bobSelfEdit = await bob.client.request(
      "PATCH",
      `/api/trusted-contacts/${bobContactId}`,
      { body: { role: "recovery_participant" } }
    );
    assert.ok([403, 404].includes(bobSelfEdit.status));

    const wrongGetContact = await wrongUser.client.request(
      "GET",
      `/api/trusted-contacts/${bobContactId}`
    );
    assert.ok([403, 404].includes(wrongGetContact.status));
  });

  it("verifies ECDH P-256 keys, 3-of-5 Shamir split/reconstruction, tampering & substitution rejection, revocation, and VMK regeneration continuity", async () => {
    const owner = await registerAndSignInUser("Vault Owner", "owner.k5@example.com");
    const { rawVmk } = await setupVaultForClient(
      owner.client,
      owner.userId,
      "OwnerVault#MasterKey2026"
    );

    // Onboard 5 recovery participants + 1 emergency contact + 1 unrelated attacker
    const recoveryParticipants = [];
    for (let i = 1; i <= 5; i += 1) {
      const pUser = await registerAndSignInUser(
        `Participant ${i}`,
        `p${i}.k5@example.com`
      );
      const keyData = await registerVerifiedRecipientKey(
        pUser.client,
        pUser.userId,
        accountPassword,
        `RecKeyPass#0${i}!2026`
      );

      // Verify zero plaintext private key stored in MongoDB
      const rawKeyDoc = await RecipientPublicKey.findById(
        keyData.recipientKeyDoc.id
      ).lean();
      assert.equal(JSON.stringify(rawKeyDoc).includes("RecKeyPass"), false);
      assert.ok(rawKeyDoc.wrappedPrivateKey);

      await inviteAndAccept({
        ownerClient: owner.client,
        recipientClient: pUser.client,
        email: pUser.email,
        name: pUser.name,
        role: "recovery_participant",
      });

      recoveryParticipants.push({ ...pUser, ...keyData });
    }

    const emergencyUser = await registerAndSignInUser(
      "Grace Emergency",
      "grace.emergency@example.com"
    );
    await registerVerifiedRecipientKey(
      emergencyUser.client,
      emergencyUser.userId,
      accountPassword,
      "GraceKey#Secret2026"
    );
    await inviteAndAccept({
      ownerClient: owner.client,
      recipientClient: emergencyUser.client,
      email: emergencyUser.email,
      name: emergencyUser.name,
      role: "emergency_contact",
    });

    const unrelated = await registerAndSignInUser(
      "Mallory Attacker",
      "mallory.k5@example.com"
    );

    // Check default 3-of-5 recovery configuration
    const initConfig = await owner.client.request(
      "GET",
      "/api/recovery/configuration"
    );
    assert.equal(initConfig.status, 200);
    assert.equal(initConfig.body.configuration.requiredThreshold, 3);
    assert.equal(initConfig.body.configuration.totalParticipants, 5);
    assert.equal(initConfig.body.eligibleParticipants.length, 5);

    // Threshold validation rejects < 2 or > participant count
    await owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const lowThreshRes = await owner.client.request(
      "PUT",
      "/api/recovery/configuration",
      {
        body: {
          requiredThreshold: 1,
          totalParticipants: 5,
        },
      }
    );
    assert.equal(lowThreshRes.status, 400);

    const exceedThreshRes = await owner.client.request(
      "PUT",
      "/api/recovery/configuration",
      {
        body: {
          requiredThreshold: 6,
          totalParticipants: 5,
        },
      }
    );
    assert.equal(exceedThreshRes.status, 400);

    // Configure 3-of-5 across all 5 verified participants & verify zero plaintext VMK/shares uploaded
    const eligibleList = initConfig.body.eligibleParticipants;
    const saveCfgRes = await owner.client.request(
      "PUT",
      "/api/recovery/configuration",
      {
        body: {
          requiredThreshold: 3,
          totalParticipants: 5,
          participantContactIds: eligibleList.map((p) => p.id),
        },
      }
    );
    assert.equal(saveCfgRes.status, 200);

    const prepSet1 = await owner.client.request(
      "POST",
      "/api/recovery/share-sets/prepare"
    );
    assert.equal(prepSet1.status, 200);

    const splitBundle1 = await splitAndEncryptTestVmk({
      rawVmkBytes: rawVmk,
      allocation: prepSet1.body.allocation,
      threshold: 3,
      participants: eligibleList,
    });

    const uploadSet1 = await owner.client.request(
      "POST",
      "/api/recovery/share-sets",
      { body: splitBundle1.payload }
    );
    assert.equal(uploadSet1.status, 201);
    assert.equal(uploadSet1.body.shareSet.threshold, 3);
    assert.equal(uploadSet1.body.shareSet.totalShares, 5);
    assert.equal(uploadSet1.body.shareStatuses[0].encryptedShareCiphertext, undefined);

    // MongoDB must never contain raw VMK or any plaintext share bytes
    const allDbShares = await EncryptedKeyShare.find({
      shareSetId: uploadSet1.body.shareSet.id,
    }).lean();
    assert.equal(allDbShares.length, 5);
    const dbSerialized = JSON.stringify(allDbShares);
    assert.equal(
      dbSerialized.includes(Buffer.from(rawVmk).toString("base64")),
      false
    );
    for (const s of splitBundle1.rawShares) {
      assert.equal(
        dbSerialized.includes(Buffer.from(s).toString("base64")),
        false
      );
    }

    // Distinct encrypted shares check
    const cipherTexts = new Set(allDbShares.map((d) => d.encryptedShareCiphertext));
    const ivs = new Set(allDbShares.map((d) => d.encryptionIV));
    assert.equal(cipherTexts.size, 5);
    assert.equal(ivs.size, 5);

    // Isolation checks: emergency contact has zero shares, participant cannot access another's share, unrelated cannot access
    const emergencyShares = await emergencyUser.client.request(
      "GET",
      "/api/recovery/shares/my"
    );
    assert.equal(emergencyShares.status, 200);
    assert.equal(emergencyShares.body.shares.length, 0);

    const p1SharesRes = await recoveryParticipants[0].client.request(
      "GET",
      "/api/recovery/shares/my"
    );
    assert.equal(p1SharesRes.status, 200);
    assert.equal(p1SharesRes.body.shares.length, 1);

    const p2SharesRes = await recoveryParticipants[1].client.request(
      "GET",
      "/api/recovery/shares/my"
    );
    assert.equal(p2SharesRes.status, 200);
    assert.equal(p2SharesRes.body.shares.length, 1);

    const crossShareRes = await recoveryParticipants[0].client.request(
      "GET",
      `/api/recovery/shares/my/${p2SharesRes.body.shares[0].id}`
    );
    assert.equal(crossShareRes.status, 404);

    const emergencyTargeted = await emergencyUser.client.request(
      "GET",
      `/api/recovery/shares/my/${p1SharesRes.body.shares[0].id}`
    );
    assert.equal(emergencyTargeted.status, 404);

    const unauthTargeted = await unrelated.client.request(
      "GET",
      `/api/recovery/shares/my/${p1SharesRes.body.shares[0].id}`
    );
    assert.equal(unauthTargeted.status, 404);

    // Fetch remaining shares for p3, p4, p5 & test Shamir + ECDH crypto matrix
    const pShares = [];
    for (let i = 0; i < 5; i += 1) {
      const res = await recoveryParticipants[i].client.request(
        "GET",
        "/api/recovery/shares/my"
      );
      assert.equal(res.status, 200);
      assert.equal(res.body.shares.length, 1);
      pShares.push(res.body.shares[0]);
    }

    // Wrong recipient private key MUST fail decrypting Participant 1's share
    await assert.rejects(() =>
      decryptShareForRecipient({
        shareDoc: pShares[0],
        recipientPrivateKey: recoveryParticipants[1].privateKey,
      })
    );

    // Tampered ciphertext MUST fail GCM authentication
    const tamperedBuf = Buffer.from(pShares[0].encryptedShareCiphertext, "base64");
    tamperedBuf[0] ^= 0xff;
    await assert.rejects(() =>
      decryptShareForRecipient({
        shareDoc: {
          ...pShares[0],
          encryptedShareCiphertext: tamperedBuf.toString("base64"),
        },
        recipientPrivateKey: recoveryParticipants[0].privateKey,
      })
    );

    // Vault / participant substitution AAD mismatch MUST fail GCM authentication
    await assert.rejects(() =>
      decryptShareForRecipient({
        shareDoc: pShares[0],
        recipientPrivateKey: recoveryParticipants[0].privateKey,
        overrideAad: buildShareAad({
          vaultId: "ffffffffffffffffffffffff",
          ownerUserId: pShares[0].ownerUserId,
          recipientUserId: pShares[0].recipientUserId,
          recipientKeyFingerprint: pShares[0].recipientKeyFingerprint,
          shareSetId: pShares[0].shareSetId,
          shareIndex: pShares[0].shareIndex,
          vaultKeyVersion: pShares[0].vaultKeyVersion,
        }),
      })
    );

    // Decrypt all 5 shares legitimately with each recipient's private key
    const decryptedShares = await Promise.all(
      pShares.map((shareDoc, idx) =>
        decryptShareForRecipient({
          shareDoc,
          recipientPrivateKey: recoveryParticipants[idx].privateKey,
        })
      )
    );

    // Quorum verification: 2 shares (< threshold 3) CANNOT reconstruct rawVmk
    const insufficientReconstructed = await combine(decryptedShares.slice(0, 2));
    assert.equal(
      Buffer.from(insufficientReconstructed).equals(Buffer.from(rawVmk)),
      false
    );

    // Exact threshold (3 shares: e.g. #1, #3, #5) reconstructs exact original VMK
    const exactThresholdReconstructed = await combine([
      decryptedShares[0],
      decryptedShares[2],
      decryptedShares[4],
    ]);
    assert.equal(
      Buffer.from(exactThresholdReconstructed).equals(Buffer.from(rawVmk)),
      true
    );

    // More than threshold (4 and 5 shares) reconstructs exact original VMK
    const fourSharesReconstructed = await combine(decryptedShares.slice(0, 4));
    assert.equal(
      Buffer.from(fourSharesReconstructed).equals(Buffer.from(rawVmk)),
      true
    );

    // Revoking share set rejects participant access to revoked share & marks config needsRegeneration
    await owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const revokeRes = await owner.client.request(
      "POST",
      `/api/recovery/share-sets/${uploadSet1.body.shareSet.id}/revoke`
    );
    assert.equal(revokeRes.status, 200);
    assert.equal(revokeRes.body.shareSet.status, "revoked");

    const revokedShareFetch = await recoveryParticipants[0].client.request(
      "GET",
      `/api/recovery/shares/my/${pShares[0].id}`
    );
    assert.equal(revokedShareFetch.status, 403);
    assert.equal(revokedShareFetch.body.code, "SHARE_SET_INACTIVE");

    // Remove 1 participant & change threshold from 3-of-5 to 2-of-4 -> regenerate new shares -> SAME VMK reconstructs cleanly!
    const removingContactId = eligibleList[4].id;
    const removeRes = await owner.client.request(
      "DELETE",
      `/api/trusted-contacts/${removingContactId}`
    );
    assert.equal(removeRes.status, 200);

    const remainingIds = eligibleList.slice(0, 4).map((p) => p.id);
    const update2of4 = await owner.client.request(
      "PUT",
      "/api/recovery/configuration",
      {
        body: {
          requiredThreshold: 2,
          totalParticipants: 4,
          participantContactIds: remainingIds,
        },
      }
    );
    assert.equal(update2of4.status, 200);

    const prepSet2 = await owner.client.request(
      "POST",
      "/api/recovery/share-sets/prepare"
    );
    assert.equal(prepSet2.status, 200);

    const splitBundle2 = await splitAndEncryptTestVmk({
      rawVmkBytes: rawVmk,
      allocation: prepSet2.body.allocation,
      threshold: 2,
      participants: eligibleList.slice(0, 4),
    });

    const uploadSet2 = await owner.client.request(
      "POST",
      "/api/recovery/share-sets",
      { body: splitBundle2.payload }
    );
    assert.equal(uploadSet2.status, 201);
    assert.equal(uploadSet2.body.shareSet.threshold, 2);
    assert.equal(uploadSet2.body.shareSet.totalShares, 4);

    // Reconstruct exact same VMK with any 2 of the 4 new shares
    const newShareDocs = await Promise.all(
      recoveryParticipants.slice(0, 2).map(async (p) => {
        const res = await p.client.request("GET", "/api/recovery/shares/my");
        assert.equal(res.status, 200);
        assert.equal(res.body.shares.length, 1);
        return res.body.shares[0];
      })
    );
    const newDecrypted2 = await Promise.all(
      newShareDocs.map((shareDoc, idx) =>
        decryptShareForRecipient({
          shareDoc,
          recipientPrivateKey: recoveryParticipants[idx].privateKey,
        })
      )
    );
    const regeneratedVmk = await combine(newDecrypted2);
    assert.equal(
      Buffer.from(regeneratedVmk).equals(Buffer.from(rawVmk)),
      true
    );

    // Demoting Participant 1 away from recovery_participant invalidates active share set immediately
    const demoteRes = await owner.client.request(
      "PATCH",
      `/api/trusted-contacts/${eligibleList[0].id}`,
      { body: { role: "emergency_contact" } }
    );
    assert.equal(demoteRes.status, 200);
    assert.equal(demoteRes.body.shareSetInvalidated, true);

    const afterDemoteFetch = await recoveryParticipants[0].client.request(
      "GET",
      `/api/recovery/shares/my/${newShareDocs[0].id}`
    );
    assert.equal(afterDemoteFetch.status, 403);
    assert.equal(afterDemoteFetch.body.code, "SHARE_ACCESS_DENIED");

    // Re-promote Participant 1, generate active 2-of-2, then rotate Participant 2's key -> invalidates active share set
    await owner.client.request("PATCH", `/api/trusted-contacts/${eligibleList[0].id}`, {
      body: { role: "recovery_participant" },
    });
    const prepSet3 = await owner.client.request(
      "POST",
      "/api/recovery/share-sets/prepare"
    );
    const eligibleLatest = (
      await owner.client.request("GET", "/api/recovery/configuration")
    ).body.eligibleParticipants;
    const twoParticipants = eligibleLatest.slice(0, 2);
    const splitBundle3 = await splitAndEncryptTestVmk({
      rawVmkBytes: rawVmk,
      allocation: prepSet3.body.allocation,
      threshold: 2,
      participants: twoParticipants,
    });
    const uploadSet3 = await owner.client.request(
      "POST",
      "/api/recovery/share-sets",
      { body: splitBundle3.payload }
    );
    assert.equal(uploadSet3.status, 201);

    const rotatedKey2 = await registerVerifiedRecipientKey(
      recoveryParticipants[1].client,
      recoveryParticipants[1].userId,
      accountPassword,
      "RecKeyPass#Rotated#2026"
    );
    assert.equal(rotatedKey2.recipientKeyDoc.keyVersion, 2);

    const cfgAfterRotation = await owner.client.request(
      "GET",
      "/api/recovery/configuration"
    );
    assert.equal(cfgAfterRotation.status, 200);
    assert.equal(cfgAfterRotation.body.activeShareSet, null);
    assert.equal(cfgAfterRotation.body.configuration.needsRegeneration, true);

    // Verify audit log recorded lifecycle events without leaking secrets
    const auditRes = await owner.client.request(
      "GET",
      "/api/trusted-contacts/audit-logs?limit=50"
    );
    assert.equal(auditRes.status, 200);
    const eventTypes = new Set(auditRes.body.auditLogs.map((l) => l.eventType));
    assert.equal(eventTypes.has("INVITATION_CREATED"), true);
    assert.equal(eventTypes.has("INVITATION_ACCEPTED"), true);
    assert.equal(eventTypes.has("RECOVERY_THRESHOLD_CHANGED"), true);
    assert.equal(eventTypes.has("SHARE_SET_GENERATED"), true);
    assert.equal(eventTypes.has("SHARE_SET_REVOKED"), true);
    assert.equal(eventTypes.has("CONTACT_REMOVED"), true);
    assert.equal(eventTypes.has("PERMISSION_CHANGED"), true);
    assert.equal(eventTypes.has("RECIPIENT_KEY_ROTATED"), true);
    assert.equal(
      JSON.stringify(auditRes.body.auditLogs).includes(
        Buffer.from(rawVmk).toString("base64")
      ),
      false
    );
  });
});
