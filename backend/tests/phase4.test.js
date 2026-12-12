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
import { createApp } from "../app.js";
import { VAULT_MAX_FILE_SIZE_BYTES } from "../config/security.js";
import AppLockSettings from "../models/AppLockSettings.js";
import AppUnlockGrant from "../models/AppUnlockGrant.js";
import DigitalAsset from "../models/DigitalAsset.js";
import User from "../models/User.js";
import Vault from "../models/Vault.js";
import VaultFile from "../models/VaultFile.js";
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

    socket.write("220 localhost ESMTP TestRelay\r\n");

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
    { body, formData, headers = {}, includeUnlock = true, binary = false } = {}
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
    if (formData !== undefined) {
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

    if (binary && response.ok) {
      const arrayBuffer = await response.arrayBuffer();
      return {
        status: response.status,
        headers: response.headers,
        buffer: Buffer.from(arrayBuffer),
      };
    }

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
        formData,
        headers: { ...headers, "X-CSRF-Token": this.csrfToken },
        includeUnlock,
        binary,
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

/**
 * Node Web Crypto + Argon2id test helpers matching frontend vaultKeyService.js
 * and vaultCryptoService.js formats bit-for-bit.
 */
async function generateClientVmk() {
  const raw = crypto.randomBytes(32);
  const key = await subtle.importKey(
    "raw",
    raw,
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
  return { key, rawHex: raw.toString("hex"), rawBase64: raw.toString("base64") };
}

async function deriveWrappingKey(passphrase, saltBytes, kdfParams = TEST_KDF_PARAMS) {
  const rawHash = await argon2.hash(passphrase, {
    type: argon2.argon2id,
    salt: Buffer.from(saltBytes),
    memoryCost: kdfParams.memoryCost,
    timeCost: kdfParams.timeCost,
    parallelism: kdfParams.parallelism,
    hashLength: kdfParams.hashLength || 32,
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

function wrapAad(userId, keyVersion = 1, encryptionVersion = 1) {
  return Buffer.from(
    `DEP-VAULT-WRAP-v${encryptionVersion}|${String(userId)}|${Number(keyVersion)}`,
    "utf8"
  );
}

async function buildEnvelope({
  vmkKey,
  passphrase,
  userId,
  keyVersion = 1,
  kdfParams = TEST_KDF_PARAMS,
}) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const kek = await deriveWrappingKey(passphrase, salt, kdfParams);
  const wrappedBuffer = await subtle.wrapKey("raw", vmkKey, kek, {
    name: "AES-GCM",
    iv,
    additionalData: wrapAad(userId, keyVersion, 1),
  });

  return {
    wrappedMasterKey: Buffer.from(wrappedBuffer).toString("base64"),
    wrappingSalt: salt.toString("base64"),
    wrappingIV: iv.toString("base64"),
    kdfAlgorithm: "argon2id",
    kdfParameters: { ...kdfParams },
    encryptionAlgorithm: "AES-256-GCM",
    encryptionVersion: 1,
  };
}

async function unwrapEnvelope(envelope, passphrase) {
  const salt = Buffer.from(envelope.wrappingSalt, "base64");
  const iv = Buffer.from(envelope.wrappingIV, "base64");
  const wrapped = Buffer.from(envelope.wrappedMasterKey, "base64");
  const kek = await deriveWrappingKey(passphrase, salt, envelope.kdfParameters);

  return subtle.unwrapKey(
    "raw",
    wrapped,
    kek,
    {
      name: "AES-GCM",
      iv,
      additionalData: wrapAad(
        envelope.userId,
        envelope.keyVersion,
        envelope.encryptionVersion
      ),
    },
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
}

function assetTitleAad({ userId, assetId, assetVersion = 1, encryptionVersion = 1 }) {
  return Buffer.from(
    `DEP-ASSET-TITLE-v${encryptionVersion}|${String(userId)}|${String(assetId)}|${Number(assetVersion)}`,
    "utf8"
  );
}

function assetPayloadAad({
  userId,
  assetId,
  assetVersion = 1,
  encryptionVersion = 1,
}) {
  return Buffer.from(
    `DEP-ASSET-PAYLOAD-v${encryptionVersion}|${String(userId)}|${String(assetId)}|${Number(assetVersion)}`,
    "utf8"
  );
}

function fileNameAad({ userId, assetId, fileId, encryptionVersion = 1 }) {
  return Buffer.from(
    `DEP-FILE-NAME-v${encryptionVersion}|${String(userId)}|${String(assetId)}|${String(fileId)}`,
    "utf8"
  );
}

function fileDataAad({ userId, assetId, fileId, encryptionVersion = 1 }) {
  return Buffer.from(
    `DEP-FILE-DATA-v${encryptionVersion}|${String(userId)}|${String(assetId)}|${String(fileId)}`,
    "utf8"
  );
}

async function encryptAsset({
  vmkKey,
  userId,
  assetId,
  assetVersion = 1,
  category,
  title,
  fields,
}) {
  const titleIV = crypto.randomBytes(12);
  const encryptionIV = crypto.randomBytes(12);

  const encryptedTitleBuf = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: titleIV,
      additionalData: assetTitleAad({ userId, assetId, assetVersion }),
    },
    vmkKey,
    Buffer.from(title, "utf8")
  );

  const encryptedPayloadBuf = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: encryptionIV,
      additionalData: assetPayloadAad({ userId, assetId, assetVersion }),
    },
    vmkKey,
    Buffer.from(JSON.stringify({ category, fields }), "utf8")
  );

  return {
    category,
    encryptedTitle: Buffer.from(encryptedTitleBuf).toString("base64"),
    titleIV: titleIV.toString("base64"),
    encryptedPayload: Buffer.from(encryptedPayloadBuf).toString("base64"),
    encryptionIV: encryptionIV.toString("base64"),
    encryptionVersion: 1,
  };
}

async function decryptAsset({ vmkKey, asset }) {
  const titleBuf = await subtle.decrypt(
    {
      name: "AES-GCM",
      iv: Buffer.from(asset.titleIV, "base64"),
      additionalData: assetTitleAad({
        userId: asset.userId,
        assetId: asset.id,
        assetVersion: asset.assetVersion,
        encryptionVersion: asset.encryptionVersion,
      }),
    },
    vmkKey,
    Buffer.from(asset.encryptedTitle, "base64")
  );

  const payloadBuf = await subtle.decrypt(
    {
      name: "AES-GCM",
      iv: Buffer.from(asset.encryptionIV, "base64"),
      additionalData: assetPayloadAad({
        userId: asset.userId,
        assetId: asset.id,
        assetVersion: asset.assetVersion,
        encryptionVersion: asset.encryptionVersion,
      }),
    },
    vmkKey,
    Buffer.from(asset.encryptedPayload, "base64")
  );

  return {
    id: asset.id,
    category: asset.category,
    title: Buffer.from(titleBuf).toString("utf8"),
    payload: JSON.parse(Buffer.from(payloadBuf).toString("utf8")),
    assetVersion: asset.assetVersion,
  };
}

async function encryptFilePayload({
  vmkKey,
  userId,
  assetId,
  fileId,
  fileName,
  contentBytes,
}) {
  const fileNameIV = crypto.randomBytes(12);
  const encryptionIV = crypto.randomBytes(12);

  const encNameBuf = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: fileNameIV,
      additionalData: fileNameAad({ userId, assetId, fileId }),
    },
    vmkKey,
    Buffer.from(fileName, "utf8")
  );

  const encDataBuf = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: encryptionIV,
      additionalData: fileDataAad({ userId, assetId, fileId }),
    },
    vmkKey,
    contentBytes
  );

  return {
    encryptedFileName: Buffer.from(encNameBuf).toString("base64"),
    fileNameIV: fileNameIV.toString("base64"),
    encryptionIV: encryptionIV.toString("base64"),
    ciphertextBuffer: Buffer.from(encDataBuf),
  };
}

async function decryptFileDownload({
  vmkKey,
  userId,
  assetId,
  fileId,
  downloadRes,
}) {
  const encryptionVersion = Number(
    downloadRes.headers.get("x-encryption-version") || "1"
  );
  const encFileName = downloadRes.headers.get("x-encrypted-file-name");
  const fileNameIv = downloadRes.headers.get("x-file-name-iv");
  const dataIv = downloadRes.headers.get("x-file-encryption-iv");

  const nameBuf = await subtle.decrypt(
    {
      name: "AES-GCM",
      iv: Buffer.from(fileNameIv, "base64"),
      additionalData: fileNameAad({
        userId,
        assetId,
        fileId,
        encryptionVersion,
      }),
    },
    vmkKey,
    Buffer.from(encFileName, "base64")
  );

  const plainDataBuf = await subtle.decrypt(
    {
      name: "AES-GCM",
      iv: Buffer.from(dataIv, "base64"),
      additionalData: fileDataAad({
        userId,
        assetId,
        fileId,
        encryptionVersion,
      }),
    },
    vmkKey,
    downloadRes.buffer
  );

  return {
    fileName: Buffer.from(nameBuf).toString("utf8"),
    plainBytes: Buffer.from(plainDataBuf),
  };
}

describe("Phase 4 Digital Asset Vault Integration & Security Suite", () => {
  const testDbUri =
    process.env.TEST_PHASE4_MONGODB_URI ||
    "mongodb://127.0.0.1:27017/digital_estate_planner_phase4_test";

  const accountPassword = "EstatePassword#2026";
  let smtp;
  let tempStorageDir;
  let server;
  let baseUrl;
  let sessionStore;

  async function onboardAndUnlockUser(name, email, pin = "482917") {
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
    assert.equal(loginRes.body.requiresDeviceVerification, true);

    const otp = extractOtpFromEmail(smtp.messages[0].raw);
    const otpRes = await client.request("POST", "/api/auth/verify-device", {
      body: { otp, trustDevice: true },
    });
    assert.equal(otpRes.status, 200);

    const meRes = await client.request("GET", "/api/auth/me");
    assert.equal(meRes.status, 200);

    // Enable Phase 3 App Lock (6-digit PIN) after recent password confirmation
    const reauthRes = await client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    assert.equal(reauthRes.status, 200);

    const pinSetupRes = await client.request("POST", "/api/app-lock/pin/setup", {
      body: { pin, confirmPin: pin },
    });
    assert.equal(pinSetupRes.status, 200);
    assert.ok(pinSetupRes.body.unlockToken);
    client.unlockToken = pinSetupRes.body.unlockToken;

    return {
      client,
      userId: meRes.body.user.id,
      pin,
    };
  }

  before(async () => {
    smtp = await startLocalSmtpCatcher();
    tempStorageDir = await fs.mkdtemp(
      path.join(os.tmpdir(), "dep-phase4-vault-")
    );

    process.env.NODE_ENV = "test";
    process.env.FRONTEND_URL = "http://localhost:5173";
    process.env.WEBAUTHN_RP_ID = "localhost";
    process.env.WEBAUTHN_RP_NAME = "Digital Estate Planner";
    process.env.WEBAUTHN_ORIGIN = "http://localhost:5173";
    process.env.SESSION_SECRET =
      "test-session-secret-phase4-with-strong-entropy-9876543210";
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
        registerMax: 100,
        loginMax: 100,
        verifyEmailMax: 100,
        resendVerificationMax: 100,
        otpVerifyMax: 100,
        otpResendMax: 100,
        passwordResetRequestMax: 100,
        passwordResetConfirmMax: 100,
        securityManagementMax: 200,
        pinVerifyMax: 100,
        pinManageMax: 100,
        webauthnMax: 100,
        reauthMax: 100,
        vaultMax: 500,
        vaultUploadMax: 100,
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

  it("enforces App Lock prerequisite, recent auth, envelope validation, and zero plaintext VMK storage", async () => {
    // 1. User without App Lock enabled cannot initialize Vault or access assets
    const rawUserClient = new BrowserClient(baseUrl);
    smtp.clear();
    await rawUserClient.request("POST", "/api/auth/register", {
      body: {
        name: "No Lock User",
        email: "nolock.vault@example.com",
        password: accountPassword,
        confirmPassword: accountPassword,
      },
    });
    const tok = extractTokenFromEmail(smtp.messages[0].raw);
    await rawUserClient.request("POST", "/api/auth/verify-email", {
      body: { token: tok },
    });
    smtp.clear();
    await rawUserClient.request("POST", "/api/auth/login", {
      body: { email: "nolock.vault@example.com", password: accountPassword },
    });
    const otp = extractOtpFromEmail(smtp.messages[0].raw);
    await rawUserClient.request("POST", "/api/auth/verify-device", {
      body: { otp, trustDevice: true },
    });
    const meRaw = await rawUserClient.request("GET", "/api/auth/me");
    const rawUserId = meRaw.body.user.id;

    const statusBefore = await rawUserClient.request("GET", "/api/vault/status");
    assert.equal(statusBefore.status, 200);
    assert.equal(statusBefore.body.initialized, false);
    assert.equal(statusBefore.body.appLockEnabled, false);

    const { key: vmk, rawBase64 } = await generateClientVmk();
    const envPayload = await buildEnvelope({
      vmkKey: vmk,
      passphrase: "VaultSetup#Passphrase99",
      userId: rawUserId,
    });

    const preLockSetupRes = await rawUserClient.request("POST", "/api/vault/setup", {
      body: envPayload,
    });
    assert.equal(preLockSetupRes.status, 403);
    assert.equal(preLockSetupRes.body.code, "APP_LOCK_SETUP_REQUIRED");

    const preLockAssetRes = await rawUserClient.request("GET", "/api/assets");
    assert.equal(preLockAssetRes.status, 403);
    assert.equal(preLockAssetRes.body.code, "APP_LOCK_SETUP_REQUIRED");

    // 2. Enable App Lock & clear recentAuth timestamp -> setup must reject with RECENT_AUTH_REQUIRED
    await rawUserClient.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const pinRes = await rawUserClient.request("POST", "/api/app-lock/pin/setup", {
      body: { pin: "739104", confirmPin: "739104" },
    });
    rawUserClient.unlockToken = pinRes.body.unlockToken;

    const sessionsCol = mongoose.connection.collection("sessions");
    await sessionsCol.updateMany(
      {},
      { $set: { "session.reauthenticatedAt": 0 } }
    );

    const noReauthSetup = await rawUserClient.request("POST", "/api/vault/setup", {
      body: envPayload,
    });
    assert.equal(noReauthSetup.status, 403);
    assert.equal(noReauthSetup.body.code, "RECENT_AUTH_REQUIRED");

    // 3. Re-auth and verify invalid parameters are rejected
    await rawUserClient.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });

    const badIvRes = await rawUserClient.request("POST", "/api/vault/setup", {
      body: {
        ...envPayload,
        wrappingIV: Buffer.from("short").toString("base64"),
      },
    });
    assert.equal(badIvRes.status, 400);
    assert.equal(badIvRes.body.code, "VALIDATION_ERROR");

    const badKdfRes = await rawUserClient.request("POST", "/api/vault/setup", {
      body: {
        ...envPayload,
        kdfParameters: { ...TEST_KDF_PARAMS, memoryCost: 1024 },
      },
    });
    assert.equal(badKdfRes.status, 400);

    // 4. Valid Vault Setup
    const setupRes = await rawUserClient.request("POST", "/api/vault/setup", {
      body: envPayload,
    });
    assert.equal(setupRes.status, 201);
    assert.equal(setupRes.body.envelope.keyVersion, 1);
    assert.equal(setupRes.body.envelope.kdfAlgorithm, "argon2id");
    assert.equal(setupRes.body.envelope.encryptionAlgorithm, "AES-256-GCM");

    // 5. Reject duplicate setup
    const dupRes = await rawUserClient.request("POST", "/api/vault/setup", {
      body: envPayload,
    });
    assert.equal(dupRes.status, 409);
    assert.equal(dupRes.body.code, "VAULT_ALREADY_EXISTS");

    // 6. Verify DB contains NO plaintext passphrase or raw VMK
    const dbVault = await Vault.findOne({ userId: rawUserId }).lean();
    assert.ok(dbVault);
    const dbText = JSON.stringify(dbVault);
    assert.equal(dbText.includes("VaultSetup#Passphrase99"), false);
    assert.equal(dbText.includes(rawBase64), false);
    assert.equal(dbVault.wrappedMasterKey, envPayload.wrappedMasterKey);
  });

  it("verifies AES-256-GCM AAD tampering detection, CRUD lifecycle, pagination, and zero server plaintext", async () => {
    const { client, userId } = await onboardAndUnlockUser(
      "Alice Vault",
      "alice.vault@example.com"
    );

    const passphrase = "Alice#StrongVaultKey!2026";
    const { key: vmk } = await generateClientVmk();
    const envelopePayload = await buildEnvelope({ vmkKey: vmk, passphrase, userId });

    const setupRes = await client.request("POST", "/api/vault/setup", {
      body: envelopePayload,
    });
    assert.equal(setupRes.status, 201);

    // Verify wrong passphrase & tampered ciphertext rejection
    const getEnvRes = await client.request("GET", "/api/vault/key-envelope");
    assert.equal(getEnvRes.status, 200);
    await assert.rejects(() =>
      unwrapEnvelope(getEnvRes.body.envelope, "Wrong#Passphrase!2026")
    );

    const tamperedBytes = Buffer.from(getEnvRes.body.envelope.wrappedMasterKey, "base64");
    tamperedBytes[0] ^= 0xff;
    await assert.rejects(() =>
      unwrapEnvelope(
        {
          ...getEnvRes.body.envelope,
          wrappedMasterKey: tamperedBytes.toString("base64"),
        },
        passphrase
      )
    );

    // Unwrap with correct passphrase
    const unlockedVmk = await unwrapEnvelope(getEnvRes.body.envelope, passphrase);

    // Prepare + create 3 assets across distinct categories
    const createdRecords = [
      {
        category: "Bank and Financial Accounts",
        title: "Primary Reserve Checking Access",
        fields: {
          institutionName: "Meridian National",
          accountType: "Checking",
          accountReference: "Acct ending 4829",
          notes: "Executor reference dossier B-17",
        },
      },
      {
        category: "Insurance",
        title: "Family Term Life Policy",
        fields: {
          provider: "Guardian Mutual",
          policyReference: "POL-99402-TX",
          renewalDate: "2027-03-15",
          contactInfo: "claims@guardian-example.invalid",
          notes: "Beneficiary binder in study safe",
        },
      },
      {
        category: "Recovery Instructions",
        title: "Hardware Authenticator & YubiKey Notes",
        fields: {
          deviceOrScope: "Primary Phone + Desk Vault",
          recoverySteps: "Retrieve fireproof safe pouch #2",
          custodianHint: "Backup stored alongside notarized will",
          notes: "Critical emergency sequence",
        },
      },
    ];

    const createdIds = [];

    for (const item of createdRecords) {
      const prep = await client.request("POST", "/api/assets/prepare");
      assert.equal(prep.status, 200);
      const { assetId, allocationToken } = prep.body.allocation;

      const cipher = await encryptAsset({
        vmkKey: unlockedVmk,
        userId,
        assetId,
        assetVersion: 1,
        category: item.category,
        title: item.title,
        fields: item.fields,
      });

      const createRes = await client.request("POST", "/api/assets", {
        body: {
          assetId,
          allocationToken,
          ...cipher,
        },
      });
      assert.equal(createRes.status, 201);
      createdIds.push(createRes.body.asset.id);
    }

    // Reject forged allocation & duplicate IV reuse
    const badAllocRes = await client.request("POST", "/api/assets/prepare");
    const badCipher = await encryptAsset({
      vmkKey: unlockedVmk,
      userId,
      assetId: badAllocRes.body.allocation.assetId,
      category: "Other",
      title: "IV Reuse Test",
      fields: { summary: "Should fail" },
    });
    const forgedRes = await client.request("POST", "/api/assets", {
      body: {
        assetId: badAllocRes.body.allocation.assetId,
        allocationToken: "0".repeat(64),
        ...badCipher,
      },
    });
    assert.equal(forgedRes.status, 403);
    assert.equal(forgedRes.body.code, "INVALID_ASSET_ALLOCATION");

    const ivReuseRes = await client.request("POST", "/api/assets", {
      body: {
        assetId: badAllocRes.body.allocation.assetId,
        allocationToken: badAllocRes.body.allocation.allocationToken,
        ...badCipher,
        encryptionIV: badCipher.titleIV,
      },
    });
    assert.equal(ivReuseRes.status, 400);

    // Pagination + category filtering + zero plaintext in MongoDB
    const page1Res = await client.request("GET", "/api/assets?page=1&limit=2");
    assert.equal(page1Res.status, 200);
    assert.equal(page1Res.body.assets.length, 2);
    assert.equal(page1Res.body.pagination.total, 3);
    assert.equal(page1Res.body.pagination.totalPages, 2);
    assert.equal(page1Res.body.summary.totalAssets, 3);

    const insRes = await client.request(
      "GET",
      `/api/assets?category=${encodeURIComponent("Insurance")}`
    );
    assert.equal(insRes.status, 200);
    assert.equal(insRes.body.assets.length, 1);

    const allRes = await client.request("GET", "/api/assets?page=1&limit=50");
    assert.equal(allRes.status, 200);
    const decryptedList = await Promise.all(
      allRes.body.assets.map((asset) =>
        decryptAsset({ vmkKey: unlockedVmk, asset })
      )
    );

    const searchMatches = decryptedList.filter((item) =>
      `${item.title} ${JSON.stringify(item.payload)}`
        .toLowerCase()
        .includes("pol-99402-tx")
    );
    assert.equal(searchMatches.length, 1);
    assert.equal(searchMatches[0].title, "Family Term Life Policy");

    // Verify zero plaintext leakage inside MongoDB documents
    const rawDocs = await DigitalAsset.find({ userId }).lean();
    const rawSerialized = JSON.stringify(rawDocs);
    assert.equal(rawSerialized.includes("Family Term Life Policy"), false);
    assert.equal(rawSerialized.includes("POL-99402-TX"), false);
    assert.equal(rawSerialized.includes("Meridian National"), false);

    // Tampered asset ciphertext / wrong IV / wrong AAD detection
    const firstEncrypted = allRes.body.assets[0];
    const tamperedAssetBuf = Buffer.from(firstEncrypted.encryptedPayload, "base64");
    tamperedAssetBuf[2] ^= 0x01;
    await assert.rejects(() =>
      decryptAsset({
        vmkKey: unlockedVmk,
        asset: {
          ...firstEncrypted,
          encryptedPayload: tamperedAssetBuf.toString("base64"),
        },
      })
    );
    const badIvBuf = Buffer.from(firstEncrypted.encryptionIV, "base64");
    badIvBuf[0] ^= 0xff;
    await assert.rejects(() =>
      decryptAsset({
        vmkKey: unlockedVmk,
        asset: { ...firstEncrypted, encryptionIV: badIvBuf.toString("base64") },
      })
    );
    await assert.rejects(() =>
      decryptAsset({
        vmkKey: unlockedVmk,
        asset: {
          ...firstEncrypted,
          assetVersion: firstEncrypted.assetVersion + 99,
        },
      })
    );

    // Update asset -> increments assetVersion to 2 and enforces new AAD
    const targetAssetId = createdIds[0];
    const updatedCipher = await encryptAsset({
      vmkKey: unlockedVmk,
      userId,
      assetId: targetAssetId,
      assetVersion: 2,
      category: "Bank and Financial Accounts",
      title: "Primary Reserve Checking (Updated)",
      fields: {
        institutionName: "Meridian National Private",
        accountType: "Checking + Reserve",
        accountReference: "Acct ending 4829",
        notes: "Updated beneficiary guidance",
      },
    });

    const updateRes = await client.request("PUT", `/api/assets/${targetAssetId}`, {
      body: {
        ...updatedCipher,
        expectedAssetVersion: 1,
      },
    });
    assert.equal(updateRes.status, 200);
    assert.equal(updateRes.body.asset.assetVersion, 2);

    // Stale expectedAssetVersion fails with 409
    const conflictRes = await client.request(
      "PUT",
      `/api/assets/${targetAssetId}`,
      {
        body: {
          ...updatedCipher,
          expectedAssetVersion: 1,
        },
      }
    );
    assert.equal(conflictRes.status, 409);
    assert.equal(conflictRes.body.code, "ASSET_VERSION_CONFLICT");

    const decryptedUpdated = await decryptAsset({
      vmkKey: unlockedVmk,
      asset: updateRes.body.asset,
    });
    assert.equal(decryptedUpdated.title, "Primary Reserve Checking (Updated)");
    assert.equal(
      decryptedUpdated.payload.fields.institutionName,
      "Meridian National Private"
    );

    // Version 1 AAD cannot decrypt version 2 record
    await assert.rejects(() =>
      decryptAsset({
        vmkKey: unlockedVmk,
        asset: { ...updateRes.body.asset, assetVersion: 1 },
      })
    );
  });

  it("enforces encrypted file upload, download, size/MIME limits, strict owner isolation, App Lock, and passphrase rotation", async () => {
    const owner = await onboardAndUnlockUser(
      "Vault Owner",
      "owner.files@example.com",
      "192837"
    );
    const attacker = await onboardAndUnlockUser(
      "Other Tenant",
      "attacker.files@example.com",
      "654321"
    );

    // Initialize both vaults
    const ownerVmk = (await generateClientVmk()).key;
    const attackerVmk = (await generateClientVmk()).key;
    const ownerPass1 = "Owner#InitialPassphrase2026";
    const ownerPass2 = "Owner#RotatedPassphrase9090";

    await owner.client.request("POST", "/api/vault/setup", {
      body: await buildEnvelope({
        vmkKey: ownerVmk,
        passphrase: ownerPass1,
        userId: owner.userId,
      }),
    });
    await attacker.client.request("POST", "/api/vault/setup", {
      body: await buildEnvelope({
        vmkKey: attackerVmk,
        passphrase: "Attacker#Passphrase2026",
        userId: attacker.userId,
      }),
    });

    // Create owner's Personal Documents asset
    const prepAsset = await owner.client.request("POST", "/api/assets/prepare");
    const assetId = prepAsset.body.allocation.assetId;
    const assetCipher = await encryptAsset({
      vmkKey: ownerVmk,
      userId: owner.userId,
      assetId,
      assetVersion: 1,
      category: "Personal Documents",
      title: "Notarized Trust Memorandum",
      fields: {
        documentType: "Living Trust Addendum",
        issuerOrAuthority: "County Notary Desk",
        physicalLocation: "Fireproof cabinet drawer 1",
      },
    });
    const createRes = await owner.client.request("POST", "/api/assets", {
      body: {
        assetId,
        allocationToken: prepAsset.body.allocation.allocationToken,
        ...assetCipher,
      },
    });
    assert.equal(createRes.status, 201);

    // Prepare file upload #1 (PDF document encrypted client-side)
    const prepFile1 = await owner.client.request(
      "POST",
      `/api/assets/${assetId}/files/prepare`
    );
    assert.equal(prepFile1.status, 200);
    const fileId1 = prepFile1.body.allocation.fileId;
    const fileToken1 = prepFile1.body.allocation.allocationToken;

    const plainPdfBytes = Buffer.from(
      "%PDF-1.7\n1 0 obj\n<< /Title (CONFIDENTIAL_ESTATE_TRUST) >>\nendobj\n%%EOF",
      "utf8"
    );
    const encFile1 = await encryptFilePayload({
      vmkKey: ownerVmk,
      userId: owner.userId,
      assetId,
      fileId: fileId1,
      fileName: "trust-addendum-2026.pdf",
      contentBytes: plainPdfBytes,
    });

    const uploadForm = new FormData();
    uploadForm.append("fileId", fileId1);
    uploadForm.append("allocationToken", fileToken1);
    uploadForm.append("encryptedFileName", encFile1.encryptedFileName);
    uploadForm.append("fileNameIV", encFile1.fileNameIV);
    uploadForm.append("encryptionIV", encFile1.encryptionIV);
    uploadForm.append("mimeType", "application/pdf");
    uploadForm.append("encryptionVersion", "1");
    uploadForm.append(
      "encryptedFile",
      new Blob([encFile1.ciphertextBuffer], { type: "application/octet-stream" }),
      "encrypted-object.bin"
    );

    const uploadRes = await owner.client.request(
      "POST",
      `/api/assets/${assetId}/files`,
      { formData: uploadForm }
    );
    assert.equal(uploadRes.status, 201);
    assert.equal(uploadRes.body.file.encryptedFileLocation, undefined);

    // Verify disk file is pure ciphertext and reveals zero plaintext PDF content
    const storedFileDoc = await VaultFile.findById(fileId1)
      .select("+encryptedFileLocation")
      .lean();
    assert.ok(storedFileDoc);
    const diskBytes = await fs.readFile(
      path.join(tempStorageDir, storedFileDoc.encryptedFileLocation)
    );
    assert.equal(diskBytes.includes(Buffer.from("%PDF-1.7")), false);
    assert.equal(
      diskBytes.includes(Buffer.from("CONFIDENTIAL_ESTATE_TRUST")),
      false
    );
    assert.equal(diskBytes.equals(encFile1.ciphertextBuffer), true);

    // Reject disallowed MIME type & oversized file upload
    const prepBadMime = await owner.client.request(
      "POST",
      `/api/assets/${assetId}/files/prepare`
    );
    const badMimeForm = new FormData();
    badMimeForm.append("fileId", prepBadMime.body.allocation.fileId);
    badMimeForm.append(
      "allocationToken",
      prepBadMime.body.allocation.allocationToken
    );
    badMimeForm.append("encryptedFileName", encFile1.encryptedFileName);
    badMimeForm.append("fileNameIV", encFile1.fileNameIV);
    badMimeForm.append("encryptionIV", encFile1.encryptionIV);
    badMimeForm.append("mimeType", "image/svg+xml");
    badMimeForm.append("encryptionVersion", "1");
    badMimeForm.append(
      "encryptedFile",
      new Blob([crypto.randomBytes(64)], { type: "application/octet-stream" }),
      "encrypted-object.bin"
    );
    const badMimeRes = await owner.client.request(
      "POST",
      `/api/assets/${assetId}/files`,
      { formData: badMimeForm }
    );
    assert.equal(badMimeRes.status, 400);

    const oversizedBuf = Buffer.alloc(VAULT_MAX_FILE_SIZE_BYTES + 8192, 0xaa);
    const bigForm = new FormData();
    bigForm.append("fileId", prepBadMime.body.allocation.fileId);
    bigForm.append(
      "allocationToken",
      prepBadMime.body.allocation.allocationToken
    );
    bigForm.append("encryptedFileName", encFile1.encryptedFileName);
    bigForm.append("fileNameIV", encFile1.fileNameIV);
    bigForm.append("encryptionIV", encFile1.encryptionIV);
    bigForm.append("mimeType", "application/pdf");
    bigForm.append("encryptionVersion", "1");
    bigForm.append(
      "encryptedFile",
      new Blob([oversizedBuf], { type: "application/octet-stream" }),
      "encrypted-object.bin"
    );
    const bigRes = await owner.client.request(
      "POST",
      `/api/assets/${assetId}/files`,
      { formData: bigForm }
    );
    assert.equal(bigRes.status, 413);
    assert.equal(bigRes.body.code, "FILE_TOO_LARGE");

    // Download ciphertext & decrypt in browser model -> matches original bytes & filename
    const downloadRes = await owner.client.request(
      "GET",
      `/api/assets/${assetId}/files/${fileId1}`,
      { binary: true }
    );
    assert.equal(downloadRes.status, 200);
    assert.equal(
      downloadRes.headers.get("content-type"),
      "application/octet-stream"
    );
    assert.equal(downloadRes.headers.get("x-content-type-options"), "nosniff");
    const decryptedFile1 = await decryptFileDownload({
      vmkKey: ownerVmk,
      userId: owner.userId,
      assetId,
      fileId: fileId1,
      downloadRes,
    });
    assert.equal(decryptedFile1.fileName, "trust-addendum-2026.pdf");
    assert.equal(decryptedFile1.plainBytes.equals(plainPdfBytes), true);

    // Cross-user isolation: attacker cannot read/edit/delete/download owner's records
    const atkGet = await attacker.client.request("GET", `/api/assets/${assetId}`);
    assert.equal(atkGet.status, 404);
    const atkDel = await attacker.client.request(
      "DELETE",
      `/api/assets/${assetId}`
    );
    assert.equal(atkDel.status, 404);
    const atkFilePrep = await attacker.client.request(
      "POST",
      `/api/assets/${assetId}/files/prepare`
    );
    assert.equal(atkFilePrep.status, 404);
    const atkDownload = await attacker.client.request(
      "GET",
      `/api/assets/${assetId}/files/${fileId1}`
    );
    assert.equal(atkDownload.status, 404);
    const atkDelFile = await attacker.client.request(
      "DELETE",
      `/api/assets/${assetId}/files/${fileId1}`
    );
    assert.equal(atkDelFile.status, 404);

    // App Lock enforcement: missing/revoked/expired unlock token returns 401 APP_LOCK_REQUIRED
    const noTokenRes = await owner.client.request("GET", "/api/assets", {
      includeUnlock: false,
    });
    assert.equal(noTokenRes.status, 401);
    assert.equal(noTokenRes.body.code, "APP_LOCK_REQUIRED");

    const vaultLockRes = await owner.client.request("POST", "/api/vault/lock");
    assert.equal(vaultLockRes.status, 200);
    const stillLoggedIn = await owner.client.request("GET", "/api/auth/me", {
      includeUnlock: false,
    });
    assert.equal(stillLoggedIn.status, 200);

    await owner.client.request("POST", "/api/app-lock/lock");
    const afterAppLockAssets = await owner.client.request("GET", "/api/assets");
    assert.equal(afterAppLockAssets.status, 401);
    assert.equal(afterAppLockAssets.body.code, "APP_LOCK_REQUIRED");

    // Re-unlock App Lock via PIN
    const rePin = await owner.client.request("POST", "/api/app-lock/pin/verify", {
      body: { pin: owner.pin },
    });
    assert.equal(rePin.status, 200);
    owner.client.unlockToken = rePin.body.unlockToken;

    // Passphrase rotation: must require recent re-auth, fresh salt+IV, rewrap SAME VMK
    await mongoose.connection
      .collection("sessions")
      .updateMany({}, { $set: { "session.reauthenticatedAt": 0 } });

    const envBeforeRotate = await owner.client.request(
      "GET",
      "/api/vault/key-envelope"
    );
    assert.equal(envBeforeRotate.status, 200);
    const currentEnv = envBeforeRotate.body.envelope;

    const rotatedEnvelopeBody = await buildEnvelope({
      vmkKey: ownerVmk,
      passphrase: ownerPass2,
      userId: owner.userId,
      keyVersion: currentEnv.keyVersion + 1,
    });

    const noReauthRotate = await owner.client.request(
      "PUT",
      "/api/vault/key-envelope",
      {
        body: {
          ...rotatedEnvelopeBody,
          expectedKeyVersion: currentEnv.keyVersion,
        },
      }
    );
    assert.equal(noReauthRotate.status, 403);
    assert.equal(noReauthRotate.body.code, "RECENT_AUTH_REQUIRED");

    await owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });

    const reusedSaltRes = await owner.client.request(
      "PUT",
      "/api/vault/key-envelope",
      {
        body: {
          ...rotatedEnvelopeBody,
          wrappingSalt: currentEnv.wrappingSalt,
          expectedKeyVersion: currentEnv.keyVersion,
        },
      }
    );
    assert.equal(reusedSaltRes.status, 400);
    assert.equal(reusedSaltRes.body.code, "FRESH_SALT_AND_IV_REQUIRED");

    const staleVersionRes = await owner.client.request(
      "PUT",
      "/api/vault/key-envelope",
      {
        body: {
          ...rotatedEnvelopeBody,
          expectedKeyVersion: 99,
        },
      }
    );
    assert.equal(staleVersionRes.status, 409);
    assert.equal(staleVersionRes.body.code, "KEY_VERSION_CONFLICT");

    const rotateSuccess = await owner.client.request(
      "PUT",
      "/api/vault/key-envelope",
      {
        body: {
          ...rotatedEnvelopeBody,
          expectedKeyVersion: currentEnv.keyVersion,
        },
      }
    );
    assert.equal(rotateSuccess.status, 200);
    assert.equal(rotateSuccess.body.envelope.keyVersion, 2);

    // Old passphrase fails, new passphrase unwraps SAME VMK and decrypts existing asset + file!
    await assert.rejects(() =>
      unwrapEnvelope(rotateSuccess.body.envelope, ownerPass1)
    );
    const unwrappedViaNewPass = await unwrapEnvelope(
      rotateSuccess.body.envelope,
      ownerPass2
    );

    const fetchedAssetAfterRotate = await owner.client.request(
      "GET",
      `/api/assets/${assetId}`
    );
    const decryptedAfterRotate = await decryptAsset({
      vmkKey: unwrappedViaNewPass,
      asset: fetchedAssetAfterRotate.body.asset,
    });
    assert.equal(decryptedAfterRotate.title, "Notarized Trust Memorandum");

    const dlAfterRotate = await owner.client.request(
      "GET",
      `/api/assets/${assetId}/files/${fileId1}`,
      { binary: true }
    );
    const decFileAfterRotate = await decryptFileDownload({
      vmkKey: unwrappedViaNewPass,
      userId: owner.userId,
      assetId,
      fileId: fileId1,
      downloadRes: dlAfterRotate,
    });
    assert.equal(decFileAfterRotate.plainBytes.equals(plainPdfBytes), true);

    // Delete file removes DB record & blob; delete parent asset cleans up second file cleanly
    const prepFile2 = await owner.client.request(
      "POST",
      `/api/assets/${assetId}/files/prepare`
    );
    const fileId2 = prepFile2.body.allocation.fileId;
    const encFile2 = await encryptFilePayload({
      vmkKey: unwrappedViaNewPass,
      userId: owner.userId,
      assetId,
      fileId: fileId2,
      fileName: "recovery-seed-notes.txt",
      contentBytes: Buffer.from("Safe drawer checklist text", "utf8"),
    });
    const form2 = new FormData();
    form2.append("fileId", fileId2);
    form2.append("allocationToken", prepFile2.body.allocation.allocationToken);
    form2.append("encryptedFileName", encFile2.encryptedFileName);
    form2.append("fileNameIV", encFile2.fileNameIV);
    form2.append("encryptionIV", encFile2.encryptionIV);
    form2.append("mimeType", "text/plain");
    form2.append("encryptionVersion", "1");
    form2.append(
      "encryptedFile",
      new Blob([encFile2.ciphertextBuffer], { type: "application/octet-stream" }),
      "encrypted-object.bin"
    );
    const upload2Res = await owner.client.request(
      "POST",
      `/api/assets/${assetId}/files`,
      { formData: form2 }
    );
    assert.equal(upload2Res.status, 201);

    const file2Doc = await VaultFile.findById(fileId2)
      .select("+encryptedFileLocation")
      .lean();
    const file2DiskPath = path.join(
      tempStorageDir,
      file2Doc.encryptedFileLocation
    );

    const delFile1 = await owner.client.request(
      "DELETE",
      `/api/assets/${assetId}/files/${fileId1}`
    );
    assert.equal(delFile1.status, 200);
    assert.equal(await VaultFile.exists({ _id: fileId1 }), null);

    const delAssetRes = await owner.client.request(
      "DELETE",
      `/api/assets/${assetId}`
    );
    assert.equal(delAssetRes.status, 200);
    assert.equal(await DigitalAsset.exists({ _id: assetId }), null);
    assert.equal(await VaultFile.exists({ _id: fileId2 }), null);
    await assert.rejects(() => fs.stat(file2DiskPath));
  });
});
