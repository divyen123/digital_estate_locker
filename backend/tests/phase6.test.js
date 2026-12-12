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
import AppLockSettings from "../models/AppLockSettings.js";
import AppUnlockGrant from "../models/AppUnlockGrant.js";
import CheckInEvent from "../models/CheckInEvent.js";
import ContactInvitation from "../models/ContactInvitation.js";
import DeadMansSwitchConfiguration from "../models/DeadMansSwitchConfiguration.js";
import DigitalAsset from "../models/DigitalAsset.js";
import EmergencyReview from "../models/EmergencyReview.js";
import EmergencyReviewResponse from "../models/EmergencyReviewResponse.js";
import MissedCheckInEvent from "../models/MissedCheckInEvent.js";
import NotificationDeliveryRecord from "../models/NotificationDeliveryRecord.js";
import TrustedContact from "../models/TrustedContact.js";
import TrustedContactAuditLog from "../models/TrustedContactAuditLog.js";
import User from "../models/User.js";
import Vault from "../models/Vault.js";
import { MS_PER_DAY } from "../services/deadMansSwitchService.js";
import { runDeadMansSwitchTick } from "../services/deadMansSwitchSchedulerService.js";
import { ensureSessionIndexes } from "../services/sessionService.js";
import { createLocalVaultStorage } from "../services/vaultStorageService.js";

const subtle = crypto.webcrypto.subtle;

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

    socket.write("220 localhost ESMTP Phase6Relay\r\n");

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
    { body, headers = {}, includeUnlock = true } = {}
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

describe("Phase 6 Dead-Man's Switch & Periodic Check-Ins Suite", () => {
  const testDbUri =
    process.env.TEST_PHASE6_MONGODB_URI ||
    "mongodb://127.0.0.1:27017/digital_estate_planner_phase6_test";
  const accountPassword = "EstatePassword#2026";
  const secretAssetTitle = "TOP_SECRET_BANK_VAULT_KEY_TITLE";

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
      await client.request("POST", "/api/auth/reauthenticate", {
        body: { password: accountPassword },
      });
      const pinRes = await client.request("POST", "/api/app-lock/pin/setup", {
        body: { pin, confirmPin: pin },
      });
      assert.equal(pinRes.status, 200);
      client.unlockToken = pinRes.body.unlockToken;
    }

    return { client, userId: meRes.body.user.id, email, name };
  }

  async function inviteAndAccept({
    ownerClient,
    recipientClient,
    email,
    name,
    role,
  }) {
    smtp.clear();
    const invRes = await ownerClient.request(
      "POST",
      "/api/trusted-contacts/invitations",
      {
        body: {
          email,
          name,
          relationship: "Estate Family",
          assignedRole: role,
        },
      }
    );
    assert.equal(invRes.status, 201);
    const token = extractTokenFromEmail(smtp.messages[0].raw);
    const accRes = await recipientClient.request(
      "POST",
      "/api/trusted-contacts/invitations/accept",
      { body: { token } }
    );
    assert.equal(accRes.status, 200);
    const listRes = await ownerClient.request("GET", "/api/trusted-contacts");
    assert.equal(listRes.status, 200);
    return listRes.body.contacts.find((c) => c.contactEmail === email);
  }

  before(async () => {
    smtp = await startLocalSmtpCatcher();
    tempStorageDir = await fs.mkdtemp(
      path.join(os.tmpdir(), "dep-phase6-vault-")
    );

    process.env.NODE_ENV = "test";
    process.env.FRONTEND_URL = "http://localhost:5173";
    process.env.WEBAUTHN_RP_ID = "localhost";
    process.env.WEBAUTHN_RP_NAME = "Digital Estate Planner";
    process.env.WEBAUTHN_ORIGIN = "http://localhost:5173";
    process.env.SESSION_SECRET =
      "test-session-secret-phase6-with-strong-entropy-0123456789abcdef";
    process.env.SMTP_HOST = "127.0.0.1";
    process.env.SMTP_PORT = String(smtp.port);
    process.env.SMTP_SECURE = "false";
    process.env.SMTP_USER = "";
    process.env.SMTP_PASS = "";
    process.env.EMAIL_FROM = "Digital Estate Phase 6 Test <no-reply@localhost>";

    await mongoose.connect(testDbUri, { serverSelectionTimeoutMS: 5000 });
    await mongoose.connection.db.dropDatabase();
    await Promise.all([
      User.syncIndexes(),
      AppLockSettings.syncIndexes(),
      AppUnlockGrant.syncIndexes(),
      Vault.syncIndexes(),
      DigitalAsset.syncIndexes(),
      ContactInvitation.syncIndexes(),
      TrustedContact.syncIndexes(),
      TrustedContactAuditLog.syncIndexes(),
      DeadMansSwitchConfiguration.syncIndexes(),
      CheckInEvent.syncIndexes(),
      MissedCheckInEvent.syncIndexes(),
      EmergencyReview.syncIndexes(),
      EmergencyReviewResponse.syncIndexes(),
      NotificationDeliveryRecord.syncIndexes(),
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
        checkInMax: 200,
        deadMansSwitchMax: 500,
        emergencyReviewMax: 500,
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

  it("validates configuration, interval/grace policies, and check-in replay & lock protections", async () => {
    const owner = await registerAndSignInUser(
      "Owner Config",
      "owner.cfg@phase6.test"
    );

    const anonCheck = await new BrowserClient(baseUrl).request(
      "POST",
      "/api/dead-mans-switch/check-in"
    );
    assert.equal(anonCheck.status, 401);

    const initGet = await owner.client.request("GET", "/api/dead-mans-switch");
    assert.equal(initGet.status, 200);
    assert.equal(initGet.body.configuration.enabled, false);
    assert.equal(initGet.body.configuration.status, "disabled");
    assert.equal(initGet.body.configuration.checkInIntervalDays, 30);
    assert.equal(initGet.body.configuration.gracePeriodDays, 14);
    assert.deepEqual(initGet.body.configuration.reminderDaysBefore, [3, 1, 0]);
    assert.equal(initGet.body.vaultAccessGranted, false);
    assert.equal(initGet.body.sharesReleased, false);

    // Must require enable first before checking in
    const checkWhileDisabled = await owner.client.request(
      "POST",
      "/api/dead-mans-switch/check-in",
      { body: { idempotencyKey: "chk_disabled_001" } }
    );
    assert.equal(checkWhileDisabled.status, 400);
    assert.equal(checkWhileDisabled.body.code, "DEAD_MANS_SWITCH_DISABLED");

    // Must require App Lock unlock
    const lockedAttempt = await owner.client.request(
      "POST",
      "/api/dead-mans-switch/check-in",
      { includeUnlock: false, body: { idempotencyKey: "chk_locked_001" } }
    );
    assert.equal(lockedAttempt.status, 401);
    assert.equal(lockedAttempt.body.code, "APP_LOCK_REQUIRED");

    // Must require recent password auth for enable / settings
    const freshLogin = new BrowserClient(baseUrl);
    smtp.clear();
    await freshLogin.request("POST", "/api/auth/login", {
      body: { email: owner.email, password: accountPassword },
    });
    const otp = extractOtpFromEmail(smtp.messages[0].raw);
    await freshLogin.request("POST", "/api/auth/verify-device", {
      body: { otp, trustDevice: false },
    });
    const pinUnlock = await freshLogin.request("POST", "/api/app-lock/pin/verify", {
      body: { pin: "482917" },
    });
    freshLogin.unlockToken = pinUnlock.body.unlockToken;

    const enableNoReauth = await freshLogin.request(
      "POST",
      "/api/dead-mans-switch/enable"
    );
    assert.equal(enableNoReauth.status, 403);
    assert.equal(enableNoReauth.body.code, "RECENT_AUTH_REQUIRED");

    // Reject invalid intervals, grace periods, reminder offsets
    await owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });

    for (const invalidBody of [
      { checkInIntervalDays: 10 },
      { gracePeriodDays: 45 },
      { reminderDaysBefore: [3, 3] },
      { reminderDaysBefore: [5] },
      {},
    ]) {
      const badSettings = await owner.client.request(
        "PUT",
        "/api/dead-mans-switch/settings",
        { body: invalidBody }
      );
      assert.equal(badSettings.status, 400);
    }

    // Verify all supported intervals & grace periods
    for (const interval of [7, 14, 30, 60, 90]) {
      const r = await owner.client.request(
        "PUT",
        "/api/dead-mans-switch/settings",
        { body: { checkInIntervalDays: interval } }
      );
      assert.equal(r.status, 200);
      assert.equal(r.body.configuration.checkInIntervalDays, interval);
    }
    for (const grace of [7, 14, 30]) {
      const r = await owner.client.request(
        "PUT",
        "/api/dead-mans-switch/settings",
        { body: { gracePeriodDays: grace } }
      );
      assert.equal(r.status, 200);
      assert.equal(r.body.configuration.gracePeriodDays, grace);
    }

    // Enable, check in, reject replay duplicate idempotencyKey, then disable
    const setRes = await owner.client.request(
      "PUT",
      "/api/dead-mans-switch/settings",
      {
        body: {
          checkInIntervalDays: 14,
          gracePeriodDays: 7,
          reminderDaysBefore: [3, 1, 0],
          emergencyInstructions: "Contact sister before any legal steps.",
        },
      }
    );
    assert.equal(setRes.status, 200);

    const enableRes = await owner.client.request(
      "POST",
      "/api/dead-mans-switch/enable"
    );
    assert.equal(enableRes.status, 200);
    assert.equal(enableRes.body.configuration.enabled, true);
    assert.equal(enableRes.body.configuration.status, "active");
    assert.ok(enableRes.body.configuration.nextCheckInDueAt);

    const replayKey = "chk_idempotent_key_123456";
    const chkRes = await owner.client.request(
      "POST",
      "/api/dead-mans-switch/check-in",
      { body: { idempotencyKey: replayKey } }
    );
    assert.equal(chkRes.status, 200);
    assert.equal(chkRes.body.checkInEvent.checkInType, "manual");

    const dupChkRes = await owner.client.request(
      "POST",
      "/api/dead-mans-switch/check-in",
      { body: { idempotencyKey: replayKey } }
    );
    assert.equal(dupChkRes.status, 409);
    assert.equal(dupChkRes.body.code, "DUPLICATE_CHECK_IN");

    const histRes = await owner.client.request(
      "GET",
      "/api/dead-mans-switch/check-ins"
    );
    assert.equal(histRes.status, 200);
    assert.equal(histRes.body.checkIns.length, 2); // initial_enable + manual

    const disableRes = await owner.client.request(
      "POST",
      "/api/dead-mans-switch/disable"
    );
    assert.equal(disableRes.status, 200);
    assert.equal(disableRes.body.configuration.enabled, false);
    assert.equal(disableRes.body.configuration.status, "disabled");
  });

  it("drives the full scheduler lifecycle, retries, role separation, cancellation, and zero-key invariants", async () => {
    const owner = await registerAndSignInUser(
      "Alex Estate",
      "alex.lifecycle@phase6.test"
    );
    const emergencyUser = await registerAndSignInUser(
      "Elena Emergency",
      "elena.em@phase6.test",
      { enableAppLock: false }
    );
    const recoveryOnlyUser = await registerAndSignInUser(
      "Ravi Recovery",
      "ravi.rec@phase6.test",
      { enableAppLock: false }
    );
    const trustedGeneralUser = await registerAndSignInUser(
      "Tina Trusted",
      "tina.gen@phase6.test",
      { enableAppLock: false }
    );
    const unrelatedUser = await registerAndSignInUser(
      "Uday Unrelated",
      "uday.other@phase6.test"
    );

    // Owner initializes encrypted vault with dummy asset to prove zero exposure on reviews
    const rawVmk = crypto.randomBytes(32);
    const vmkKey = await subtle.importKey(
      "raw",
      rawVmk,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt"]
    );
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const kekRaw = await argon2.hash("VaultPass#Phase6!", {
      type: argon2.argon2id,
      salt,
      memoryCost: 65536,
      timeCost: 3,
      parallelism: 1,
      hashLength: 32,
      raw: true,
    });
    const kekKey = await subtle.importKey(
      "raw",
      kekRaw,
      { name: "AES-GCM", length: 256 },
      false,
      ["wrapKey"]
    );
    const wrappedVmk = await subtle.wrapKey(
      "raw",
      await subtle.importKey("raw", rawVmk, { name: "AES-GCM", length: 256 }, true, ["encrypt"]),
      kekKey,
      {
        name: "AES-GCM",
        iv,
        additionalData: Buffer.from(`DEP-VAULT-WRAP-v1|${owner.userId}|1`, "utf8"),
      }
    );
    await owner.client.request("POST", "/api/vault/setup", {
      body: {
        wrappedMasterKey: Buffer.from(wrappedVmk).toString("base64"),
        wrappingSalt: salt.toString("base64"),
        wrappingIV: iv.toString("base64"),
        kdfAlgorithm: "argon2id",
        kdfParameters: {
          memoryCost: 65536,
          timeCost: 3,
          parallelism: 1,
          hashLength: 32,
        },
        encryptionAlgorithm: "AES-256-GCM",
        encryptionVersion: 1,
      },
    });
    const prepAsset = await owner.client.request("POST", "/api/assets/prepare");
    const aAlloc = prepAsset.body.allocation;
    const tIv = crypto.randomBytes(12);
    const pIv = crypto.randomBytes(12);
    const ctT = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: tIv,
        additionalData: Buffer.from(
          `DEP-ASSET-TITLE-v1|${owner.userId}|${aAlloc.assetId}|1`,
          "utf8"
        ),
      },
      vmkKey,
      Buffer.from(secretAssetTitle, "utf8")
    );
    const ctP = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: pIv,
        additionalData: Buffer.from(
          `DEP-ASSET-PAYLOAD-v1|${owner.userId}|${aAlloc.assetId}|1`,
          "utf8"
        ),
      },
      vmkKey,
      Buffer.from(JSON.stringify({ notes: "SECRET_VAULT_ASSET_NOTE" }), "utf8")
    );
    await owner.client.request("POST", "/api/assets", {
      body: {
        assetId: aAlloc.assetId,
        allocationToken: aAlloc.allocationToken,
        category: "Bank and Financial Accounts",
        encryptedTitle: Buffer.from(ctT).toString("base64"),
        titleIV: tIv.toString("base64"),
        encryptedPayload: Buffer.from(ctP).toString("base64"),
        encryptionIV: pIv.toString("base64"),
      },
    });

    // Connect contacts across all three roles
    await inviteAndAccept({
      ownerClient: owner.client,
      recipientClient: emergencyUser.client,
      email: emergencyUser.email,
      name: emergencyUser.name,
      role: "emergency_contact",
    });
    await inviteAndAccept({
      ownerClient: owner.client,
      recipientClient: recoveryOnlyUser.client,
      email: recoveryOnlyUser.email,
      name: recoveryOnlyUser.name,
      role: "recovery_participant",
    });
    const tContact = await inviteAndAccept({
      ownerClient: owner.client,
      recipientClient: trustedGeneralUser.client,
      email: trustedGeneralUser.email,
      name: trustedGeneralUser.name,
      role: "trusted_contact",
    });

    // Explicitly verify default eligibility excludes recovery_participant and general trusted_contact
    await owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    await owner.client.request("PUT", "/api/dead-mans-switch/settings", {
      body: {
        checkInIntervalDays: 7,
        gracePeriodDays: 7,
        reminderDaysBefore: [3, 1, 0],
        notificationPreferences: { email: true, graceReminderCadenceDays: 3 },
        emergencyInstructions:
          "Please reach out to my family physician Dr. Singh before initiating legal estate steps.",
      },
    });
    const enRes = await owner.client.request(
      "POST",
      "/api/dead-mans-switch/enable"
    );
    assert.equal(enRes.status, 200);

    const cfgBefore = await owner.client.request("GET", "/api/dead-mans-switch");
    assert.equal(cfgBefore.body.eligibleContacts.length, 1);
    assert.equal(
      cfgBefore.body.eligibleContacts[0].contactEmail,
      emergencyUser.email
    );
    assert.equal(cfgBefore.body.otherContactsCount, 2);

    // Pin initial deadline deterministically in DB for simulated time progression
    const t0 = new Date("2026-12-01T12:00:00.000Z");
    const due1 = new Date(t0.getTime() + 7 * MS_PER_DAY);
    await DeadMansSwitchConfiguration.updateOne(
      { ownerUserId: owner.userId },
      { $set: { lastCheckInAt: t0, nextCheckInDueAt: due1 } }
    );

    // Stage 1: Reminder at 3 days before due1 -> fires once, duplicate tick does NOT re-send
    smtp.clear();
    const tMinus3d = new Date(due1.getTime() - 2.5 * MS_PER_DAY);
    const tickRem1 = await runDeadMansSwitchTick({ now: tMinus3d });
    assert.equal(tickRem1.upcomingRemindersSent, 1);
    assert.equal(smtp.messages.length, 1);
    assert.ok(smtp.messages[0].raw.includes("due in 3 days"));

    const tickRemDup = await runDeadMansSwitchTick({ now: tMinus3d });
    assert.equal(tickRemDup.upcomingRemindersSent, 0);
    assert.equal(smtp.messages.length, 1);

    // Stage 2: Concurrent ticks past deadline -> exactly ONE MissedCheckInEvent & grace_period start
    smtp.clear();
    const tMissed = new Date(due1.getTime() + 60 * 60 * 1000);
    const [tickM1, tickM2] = await Promise.all([
      runDeadMansSwitchTick({ now: tMissed }),
      runDeadMansSwitchTick({ now: tMissed }),
    ]);
    assert.equal(tickM1.missedDetectedCount + tickM2.missedDetectedCount, 1);
    assert.equal(smtp.messages.length, 1);
    assert.ok(smtp.messages[0].raw.includes("Missed Check-In"));

    const missedCount = await MissedCheckInEvent.countDocuments({
      ownerUserId: owner.userId,
    });
    assert.equal(missedCount, 1);

    // Owner checks in DURING grace period -> clears grace, resets deadline, cancels nothing
    const graceCheckIn = await owner.client.request(
      "POST",
      "/api/dead-mans-switch/check-in",
      { body: { idempotencyKey: "chk_grace_recovery_001" } }
    );
    assert.equal(graceCheckIn.status, 200);
    assert.equal(graceCheckIn.body.checkInEvent.checkInType, "grace_recovery");
    assert.equal(graceCheckIn.body.configuration.status, "active");

    const resolvedMissed = await MissedCheckInEvent.findOne({
      ownerUserId: owner.userId,
    });
    assert.equal(resolvedMissed.status, "resolved_by_owner");

    // Stage 3 & Retry on Failure -> simulate failed SMTP during grace -> retry succeeds when SMTP recovers
    const tBase2 = new Date("2027-01-01T00:00:00.000Z");
    const due2 = new Date(tBase2.getTime() + 7 * MS_PER_DAY);
    const graceEnd2 = new Date(due2.getTime() + 7 * MS_PER_DAY);
    await DeadMansSwitchConfiguration.updateOne(
      { ownerUserId: owner.userId },
      { $set: { lastCheckInAt: tBase2, nextCheckInDueAt: due2 } }
    );

    // Break SMTP port temporarily to force delivery failure -> scheduled retry
    const workingPort = smtp.port;
    process.env.SMTP_PORT = "59999";
    const tMissed2 = new Date(due2.getTime() + 60 * 60 * 1000);
    const failTick = await runDeadMansSwitchTick({ now: tMissed2 });
    assert.equal(failTick.missedDetectedCount, 1);

    const failedRecord = await NotificationDeliveryRecord.findOne({
      ownerUserId: owner.userId,
      notificationType: "missed_checkin_notice",
      status: "failed",
    });
    assert.ok(failedRecord);
    assert.equal(failedRecord.attempts, 1);

    // Restore SMTP and advance 2 minutes past backoff -> retry delivers cleanly
    process.env.SMTP_PORT = String(workingPort);
    smtp.clear();
    const retryTick = await runDeadMansSwitchTick({
      now: new Date(tMissed2.getTime() + 2 * 60 * 1000),
    });
    assert.equal(retryTick.retries.retriedCount, 1);
    assert.equal(retryTick.retries.sentCount, 1);
    assert.equal(smtp.messages.length, 1);

    // Grace-period follow-up reminder at +3.5 days
    smtp.clear();
    const tGraceMid = new Date(due2.getTime() + 3.5 * MS_PER_DAY);
    const midTick = await runDeadMansSwitchTick({ now: tGraceMid });
    assert.equal(midTick.graceRemindersSent, 1);
    assert.equal(smtp.messages.length, 1);

    // Now test explicit owner toggle for trusted_contact (stays trusted_contact role, gains notification only)
    await owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const toggleRes = await owner.client.request(
      "PATCH",
      `/api/trusted-contacts/${tContact.id}`,
      { body: { receiveEmergencyNotifications: true } }
    );
    assert.equal(toggleRes.status, 200);
    assert.equal(toggleRes.body.contact.role, "trusted_contact");
    assert.equal(toggleRes.body.contact.receiveEmergencyNotifications, true);

    // Stage 4: Grace period expires -> concurrent scheduler runs create ONLY ONE EmergencyReview
    smtp.clear();
    const tExpired2 = new Date(graceEnd2.getTime() + 10 * 60 * 1000);
    const [expTick1, expTick2] = await Promise.all([
      runDeadMansSwitchTick({ now: tExpired2 }),
      runDeadMansSwitchTick({ now: tExpired2 }),
    ]);
    assert.equal(expTick1.reviewsCreatedCount + expTick2.reviewsCreatedCount, 1);

    // Notified: emergencyUser + explicitly enabled trustedGeneralUser + owner (3 emails), NOT recoveryOnlyUser
    assert.equal(smtp.messages.length, 3);
    const recipientsText = smtp.messages
      .flatMap((m) => m.recipients)
      .join(" ");
    assert.ok(recipientsText.includes(emergencyUser.email));
    assert.ok(recipientsText.includes(trustedGeneralUser.email));
    assert.ok(recipientsText.includes(owner.email));
    assert.equal(recipientsText.includes(recoveryOnlyUser.email), false);

    // Verify emails expose NO assets, NO Shamir shares, NO private keys
    for (const msg of smtp.messages) {
      assert.equal(msg.raw.includes(secretAssetTitle), false);
      assert.equal(msg.raw.includes("SECRET_VAULT_ASSET_NOTE"), false);
      assert.equal(msg.raw.includes(rawVmk.toString("base64")), false);
    }

    // Fetch review ID from owner endpoint
    const ownerReviewsRes = await owner.client.request(
      "GET",
      "/api/emergency-reviews"
    );
    assert.equal(ownerReviewsRes.status, 200);
    assert.equal(ownerReviewsRes.body.ownerReviews.length, 1);
    const reviewId = ownerReviewsRes.body.ownerReviews[0].id;
    assert.equal(
      ownerReviewsRes.body.ownerReviews[0].status,
      "pending_emergency_review"
    );
    assert.equal(ownerReviewsRes.body.vaultAccessGranted, false);
    assert.equal(ownerReviewsRes.body.sharesReleased, false);

    // Authorization checks on EmergencyReview
    // 1. Eligible emergency contact sees notice & instructions, submits acknowledgement, CANNOT see assets or cancel review
    const emList = await emergencyUser.client.request(
      "GET",
      "/api/emergency-reviews"
    );
    assert.equal(emList.status, 200);
    assert.equal(emList.body.contactReviews.length, 1);
    const emDetail = await emergencyUser.client.request(
      "GET",
      `/api/emergency-reviews/${reviewId}`
    );
    assert.equal(emDetail.status, 200);
    assert.equal(emDetail.body.vaultAccessGranted, false);
    assert.equal(emDetail.body.sharesReleased, false);
    assert.ok(
      emDetail.body.review.ownerInstructions.includes("Dr. Singh")
    );

    const contactAck = await emergencyUser.client.request(
      "POST",
      `/api/emergency-reviews/${reviewId}/respond`,
      { body: { responseType: "acknowledged", note: "Called backup contact." } }
    );
    assert.equal(contactAck.status, 200);

    // Contact CANNOT cancel owner review (neither before nor after confirming their own password)
    const contactCancelNoReauth = await emergencyUser.client.request(
      "POST",
      `/api/emergency-reviews/${reviewId}/cancel`,
      { body: { reason: "Hostile override" } }
    );
    assert.equal(contactCancelNoReauth.status, 403);
    assert.equal(contactCancelNoReauth.body.code, "RECENT_AUTH_REQUIRED");

    await emergencyUser.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const contactCancelWithReauth = await emergencyUser.client.request(
      "POST",
      `/api/emergency-reviews/${reviewId}/cancel`,
      { body: { reason: "Hostile override" } }
    );
    assert.equal(contactCancelWithReauth.status, 403);
    assert.equal(contactCancelWithReauth.body.code, "OWNER_ONLY_ACTION");

    // Owner CANNOT impersonate contact on /respond
    const ownerImpersonateRespond = await owner.client.request(
      "POST",
      `/api/emergency-reviews/${reviewId}/respond`,
      { body: { responseType: "acknowledged" } }
    );
    assert.equal(ownerImpersonateRespond.status, 403);
    assert.equal(ownerImpersonateRespond.body.code, "CONTACT_ONLY_ACTION");

    // Contact changing their own switch settings NEVER touches owner's switch config
    await emergencyUser.client.request("PUT", "/api/dead-mans-switch/settings", {
      body: { checkInIntervalDays: 90, gracePeriodDays: 30 },
    });
    const ownerCfgCheck = await owner.client.request("GET", "/api/dead-mans-switch");
    assert.equal(ownerCfgCheck.body.configuration.checkInIntervalDays, 7);
    assert.equal(ownerCfgCheck.body.configuration.gracePeriodDays, 7);

    // 2. Non-emergency recovery_participant CANNOT view or respond to review
    const recList = await recoveryOnlyUser.client.request(
      "GET",
      "/api/emergency-reviews"
    );
    assert.equal(recList.status, 200);
    assert.equal(recList.body.contactReviews.length, 0);
    const recDetail = await recoveryOnlyUser.client.request(
      "GET",
      `/api/emergency-reviews/${reviewId}`
    );
    assert.equal(recDetail.status, 404);
    const recRespond = await recoveryOnlyUser.client.request(
      "POST",
      `/api/emergency-reviews/${reviewId}/respond`,
      { body: { responseType: "acknowledged" } }
    );
    assert.equal(recRespond.status, 404);

    // 3. Opted-in trusted_contact still CANNOT fetch recovery shares
    const sharesAttempt = await trustedGeneralUser.client.request(
      "GET",
      "/api/recovery/shares/my"
    );
    assert.equal(sharesAttempt.status, 200);
    assert.equal(sharesAttempt.body.shares.length, 0);

    // 4. Unrelated user denied review detail & cancellation
    const unrelDetail = await unrelatedUser.client.request(
      "GET",
      `/api/emergency-reviews/${reviewId}`
    );
    assert.equal(unrelDetail.status, 404);

    // Owner cancels review explicitly -> contacts informed of cancellation, history preserved, delayed tick NEVER reactivates
    smtp.clear();
    await owner.client.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const cancelRes = await owner.client.request(
      "POST",
      `/api/emergency-reviews/${reviewId}/cancel`,
      { body: { reason: "Returned home safely." } }
    );
    assert.equal(cancelRes.status, 200);
    assert.equal(cancelRes.body.review.status, "cancelled");
    assert.equal(cancelRes.body.configuration.status, "active");
    assert.equal(cancelRes.body.cancellationNoticesSent, 2);
    assert.equal(smtp.messages.length, 2);
    assert.ok(
      decodeQuotedPrintable(smtp.messages[0].raw)
        .toLowerCase()
        .includes("emergency review cancelled")
    );

    // Historical review record retained & blocks future contact responses
    const postCancelRespond = await emergencyUser.client.request(
      "POST",
      `/api/emergency-reviews/${reviewId}/respond`,
      { body: { responseType: "status_note", note: "Late note" } }
    );
    assert.equal(postCancelRespond.status, 409);
    assert.equal(postCancelRespond.body.code, "REVIEW_NOT_ACTIVE");

    // Delayed retry & scheduler ticks CANNOT reactivate cancelled review or deliver stale review alerts
    await NotificationDeliveryRecord.updateMany(
      { relatedReviewId: reviewId, notificationType: "contact_emergency_review_notice" },
      { $set: { status: "failed", nextAttemptAt: new Date(Date.now() - 1000), attempts: 1 } }
    );
    await MissedCheckInEvent.updateOne(
      { emergencyReviewId: reviewId },
      { $set: { status: "grace_active" } } // Simulate delayed race trying to re-escalate same missed event
    );
    smtp.clear();
    const postCancelTick = await runDeadMansSwitchTick({
      now: new Date(Date.now() + 60 * 1000),
    });
    assert.equal(postCancelTick.reviewsCreatedCount, 0);
    assert.equal(postCancelTick.missedDetectedCount, 0);
    assert.equal(postCancelTick.retries.sentCount, 0);
    assert.ok(postCancelTick.retries.suppressedCount >= 1);
    assert.equal(smtp.messages.length, 0);

    const dbReviewAfter = await EmergencyReview.findById(reviewId).lean();
    assert.equal(dbReviewAfter.status, "cancelled");

    // Verify owner check-in during active review ALSO cancels an active review cleanly
    const tBase3 = new Date("2027-02-01T00:00:00.000Z");
    const due3 = new Date(tBase3.getTime() + 7 * MS_PER_DAY);
    const graceEnd3 = new Date(due3.getTime() + 7 * MS_PER_DAY);
    await DeadMansSwitchConfiguration.updateOne(
      { ownerUserId: owner.userId },
      { $set: { lastCheckInAt: tBase3, nextCheckInDueAt: due3 } }
    );
    await runDeadMansSwitchTick({
      now: new Date(due3.getTime() + 60 * 60 * 1000),
    });
    await runDeadMansSwitchTick({
      now: new Date(graceEnd3.getTime() + 60 * 60 * 1000),
    });

    const activeReviewsNow = await EmergencyReview.find({
      ownerUserId: owner.userId,
      status: "pending_emergency_review",
    });
    assert.equal(activeReviewsNow.length, 1);

    smtp.clear();
    const checkInCancelsReview = await owner.client.request(
      "POST",
      "/api/dead-mans-switch/check-in",
      { body: { idempotencyKey: "chk_cancel_active_review_001" } }
    );
    assert.equal(checkInCancelsReview.status, 200);
    assert.equal(
      checkInCancelsReview.body.checkInEvent.checkInType,
      "review_cancellation"
    );
    assert.equal(checkInCancelsReview.body.cancelledReview.status, "cancelled");
    assert.equal(checkInCancelsReview.body.cancellationNoticesSent, 2);

    // Final DB audit: zero vault keys, shares, passwords, or asset plaintexts in Phase 6 models or audit logs
    const phase6DbDump = JSON.stringify({
      configs: await DeadMansSwitchConfiguration.find({}).lean(),
      checkIns: await CheckInEvent.find({}).lean(),
      missed: await MissedCheckInEvent.find({}).lean(),
      reviews: await EmergencyReview.find({}).lean(),
      responses: await EmergencyReviewResponse.find({}).lean(),
      deliveries: await NotificationDeliveryRecord.find({}).lean(),
      audits: await TrustedContactAuditLog.find({}).lean(),
    });
    assert.equal(phase6DbDump.includes(rawVmk.toString("base64")), false);
    assert.equal(phase6DbDump.includes(secretAssetTitle), false);
    assert.equal(phase6DbDump.includes("SECRET_VAULT_ASSET_NOTE"), false);
    assert.equal(phase6DbDump.includes(accountPassword), false);
  });
});
