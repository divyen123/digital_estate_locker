import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { after, before, describe, it } from "node:test";
import MongoStore from "connect-mongo";
import mongoose from "mongoose";
import { createApp } from "../app.js";
import PendingDeviceVerification from "../models/PendingDeviceVerification.js";
import TrustedDevice from "../models/TrustedDevice.js";
import User from "../models/User.js";
import { ensureSessionIndexes } from "../services/sessionService.js";
import { hashToken } from "../utils/crypto.js";

/**
 * Minimal RFC-5321 localhost TCP SMTP receiver so Nodemailer delivers
 * real emails over TCP and tests can extract verification links and OTPs.
 */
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
    let mailFrom = "";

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
            messages.push({
              from: mailFrom,
              to: [...recipients],
              raw: currentData,
            });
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
        } else if (upper.startsWith("MAIL FROM:")) {
          mailFrom = line.slice(10).trim();
          recipients = [];
          socket.write("250 2.1.0 OK\r\n");
        } else if (upper.startsWith("RCPT TO:")) {
          recipients.push(line.slice(8).trim());
          socket.write("250 2.1.5 OK\r\n");
        } else if (upper === "DATA") {
          inData = true;
          currentData = "";
          socket.write("354 End data with <CR><LF>.<CR><LF>\r\n");
        } else if (upper === "RSET") {
          recipients = [];
          mailFrom = "";
          socket.write("250 2.0.0 OK\r\n");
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
      const addr = server.address();
      resolve({
        port: addr.port,
        messages,
        clear: () => {
          messages.length = 0;
        },
        close: () =>
          new Promise((res) => {
            for (const socket of sockets) {
              socket.destroy();
            }
            server.close(() => res());
          }),
      });
    });
  });
}

/**
 * Lightweight stateful cookie-jar HTTP client matching browser behavior
 * (Origin header, HttpOnly cookies, X-CSRF-Token header).
 */
class BrowserClient {
  constructor(baseUrl, userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/134.0") {
    this.baseUrl = baseUrl;
    this.userAgent = userAgent;
    this.cookies = new Map();
    this.csrfToken = null;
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
    path,
    { body, headers = {}, omitCsrf = false, _csrfRetried = false } = {}
  ) {
    const upperMethod = method.toUpperCase();
    const isMutating = ["POST", "PUT", "PATCH", "DELETE"].includes(upperMethod);

    if (isMutating && !omitCsrf && !headers["X-CSRF-Token"]) {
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

    if (isMutating && !omitCsrf && this.csrfToken && !finalHeaders["X-CSRF-Token"]) {
      finalHeaders["X-CSRF-Token"] = this.csrfToken;
    }

    let payload;
    if (body !== undefined) {
      finalHeaders["Content-Type"] = "application/json";
      payload = JSON.stringify(body);
    }

    const response = await fetch(`${this.baseUrl}${path}`, {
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

    if (
      response.status === 403 &&
      parsedBody?.code === "EBADCSRFTOKEN" &&
      !omitCsrf &&
      !headers["X-CSRF-Token"] &&
      !_csrfRetried
    ) {
      this.csrfToken = null;
      await this.ensureCsrf();
      return this.request(method, path, {
        body,
        headers,
        omitCsrf,
        _csrfRetried: true,
      });
    }

    return {
      status: response.status,
      headers: response.headers,
      body: parsedBody,
      rawText: text,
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

describe("Phase 2 Authentication & Account Security Integration Suite", () => {
  const testDbUri =
    process.env.TEST_MONGODB_URI ||
    "mongodb://127.0.0.1:27017/digital_estate_planner_phase2_test";

  let smtp;
  let server;
  let baseUrl;
  let sessionStore;

  before(async () => {
    smtp = await startLocalSmtpCatcher();

    process.env.NODE_ENV = "test";
    process.env.FRONTEND_URL = "http://localhost:5173";
    process.env.SESSION_SECRET =
      "test-session-secret-with-more-than-thirty-two-characters-123456";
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
      TrustedDevice.syncIndexes(),
      PendingDeviceVerification.syncIndexes(),
      ensureSessionIndexes(),
    ]);

    sessionStore = MongoStore.create({
      client: mongoose.connection.getClient(),
      collectionName: "sessions",
      stringify: false,
      ttl: 3600,
    });

    const app = createApp({
      sessionStore,
      rateLimitOverrides: {
        registerMax: 50,
        loginMax: 50,
        verifyEmailMax: 50,
        resendVerificationMax: 50,
        otpVerifyMax: 50,
        otpResendMax: 50,
        passwordResetRequestMax: 50,
        passwordResetConfirmMax: 50,
        securityManagementMax: 200,
      },
    });

    server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    if (server) {
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(resolve));
    }
    if (smtp) {
      await smtp.close();
    }
    if (mongoose.connection.readyState === 1) {
      await mongoose.connection.db.dropDatabase();
      await mongoose.connection.close();
    }
  });

  it("keeps Phase 1 health endpoints operational", async () => {
    const client = new BrowserClient(baseUrl);
    const apiHealth = await client.request("GET", "/api/health");
    assert.equal(apiHealth.status, 200);
    assert.equal(apiHealth.body.success, true);

    const dbHealth = await client.request("GET", "/api/health/database");
    assert.equal(dbHealth.status, 200);
    assert.equal(dbHealth.body.database, "connected");
  });

  it("enforces CSRF, Origin validation, and CORS allowlisting", async () => {
    const client = new BrowserClient(baseUrl);

    // Missing CSRF token rejected
    const missingCsrf = await client.request("POST", "/api/auth/register", {
      body: { name: "Test User", email: "csrf@example.com", password: "StrongPassword#1" },
      omitCsrf: true,
    });
    assert.equal(missingCsrf.status, 403);
    assert.equal(missingCsrf.body.code, "EBADCSRFTOKEN");

    // Tampered CSRF token rejected
    await client.ensureCsrf();
    const badCsrf = await client.request("POST", "/api/auth/register", {
      body: { name: "Test User", email: "csrf@example.com", password: "StrongPassword#1" },
      headers: { "X-CSRF-Token": "tampered-token" },
    });
    assert.equal(badCsrf.status, 403);

    // Untrusted Origin rejected
    const badOrigin = await client.request("POST", "/api/auth/login", {
      body: { email: "a@example.com", password: "Password#1" },
      headers: { Origin: "https://attacker.example" },
    });
    assert.equal(badOrigin.status, 403);

    // Allowed CORS origin returns credentialed headers (never *)
    const allowedOriginRes = await client.request("GET", "/api/health", {
      headers: { Origin: "http://localhost:5173" },
    });
    assert.equal(
      allowedOriginRes.headers.get("access-control-allow-origin"),
      "http://localhost:5173"
    );
    assert.equal(
      allowedOriginRes.headers.get("access-control-allow-credentials"),
      "true"
    );
  });

  it("validates registration inputs, hashes with Argon2id, prevents email enumeration, and handles verification tokens", async () => {
    smtp.clear();
    const client = new BrowserClient(baseUrl);

    // Invalid email
    const badEmail = await client.request("POST", "/api/auth/register", {
      body: {
        name: "Alice Doe",
        email: "not-an-email",
        password: "EstatePassword#2026",
      },
    });
    assert.equal(badEmail.status, 400);

    // Weak password
    const weakPwd = await client.request("POST", "/api/auth/register", {
      body: {
        name: "Alice Doe",
        email: "alice@example.com",
        password: "weak",
      },
    });
    assert.equal(weakPwd.status, 400);

    // Excessive password length (>128 chars) rejected without silent truncation
    const hugePwd = await client.request("POST", "/api/auth/register", {
      body: {
        name: "Alice Doe",
        email: "alice@example.com",
        password: `${"A1!a".repeat(35)}`,
      },
    });
    assert.equal(hugePwd.status, 400);

    // Valid registration
    const validReg = await client.request("POST", "/api/auth/register", {
      body: {
        name: "Alice Doe",
        email: "ALICE@Example.COM",
        password: "EstatePassword#2026",
      },
    });
    assert.equal(validReg.status, 201);
    assert.equal(validReg.body.success, true);
    assert.equal(client.cookies.has("dep.sid"), false); // No session before verification

    assert.equal(smtp.messages.length, 1);
    const verifyToken = extractTokenFromEmail(smtp.messages[0].raw);
    assert.ok(verifyToken, "Verification token should be present in email");

    // Stored user uses normalized email, Argon2id hash, and hashed token (never plaintext)
    const storedUser = await User.findOne({ email: "alice@example.com" }).select(
      "+passwordHash +emailVerificationTokenHash"
    );
    assert.ok(storedUser);
    assert.equal(storedUser.emailVerified, false);
    assert.ok(storedUser.passwordHash.startsWith("$argon2id$"));
    assert.equal(storedUser.emailVerificationTokenHash, hashToken(verifyToken));
    assert.notEqual(storedUser.emailVerificationTokenHash, verifyToken);

    // Login rejected while email is unverified
    const unverifiedLogin = await client.request("POST", "/api/auth/login", {
      body: { email: "alice@example.com", password: "EstatePassword#2026" },
    });
    assert.equal(unverifiedLogin.status, 403);
    assert.equal(unverifiedLogin.body.code, "EMAIL_NOT_VERIFIED");
    assert.equal(client.cookies.has("dep.sid"), false);

    // Verify email token
    const verifiedRes = await client.request("POST", "/api/auth/verify-email", {
      body: { token: verifyToken },
    });
    assert.equal(verifiedRes.status, 200);

    // Reuse of verification token rejected
    const reuseRes = await client.request("POST", "/api/auth/verify-email", {
      body: { token: verifyToken },
    });
    assert.equal(reuseRes.status, 400);

    // Duplicate email returns generic non-enumerating response and preserves original account
    smtp.clear();
    const dupReg = await client.request("POST", "/api/auth/register", {
      body: {
        name: "Mallory Duplicate",
        email: "alice@example.com",
        password: "DifferentPassword#999",
      },
    });
    assert.equal(dupReg.status, 201);
    assert.equal(dupReg.body.message, validReg.body.message);
    const userCount = await User.countDocuments({ email: "alice@example.com" });
    assert.equal(userCount, 1);

    // Expired verification token rejected
    const expiredToken = "a".repeat(64);
    await User.updateOne(
      { _id: storedUser._id },
      {
        $set: {
          emailVerificationTokenHash: hashToken(expiredToken),
          emailVerificationExpiresAt: new Date(Date.now() - 60_000),
        },
      }
    );
    const expiredVerify = await client.request("POST", "/api/auth/verify-email", {
      body: { token: expiredToken },
    });
    assert.equal(expiredVerify.status, 400);
  });

  it("handles login, new-device OTP verification, trusted-device reuse, and OTP protections", async () => {
    smtp.clear();
    const browserA = new BrowserClient(
      baseUrl,
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/134.0"
    );

    // Unauthenticated /api/auth/me rejected
    const unauthMe = await browserA.request("GET", "/api/auth/me");
    assert.equal(unauthMe.status, 401);

    // Wrong password rejected with generic error
    const badLogin = await browserA.request("POST", "/api/auth/login", {
      body: { email: "alice@example.com", password: "WrongPassword#123" },
    });
    assert.equal(badLogin.status, 401);
    assert.equal(badLogin.body.message, "Invalid email or password.");

    // Unknown email rejected with identical generic error
    const unknownLogin = await browserA.request("POST", "/api/auth/login", {
      body: { email: "nobody@example.com", password: "WrongPassword#123" },
    });
    assert.equal(unknownLogin.status, 401);
    assert.equal(unknownLogin.body.message, "Invalid email or password.");

    // Correct password on unrecognized device triggers OTP challenge without issuing session
    const loginStep1 = await browserA.request("POST", "/api/auth/login", {
      body: { email: "alice@example.com", password: "EstatePassword#2026" },
    });
    assert.equal(loginStep1.status, 200);
    assert.equal(loginStep1.body.requiresDeviceVerification, true);
    assert.equal(browserA.cookies.has("dep.sid"), false);
    assert.equal(browserA.cookies.has("dep.pd"), true);
    assert.equal(smtp.messages.length, 1);

    const firstOtp = extractOtpFromEmail(smtp.messages[0].raw);
    assert.ok(firstOtp && /^\d{6}$/.test(firstOtp));

    // Stored OTP is hashed (not plaintext)
    const pendingDoc = await PendingDeviceVerification.findOne({});
    assert.ok(pendingDoc);
    assert.ok(pendingDoc.otpHash.startsWith("$argon2id$"));

    // Incorrect OTP rejected and locks after 5 attempts
    const wrongOtpCode = firstOtp === "000000" ? "111111" : "000000";
    const badOtpRes = await browserA.request("POST", "/api/auth/verify-device", {
      body: { otp: wrongOtpCode, trustDevice: false },
    });
    assert.equal(badOtpRes.status, 401);
    assert.equal(browserA.cookies.has("dep.sid"), false);

    // Exhaust remaining attempts on a disposable login attempt to verify 429 lockout
    smtp.clear();
    const lockoutBrowser = new BrowserClient(baseUrl, "Mozilla/5.0 (Windows NT 10.0) Edge/134.0");
    await lockoutBrowser.request("POST", "/api/auth/login", {
      body: { email: "alice@example.com", password: "EstatePassword#2026" },
    });
    const lockoutOtp = extractOtpFromEmail(smtp.messages[0].raw);
    const badLockOtp = lockoutOtp === "000000" ? "111111" : "000000";
    for (let i = 0; i < 4; i += 1) {
      const attempt = await lockoutBrowser.request("POST", "/api/auth/verify-device", {
        body: { otp: badLockOtp, trustDevice: false },
      });
      assert.equal(attempt.status, 401);
    }
    const fifthAttempt = await lockoutBrowser.request("POST", "/api/auth/verify-device", {
      body: { otp: badLockOtp, trustDevice: false },
    });
    assert.equal(fifthAttempt.status, 429);
    assert.equal(fifthAttempt.body.code, "OTP_ATTEMPTS_EXCEEDED");

    // Resend device OTP issues a fresh code and invalidates old code
    smtp.clear();
    const resendOtpRes = await browserA.request(
      "POST",
      "/api/auth/resend-device-otp"
    );
    assert.equal(resendOtpRes.status, 200);
    assert.equal(smtp.messages.length, 1);
    const secondOtp = extractOtpFromEmail(smtp.messages[0].raw);
    assert.ok(secondOtp && /^\d{6}$/.test(secondOtp));

    // Verify new device with trustDevice=true
    const verifyDeviceRes = await browserA.request(
      "POST",
      "/api/auth/verify-device",
      {
        body: { otp: secondOtp, trustDevice: true },
      }
    );
    assert.equal(verifyDeviceRes.status, 200);
    assert.equal(verifyDeviceRes.body.trustedDeviceAdded, true);
    assert.equal(verifyDeviceRes.body.user.email, "alice@example.com");
    assert.equal(verifyDeviceRes.body.user.passwordHash, undefined);
    assert.equal(browserA.cookies.has("dep.sid"), true);
    assert.equal(browserA.cookies.has("dep.td"), true);
    assert.equal(browserA.cookies.has("dep.pd"), false);

    // OTP cannot be reused
    const otpReuse = await browserA.request("POST", "/api/auth/verify-device", {
      body: { otp: secondOtp, trustDevice: false },
    });
    assert.equal(otpReuse.status, 400);

    // Authenticated /api/auth/me succeeds with safe user fields only
    const meRes = await browserA.request("GET", "/api/auth/me");
    assert.equal(meRes.status, 200);
    assert.equal(meRes.body.user.email, "alice@example.com");
    assert.equal(meRes.body.user.passwordHash, undefined);
    assert.equal(meRes.body.user.emailVerificationTokenHash, undefined);

    const firstSessionCookie = browserA.cookies.get("dep.sid");

    // Logout destroys session and keeps trusted-device cookie
    const logoutRes = await browserA.request("POST", "/api/auth/logout");
    assert.equal(logoutRes.status, 200);
    assert.equal(browserA.cookies.has("dep.sid"), false);
    assert.equal(browserA.cookies.has("dep.td"), true);

    // Replaying destroyed session cookie fails with 401
    const replayClient = new BrowserClient(baseUrl);
    replayClient.cookies.set("dep.sid", firstSessionCookie);
    const replayMe = await replayClient.request("GET", "/api/auth/me");
    assert.equal(replayMe.status, 401);

    // Re-login with trusted-device cookie skips OTP and regenerates a NEW session ID
    smtp.clear();
    const trustedLogin = await browserA.request("POST", "/api/auth/login", {
      body: { email: "alice@example.com", password: "EstatePassword#2026" },
    });
    assert.equal(trustedLogin.status, 200);
    assert.equal(trustedLogin.body.requiresDeviceVerification, false);
    assert.equal(smtp.messages.length, 0);
    const secondSessionCookie = browserA.cookies.get("dep.sid");
    assert.ok(secondSessionCookie);
    assert.notEqual(secondSessionCookie, firstSessionCookie);
  });

  it("rejects expired OTPs and disabled accounts", async () => {
    smtp.clear();
    const freshBrowser = new BrowserClient(
      baseUrl,
      "Mozilla/5.0 (Linux) Firefox/135.0"
    );
    const loginRes = await freshBrowser.request("POST", "/api/auth/login", {
      body: { email: "alice@example.com", password: "EstatePassword#2026" },
    });
    assert.equal(loginRes.status, 200);
    assert.equal(loginRes.body.requiresDeviceVerification, true);
    const otp = extractOtpFromEmail(smtp.messages[0].raw);

    // Expire pending challenge
    await PendingDeviceVerification.updateMany(
      {},
      { $set: { expiresAt: new Date(Date.now() - 10_000) } }
    );
    const expiredOtpRes = await freshBrowser.request(
      "POST",
      "/api/auth/verify-device",
      { body: { otp, trustDevice: false } }
    );
    assert.equal(expiredOtpRes.status, 400);
    assert.equal(expiredOtpRes.body.code, "OTP_EXPIRED");

    // Disabled account blocked from signing in
    await User.updateOne(
      { email: "alice@example.com" },
      { $set: { accountStatus: "disabled" } }
    );
    const disabledLogin = await freshBrowser.request("POST", "/api/auth/login", {
      body: { email: "alice@example.com", password: "EstatePassword#2026" },
    });
    assert.equal(disabledLogin.status, 403);
    assert.equal(disabledLogin.body.code, "ACCOUNT_DISABLED");

    // Restore active status for remaining tests
    await User.updateOne(
      { email: "alice@example.com" },
      { $set: { accountStatus: "active" } }
    );
  });

  it("manages sessions, trusted devices, and enforces user-to-user isolation", async () => {
    smtp.clear();
    // Create second verified user (Bob) to verify user isolation
    const bobBrowser = new BrowserClient(baseUrl);
    await bobBrowser.request("POST", "/api/auth/register", {
      body: {
        name: "Bob Keeper",
        email: "bob@example.com",
        password: "BobEstatePass#2026",
      },
    });
    const bobVerifyToken = extractTokenFromEmail(smtp.messages[0].raw);
    await bobBrowser.request("POST", "/api/auth/verify-email", {
      body: { token: bobVerifyToken },
    });

    smtp.clear();
    await bobBrowser.request("POST", "/api/auth/login", {
      body: { email: "bob@example.com", password: "BobEstatePass#2026" },
    });
    const bobOtp = extractOtpFromEmail(smtp.messages[0].raw);
    await bobBrowser.request("POST", "/api/auth/verify-device", {
      body: { otp: bobOtp, trustDevice: true },
    });

    // Sign Alice into two separate sessions (Browser 1 and Browser 2)
    smtp.clear();
    const alice1 = new BrowserClient(baseUrl, "Mozilla/5.0 (Windows NT 10.0) Chrome/134.0");
    await alice1.request("POST", "/api/auth/login", {
      body: { email: "alice@example.com", password: "EstatePassword#2026" },
    });
    const otp1 = extractOtpFromEmail(smtp.messages[0].raw);
    await alice1.request("POST", "/api/auth/verify-device", {
      body: { otp: otp1, trustDevice: true },
    });

    smtp.clear();
    const alice2 = new BrowserClient(baseUrl, "Mozilla/5.0 (Macintosh) Safari/18.0");
    await alice2.request("POST", "/api/auth/login", {
      body: { email: "alice@example.com", password: "EstatePassword#2026" },
    });
    const otp2 = extractOtpFromEmail(smtp.messages[0].raw);
    await alice2.request("POST", "/api/auth/verify-device", {
      body: { otp: otp2, trustDevice: false },
    });

    // Alice lists her sessions (never sees raw Mongo _id or Bob's sessions)
    const aliceSessionsRes = await alice1.request("GET", "/api/security/sessions");
    assert.equal(aliceSessionsRes.status, 200);
    assert.ok(aliceSessionsRes.body.sessions.length >= 2);
    const otherSession = aliceSessionsRes.body.sessions.find((s) => !s.isCurrent);
    assert.ok(otherSession);
    assert.equal(otherSession.cookie, undefined);

    // Bob cannot revoke Alice's session
    const crossSessionDelete = await bobBrowser.request(
      "DELETE",
      `/api/security/sessions/${otherSession.id}`
    );
    assert.equal(crossSessionDelete.status, 404);

    // Alice lists trusted devices; Bob cannot revoke Alice's device
    const aliceDevicesRes = await alice1.request("GET", "/api/security/devices");
    assert.equal(aliceDevicesRes.status, 200);
    assert.ok(aliceDevicesRes.body.devices.length >= 1);
    const aliceDevice = aliceDevicesRes.body.devices[0];
    assert.equal(aliceDevice.deviceTokenHash, undefined);

    const crossDeviceDelete = await bobBrowser.request(
      "DELETE",
      `/api/security/devices/${aliceDevice.id}`
    );
    assert.equal(crossDeviceDelete.status, 404);

    // Alice revokes Alice2's session individually
    const revokeOne = await alice1.request(
      "DELETE",
      `/api/security/sessions/${otherSession.id}`
    );
    assert.equal(revokeOne.status, 200);

    const alice2AfterRevoke = await alice2.request("GET", "/api/auth/me");
    assert.equal(alice2AfterRevoke.status, 401);

    // Alice revokes her trusted device and verifies trusted cookie is cleared
    const revokeDeviceRes = await alice1.request(
      "DELETE",
      `/api/security/devices/${aliceDevice.id}`
    );
    assert.equal(revokeDeviceRes.status, 200);
    assert.equal(revokeDeviceRes.body.revokedCurrent, true);
    assert.equal(alice1.cookies.has("dep.td"), false);

    // Alice1 remains authenticated, then revokes ALL her sessions
    const alice1StillAlive = await alice1.request("GET", "/api/auth/me");
    assert.equal(alice1StillAlive.status, 200);

    const revokeAll = await alice1.request("DELETE", "/api/security/sessions");
    assert.equal(revokeAll.status, 200);
    assert.equal(alice1.cookies.has("dep.sid"), false);

    const alice1AfterRevokeAll = await alice1.request("GET", "/api/auth/me");
    assert.equal(alice1AfterRevokeAll.status, 401);

    // Unauthenticated request to security endpoints returns 401
    const unauthSecurity = await new BrowserClient(baseUrl).request(
      "GET",
      "/api/security/devices"
    );
    assert.equal(unauthSecurity.status, 401);
  });

  it("supports forgot-password, single-use reset, and invalidates all old sessions and trusted devices", async () => {
    smtp.clear();
    const alice = new BrowserClient(baseUrl);
    await alice.request("POST", "/api/auth/login", {
      body: { email: "alice@example.com", password: "EstatePassword#2026" },
    });
    const loginOtp = extractOtpFromEmail(smtp.messages[0].raw);
    await alice.request("POST", "/api/auth/verify-device", {
      body: { otp: loginOtp, trustDevice: true },
    });
    const sessionBeforeReset = alice.cookies.get("dep.sid");
    const deviceCookieBeforeReset = alice.cookies.get("dep.td");
    assert.ok(sessionBeforeReset);
    assert.ok(deviceCookieBeforeReset);

    // Forgot password returns identical generic response for unknown vs valid emails
    smtp.clear();
    const unknownReset = await alice.request("POST", "/api/auth/forgot-password", {
      body: { email: "unknown-person@example.com" },
    });
    assert.equal(unknownReset.status, 200);
    assert.equal(smtp.messages.length, 0);

    const forgotRes = await alice.request("POST", "/api/auth/forgot-password", {
      body: { email: "alice@example.com" },
    });
    assert.equal(forgotRes.status, 200);
    assert.equal(forgotRes.body.message, unknownReset.body.message);
    assert.equal(smtp.messages.length, 1);

    const resetToken = extractTokenFromEmail(smtp.messages[0].raw);
    assert.ok(resetToken);

    // Invalid reset token rejected
    const invalidReset = await alice.request("POST", "/api/auth/reset-password", {
      body: { token: "f".repeat(64), password: "NewEstatePassword#2026" },
    });
    assert.equal(invalidReset.status, 400);

    // Valid reset updates password, does NOT auto-login, and revokes sessions & trusted devices
    smtp.clear();
    const resetClient = new BrowserClient(baseUrl);
    const resetRes = await resetClient.request("POST", "/api/auth/reset-password", {
      body: { token: resetToken, password: "NewEstatePassword#2026" },
    });
    assert.equal(resetRes.status, 200);
    assert.equal(resetClient.cookies.has("dep.sid"), false);

    // Reset token cannot be reused
    const reuseReset = await resetClient.request("POST", "/api/auth/reset-password", {
      body: { token: resetToken, password: "AnotherPassword#2026" },
    });
    assert.equal(reuseReset.status, 400);

    // Old session cookie is invalidated
    const oldSessionRes = await alice.request("GET", "/api/auth/me");
    assert.equal(oldSessionRes.status, 401);

    // Old password fails
    const oldPwdLogin = await alice.request("POST", "/api/auth/login", {
      body: { email: "alice@example.com", password: "EstatePassword#2026" },
    });
    assert.equal(oldPwdLogin.status, 401);

    // New password succeeds AND old trusted-device cookie is revoked (requires OTP again!)
    smtp.clear();
    alice.cookies.set("dep.td", deviceCookieBeforeReset);
    const newPwdLogin = await alice.request("POST", "/api/auth/login", {
      body: { email: "alice@example.com", password: "NewEstatePassword#2026" },
    });
    assert.equal(newPwdLogin.status, 200);
    assert.equal(newPwdLogin.body.requiresDeviceVerification, true);
    assert.equal(smtp.messages.length, 1);

    // Expired reset token rejected
    const expiredResetToken = "b".repeat(64);
    await User.updateOne(
      { email: "alice@example.com" },
      {
        $set: {
          passwordResetTokenHash: hashToken(expiredResetToken),
          passwordResetExpiresAt: new Date(Date.now() - 60_000),
        },
      }
    );
    const expiredResetRes = await resetClient.request(
      "POST",
      "/api/auth/reset-password",
      {
        body: { token: expiredResetToken, password: "ThirdPassword#2026" },
      }
    );
    assert.equal(expiredResetRes.status, 400);
  });

  it("enforces rate limiting on authentication endpoints", async () => {
    const strictApp = createApp({
      sessionStore,
      rateLimitOverrides: { loginMax: 2 },
    });
    const strictServer = http.createServer(strictApp);
    await new Promise((resolve) => strictServer.listen(0, "127.0.0.1", resolve));

    try {
      const strictUrl = `http://127.0.0.1:${strictServer.address().port}`;
      const client = new BrowserClient(strictUrl);

      const r1 = await client.request("POST", "/api/auth/login", {
        body: { email: "rate@example.com", password: "Wrong#Password1" },
      });
      assert.equal(r1.status, 401);

      const r2 = await client.request("POST", "/api/auth/login", {
        body: { email: "rate@example.com", password: "Wrong#Password1" },
      });
      assert.equal(r2.status, 401);

      const r3 = await client.request("POST", "/api/auth/login", {
        body: { email: "rate@example.com", password: "Wrong#Password1" },
      });
      assert.equal(r3.status, 429);
      assert.equal(r3.body.code, "RATE_LIMIT_EXCEEDED");
    } finally {
      strictServer.closeAllConnections?.();
      await new Promise((resolve) => strictServer.close(resolve));
    }
  });
});
