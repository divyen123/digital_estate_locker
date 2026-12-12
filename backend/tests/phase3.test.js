import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import net from "node:net";
import { after, before, describe, it } from "node:test";
import MongoStore from "connect-mongo";
import mongoose from "mongoose";
import { createApp } from "../app.js";
import AppLockSettings from "../models/AppLockSettings.js";
import AppUnlockGrant from "../models/AppUnlockGrant.js";
import PasskeyCredential from "../models/PasskeyCredential.js";
import User from "../models/User.js";
import WebAuthnChallenge from "../models/WebAuthnChallenge.js";
import { ensureSessionIndexes } from "../services/sessionService.js";
import { hashToken } from "../utils/crypto.js";

/**
 * Minimal deterministic CBOR encoder supporting unsigned/negative ints, byte strings,
 * text strings, and string/integer keyed maps needed to construct authentic FIDO2
 * ES256 COSE keys and WebAuthn attestation objects in Node tests.
 */
function cborEncode(value) {
  if (typeof value === "number" && Number.isInteger(value)) {
    if (value >= 0) {
      return cborHeader(0, value);
    }
    return cborHeader(1, -1 - value);
  }
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    const buf = Buffer.from(value);
    return Buffer.concat([cborHeader(2, buf.length), buf]);
  }
  if (typeof value === "string") {
    const buf = Buffer.from(value, "utf8");
    return Buffer.concat([cborHeader(3, buf.length), buf]);
  }
  if (Array.isArray(value)) {
    return Buffer.concat([
      cborHeader(4, value.length),
      ...value.map((v) => cborEncode(v)),
    ]);
  }
  if (value instanceof Map) {
    const entries = [];
    for (const [k, v] of value.entries()) {
      entries.push(cborEncode(k), cborEncode(v));
    }
    return Buffer.concat([cborHeader(5, value.size), ...entries]);
  }
  if (value && typeof value === "object") {
    const keys = Object.keys(value);
    const entries = [];
    for (const k of keys) {
      entries.push(cborEncode(k), cborEncode(value[k]));
    }
    return Buffer.concat([cborHeader(5, keys.length), ...entries]);
  }
  throw new Error(`Unsupported CBOR type: ${typeof value}`);
}

function cborHeader(majorType, len) {
  const prefix = majorType << 5;
  if (len < 24) {
    return Buffer.from([prefix | len]);
  }
  if (len < 256) {
    return Buffer.from([prefix | 24, len]);
  }
  if (len < 65536) {
    const b = Buffer.allocUnsafe(3);
    b[0] = prefix | 25;
    b.writeUInt16BE(len, 1);
    return b;
  }
  const b = Buffer.allocUnsafe(5);
  b[0] = prefix | 26;
  b.writeUInt32BE(len, 1);
  return b;
}

/**
 * Software FIDO2 virtual authenticator generating real ES256 WebAuthn registration
 * and assertion payloads verifiable by @simplewebauthn/server.
 */
class VirtualAuthenticator {
  constructor(rpId = "localhost") {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
    });
    const jwk = publicKey.export({ format: "jwk" });
    this.rpId = rpId;
    this.privateKey = privateKey;
    this.credentialId = crypto.randomBytes(32);
    this.counter = 0;

    const x = Buffer.from(jwk.x, "base64url");
    const y = Buffer.from(jwk.y, "base64url");
    const coseMap = new Map([
      [1, 2], // kty: EC2
      [3, -7], // alg: ES256
      [-1, 1], // crv: P-256
      [-2, x],
      [-3, y],
    ]);
    this.cosePublicKey = cborEncode(coseMap);
  }

  get credentialIdBase64Url() {
    return this.credentialId.toString("base64url");
  }

  createAttestationResponse(
    options,
    { origin = "http://localhost:5173", userVerified = true, counter = 0 } = {}
  ) {
    this.counter = counter;
    const rpIdHash = crypto.createHash("sha256").update(this.rpId).digest();
    // UP (0x01) + UV (0x04 when true) + AT (0x40)
    const flags = Buffer.from([0x01 | (userVerified ? 0x04 : 0x00) | 0x40]);
    const signCount = Buffer.allocUnsafe(4);
    signCount.writeUInt32BE(counter, 0);
    const aaguid = Buffer.alloc(16, 0);
    const credIdLen = Buffer.allocUnsafe(2);
    credIdLen.writeUInt16BE(this.credentialId.length, 0);

    const authData = Buffer.concat([
      rpIdHash,
      flags,
      signCount,
      aaguid,
      credIdLen,
      this.credentialId,
      this.cosePublicKey,
    ]);

    const attestationObject = cborEncode({
      fmt: "none",
      attStmt: {},
      authData,
    });

    const clientDataJSON = Buffer.from(
      JSON.stringify({
        type: "webauthn.create",
        challenge: options.challenge,
        origin,
        crossOrigin: false,
      }),
      "utf8"
    );

    const id = this.credentialIdBase64Url;
    return {
      id,
      rawId: id,
      response: {
        clientDataJSON: clientDataJSON.toString("base64url"),
        attestationObject: attestationObject.toString("base64url"),
        transports: ["internal"],
      },
      authenticatorAttachment: "platform",
      clientExtensionResults: {},
      type: "public-key",
    };
  }

  createAssertionResponse(
    options,
    {
      origin = "http://localhost:5173",
      userVerified = true,
      nextCounter,
      userHandleBase64Url = "",
    } = {}
  ) {
    const usedCounter =
      typeof nextCounter === "number" ? nextCounter : this.counter;
    this.counter = usedCounter;

    const rpIdHash = crypto.createHash("sha256").update(this.rpId).digest();
    const flags = Buffer.from([0x01 | (userVerified ? 0x04 : 0x00)]);
    const signCount = Buffer.allocUnsafe(4);
    signCount.writeUInt32BE(usedCounter, 0);
    const authenticatorData = Buffer.concat([rpIdHash, flags, signCount]);

    const clientDataJSON = Buffer.from(
      JSON.stringify({
        type: "webauthn.get",
        challenge: options.challenge,
        origin,
        crossOrigin: false,
      }),
      "utf8"
    );

    const clientDataHash = crypto
      .createHash("sha256")
      .update(clientDataJSON)
      .digest();
    const signature = crypto.sign(
      "sha256",
      Buffer.concat([authenticatorData, clientDataHash]),
      this.privateKey
    );

    const id = this.credentialIdBase64Url;
    return {
      id,
      rawId: id,
      response: {
        clientDataJSON: clientDataJSON.toString("base64url"),
        authenticatorData: authenticatorData.toString("base64url"),
        signature: signature.toString("base64url"),
        ...(userHandleBase64Url ? { userHandle: userHandleBase64Url } : {}),
      },
      authenticatorAttachment: "platform",
      clientExtensionResults: {},
      type: "public-key",
    };
  }
}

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
    userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/134.0"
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

  async request(method, path, { body, headers = {}, includeUnlock = true } = {}) {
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

    if (includeUnlock && this.unlockToken && !finalHeaders["X-App-Unlock-Token"]) {
      finalHeaders["X-App-Unlock-Token"] = this.unlockToken;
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

    if (response.status === 403 && parsedBody?.code === "EBADCSRFTOKEN") {
      this.csrfToken = null;
      await this.ensureCsrf();
      return this.request(method, path, {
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

describe("Phase 3 App Lock & Biometric WebAuthn Integration Suite", () => {
  const testDbUri =
    process.env.TEST_PHASE3_MONGODB_URI ||
    "mongodb://127.0.0.1:27017/digital_estate_planner_phase3_test";

  let smtp;
  let server;
  let baseUrl;
  let sessionStore;

  const accountPassword = "EstatePassword#2026";

  async function onboardVerifiedUser(name, email, { trustDevice = true } = {}) {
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
      body: { otp, trustDevice },
    });
    assert.equal(otpRes.status, 200);
    return client;
  }

  before(async () => {
    smtp = await startLocalSmtpCatcher();

    process.env.NODE_ENV = "test";
    process.env.FRONTEND_URL = "http://localhost:5173";
    process.env.WEBAUTHN_RP_ID = "localhost";
    process.env.WEBAUTHN_RP_NAME = "Digital Estate Planner";
    process.env.WEBAUTHN_ORIGIN = "http://localhost:5173";
    process.env.SESSION_SECRET =
      "test-session-secret-phase3-with-enough-entropy-1234567890";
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
      PasskeyCredential.syncIndexes(),
      WebAuthnChallenge.syncIndexes(),
      AppUnlockGrant.syncIndexes(),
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
  });

  it("initializes exact Phase 3 default preferences and enforces recent password re-auth", async () => {
    const alice = await onboardVerifiedUser(
      "Alice LockDefaults",
      "alice.defaults@example.com"
    );

    const statusRes = await alice.request("GET", "/api/app-lock/status");
    assert.equal(statusRes.status, 200);
    const { status } = statusRes.body;

    assert.equal(status.enabled, false);
    assert.equal(status.lockOnReopen, true);
    assert.equal(status.lockOnInactivity, true);
    assert.equal(status.inactivityTimeoutSeconds, 300);
    assert.equal(status.primaryMethod, "webauthn");
    assert.equal(status.fallbackMethod, "pin");
    assert.equal(status.freshPageLoadLocked, true);
    assert.equal(status.browserRefreshLocked, true);
    assert.equal(status.manualLockSupported, true);
    assert.equal(status.hasPinConfigured, false);
    assert.equal(status.pinHash, undefined);

    // Must reject PIN setup without recent password re-authentication
    const setupWithoutReauth = await alice.request(
      "POST",
      "/api/app-lock/pin/setup",
      { body: { pin: "246810", confirmPin: "246810" } }
    );
    assert.equal(setupWithoutReauth.status, 403);
    assert.equal(setupWithoutReauth.body.code, "RECENT_AUTH_REQUIRED");

    // Wrong password re-auth fails cleanly with 401 REAUTH_FAILED
    const wrongReauth = await alice.request(
      "POST",
      "/api/auth/reauthenticate",
      { body: { password: "WrongPassword#99" } }
    );
    assert.equal(wrongReauth.status, 401);
    assert.equal(wrongReauth.body.code, "REAUTH_FAILED");

    // Enabling without configured unlock method must fail
    const okReauth = await alice.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    assert.equal(okReauth.status, 200);

    const enableEmpty = await alice.request("POST", "/api/app-lock/enable");
    assert.equal(enableEmpty.status, 400);
    assert.equal(enableEmpty.body.code, "UNLOCK_METHOD_REQUIRED");

    // Reject disabling lockOnReopen or invalid timeout
    const badSettings = await alice.request("PATCH", "/api/app-lock/settings", {
      body: { lockOnReopen: false },
    });
    assert.equal(badSettings.status, 400);
  });

  it("enforces WebAuthn registration, assertion verification, counter strategy, origin & challenge protections", async () => {
    const alice = await onboardVerifiedUser(
      "Alice WebAuthn",
      "alice.webauthn@example.com"
    );
    const bob = await onboardVerifiedUser(
      "Bob WebAuthn",
      "bob.webauthn@example.com"
    );

    await alice.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });

    const authnr = new VirtualAuthenticator("localhost");
    const regOptsRes = await alice.request(
      "POST",
      "/api/app-lock/webauthn/register/options",
      { body: { attachmentType: "platform" } }
    );
    assert.equal(regOptsRes.status, 200);
    assert.equal(
      regOptsRes.body.options.authenticatorSelection.userVerification,
      "required"
    );

    // Reject wrong origin attestation
    const badOriginAttestation = authnr.createAttestationResponse(
      regOptsRes.body.options,
      { origin: "https://evil.example.com" }
    );
    const badOriginRes = await alice.request(
      "POST",
      "/api/app-lock/webauthn/register/verify",
      { body: { response: badOriginAttestation, friendlyName: "Bad Key" } }
    );
    assert.equal(badOriginRes.status, 400);
    assert.equal(badOriginRes.body.code, "WEBAUTHN_VERIFICATION_FAILED");

    // Consumed challenge reuse attempt fails
    const validAttestationReuse = authnr.createAttestationResponse(
      regOptsRes.body.options
    );
    const reusedChallengeRes = await alice.request(
      "POST",
      "/api/app-lock/webauthn/register/verify",
      { body: { response: validAttestationReuse, friendlyName: "Reused Key" } }
    );
    assert.equal(reusedChallengeRes.status, 400);
    assert.equal(reusedChallengeRes.body.code, "WEBAUTHN_CHALLENGE_INVALID");

    // Fresh registration succeeds and persists only public key metadata
    const freshRegOpts = await alice.request(
      "POST",
      "/api/app-lock/webauthn/register/options",
      { body: { attachmentType: "platform" } }
    );
    assert.equal(freshRegOpts.status, 200);
    const validAttestation = authnr.createAttestationResponse(
      freshRegOpts.body.options,
      { counter: 0 }
    );
    const regVerifyRes = await alice.request(
      "POST",
      "/api/app-lock/webauthn/register/verify",
      { body: { response: validAttestation, friendlyName: "Laptop Hello" } }
    );
    assert.equal(regVerifyRes.status, 201);
    assert.ok(regVerifyRes.body.unlockToken);
    assert.equal(regVerifyRes.body.status.enabled, true);
    assert.equal(regVerifyRes.body.status.activePasskeyCount, 1);

    // Verify stored credential excludes biometric templates and keeps public key bytes
    const aliceUser = await User.findOne({ email: "alice.webauthn@example.com" });
    const storedCred = await PasskeyCredential.findOne({
      userId: aliceUser._id,
    }).select("+publicKey");
    assert.ok(storedCred.publicKey.length > 0);
    assert.equal(regVerifyRes.body.credential.publicKey, undefined);

    // Simulate page refresh (tab loses in-memory token, login session remains alive)
    alice.unlockToken = null;
    const lockedProbe = await alice.request(
      "GET",
      "/api/app-lock/protected-demo"
    );
    assert.equal(lockedProbe.status, 401);
    assert.equal(lockedProbe.body.code, "APP_LOCK_REQUIRED");

    // Login session (/api/auth/me) stays intact while locked
    const meWhileLocked = await alice.request("GET", "/api/auth/me");
    assert.equal(meWhileLocked.status, 200);

    // Authentication ceremony with zero-counter authenticator (counter 0 -> 0 allowed)
    const authOpts1 = await alice.request(
      "POST",
      "/api/app-lock/webauthn/authenticate/options"
    );
    assert.equal(authOpts1.status, 200);
    assert.equal(authOpts1.body.options.userVerification, "required");

    // UV = false assertion must be rejected
    const noUvAssertion = authnr.createAssertionResponse(
      authOpts1.body.options,
      { userVerified: false, nextCounter: 0 }
    );
    const noUvRes = await alice.request(
      "POST",
      "/api/app-lock/webauthn/authenticate/verify",
      { body: { response: noUvAssertion } }
    );
    assert.equal(noUvRes.status, 401);

    // Bob cannot unlock using Alice's credential ID
    await bob.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const bobOpts = await bob.request(
      "POST",
      "/api/app-lock/webauthn/register/options",
      { body: { attachmentType: "platform" } }
    );
    const bobAuthnr = new VirtualAuthenticator("localhost");
    const bobReg = await bob.request(
      "POST",
      "/api/app-lock/webauthn/register/verify",
      { body: { response: bobAuthnr.createAttestationResponse(bobOpts.body.options) } }
    );
    assert.equal(bobReg.status, 201);
    bob.unlockToken = null;
    const bobAuthOpts = await bob.request(
      "POST",
      "/api/app-lock/webauthn/authenticate/options"
    );
    const aliceAssertionForBob = authnr.createAssertionResponse(
      bobAuthOpts.body.options,
      { nextCounter: 0 }
    );
    const bobMismatchRes = await bob.request(
      "POST",
      "/api/app-lock/webauthn/authenticate/verify",
      { body: { response: aliceAssertionForBob } }
    );
    assert.equal(bobMismatchRes.status, 401);
    assert.equal(bobMismatchRes.body.code, "WEBAUTHN_CREDENTIAL_NOT_FOUND");

    // Valid zero-counter assertion succeeds for Alice
    const authOpts2 = await alice.request(
      "POST",
      "/api/app-lock/webauthn/authenticate/options"
    );
    const assertionZero = authnr.createAssertionResponse(
      authOpts2.body.options,
      { nextCounter: 0, userVerified: true }
    );
    const unlockRes1 = await alice.request(
      "POST",
      "/api/app-lock/webauthn/authenticate/verify",
      { body: { response: assertionZero } }
    );
    assert.equal(unlockRes1.status, 200);
    assert.ok(unlockRes1.body.unlockToken);
    alice.unlockToken = unlockRes1.body.unlockToken;

    // Expired challenge rejected cleanly
    const authOptsExp = await alice.request(
      "POST",
      "/api/app-lock/webauthn/authenticate/options"
    );
    await WebAuthnChallenge.updateMany(
      { userId: aliceUser._id, type: "authentication", consumedAt: null },
      { $set: { expiresAt: new Date(Date.now() - 10_000) } }
    );
    const expRes = await alice.request(
      "POST",
      "/api/app-lock/webauthn/authenticate/verify",
      {
        body: {
          response: authnr.createAssertionResponse(authOptsExp.body.options, {
            nextCounter: 0,
          }),
        },
      }
    );
    assert.equal(expRes.status, 400);
    assert.equal(expRes.body.code, "WEBAUTHN_CHALLENGE_INVALID");

    // Counter increments (0 -> 5 allowed), then regression (5 -> 4 rejected!)
    const authOpts3 = await alice.request(
      "POST",
      "/api/app-lock/webauthn/authenticate/options"
    );
    const unlockCounter5 = await alice.request(
      "POST",
      "/api/app-lock/webauthn/authenticate/verify",
      {
        body: {
          response: authnr.createAssertionResponse(authOpts3.body.options, {
            nextCounter: 5,
          }),
        },
      }
    );
    assert.equal(unlockCounter5.status, 200);
    alice.unlockToken = unlockCounter5.body.unlockToken;

    const authOpts4 = await alice.request(
      "POST",
      "/api/app-lock/webauthn/authenticate/options"
    );
    const cloneAttemptRes = await alice.request(
      "POST",
      "/api/app-lock/webauthn/authenticate/verify",
      {
        body: {
          response: authnr.createAssertionResponse(authOpts4.body.options, {
            nextCounter: 4,
          }),
        },
      }
    );
    assert.equal(cloneAttemptRes.status, 401);
    assert.equal(cloneAttemptRes.body.code, "WEBAUTHN_COUNTER_ERROR");

    // Rename & protect removal of final unlock method while enabled
    await alice.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const listRes = await alice.request(
      "GET",
      "/api/app-lock/webauthn/credentials"
    );
    assert.equal(listRes.status, 200);
    const credId = listRes.body.credentials[0].id;

    const renameRes = await alice.request(
      "PATCH",
      `/api/app-lock/webauthn/credentials/${credId}`,
      { body: { friendlyName: "Primary Biometric Key" } }
    );
    assert.equal(renameRes.status, 200);
    assert.equal(renameRes.body.credential.friendlyName, "Primary Biometric Key");

    const deleteLastPasskeyRes = await alice.request(
      "DELETE",
      `/api/app-lock/webauthn/credentials/${credId}`
    );
    assert.equal(deleteLastPasskeyRes.status, 400);
    assert.equal(deleteLastPasskeyRes.body.code, "LAST_UNLOCK_METHOD_REQUIRED");
  });

  it("handles 6-digit PIN setup, Argon2id storage, progressive lockouts, change/disable, and forgot-PIN recovery", async () => {
    const user = await onboardVerifiedUser(
      "PinTester",
      "pin.tester@example.com"
    );

    await user.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });

    // Invalid PIN formats rejected cleanly
    for (const invalidPin of ["12345", "1234567", "12ab56", 123456]) {
      const bad = await user.request("POST", "/api/app-lock/pin/setup", {
        body: { pin: invalidPin },
      });
      assert.equal(bad.status, 400);
    }

    // Valid setup with leading zero preserved
    const setupRes = await user.request("POST", "/api/app-lock/pin/setup", {
      body: { pin: "042918", confirmPin: "042918" },
    });
    assert.equal(setupRes.status, 200);
    assert.equal(setupRes.body.status.enabled, true);
    assert.equal(setupRes.body.status.hasPinConfigured, true);
    assert.ok(setupRes.body.unlockToken);
    assert.equal(setupRes.body.status.pinHash, undefined);

    // Ensure Argon2id hash (never plaintext PIN) stored in MongoDB
    const userDoc = await User.findOne({ email: "pin.tester@example.com" });
    const settingsDoc = await AppLockSettings.findOne({
      userId: userDoc._id,
    }).select("+pinHash");
    assert.ok(settingsDoc.pinHash.startsWith("$argon2id$"));
    assert.ok(!settingsDoc.pinHash.includes("042918"));

    // Simulate reload & wrong PIN progressive attempts -> temporary lockout after 4th miss
    user.unlockToken = null;
    for (let i = 1; i <= 4; i += 1) {
      const wrongRes = await user.request("POST", "/api/app-lock/pin/verify", {
        body: { pin: "999999" },
      });
      assert.equal(wrongRes.status, 401);
      assert.equal(wrongRes.body.code, "INVALID_PIN");
    }

    // 5th attempt even with CORRECT PIN is blocked during temporary lockout!
    const lockedOutRes = await user.request(
      "POST",
      "/api/app-lock/pin/verify",
      { body: { pin: "042918" } }
    );
    assert.equal(lockedOutRes.status, 429);
    assert.equal(lockedOutRes.body.code, "PIN_TEMPORARILY_LOCKED");

    // Simulate lockout expiry & verify failure counter resets only upon valid PIN
    await AppLockSettings.updateOne(
      { userId: userDoc._id },
      { $set: { pinLockedUntil: new Date(Date.now() - 1000) } }
    );
    const validPinRes = await user.request("POST", "/api/app-lock/pin/verify", {
      body: { pin: "042918" },
    });
    assert.equal(validPinRes.status, 200);
    assert.ok(validPinRes.body.unlockToken);
    user.unlockToken = validPinRes.body.unlockToken;

    const refreshedSettings = await AppLockSettings.findOne({
      userId: userDoc._id,
    });
    assert.equal(refreshedSettings.pinFailedAttempts, 0);
    assert.equal(refreshedSettings.pinLockedUntil, null);

    // PIN change requires recent password reauth & updates hash
    await user.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const changeRes = await user.request("POST", "/api/app-lock/pin/change", {
      body: {
        currentPin: "042918",
        newPin: "735190",
        confirmPin: "735190",
      },
    });
    assert.equal(changeRes.status, 200);

    // Old PIN no longer unlocks; new PIN does
    user.unlockToken = null;
    const oldPinFail = await user.request("POST", "/api/app-lock/pin/verify", {
      body: { pin: "042918" },
    });
    assert.equal(oldPinFail.status, 401);

    const newPinOk = await user.request("POST", "/api/app-lock/pin/verify", {
      body: { pin: "735190" },
    });
    assert.equal(newPinOk.status, 200);
    user.unlockToken = newPinOk.body.unlockToken;

    // Cannot disable final PIN while App Lock is enabled and no passkeys exist
    const cannotDisablePin = await user.request(
      "POST",
      "/api/app-lock/pin/disable"
    );
    assert.equal(cannotDisablePin.status, 400);
    assert.equal(cannotDisablePin.body.code, "LAST_UNLOCK_METHOD_REQUIRED");

    // Forgot-PIN recovery: locked browser disables App Lock via verified account password
    user.unlockToken = null;
    const badDisable = await user.request("POST", "/api/app-lock/disable", {
      body: { password: "WrongPassword#1" },
    });
    assert.equal(badDisable.status, 401);

    const recoverDisable = await user.request("POST", "/api/app-lock/disable", {
      body: { password: accountPassword },
    });
    assert.equal(recoverDisable.status, 200);
    assert.equal(recoverDisable.body.status.enabled, false);

    // Now PIN disable succeeds cleanly because App Lock is disabled
    await user.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const pinDisabled = await user.request("POST", "/api/app-lock/pin/disable");
    assert.equal(pinDisabled.status, 200);
    assert.equal(pinDisabled.body.status.hasPinConfigured, false);
  });

  it("enforces unlock token hashing, session binding, 5-min inactivity, expiration, manual lock, and Phase 2 lifecycle revocation", async () => {
    const aliceTab1 = await onboardVerifiedUser(
      "Alice Grants",
      "alice.grants@example.com",
      { trustDevice: true }
    );

    await aliceTab1.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const setupRes = await aliceTab1.request("POST", "/api/app-lock/pin/setup", {
      body: { pin: "518293", confirmPin: "518293" },
    });
    assert.equal(setupRes.status, 200);

    // Ensure no unlock token cookie was set and raw token is never stored in DB
    assert.equal(aliceTab1.cookies.size > 0, true);
    for (const [cookieName, cookieVal] of aliceTab1.cookies.entries()) {
      assert.notEqual(cookieVal, setupRes.body.unlockToken, `${cookieName} must not store unlock token`);
    }
    const storedGrant = await AppUnlockGrant.findOne({
      tokenHash: hashToken(setupRes.body.unlockToken),
    }).select("+tokenHash");
    assert.ok(storedGrant);
    assert.notEqual(storedGrant.tokenHash, setupRes.body.unlockToken);

    aliceTab1.unlockToken = setupRes.body.unlockToken;

    // Protected endpoint passes with valid unlock token
    const protectedOk = await aliceTab1.request(
      "GET",
      "/api/app-lock/protected-demo"
    );
    assert.equal(protectedOk.status, 200);
    assert.equal(protectedOk.body.protectedResource.appLockEnabled, true);

    // Wrong / forged unlock token rejected cleanly with 401 APP_LOCK_REQUIRED
    const forgedRes = await aliceTab1.request(
      "GET",
      "/api/app-lock/protected-demo",
      {
        includeUnlock: false,
        headers: { "X-App-Unlock-Token": "a".repeat(64) },
      }
    );
    assert.equal(forgedRes.status, 401);
    assert.equal(forgedRes.body.code, "APP_LOCK_REQUIRED");

    // Second independent login session for Alice cannot use Tab 1's unlock token!
    const aliceSession2 = new BrowserClient(
      baseUrl,
      "Mozilla/5.0 (Macintosh; Intel Mac OS X) Safari/18.0"
    );
    smtp.clear();
    await aliceSession2.request("POST", "/api/auth/login", {
      body: { email: "alice.grants@example.com", password: accountPassword },
    });
    const otp2 = extractOtpFromEmail(smtp.messages[0].raw);
    await aliceSession2.request("POST", "/api/auth/verify-device", {
      body: { otp: otp2, trustDevice: false },
    });

    const crossSessionTokenRes = await aliceSession2.request(
      "GET",
      "/api/app-lock/protected-demo",
      {
        includeUnlock: false,
        headers: { "X-App-Unlock-Token": aliceTab1.unlockToken },
      }
    );
    assert.equal(crossSessionTokenRes.status, 401);
    assert.equal(crossSessionTokenRes.body.code, "APP_LOCK_REQUIRED");

    // AliceSession2 unlocks cleanly with PIN
    const pinUnlock2 = await aliceSession2.request(
      "POST",
      "/api/app-lock/pin/verify",
      { body: { pin: "518293" } }
    );
    assert.equal(pinUnlock2.status, 200);
    aliceSession2.unlockToken = pinUnlock2.body.unlockToken;

    // Cross-tab lock synchronization: simulate second tab sharing AliceTab1's session cookie
    const aliceTab2 = new BrowserClient(baseUrl);
    aliceTab2.cookies = new Map(aliceTab1.cookies);
    const tab2Pin = await aliceTab2.request("POST", "/api/app-lock/pin/verify", {
      body: { pin: "518293" },
    });
    assert.equal(tab2Pin.status, 200);
    aliceTab2.unlockToken = tab2Pin.body.unlockToken;

    // Manual Lock Now on Tab1 revokes ALL grants for the shared session (Tab1 & Tab2), while keeping Phase 2 session active
    const lockRes = await aliceTab1.request("POST", "/api/app-lock/lock");
    assert.equal(lockRes.status, 200);

    assert.equal(
      (await aliceTab1.request("GET", "/api/app-lock/protected-demo")).status,
      401
    );
    const tab2AfterLock = await aliceTab2.request(
      "GET",
      "/api/app-lock/protected-demo"
    );
    assert.equal(tab2AfterLock.status, 401);
    assert.equal(tab2AfterLock.body.code, "APP_LOCK_REQUIRED");
    assert.equal((await aliceTab1.request("GET", "/api/auth/me")).status, 200);

    // Backend enforces 5-minute inactivity timeout independently of frontend timers
    const freshUnlock = await aliceTab1.request(
      "POST",
      "/api/app-lock/pin/verify",
      { body: { pin: "518293" } }
    );
    aliceTab1.unlockToken = freshUnlock.body.unlockToken;
    const grantHash = hashToken(aliceTab1.unlockToken);

    // Activity heartbeat touches lastActivityAt cleanly
    const actRes = await aliceTab1.request("POST", "/api/app-lock/activity");
    assert.equal(actRes.status, 200);

    // Simulate >5 minutes of inactivity in DB (even if frontend timer was paused/bypassed)
    await AppUnlockGrant.updateOne(
      { tokenHash: grantHash },
      { $set: { lastActivityAt: new Date(Date.now() - 301_000) } }
    );
    const inactiveReject = await aliceTab1.request(
      "GET",
      "/api/app-lock/protected-demo"
    );
    assert.equal(inactiveReject.status, 401);
    assert.equal(inactiveReject.body.code, "APP_LOCK_REQUIRED");

    // Simulate absolute token expiration rejection
    const expUnlock = await aliceTab1.request(
      "POST",
      "/api/app-lock/pin/verify",
      { body: { pin: "518293" } }
    );
    aliceTab1.unlockToken = expUnlock.body.unlockToken;
    await AppUnlockGrant.updateOne(
      { tokenHash: hashToken(aliceTab1.unlockToken) },
      { $set: { expiresAt: new Date(Date.now() - 5000) } }
    );
    const expiredReject = await aliceTab1.request(
      "GET",
      "/api/app-lock/protected-demo"
    );
    assert.equal(expiredReject.status, 401);

    // Unlock AliceTab1 again; verify /api/security/* also enforces App Lock
    const reUnlock1 = await aliceTab1.request(
      "POST",
      "/api/app-lock/pin/verify",
      { body: { pin: "518293" } }
    );
    aliceTab1.unlockToken = reUnlock1.body.unlockToken;
    const noTokenSessions = await aliceTab1.request(
      "GET",
      "/api/security/sessions",
      { includeUnlock: false }
    );
    assert.equal(noTokenSessions.status, 401);
    assert.equal(noTokenSessions.body.code, "APP_LOCK_REQUIRED");

    const okSessions = await aliceTab1.request("GET", "/api/security/sessions");
    assert.equal(okSessions.status, 200);
    const remoteSession = okSessions.body.sessions.find((s) => !s.isCurrent);
    assert.ok(remoteSession);

    // Revoking AliceSession2 individually ALSO revokes AliceSession2's AppUnlockGrant
    const delSession2 = await aliceTab1.request(
      "DELETE",
      `/api/security/sessions/${remoteSession.id}`
    );
    assert.equal(delSession2.status, 200);
    const grant2Check = await AppUnlockGrant.findOne({
      tokenHash: hashToken(aliceSession2.unlockToken),
    });
    assert.ok(grant2Check.revokedAt !== null);

    // Revoking current trusted device clears dep.td and revokes current session's unlock grant
    const devicesRes = await aliceTab1.request("GET", "/api/security/devices");
    assert.equal(devicesRes.status, 200);
    const currentDevice = devicesRes.body.devices.find((d) => d.isCurrent);
    assert.ok(currentDevice);

    const revokeDevRes = await aliceTab1.request(
      "DELETE",
      `/api/security/devices/${currentDevice.id}`
    );
    assert.equal(revokeDevRes.status, 200);
    assert.equal(revokeDevRes.body.revokedCurrent, true);
    assert.equal(revokeDevRes.body.relocked, true);

    const postDeviceRevokeProtected = await aliceTab1.request(
      "GET",
      "/api/app-lock/protected-demo"
    );
    assert.equal(postDeviceRevokeProtected.status, 401);
    assert.equal(postDeviceRevokeProtected.body.code, "APP_LOCK_REQUIRED");

    // Re-unlock briefly, then test Logout revokes grant & destroys session cleanly
    const finalUnlock = await aliceTab1.request(
      "POST",
      "/api/app-lock/pin/verify",
      { body: { pin: "518293" } }
    );
    const tokenBeforeLogout = finalUnlock.body.unlockToken;
    await aliceTab1.request("POST", "/api/auth/logout");

    const postLogoutGrant = await AppUnlockGrant.findOne({
      tokenHash: hashToken(tokenBeforeLogout),
    });
    assert.ok(postLogoutGrant.revokedAt !== null);

    const forgedAfterLogout = await aliceTab1.request(
      "GET",
      "/api/app-lock/protected-demo",
      {
        includeUnlock: false,
        headers: { "X-App-Unlock-Token": tokenBeforeLogout },
      }
    );
    assert.equal(forgedAfterLogout.status, 401);
    assert.equal(forgedAfterLogout.body.code, "UNAUTHENTICATED");
  });

  it("revokes AppUnlockGrants on remote trusted-device revocation and password reset", async () => {
    const primaryClient = await onboardVerifiedUser(
      "Lifecycle User",
      "lifecycle.phase3@example.com",
      { trustDevice: true }
    );
    await primaryClient.request("POST", "/api/auth/reauthenticate", {
      body: { password: accountPassword },
    });
    const pinSetup = await primaryClient.request(
      "POST",
      "/api/app-lock/pin/setup",
      { body: { pin: "642097", confirmPin: "642097" } }
    );
    primaryClient.unlockToken = pinSetup.body.unlockToken;

    // Sign in from a second trusted browser, unlock it, then revoke it from primaryClient
    const secondDevice = new BrowserClient(
      baseUrl,
      "Mozilla/5.0 (Linux; Android 14) Chrome/133.0"
    );
    smtp.clear();
    await secondDevice.request("POST", "/api/auth/login", {
      body: { email: "lifecycle.phase3@example.com", password: accountPassword },
    });
    const dev2Otp = extractOtpFromEmail(smtp.messages[0].raw);
    await secondDevice.request("POST", "/api/auth/verify-device", {
      body: { otp: dev2Otp, trustDevice: true },
    });
    const unlock2 = await secondDevice.request("POST", "/api/app-lock/pin/verify", {
      body: { pin: "642097" },
    });
    assert.equal(unlock2.status, 200);
    secondDevice.unlockToken = unlock2.body.unlockToken;

    const devs = await primaryClient.request("GET", "/api/security/devices");
    const remoteDev = devs.body.devices.find((d) => !d.isCurrent);
    assert.ok(remoteDev);

    const revokeRemoteDev = await primaryClient.request(
      "DELETE",
      `/api/security/devices/${remoteDev.id}`
    );
    assert.equal(revokeRemoteDev.status, 200);
    assert.equal(revokeRemoteDev.body.revokedCurrent, false);
    assert.ok(revokeRemoteDev.body.revokedSessionCount >= 1);

    // Remote trusted device loses BOTH its session and its unlock authorization
    const dev2AfterRevoke = await secondDevice.request(
      "GET",
      "/api/app-lock/protected-demo"
    );
    assert.equal(dev2AfterRevoke.status, 401);
    assert.equal(dev2AfterRevoke.body.code, "UNAUTHENTICATED");
    const dev2Grant = await AppUnlockGrant.findOne({
      tokenHash: hashToken(unlock2.body.unlockToken),
    });
    assert.ok(dev2Grant.revokedAt !== null);

    // Password reset also revokes every remaining AppUnlockGrant cleanly
    smtp.clear();
    await primaryClient.request("POST", "/api/auth/forgot-password", {
      body: { email: "lifecycle.phase3@example.com" },
    });
    const resetToken = extractTokenFromEmail(smtp.messages[0].raw);
    const resetRes = await primaryClient.request("POST", "/api/auth/reset-password", {
      body: {
        token: resetToken,
        password: "NewEstatePassword#2027",
        confirmPassword: "NewEstatePassword#2027",
      },
    });
    assert.equal(resetRes.status, 200);

    const primaryGrantAfterReset = await AppUnlockGrant.findOne({
      tokenHash: hashToken(primaryClient.unlockToken),
    });
    assert.ok(primaryGrantAfterReset.revokedAt !== null);
  });
});
