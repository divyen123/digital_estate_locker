import {
  browserSupportsWebAuthn,
  getBrowserCapabilities,
  startAuthentication,
  startRegistration,
  WebAuthnError,
} from "@simplewebauthn/browser";
import apiClient from "./api";

export function isValidBase64Url(value) {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length % 4 !== 1 &&
    /^[A-Za-z0-9_-]+$/.test(value)
  );
}

/**
 * Checks whether the current browser supports WebAuthn passkeys and
 * platform user verification (biometrics / OS PIN) without making network calls.
 */
export async function detectPasskeyCapabilities() {
  const supported = browserSupportsWebAuthn();
  if (!supported || typeof window.PublicKeyCredential === "undefined") {
    return {
      supported: false,
      platformAvailable: false,
      conditionalGet: false,
      reason: "This browser does not support WebAuthn passkeys.",
    };
  }

  let platformAvailable = false;
  let conditionalGet = false;

  try {
    const caps = await getBrowserCapabilities();
    if (
      caps.userVerifyingPlatformAuthenticator === "supported" ||
      caps.passkeyPlatformAuthenticator === "supported"
    ) {
      platformAvailable = true;
    }
    conditionalGet = caps.conditionalGet === "supported";
  } catch {
    // Fallback below if getClientCapabilities is not yet supported
  }

  if (
    !platformAvailable &&
    typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable ===
      "function"
  ) {
    try {
      platformAvailable =
        await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
    } catch {
      platformAvailable = false;
    }
  }

  return {
    supported: true,
    platformAvailable,
    conditionalGet,
    reason: platformAvailable
      ? ""
      : "No local biometric or device PIN authenticator was detected; external security keys may still work or use your 6-digit PIN.",
  };
}

/**
 * Normalizes WebAuthn browser errors into clear user-facing guidance.
 */
export function formatWebAuthnClientError(error, fallbackMessage) {
  const name = error?.name || "";
  const code = error instanceof WebAuthnError ? error.code : "";

  if (
    name === "NotAllowedError" ||
    name === "AbortError" ||
    code === "ERROR_CEREMONY_ABORTED"
  ) {
    return "Passkey prompt was cancelled or timed out. You can retry or unlock with your 6-digit PIN.";
  }
  if (
    name === "InvalidStateError" ||
    code === "ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED"
  ) {
    return "A passkey from this authenticator is already registered to your account.";
  }
  if (
    name === "SecurityError" ||
    code === "ERROR_INVALID_DOMAIN" ||
    code === "ERROR_INVALID_RP_ID"
  ) {
    return "WebAuthn origin or relying-party configuration error. Ensure you are on localhost or HTTPS.";
  }
  if (
    code === "ERROR_AUTHENTICATOR_MISSING_USER_VERIFICATION_SUPPORT" ||
    name === "NotSupportedError"
  ) {
    return "This authenticator does not support required user verification. Use a biometric/PIN-enabled device or your 6-digit PIN.";
  }

  return error?.message || fallbackMessage;
}

/**
 * Progressive WebAuthn Signal API synchronization using server-provided rpId & userId.
 */
export async function syncAcceptedPasskeysWithBrowser({
  rpId,
  userId,
  credentials,
}) {
  if (
    typeof window === "undefined" ||
    !window.PublicKeyCredential ||
    typeof PublicKeyCredential.signalAllAcceptedCredentials !== "function"
  ) {
    return;
  }

  const ids = (credentials || []).map((cred) => cred.credentialId);
  if (
    !rpId ||
    !isValidBase64Url(userId) ||
    !ids.every((id) => isValidBase64Url(id))
  ) {
    return;
  }

  try {
    await PublicKeyCredential.signalAllAcceptedCredentials({
      rpId,
      userId,
      allAcceptedCredentialIds: ids,
    });
  } catch (err) {
    console.warn("SignalAllAcceptedCredentials sync skipped:", err);
  }
}

export async function signalUnknownCredentialToBrowser({ rpId, credentialId }) {
  if (
    typeof window === "undefined" ||
    !window.PublicKeyCredential ||
    typeof PublicKeyCredential.signalUnknownCredential !== "function"
  ) {
    return;
  }
  if (!rpId || !isValidBase64Url(credentialId)) {
    return;
  }

  try {
    await PublicKeyCredential.signalUnknownCredential({ rpId, credentialId });
  } catch (err) {
    console.warn("SignalUnknownCredential sync skipped:", err);
  }
}

export async function fetchAppLockStatus(signal) {
  const response = await apiClient.get("/api/app-lock/status", { signal });
  return response.data;
}

export async function fetchProtectedAppLockDemo(signal) {
  const response = await apiClient.get("/api/app-lock/protected-demo", {
    signal,
  });
  return response.data;
}

export async function sendAppLockActivityHeartbeat() {
  const response = await apiClient.post("/api/app-lock/activity");
  return response.data;
}

export async function lockApplicationServer(scope = "session") {
  const response = await apiClient.post("/api/app-lock/lock", { scope });
  return response.data;
}

export async function enableAppLockServer() {
  const response = await apiClient.post("/api/app-lock/enable");
  return response.data;
}

export async function disableAppLockServer(password) {
  const response = await apiClient.post(
    "/api/app-lock/disable",
    password ? { password } : {}
  );
  return response.data;
}

export async function updateAppLockPreferences(payload) {
  const response = await apiClient.patch("/api/app-lock/settings", payload);
  return response.data;
}

export async function setupAppLockPin({ pin, confirmPin, autoEnable = true }) {
  const response = await apiClient.post("/api/app-lock/pin/setup", {
    pin,
    confirmPin,
    autoEnable,
  });
  return response.data;
}

export async function verifyAppLockPin(pin) {
  const response = await apiClient.post("/api/app-lock/pin/verify", { pin });
  return response.data;
}

export async function changeAppLockPin({ currentPin, newPin, confirmPin }) {
  const response = await apiClient.post("/api/app-lock/pin/change", {
    ...(currentPin ? { currentPin } : {}),
    newPin,
    confirmPin,
  });
  return response.data;
}

export async function disableAppLockPin() {
  const response = await apiClient.post("/api/app-lock/pin/disable");
  return response.data;
}

export async function fetchRegisteredPasskeys(signal) {
  const response = await apiClient.get("/api/app-lock/webauthn/credentials", {
    signal,
  });
  return response.data;
}

export async function renameRegisteredPasskey(credentialId, friendlyName) {
  const response = await apiClient.patch(
    `/api/app-lock/webauthn/credentials/${credentialId}`,
    { friendlyName }
  );
  return response.data;
}

export async function revokeRegisteredPasskey(credentialId) {
  const response = await apiClient.delete(
    `/api/app-lock/webauthn/credentials/${credentialId}`
  );
  return response.data;
}

/**
 * Runs complete WebAuthn registration ceremony using @simplewebauthn/browser
 * and server verification.
 */
export async function registerPasskeyCeremony({
  friendlyName,
  attachmentType = "platform",
  autoEnable = true,
}) {
  const optionsRes = await apiClient.post(
    "/api/app-lock/webauthn/register/options",
    { attachmentType }
  );
  const optionsJSON = optionsRes.data?.options;
  const rpId = optionsJSON?.rp?.id;

  const attestationResponse = await startRegistration({ optionsJSON });

  try {
    const verifyRes = await apiClient.post(
      "/api/app-lock/webauthn/register/verify",
      {
        response: attestationResponse,
        friendlyName,
        autoEnable,
      }
    );
    return verifyRes.data;
  } catch (err) {
    if (attestationResponse?.id && rpId) {
      await signalUnknownCredentialToBrowser({
        rpId,
        credentialId: attestationResponse.id,
      });
    }
    throw err;
  }
}

/**
 * Runs complete WebAuthn assertion ceremony using @simplewebauthn/browser
 * and returns the verified AppUnlockGrant token + status.
 */
export async function unlockWithPasskeyCeremony() {
  const optionsRes = await apiClient.post(
    "/api/app-lock/webauthn/authenticate/options"
  );
  const optionsJSON = optionsRes.data?.options;
  const rpId = optionsJSON?.rpId;

  const assertionResponse = await startAuthentication({ optionsJSON });

  try {
    const verifyRes = await apiClient.post(
      "/api/app-lock/webauthn/authenticate/verify",
      { response: assertionResponse }
    );
    return verifyRes.data;
  } catch (err) {
    if (
      err?.response?.status === 401 &&
      err?.response?.data?.code === "WEBAUTHN_CREDENTIAL_NOT_FOUND" &&
      assertionResponse?.id &&
      rpId
    ) {
      await signalUnknownCredentialToBrowser({
        rpId,
        credentialId: assertionResponse.id,
      });
    }
    throw err;
  }
}
