import { useEffect, useId, useState } from "react";
import { Link } from "react-router-dom";
import {
  CheckCircle2,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import ConfirmDialog from "../components/ConfirmDialog";
import StatusAlert from "../components/StatusAlert";
import { useAppLock } from "../hooks/useAppLock";
import { extractApiError } from "../services/api";
import { reauthenticatePassword } from "../services/authService";
import {
  changeAppLockPin,
  detectPasskeyCapabilities,
  disableAppLockPin,
  disableAppLockServer,
  enableAppLockServer,
  fetchRegisteredPasskeys,
  formatWebAuthnClientError,
  registerPasskeyCeremony,
  renameRegisteredPasskey,
  revokeRegisteredPasskey,
  setupAppLockPin,
  syncAcceptedPasskeysWithBrowser,
  updateAppLockPreferences,
} from "../services/appLockService";
import { formatDateTime } from "../utils/dateFormat";

const TIMEOUT_OPTIONS = [
  { seconds: 60, label: "1 minute" },
  { seconds: 180, label: "3 minutes" },
  { seconds: 300, label: "5 minutes (Default)" },
  { seconds: 600, label: "10 minutes" },
  { seconds: 900, label: "15 minutes" },
  { seconds: 1800, label: "30 minutes" },
];

async function queryPasskeys(signal) {
  try {
    const data = await fetchRegisteredPasskeys(signal);
    return {
      rpId: data?.rpId || "",
      userId: data?.userId || "",
      credentials: Array.isArray(data?.credentials) ? data.credentials : [],
      error: "",
    };
  } catch (err) {
    if (err.name === "CanceledError" || err.code === "ERR_CANCELED") {
      return null;
    }
    const parsed = extractApiError(err, "Unable to load registered passkeys.");
    return {
      rpId: "",
      userId: "",
      credentials: [],
      error: parsed.message,
    };
  }
}

/**
 * Full App Lock management workspace: password step-up confirmation,
 * passkey enrollment/management, 6-digit PIN setup/change/removal,
 * inactivity preferences, enable/disable toggle, and immediate Lock Now.
 */
export default function AppLockSettingsPage() {
  const {
    appLockStatus,
    unlockMethod,
    refreshStatus,
    applySettingsStatus,
    applyAuthenticatedUnlock,
    lockNow,
  } = useAppLock();

  const [credentials, setCredentials] = useState([]);
  const [credsLoading, setCredsLoading] = useState(true);
  const [capabilities, setCapabilities] = useState(null);

  const [bannerSuccess, setBannerSuccess] = useState("");
  const [bannerError, setBannerError] = useState("");

  // Password re-authentication state
  const [reauthPassword, setReauthPassword] = useState("");
  const [showReauthPassword, setShowReauthPassword] = useState(false);
  const [reauthBusy, setReauthBusy] = useState(false);
  const [reauthUntil, setReauthUntil] = useState(null);

  // Preferences state
  const [lockOnInactivity, setLockOnInactivity] = useState(
    appLockStatus?.lockOnInactivity ?? true
  );
  const [inactivityTimeoutSeconds, setInactivityTimeoutSeconds] = useState(
    appLockStatus?.inactivityTimeoutSeconds ?? 300
  );
  const [primaryMethod, setPrimaryMethod] = useState(
    appLockStatus?.primaryMethod ?? "webauthn"
  );
  const [prefsBusy, setPrefsBusy] = useState(false);

  // Passkey registration & rename state
  const [passkeyName, setPasskeyName] = useState("My Device Passkey");
  const [attachmentType, setAttachmentType] = useState("platform");
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [editingCredId, setEditingCredId] = useState(null);
  const [editingCredName, setEditingCredName] = useState("");

  // PIN management state
  const [pinInput, setPinInput] = useState("");
  const [confirmPinInput, setConfirmPinInput] = useState("");
  const [currentPinInput, setCurrentPinInput] = useState("");
  const [showPins, setShowPins] = useState(false);
  const [pinBusy, setPinBusy] = useState(false);

  // Confirmation dialogs
  const [confirmDialog, setConfirmDialog] = useState({
    open: false,
    type: null, // "disable-app-lock" | "disable-pin" | "revoke-passkey"
    targetCredential: null,
  });
  const [confirmBusy, setConfirmBusy] = useState(false);

  const reauthInputId = useId();
  const timeoutSelectId = useId();
  const passkeyNameId = useId();
  const pinInputId = useId();
  const confirmPinInputId = useId();
  const currentPinInputId = useId();

  useEffect(() => {
    document.title = "App Lock & Biometrics | Digital Estate Planner";
  }, []);

  useEffect(() => {
    let active = true;
    detectPasskeyCapabilities().then((caps) => {
      if (active) setCapabilities(caps);
    });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    queryPasskeys(controller.signal).then((res) => {
      if (res && !controller.signal.aborted) {
        setCredentials(res.credentials);
        setCredsLoading(false);
        if (res.error) {
          setBannerError(res.error);
        } else if (res.rpId && res.userId) {
          syncAcceptedPasskeysWithBrowser({
            rpId: res.rpId,
            userId: res.userId,
            credentials: res.credentials,
          });
        }
      }
    });
    return () => controller.abort();
  }, []);

  const hasPin = Boolean(appLockStatus?.hasPinConfigured);
  const isEnabled = Boolean(appLockStatus?.enabled);

  async function reloadCredentialsAndStatus() {
    const [statusResult, credsResult] = await Promise.all([
      refreshStatus(),
      queryPasskeys(),
    ]);
    if (credsResult && !credsResult.error) {
      setCredentials(credsResult.credentials);
      if (credsResult.rpId && credsResult.userId) {
        syncAcceptedPasskeysWithBrowser({
          rpId: credsResult.rpId,
          userId: credsResult.userId,
          credentials: credsResult.credentials,
        });
      }
    }
    if (statusResult) {
      setLockOnInactivity(Boolean(statusResult.lockOnInactivity));
      setInactivityTimeoutSeconds(statusResult.inactivityTimeoutSeconds || 300);
      setPrimaryMethod(statusResult.primaryMethod || "webauthn");
    }
  }

  function handleMutationError(err, fallbackMsg) {
    const parsed = extractApiError(err, fallbackMsg);
    if (parsed.code === "RECENT_AUTH_REQUIRED") {
      setBannerError(
        "Confirm your account password in Step 1 below before changing App Lock settings, passkeys, or PINs."
      );
      document.getElementById(reauthInputId)?.focus();
    } else {
      setBannerError(parsed.message);
    }
    setBannerSuccess("");
  }

  async function handleReauthenticate(event) {
    event.preventDefault();
    setBannerError("");
    setBannerSuccess("");

    if (!reauthPassword) {
      setBannerError("Enter your current account password to confirm identity.");
      return;
    }

    setReauthBusy(true);
    try {
      const res = await reauthenticatePassword(reauthPassword);
      setReauthPassword("");
      setReauthUntil(res?.reauthenticatedUntil || null);
      setBannerSuccess(
        "Account password verified. You can update App Lock settings, passkeys, and your PIN for the next 5 minutes."
      );
    } catch (err) {
      handleMutationError(err, "Password verification failed.");
    } finally {
      setReauthBusy(false);
    }
  }

  async function handleEnableAppLock() {
    setBannerError("");
    setBannerSuccess("");
    setPrefsBusy(true);
    try {
      const res = await enableAppLockServer();
      if (res?.unlockToken) {
        applyAuthenticatedUnlock(res);
      } else if (res?.status) {
        applySettingsStatus(res.status);
      }
      setBannerSuccess(
        "App Lock enabled with reopening lock and 5-minute inactivity enforcement."
      );
    } catch (err) {
      handleMutationError(err, "Unable to enable App Lock.");
    } finally {
      setPrefsBusy(false);
    }
  }

  async function handleSavePreferences(event) {
    event.preventDefault();
    setBannerError("");
    setBannerSuccess("");
    setPrefsBusy(true);

    try {
      const res = await updateAppLockPreferences({
        lockOnInactivity,
        inactivityTimeoutSeconds: Number(inactivityTimeoutSeconds),
        primaryMethod,
      });
      if (res?.status) {
        applySettingsStatus(res.status);
      }
      setBannerSuccess("App Lock preferences updated cleanly.");
    } catch (err) {
      handleMutationError(err, "Unable to save App Lock preferences.");
    } finally {
      setPrefsBusy(false);
    }
  }

  async function handleRegisterPasskey(event) {
    event.preventDefault();
    setBannerError("");
    setBannerSuccess("");

    const trimmedName = passkeyName.trim();
    if (!trimmedName || trimmedName.length > 80) {
      setBannerError("Enter a passkey label between 1 and 80 characters.");
      return;
    }

    setPasskeyBusy(true);
    try {
      const res = await registerPasskeyCeremony({
        friendlyName: trimmedName,
        attachmentType,
        autoEnable: true,
      });
      if (res?.unlockToken) {
        applyAuthenticatedUnlock(res);
      } else if (res?.status) {
        applySettingsStatus(res.status);
      }
      await reloadCredentialsAndStatus();
      setBannerSuccess(`Passkey "${trimmedName}" registered successfully.`);
    } catch (err) {
      if (err?.response) {
        handleMutationError(err, "Unable to register passkey.");
      } else {
        setBannerError(
          formatWebAuthnClientError(err, "Passkey registration did not finish.")
        );
      }
    } finally {
      setPasskeyBusy(false);
    }
  }

  async function handleRenamePasskeySubmit(event, credId) {
    event.preventDefault();
    setBannerError("");
    setBannerSuccess("");

    const trimmed = editingCredName.trim();
    if (!trimmed) {
      setBannerError("Passkey label cannot be empty.");
      return;
    }

    setPasskeyBusy(true);
    try {
      await renameRegisteredPasskey(credId, trimmed);
      setEditingCredId(null);
      setEditingCredName("");
      await reloadCredentialsAndStatus();
      setBannerSuccess("Passkey label updated.");
    } catch (err) {
      handleMutationError(err, "Unable to rename passkey.");
    } finally {
      setPasskeyBusy(false);
    }
  }

  async function handlePinSubmit(event) {
    event.preventDefault();
    setBannerError("");
    setBannerSuccess("");

    if (!/^\d{6}$/.test(pinInput)) {
      setBannerError("PIN must contain exactly 6 numeric digits.");
      return;
    }
    if (pinInput !== confirmPinInput) {
      setBannerError("PIN and confirm PIN do not match.");
      return;
    }

    setPinBusy(true);
    try {
      if (hasPin) {
        const res = await changeAppLockPin({
          currentPin: currentPinInput || undefined,
          newPin: pinInput,
          confirmPin: confirmPinInput,
        });
        if (res?.status) applySettingsStatus(res.status);
        setBannerSuccess("Six-digit PIN changed securely.");
      } else {
        const res = await setupAppLockPin({
          pin: pinInput,
          confirmPin: confirmPinInput,
          autoEnable: true,
        });
        if (res?.unlockToken) {
          applyAuthenticatedUnlock(res);
        } else if (res?.status) {
          applySettingsStatus(res.status);
        }
        setBannerSuccess("Six-digit PIN configured and App Lock enabled.");
      }
      setPinInput("");
      setConfirmPinInput("");
      setCurrentPinInput("");
    } catch (err) {
      handleMutationError(err, "Unable to update 6-digit PIN.");
    } finally {
      setPinBusy(false);
    }
  }

  async function handleConfirmDialogAction() {
    setConfirmBusy(true);
    setBannerError("");
    setBannerSuccess("");

    try {
      if (confirmDialog.type === "disable-app-lock") {
        const res = await disableAppLockServer();
        if (res?.status) applySettingsStatus(res.status);
        setBannerSuccess(
          "App Lock disabled. Your login session remains signed in."
        );
      } else if (confirmDialog.type === "disable-pin") {
        const res = await disableAppLockPin();
        if (res?.status) applySettingsStatus(res.status);
        setBannerSuccess("Six-digit PIN removed.");
      } else if (
        confirmDialog.type === "revoke-passkey" &&
        confirmDialog.targetCredential
      ) {
        const res = await revokeRegisteredPasskey(
          confirmDialog.targetCredential.id
        );
        if (res?.status) applySettingsStatus(res.status);
        await reloadCredentialsAndStatus();
        setBannerSuccess(
          `Passkey "${confirmDialog.targetCredential.friendlyName}" revoked.`
        );
      }
      setConfirmDialog({ open: false, type: null, targetCredential: null });
    } catch (err) {
      setConfirmDialog({ open: false, type: null, targetCredential: null });
      handleMutationError(err, "Security action could not be completed.");
    } finally {
      setConfirmBusy(false);
    }
  }

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 py-12 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Phase 3 · In-App Security Layer
          </p>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">
            App Lock &amp; Biometric Unlock
          </h1>
          <p className="max-w-[66ch] text-sm text-[var(--text-secondary)]">
            Configure WebAuthn biometric passkeys and 6-digit PIN protection.
            App Lock enforces fresh-load, reload, and 5-minute inactivity
            locking on the backend without ending your account session.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {isEnabled ? (
            <>
              <button
                type="button"
                onClick={() => lockNow("session")}
                className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-amber-400/50 bg-amber-500/15 px-4 py-2 text-sm font-semibold text-amber-200 transition-colors hover:bg-amber-500/25"
              >
                <Lock className="size-4" aria-hidden="true" />
                <span>Lock Now</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  setConfirmDialog({
                    open: true,
                    type: "disable-app-lock",
                    targetCredential: null,
                  })
                }
                className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-medium text-[var(--text-primary)] transition-colors hover:border-rose-400/70"
              >
                Disable App Lock
              </button>
            </>
          ) : (
            <button
              type="button"
              disabled={prefsBusy}
              onClick={handleEnableAppLock}
              className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-emerald-400 disabled:opacity-60"
            >
              <ShieldCheck className="size-4" aria-hidden="true" />
              <span>Enable App Lock</span>
            </button>
          )}
        </div>
      </div>

      {bannerSuccess ? (
        <StatusAlert variant="success" title="Updated" message={bannerSuccess} />
      ) : null}

      {bannerError ? (
        <StatusAlert
          variant="error"
          title="Action Notice"
          message={bannerError}
        />
      ) : null}

      {/* Posture summary */}
      <section
        aria-label="Current App Lock Posture"
        className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4"
      >
        <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/90 p-4">
          <p className="text-xs text-[var(--text-muted)]">App Lock State</p>
          <p className="mt-1 text-base font-semibold text-[var(--text-primary)]">
            {isEnabled ? (
              <span className="text-emerald-300">Enabled</span>
            ) : (
              <span className="text-amber-300">Disabled</span>
            )}
          </p>
          <p className="mt-1 text-xs text-[var(--text-secondary)]">
            Refresh &amp; reopen: Always locked
          </p>
        </div>

        <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/90 p-4">
          <p className="text-xs text-[var(--text-muted)]">Inactivity Policy</p>
          <p className="mt-1 text-base font-semibold text-[var(--text-primary)]">
            {appLockStatus?.lockOnInactivity
              ? `${Math.round((appLockStatus?.inactivityTimeoutSeconds || 300) / 60)} min timeout`
              : "Inactivity lock off"}
          </p>
          <p className="mt-1 text-xs text-[var(--text-secondary)]">
            Unlocked via: {unlockMethod || (isEnabled ? "verified" : "none")}
          </p>
        </div>

        <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/90 p-4">
          <p className="text-xs text-[var(--text-muted)]">WebAuthn Passkeys</p>
          <p className="mt-1 text-base font-semibold text-[var(--text-primary)]">
            {appLockStatus?.activePasskeyCount || 0} registered
          </p>
          <p className="mt-1 text-xs text-[var(--text-secondary)]">
            Primary: {(appLockStatus?.primaryMethod || "webauthn").toUpperCase()}
          </p>
        </div>

        <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/90 p-4">
          <p className="text-xs text-[var(--text-muted)]">Six-Digit PIN</p>
          <p className="mt-1 text-base font-semibold text-[var(--text-primary)]">
            {hasPin ? (
              <span className="text-emerald-300">Configured</span>
            ) : (
              <span className="text-[var(--text-secondary)]">Not set</span>
            )}
          </p>
          <p className="mt-1 text-xs text-[var(--text-secondary)]">
            Updated:{" "}
            {appLockStatus?.lastConfiguredAt
              ? formatDateTime(appLockStatus.lastConfiguredAt)
              : "Not yet configured"}
          </p>
        </div>
      </section>

      {/* Step 1: Recent password re-authentication */}
      <section
        aria-labelledby="reauth-heading"
        className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/90 p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2
              id="reauth-heading"
              className="text-base font-semibold text-[var(--text-primary)]"
            >
              1. Confirm Account Password Before Security Changes
            </h2>
            <p className="mt-1 text-xs text-[var(--text-secondary)]">
              Adding passkeys, changing or disabling your PIN, toggling App Lock,
              or relaxing timeouts requires recent password verification.
            </p>
          </div>
          {reauthUntil ? (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-3 py-1 text-xs font-semibold text-emerald-200">
              <CheckCircle2 className="size-3.5" aria-hidden="true" />
              Confirmed until {formatDateTime(reauthUntil)}
            </span>
          ) : null}
        </div>

        <form
          onSubmit={handleReauthenticate}
          noValidate
          className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-end"
        >
          <div className="flex-1 space-y-1.5">
            <label
              htmlFor={reauthInputId}
              className="block text-xs font-medium text-[var(--text-primary)]"
            >
              Account Password
            </label>
            <div className="relative flex items-center">
              <input
                id={reauthInputId}
                type={showReauthPassword ? "text" : "password"}
                autoComplete="current-password"
                value={reauthPassword}
                onChange={(e) => setReauthPassword(e.target.value)}
                placeholder="Enter your account password"
                className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 pr-11 text-sm text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
              />
              <button
                type="button"
                aria-label={
                  showReauthPassword ? "Hide password" : "Show password"
                }
                aria-pressed={showReauthPassword}
                onClick={() => setShowReauthPassword((v) => !v)}
                className="absolute right-2 inline-flex size-8 items-center justify-center rounded-lg text-[var(--text-secondary)]"
              >
                {showReauthPassword ? (
                  <EyeOff className="size-4" aria-hidden="true" />
                ) : (
                  <Eye className="size-4" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>

          <button
            type="submit"
            disabled={reauthBusy}
            className="inline-flex min-h-11 shrink-0 items-center justify-center rounded-xl bg-emerald-500 px-5 py-2 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-emerald-400 disabled:opacity-60"
          >
            {reauthBusy ? "Confirming..." : "Verify Account Password"}
          </button>
        </form>
      </section>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Passkey management */}
        <section
          aria-labelledby="passkey-section-heading"
          className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/90 p-6 space-y-5"
        >
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-3">
              <span className="inline-flex size-10 shrink-0 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/15 text-emerald-300">
                <Fingerprint className="size-5" aria-hidden="true" />
              </span>
              <div>
                <h2
                  id="passkey-section-heading"
                  className="text-base font-semibold text-[var(--text-primary)]"
                >
                  WebAuthn Passkeys
                </h2>
                <p className="text-xs text-[var(--text-secondary)]">
                  Biometrics, Windows Hello, Touch ID, or device PIN. No
                  biometric images leave your device.
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={reloadCredentialsAndStatus}
              disabled={credsLoading}
              aria-label="Refresh passkeys list"
              className="inline-flex size-9 items-center justify-center rounded-lg border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:border-emerald-400/60 hover:text-[var(--text-primary)]"
            >
              <RefreshCw
                className={`size-4 ${credsLoading ? "motion-safe:animate-spin" : ""}`}
                aria-hidden="true"
              />
            </button>
          </div>

          {capabilities && !capabilities.supported ? (
            <StatusAlert
              variant="info"
              message="WebAuthn is not supported in this browser. Configure a 6-digit PIN on the right to enable App Lock."
            />
          ) : (
            <form
              onSubmit={handleRegisterPasskey}
              noValidate
              className="space-y-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/75 p-4"
            >
              <div className="space-y-1.5">
                <label
                  htmlFor={passkeyNameId}
                  className="block text-xs font-medium text-[var(--text-primary)]"
                >
                  Passkey Label
                </label>
                <input
                  id={passkeyNameId}
                  type="text"
                  maxLength={80}
                  value={passkeyName}
                  onChange={(e) => setPasskeyName(e.target.value)}
                  className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-canvas)] px-3.5 text-sm text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
                />
              </div>

              <fieldset className="space-y-2">
                <legend className="text-xs font-medium text-[var(--text-primary)]">
                  Authenticator Scope
                </legend>
                <div className="grid gap-2 sm:grid-cols-2">
                  <label className="flex cursor-pointer items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/70 px-3 py-2 text-xs text-[var(--text-secondary)]">
                    <input
                      type="radio"
                      name="attachmentType"
                      value="platform"
                      checked={attachmentType === "platform"}
                      onChange={() => setAttachmentType("platform")}
                      className="accent-emerald-500"
                    />
                    <span>Platform Biometric / PIN</span>
                  </label>
                  <label className="flex cursor-pointer items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/70 px-3 py-2 text-xs text-[var(--text-secondary)]">
                    <input
                      type="radio"
                      name="attachmentType"
                      value="any"
                      checked={attachmentType === "any"}
                      onChange={() => setAttachmentType("any")}
                      className="accent-emerald-500"
                    />
                    <span>Any (incl. USB / NFC key)</span>
                  </label>
                </div>
              </fieldset>

              {capabilities && !capabilities.platformAvailable ? (
                <p className="text-xs text-amber-200/90">
                  {capabilities.reason}
                </p>
              ) : null}

              <button
                type="submit"
                disabled={passkeyBusy}
                className="inline-flex min-h-11 w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-emerald-400 disabled:opacity-60"
              >
                <Plus className="size-4" aria-hidden="true" />
                {passkeyBusy ? "Waiting for Authenticator..." : "Register Passkey"}
              </button>
            </form>
          )}

          <div className="space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
              Registered Credentials ({credentials.length})
            </h3>

            {credentials.length === 0 ? (
              <p className="rounded-xl border border-dashed border-[var(--border-subtle)] p-4 text-center text-xs text-[var(--text-secondary)]">
                No passkeys registered yet.
              </p>
            ) : (
              <ul className="space-y-2.5">
                {credentials.map((cred) => (
                  <li
                    key={cred.id}
                    className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/80 p-3.5"
                  >
                    {editingCredId === cred.id ? (
                      <form
                        onSubmit={(e) => handleRenamePasskeySubmit(e, cred.id)}
                        className="flex flex-wrap items-center gap-2"
                      >
                        <input
                          type="text"
                          value={editingCredName}
                          onChange={(e) => setEditingCredName(e.target.value)}
                          aria-label="New passkey label"
                          className="min-h-10 flex-1 rounded-lg border border-[var(--border-control)] bg-[var(--bg-canvas)] px-3 text-sm text-[var(--text-primary)]"
                        />
                        <button
                          type="submit"
                          disabled={passkeyBusy}
                          className="min-h-10 rounded-lg bg-emerald-500 px-3 text-xs font-semibold text-[var(--accent-emerald-ink)]"
                        >
                          Save
                        </button>
                        <button
                          type="button"
                          onClick={() => setEditingCredId(null)}
                          className="min-h-10 rounded-lg border border-[var(--border-subtle)] px-3 text-xs text-[var(--text-secondary)]"
                        >
                          Cancel
                        </button>
                      </form>
                    ) : (
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-semibold text-[var(--text-primary)]">
                              {cred.friendlyName}
                            </span>
                            <span className="rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                              {cred.credentialDeviceType === "multiDevice"
                                ? "Synced"
                                : "Device-bound"}
                            </span>
                          </div>
                          <p className="text-xs text-[var(--text-muted)]">
                            Added {formatDateTime(cred.createdAt)} · Last used:{" "}
                            {cred.lastUsedAt
                              ? formatDateTime(cred.lastUsedAt)
                              : "Never"}
                          </p>
                        </div>

                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => {
                              setEditingCredId(cred.id);
                              setEditingCredName(cred.friendlyName);
                            }}
                            aria-label={`Rename ${cred.friendlyName}`}
                            className="inline-flex size-9 items-center justify-center rounded-lg border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:border-emerald-400/60 hover:text-[var(--text-primary)]"
                          >
                            <Pencil className="size-3.5" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              setConfirmDialog({
                                open: true,
                                type: "revoke-passkey",
                                targetCredential: cred,
                              })
                            }
                            aria-label={`Revoke ${cred.friendlyName}`}
                            className="inline-flex size-9 items-center justify-center rounded-lg border border-rose-500/35 text-rose-300 hover:bg-rose-500/15"
                          >
                            <Trash2 className="size-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>

        {/* Six-digit PIN management */}
        <section
          aria-labelledby="pin-section-heading"
          className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/90 p-6 space-y-5"
        >
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-3">
              <span className="inline-flex size-10 shrink-0 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/15 text-emerald-300">
                <KeyRound className="size-5" aria-hidden="true" />
              </span>
              <div>
                <h2
                  id="pin-section-heading"
                  className="text-base font-semibold text-[var(--text-primary)]"
                >
                  {hasPin ? "Change or Remove 6-Digit PIN" : "Configure 6-Digit Fallback PIN"}
                </h2>
                <p className="text-xs text-[var(--text-secondary)]">
                  Hashed exclusively with Argon2id on the server. Protected by strict
                  rate limiting and temporary lockouts after repeated misses.
                </p>
              </div>
            </div>
          </div>

          <form
            onSubmit={handlePinSubmit}
            noValidate
            className="space-y-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/75 p-4"
          >
            {hasPin ? (
              <div className="space-y-1.5">
                <label
                  htmlFor={currentPinInputId}
                  className="block text-xs font-medium text-[var(--text-primary)]"
                >
                  Current 6-Digit PIN (Optional if verified by password above)
                </label>
                <input
                  id={currentPinInputId}
                  type={showPins ? "text" : "password"}
                  inputMode="numeric"
                  maxLength={6}
                  pattern="\d{6}"
                  value={currentPinInput}
                  onChange={(e) =>
                    setCurrentPinInput(e.target.value.replace(/\D/g, "").slice(0, 6))
                  }
                  className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-canvas)] px-3.5 font-mono text-base tracking-[0.3em] text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
                />
              </div>
            ) : null}

            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label
                  htmlFor={pinInputId}
                  className="block text-xs font-medium text-[var(--text-primary)]"
                >
                  {hasPin ? "New 6-Digit PIN *" : "Choose 6-Digit PIN *"}
                </label>
                <input
                  id={pinInputId}
                  type={showPins ? "text" : "password"}
                  inputMode="numeric"
                  maxLength={6}
                  pattern="\d{6}"
                  value={pinInput}
                  onChange={(e) =>
                    setPinInput(e.target.value.replace(/\D/g, "").slice(0, 6))
                  }
                  placeholder="6 digits"
                  className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-canvas)] px-3.5 font-mono text-base tracking-[0.3em] text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor={confirmPinInputId}
                  className="block text-xs font-medium text-[var(--text-primary)]"
                >
                  Confirm 6-Digit PIN *
                </label>
                <input
                  id={confirmPinInputId}
                  type={showPins ? "text" : "password"}
                  inputMode="numeric"
                  maxLength={6}
                  pattern="\d{6}"
                  value={confirmPinInput}
                  onChange={(e) =>
                    setConfirmPinInput(e.target.value.replace(/\D/g, "").slice(0, 6))
                  }
                  placeholder="Repeat 6 digits"
                  className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-canvas)] px-3.5 font-mono text-base tracking-[0.3em] text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={showPins}
                  onChange={(e) => setShowPins(e.target.checked)}
                  className="size-4 accent-emerald-500"
                />
                <span>Show PIN digits</span>
              </label>

              {hasPin ? (
                <button
                  type="button"
                  onClick={() =>
                    setConfirmDialog({
                      open: true,
                      type: "disable-pin",
                      targetCredential: null,
                    })
                  }
                  className="text-xs font-medium text-rose-300 underline-offset-4 hover:underline"
                >
                  Remove 6-digit PIN
                </button>
              ) : null}
            </div>

            <button
              type="submit"
              disabled={pinBusy}
              className="inline-flex min-h-11 w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-emerald-400 disabled:opacity-60"
            >
              <KeyRound className="size-4" aria-hidden="true" />
              {pinBusy
                ? "Saving PIN..."
                : hasPin
                  ? "Update 6-Digit PIN"
                  : "Save 6-Digit PIN"}
            </button>
          </form>

          {/* Locking Behavior & Inactivity Form */}
          <form
            onSubmit={handleSavePreferences}
            noValidate
            className="space-y-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/75 p-4"
          >
            <h3 className="text-sm font-semibold text-[var(--text-primary)]">
              Lock Timing &amp; Unlock Preferences
            </h3>

            <label className="flex cursor-pointer items-center justify-between gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/70 p-3 text-sm text-[var(--text-primary)]">
              <span>
                <span className="block font-medium">
                  Auto-lock after inactivity
                </span>
                <span className="block text-xs text-[var(--text-secondary)]">
                  Enforced independently by backend AppUnlockGrant activity checks.
                </span>
              </span>
              <input
                type="checkbox"
                checked={lockOnInactivity}
                onChange={(e) => setLockOnInactivity(e.target.checked)}
                className="size-5 accent-emerald-500"
              />
            </label>

            <div className="space-y-1.5">
              <label
                htmlFor={timeoutSelectId}
                className="block text-xs font-medium text-[var(--text-primary)]"
              >
                Inactivity Timeout Duration
              </label>
              <select
                id={timeoutSelectId}
                value={inactivityTimeoutSeconds}
                onChange={(e) => setInactivityTimeoutSeconds(Number(e.target.value))}
                className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-canvas)] px-3.5 text-sm text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
              >
                {TIMEOUT_OPTIONS.map((opt) => (
                  <option key={opt.seconds} value={opt.seconds}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <fieldset className="space-y-2">
              <legend className="text-xs font-medium text-[var(--text-primary)]">
                Preferred Primary Unlock Method
              </legend>
              <div className="grid gap-2 sm:grid-cols-2">
                <label className="flex cursor-pointer items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/70 px-3 py-2 text-xs text-[var(--text-secondary)]">
                  <input
                    type="radio"
                    name="primaryMethod"
                    value="webauthn"
                    checked={primaryMethod === "webauthn"}
                    onChange={() => setPrimaryMethod("webauthn")}
                    className="accent-emerald-500"
                  />
                  <span>WebAuthn Passkey</span>
                </label>
                <label className="flex cursor-pointer items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/70 px-3 py-2 text-xs text-[var(--text-secondary)]">
                  <input
                    type="radio"
                    name="primaryMethod"
                    value="pin"
                    checked={primaryMethod === "pin"}
                    onChange={() => setPrimaryMethod("pin")}
                    className="accent-emerald-500"
                  />
                  <span>Six-Digit PIN</span>
                </label>
              </div>
            </fieldset>

            <button
              type="submit"
              disabled={prefsBusy}
              className="inline-flex min-h-11 w-full items-center justify-center rounded-xl border border-[var(--border-control)] bg-[var(--bg-card)] px-4 py-2 text-sm font-semibold text-[var(--text-primary)] transition-colors hover:border-emerald-400 disabled:opacity-60"
            >
              {prefsBusy ? "Saving Preferences..." : "Save App Lock Preferences"}
            </button>
          </form>
        </section>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
        <Link
          to="/security"
          className="text-sm font-medium text-[var(--accent-emerald-bright)] hover:underline"
        >
          &larr; Back to Security Overview
        </Link>
        <Link
          to="/dashboard"
          className="text-sm font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
        >
          Return to Dashboard &rarr;
        </Link>
      </div>

      <ConfirmDialog
        open={confirmDialog.open}
        busy={confirmBusy}
        title={
          confirmDialog.type === "disable-app-lock"
            ? "Disable App Lock?"
            : confirmDialog.type === "disable-pin"
              ? "Remove 6-Digit PIN?"
              : "Revoke Passkey Credential?"
        }
        description={
          confirmDialog.type === "disable-app-lock"
            ? "Disabling App Lock stops requiring biometrics or a PIN after page reload or 5 minutes of inactivity. Your login session stays active."
            : confirmDialog.type === "disable-pin"
              ? "Removing your 6-digit PIN leaves only registered passkeys for unlocking. Ensure at least one passkey remains active."
              : `Revoking "${confirmDialog.targetCredential?.friendlyName}" immediately blocks it from generating unlock grants.`
        }
        confirmLabel={
          confirmDialog.type === "disable-app-lock"
            ? "Disable App Lock"
            : confirmDialog.type === "disable-pin"
              ? "Remove PIN"
              : "Revoke Passkey"
        }
        onCancel={() =>
          setConfirmDialog({ open: false, type: null, targetCredential: null })
        }
        onConfirm={handleConfirmDialogAction}
      />
    </div>
  );
}
