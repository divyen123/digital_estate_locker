import { useEffect, useId, useState } from "react";
import {
  Eye,
  EyeOff,
  Fingerprint,
  HelpCircle,
  KeyRound,
  Lock,
  LogOut,
  Shield,
} from "lucide-react";
import StatusAlert from "./StatusAlert";
import { useAppLock } from "../hooks/useAppLock";
import { useAuth } from "../hooks/useAuth";
import { detectPasskeyCapabilities } from "../services/appLockService";

/**
 * Locked workspace screen rendered whenever an authenticated user has App Lock enabled
 * and lacks a live in-memory unlock grant (fresh load, refresh, manual lock, or inactivity).
 */
export default function AppLockScreen() {
  const { user, logout } = useAuth();
  const {
    appLockStatus,
    isUnlocking,
    unlockError,
    setUnlockError,
    unlockWithPasskey,
    unlockWithPin,
    recoverDisableWithPassword,
  } = useAppLock();

  const [pin, setPin] = useState("");
  const [showPin, setShowPin] = useState(false);
  const [pinFieldError, setPinFieldError] = useState("");

  const [recoveryPassword, setRecoveryPassword] = useState("");
  const [showRecoveryPass, setShowRecoveryPass] = useState(false);
  const [recoveryError, setRecoveryError] = useState("");

  const [capabilities, setCapabilities] = useState(null);

  const pinId = useId();
  const recoveryId = useId();

  useEffect(() => {
    let active = true;
    detectPasskeyCapabilities().then((caps) => {
      if (active) {
        setCapabilities(caps);
      }
    });
    return () => {
      active = false;
    };
  }, []);

  const hasPasskeys = (appLockStatus?.activePasskeyCount || 0) > 0;
  const hasPin = Boolean(appLockStatus?.hasPinConfigured);
  const timeoutMinutes = Math.round(
    (appLockStatus?.inactivityTimeoutSeconds || 300) / 60
  );

  async function handlePinSubmit(event) {
    event.preventDefault();
    setPinFieldError("");
    setUnlockError("");

    if (!/^\d{6}$/.test(pin)) {
      setPinFieldError("Enter your exact 6-digit numeric PIN.");
      return;
    }

    const result = await unlockWithPin(pin);
    if (result.ok) {
      setPin("");
    }
  }

  async function handlePasskeyUnlock() {
    setPinFieldError("");
    await unlockWithPasskey();
  }

  async function handleRecoverySubmit(event) {
    event.preventDefault();
    setRecoveryError("");
    if (!recoveryPassword) {
      setRecoveryError("Enter your account password to disable App Lock.");
      return;
    }
    const result = await recoverDisableWithPassword(recoveryPassword);
    if (result.ok) {
      setRecoveryPassword("");
    } else {
      setRecoveryError(
        result.error?.message || "Password confirmation failed."
      );
    }
  }

  return (
    <section
      aria-labelledby="app-lock-heading"
      className="mx-auto flex w-full max-w-xl flex-1 flex-col justify-center px-4 py-12 sm:px-6"
    >
      <div className="rounded-3xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/95 p-6 shadow-2xl sm:p-8">
        <div className="mb-6 flex items-center justify-between gap-4 border-b border-[var(--border-subtle)] pb-5">
          <div className="flex items-center gap-3">
            <span className="inline-flex size-10 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/15 text-emerald-300">
              <Shield className="size-5" aria-hidden="true" />
            </span>
            <div>
              <p className="text-sm font-semibold text-[var(--text-primary)]">
                Digital Estate{" "}
                <span className="text-emerald-400">Planner</span>
              </p>
              <p className="text-xs text-[var(--text-muted)]">
                Account session active · App Lock engaged
              </p>
            </div>
          </div>

          <span className="inline-flex size-10 items-center justify-center rounded-xl border border-amber-400/35 bg-amber-500/10 text-amber-300">
            <Lock className="size-5" aria-hidden="true" />
          </span>
        </div>

        <div className="space-y-2">
          <p className="text-xs font-semibold uppercase tracking-[0.16em] text-emerald-300">
            Workspace Locked
          </p>
          <h1
            id="app-lock-heading"
            className="text-2xl font-bold text-[var(--text-primary)] sm:text-3xl"
          >
            Welcome back, {user?.name || "Estate Owner"}
          </h1>
          <p className="text-sm text-[var(--text-secondary)]">
            Your login session remains signed in, but sensitive workspace access
            requires biometric passkey or 6-digit PIN verification on fresh
            load, reload, or after {timeoutMinutes}{" "}
            {timeoutMinutes === 1 ? "minute" : "minutes"} of inactivity.
          </p>
        </div>

        {unlockError ? (
          <div className="mt-5">
            <StatusAlert
              variant="error"
              title="Unlock Required"
              message={unlockError}
            />
          </div>
        ) : null}

        <div className="mt-6 space-y-6">
          {hasPasskeys ? (
            <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/80 p-4">
              <div className="flex items-start gap-3">
                <Fingerprint
                  className="mt-0.5 size-5 shrink-0 text-emerald-400"
                  aria-hidden="true"
                />
                <div className="flex-1 space-y-3">
                  <div>
                    <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                      Biometric / Passkey Unlock
                    </h2>
                    <p className="text-xs text-[var(--text-secondary)]">
                      Uses your device’s WebAuthn platform authenticator
                      (fingerprint, face recognition, or OS PIN).
                    </p>
                  </div>

                  {capabilities && !capabilities.supported ? (
                    <StatusAlert
                      variant="info"
                      message="This browser environment does not support WebAuthn passkeys. Unlock using your 6-digit PIN below."
                    />
                  ) : (
                    <>
                      {capabilities && !capabilities.platformAvailable ? (
                        <p className="text-xs text-amber-200/90">
                          {capabilities.reason}
                        </p>
                      ) : null}
                      <button
                        type="button"
                        disabled={isUnlocking}
                        onClick={handlePasskeyUnlock}
                        className="inline-flex min-h-11 w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
                      >
                        <Fingerprint className="size-4" aria-hidden="true" />
                        {isUnlocking
                          ? "Verifying..."
                          : "Unlock with Biometrics / Passkey"}
                      </button>
                    </>
                  )}
                </div>
              </div>
            </div>
          ) : null}

          {hasPin ? (
            <form
              onSubmit={handlePinSubmit}
              noValidate
              className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/80 p-4 space-y-4"
            >
              <div className="flex items-center gap-2">
                <KeyRound
                  className="size-4 text-emerald-400"
                  aria-hidden="true"
                />
                <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                  Six-Digit PIN Unlock
                </h2>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor={pinId}
                  className="block text-sm font-medium text-[var(--text-primary)]"
                >
                  Enter 6-digit App Lock PIN
                </label>
                <div className="relative flex items-center">
                  <input
                    id={pinId}
                    name="pin"
                    type={showPin ? "text" : "password"}
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    maxLength={6}
                    pattern="\d{6}"
                    value={pin}
                    onChange={(e) => {
                      const digitsOnly = e.target.value.replace(/\D/g, "").slice(0, 6);
                      setPin(digitsOnly);
                      if (pinFieldError) setPinFieldError("");
                    }}
                    placeholder="••••••"
                    aria-invalid={pinFieldError ? "true" : undefined}
                    aria-describedby={`${pinId}-help${pinFieldError ? ` ${pinId}-err` : ""}`}
                    className="min-h-12 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-canvas)] px-4 pr-12 font-mono text-lg tracking-[0.35em] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-emerald-400 focus:outline-none"
                  />
                  <button
                    type="button"
                    aria-label={showPin ? "Hide PIN" : "Show PIN"}
                    aria-pressed={showPin}
                    onClick={() => setShowPin((prev) => !prev)}
                    className="absolute right-2 inline-flex size-9 items-center justify-center rounded-lg text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  >
                    {showPin ? (
                      <EyeOff className="size-4" aria-hidden="true" />
                    ) : (
                      <Eye className="size-4" aria-hidden="true" />
                    )}
                  </button>
                </div>
                <p id={`${pinId}-help`} className="text-xs text-[var(--text-muted)]">
                  Enter 6 numeric digits. Repeated incorrect attempts trigger temporary lockouts.
                </p>
                {pinFieldError ? (
                  <p id={`${pinId}-err`} className="text-xs text-rose-300" role="alert">
                    {pinFieldError}
                  </p>
                ) : null}
              </div>

              <button
                type="submit"
                disabled={isUnlocking}
                className={`inline-flex min-h-11 w-full items-center justify-center gap-2 rounded-xl px-4 py-2.5 text-sm font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-60 ${
                  hasPasskeys
                    ? "border border-[var(--border-control)] bg-[var(--bg-card)] text-[var(--text-primary)] hover:border-emerald-400"
                    : "bg-emerald-500 text-[var(--accent-emerald-ink)] hover:bg-emerald-400"
                }`}
              >
                <KeyRound className="size-4" aria-hidden="true" />
                {isUnlocking ? "Verifying PIN..." : "Unlock with 6-Digit PIN"}
              </button>
            </form>
          ) : null}

          <details className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/50 p-4">
            <summary className="flex cursor-pointer list-none items-center justify-between gap-2 text-sm font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]">
              <span className="inline-flex items-center gap-2">
                <HelpCircle className="size-4 text-emerald-400" aria-hidden="true" />
                Forgot PIN or passkey unavailable?
              </span>
              <span className="text-xs text-emerald-300">Recovery options</span>
            </summary>

            <div className="mt-4 space-y-4 border-t border-[var(--border-subtle)] pt-4">
              <p className="text-xs text-[var(--text-secondary)]">
                For security, a forgotten 6-digit PIN cannot bypass account authentication.
                If your passkey is unavailable, confirm your full account password below to
                disable App Lock and regain workspace access (or sign out and reset your
                account password via email).
              </p>

              <form onSubmit={handleRecoverySubmit} noValidate className="space-y-3">
                <div className="space-y-1">
                  <label
                    htmlFor={recoveryId}
                    className="block text-xs font-medium text-[var(--text-primary)]"
                  >
                    Account Password
                  </label>
                  <div className="relative flex items-center">
                    <input
                      id={recoveryId}
                      type={showRecoveryPass ? "text" : "password"}
                      autoComplete="current-password"
                      value={recoveryPassword}
                      onChange={(e) => {
                        setRecoveryPassword(e.target.value);
                        if (recoveryError) setRecoveryError("");
                      }}
                      className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-canvas)] px-3.5 pr-11 text-sm text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
                    />
                    <button
                      type="button"
                      aria-label={showRecoveryPass ? "Hide password" : "Show password"}
                      aria-pressed={showRecoveryPass}
                      onClick={() => setShowRecoveryPass((v) => !v)}
                      className="absolute right-2 inline-flex size-8 items-center justify-center rounded-lg text-[var(--text-secondary)]"
                    >
                      {showRecoveryPass ? (
                        <EyeOff className="size-4" aria-hidden="true" />
                      ) : (
                        <Eye className="size-4" aria-hidden="true" />
                      )}
                    </button>
                  </div>
                  {recoveryError ? (
                    <p className="text-xs text-rose-300" role="alert">
                      {recoveryError}
                    </p>
                  ) : null}
                </div>

                <button
                  type="submit"
                  disabled={isUnlocking}
                  className="inline-flex min-h-11 w-full items-center justify-center rounded-xl border border-amber-400/50 bg-amber-500/15 px-4 py-2 text-xs font-semibold text-amber-200 transition-colors hover:bg-amber-500/25 disabled:opacity-60"
                >
                  {isUnlocking
                    ? "Verifying..."
                    : "Verify Password & Disable App Lock"}
                </button>
              </form>
            </div>
          </details>
        </div>

        <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-subtle)] pt-5">
          <p className="text-xs text-[var(--text-muted)]">
            Unlock tokens exist only in volatile tab memory.
          </p>
          <button
            type="button"
            onClick={logout}
            className="inline-flex min-h-10 items-center gap-2 rounded-xl border border-[var(--border-subtle)] px-3.5 py-2 text-xs font-medium text-[var(--text-secondary)] transition-colors hover:border-rose-400/60 hover:text-rose-200"
          >
            <LogOut className="size-3.5" aria-hidden="true" />
            Sign Out Completely
          </button>
        </div>
      </div>
    </section>
  );
}
