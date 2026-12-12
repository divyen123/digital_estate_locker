import { useId, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import StatusAlert from "./StatusAlert";
import { useVault } from "../hooks/useVault";
import { extractApiError } from "../services/api";
import { reauthenticatePassword } from "../services/authService";
import {
  VAULT_PASSPHRASE_MIN_LENGTH,
  validateVaultPassphraseInput,
} from "../services/vaultKeyService";

/**
 * Guided setup screen creating the client-side 256-bit Vault Master Key and
 * Argon2id key-wrapping envelope after App Lock & password confirmation.
 */
export default function VaultSetupCard() {
  const {
    isAppLockReadyForVault,
    vaultBusy,
    vaultError,
    setVaultError,
    initializeVault,
  } = useVault();

  const [reauthPassword, setReauthPassword] = useState("");
  const [showReauthPassword, setShowReauthPassword] = useState(false);
  const [reauthBusy, setReauthBusy] = useState(false);
  const [reauthConfirmedUntil, setReauthConfirmedUntil] = useState(null);
  const [reauthMsg, setReauthMsg] = useState("");
  const [reauthErr, setReauthErr] = useState("");

  const [passphrase, setPassphrase] = useState("");
  const [confirmPassphrase, setConfirmPassphrase] = useState("");
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [acknowledgedWarning, setAcknowledgedWarning] = useState(false);
  const [fieldError, setFieldError] = useState("");

  const reauthId = useId();
  const passId = useId();
  const confirmId = useId();
  const ackId = useId();

  async function handleConfirmAccountPassword(event) {
    event.preventDefault();
    setReauthErr("");
    setReauthMsg("");
    if (!reauthPassword) {
      setReauthErr("Enter your account password to authorize vault creation.");
      return;
    }

    setReauthBusy(true);
    try {
      const res = await reauthenticatePassword(reauthPassword);
      setReauthPassword("");
      setReauthConfirmedUntil(res?.reauthenticatedUntil || "Confirmed");
      setReauthMsg(
        "Account identity verified. Now create your separate Vault Passphrase below."
      );
    } catch (err) {
      const parsed = extractApiError(err, "Incorrect account password.");
      setReauthErr(parsed.message);
    } finally {
      setReauthBusy(false);
    }
  }

  async function handleSetupSubmit(event) {
    event.preventDefault();
    setFieldError("");
    setVaultError("");

    const passErr = validateVaultPassphraseInput(passphrase);
    if (passErr) {
      setFieldError(passErr);
      return;
    }
    if (passphrase !== confirmPassphrase) {
      setFieldError("Vault passphrases do not match.");
      return;
    }
    if (!acknowledgedWarning) {
      setFieldError(
        "Please acknowledge that your Vault Passphrase is not recoverable by the server."
      );
      return;
    }

    const result = await initializeVault(passphrase);
    if (result.ok) {
      setPassphrase("");
      setConfirmPassphrase("");
    } else if (result.error?.code === "RECENT_AUTH_REQUIRED") {
      setReauthErr(
        "Confirm your account password in Step 1 before saving your Vault Key Envelope."
      );
      document.getElementById(reauthId)?.focus();
    }
  }

  if (!isAppLockReadyForVault) {
    return (
      <section className="mx-auto max-w-2xl rounded-3xl border border-amber-500/40 bg-[var(--bg-card)]/95 p-6 shadow-xl sm:p-8 space-y-5">
        <div className="flex items-start gap-3">
          <span className="inline-flex size-11 shrink-0 items-center justify-center rounded-xl border border-amber-400/40 bg-amber-500/15 text-amber-300">
            <ShieldAlert className="size-6" aria-hidden="true" />
          </span>
          <div className="space-y-1.5">
            <p className="text-xs font-semibold uppercase tracking-wider text-amber-300">
              Prerequisite Security Gate
            </p>
            <h1 className="text-2xl font-bold text-[var(--text-primary)]">
              Enable App Lock Before Creating Your Vault
            </h1>
            <p className="text-sm text-[var(--text-secondary)]">
              Digital Asset Vault endpoints enforce both your Phase 2 session
              and an active Phase 3 App Lock (WebAuthn biometric passkey or
              6-digit PIN). Complete App Lock activation before initializing
              AES-256-GCM encryption keys.
            </p>
          </div>
        </div>

        <Link
          to="/security/app-lock"
          className="inline-flex min-h-11 items-center justify-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] no-underline transition-colors hover:bg-emerald-400"
        >
          <ShieldCheck className="size-4" aria-hidden="true" />
          <span>Configure &amp; Enable App Lock First</span>
        </Link>
      </section>
    );
  }

  return (
    <section
      aria-labelledby="vault-setup-heading"
      className="mx-auto max-w-2xl space-y-6 rounded-3xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/95 p-6 shadow-2xl sm:p-8"
    >
      <div className="space-y-2 border-b border-[var(--border-subtle)] pb-5">
        <p className="text-xs font-semibold uppercase tracking-[0.16em] text-emerald-300">
          Phase 4 · Zero-Plaintext Initialization
        </p>
        <h1
          id="vault-setup-heading"
          className="text-2xl font-bold text-[var(--text-primary)] sm:text-3xl"
        >
          Initialize Encrypted Digital Asset Vault
        </h1>
        <p className="text-sm text-[var(--text-secondary)]">
          Your browser generates a random 256-bit Vault Master Key (VMK) and
          wraps it locally with an Argon2id key derived from your separate
          Vault Passphrase. Neither the VMK nor your passphrase ever reaches our
          servers.
        </p>
      </div>

      <div className="rounded-2xl border border-amber-500/40 bg-amber-500/10 p-4 text-xs text-amber-100 space-y-2">
        <div className="flex items-center gap-2 font-semibold text-amber-300">
          <AlertTriangle className="size-4 shrink-0" aria-hidden="true" />
          <span>Critical Passphrase Recovery Warning</span>
        </div>
        <p>
          Your Vault Passphrase is completely separate from your login password
          and App Lock PIN, and is <strong>not recoverable by the server</strong>
          . Losing both your Vault Passphrase and any future Shamir key shares
          may result in permanent loss of access to encrypted vault records and
          files.
        </p>
      </div>

      {/* Step 1: Recent account password confirmation */}
      <form
        onSubmit={handleConfirmAccountPassword}
        noValidate
        className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/80 p-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">
            Step 1 · Confirm Account Password
          </h2>
          {reauthConfirmedUntil ? (
            <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
              <CheckCircle2 className="size-3.5" aria-hidden="true" />
              Confirmed
            </span>
          ) : null}
        </div>

        {reauthMsg ? <StatusAlert variant="success" message={reauthMsg} /> : null}
        {reauthErr ? <StatusAlert variant="error" message={reauthErr} /> : null}

        <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <div className="flex-1 space-y-1">
            <label
              htmlFor={reauthId}
              className="block text-xs font-medium text-[var(--text-secondary)]"
            >
              Account Login Password
            </label>
            <div className="relative flex items-center">
              <input
                id={reauthId}
                type={showReauthPassword ? "text" : "password"}
                autoComplete="current-password"
                value={reauthPassword}
                onChange={(e) => setReauthPassword(e.target.value)}
                placeholder="Enter your account password"
                className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-canvas)] px-3.5 pr-11 text-sm text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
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
            className="inline-flex min-h-11 shrink-0 items-center justify-center rounded-xl border border-[var(--border-control)] bg-[var(--bg-card)] px-4 py-2 text-sm font-semibold text-[var(--text-primary)] transition-colors hover:border-emerald-400/70 disabled:opacity-60"
          >
            {reauthBusy ? "Verifying..." : "Verify Password"}
          </button>
        </div>
      </form>

      {/* Step 2: Client-side passphrase & key generation */}
      <form
        onSubmit={handleSetupSubmit}
        noValidate
        className="space-y-4 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/80 p-4"
      >
        <div className="flex items-center gap-2">
          <KeyRound className="size-4 text-emerald-400" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">
            Step 2 · Create Separate Vault Passphrase
          </h2>
        </div>

        {vaultError ? (
          <StatusAlert
            variant="error"
            title="Vault Setup Failed"
            message={vaultError}
          />
        ) : null}
        {fieldError ? (
          <StatusAlert variant="error" message={fieldError} />
        ) : null}

        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label
              htmlFor={passId}
              className="block text-xs font-medium text-[var(--text-primary)]"
            >
              Vault Passphrase *
            </label>
            <div className="relative flex items-center">
              <input
                id={passId}
                type={showPassphrase ? "text" : "password"}
                autoComplete="new-password"
                value={passphrase}
                onChange={(e) => {
                  setPassphrase(e.target.value);
                  if (fieldError) setFieldError("");
                }}
                placeholder={`At least ${VAULT_PASSPHRASE_MIN_LENGTH} characters`}
                className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-canvas)] px-3.5 pr-11 text-sm text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
              />
              <button
                type="button"
                aria-label={
                  showPassphrase ? "Hide passphrase" : "Show passphrase"
                }
                aria-pressed={showPassphrase}
                onClick={() => setShowPassphrase((v) => !v)}
                className="absolute right-2 inline-flex size-8 items-center justify-center rounded-lg text-[var(--text-secondary)]"
              >
                {showPassphrase ? (
                  <EyeOff className="size-4" aria-hidden="true" />
                ) : (
                  <Eye className="size-4" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor={confirmId}
              className="block text-xs font-medium text-[var(--text-primary)]"
            >
              Confirm Vault Passphrase *
            </label>
            <input
              id={confirmId}
              type={showPassphrase ? "text" : "password"}
              autoComplete="new-password"
              value={confirmPassphrase}
              onChange={(e) => {
                setConfirmPassphrase(e.target.value);
                if (fieldError) setFieldError("");
              }}
              placeholder="Repeat passphrase"
              className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-canvas)] px-3.5 text-sm text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
            />
          </div>
        </div>

        <label
          htmlFor={ackId}
          className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/70 p-3 text-xs text-[var(--text-secondary)]"
        >
          <input
            id={ackId}
            type="checkbox"
            checked={acknowledgedWarning}
            onChange={(e) => {
              setAcknowledgedWarning(e.target.checked);
              if (fieldError) setFieldError("");
            }}
            className="mt-0.5 size-4 shrink-0 accent-emerald-500"
          />
          <span>
            I understand that losing this passphrase means the server cannot
            decrypt my AES-256-GCM vault keys, and I have chosen a strong,
            unique passphrase distinct from my login password.
          </span>
        </label>

        <button
          type="submit"
          disabled={vaultBusy}
          className="inline-flex min-h-11 w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
        >
          <KeyRound className="size-4" aria-hidden="true" />
          <span>
            {vaultBusy
              ? "Generating Key & Deriving Argon2id Envelope..."
              : "Generate Vault Master Key & Create Vault"}
          </span>
        </button>
      </form>
    </section>
  );
}
