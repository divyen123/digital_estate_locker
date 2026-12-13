import { useEffect, useId, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  ShieldCheck,
} from "lucide-react";
import StatusAlert from "../components/StatusAlert";
import { useVault } from "../hooks/useVault";
import { extractApiError } from "../services/api";
import { reauthenticatePassword } from "../services/authService";
import {
  VAULT_PASSPHRASE_MIN_LENGTH,
  validateVaultPassphraseInput,
} from "../services/vaultKeyService";
import { formatDateTime } from "../utils/dateFormat";

/**
 * Vault key-management settings allowing recent password confirmation and
 * rewrapping of the active Vault Master Key under a new Vault Passphrase
 * (preserving decryption of all existing encrypted assets), plus security notes.
 */
export default function VaultSettingsPage() {
  const {
    vaultStatus,
    vaultBusy,
    vaultError,
    setVaultError,
    changeVaultPassphrase,
    lockVault,
  } = useVault();

  const [reauthPassword, setReauthPassword] = useState("");
  const [showReauthPassword, setShowReauthPassword] = useState(false);
  const [reauthBusy, setReauthBusy] = useState(false);
  const [reauthUntil, setReauthUntil] = useState(null);
  const [reauthMsg, setReauthMsg] = useState("");
  const [reauthErr, setReauthErr] = useState("");

  const [newPassphrase, setNewPassphrase] = useState("");
  const [confirmPassphrase, setConfirmPassphrase] = useState("");
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [formError, setFormError] = useState("");
  const [successMessage, setSuccessMessage] = useState("");

  const reauthId = useId();
  const newPassId = useId();
  const confirmPassId = useId();

  useEffect(() => {
    document.title = "Vault Key Settings | Digital Estate Planner";
  }, []);

  async function handleReauth(event) {
    event.preventDefault();
    setReauthErr("");
    setReauthMsg("");
    if (!reauthPassword) {
      setReauthErr("Enter your current account password.");
      return;
    }

    setReauthBusy(true);
    try {
      const res = await reauthenticatePassword(reauthPassword);
      setReauthPassword("");
      setReauthUntil(res?.reauthenticatedUntil || null);
      setReauthMsg("Account password confirmed for 5 minutes.");
    } catch (err) {
      const parsed = extractApiError(err, "Password confirmation failed.");
      setReauthErr(parsed.message);
    } finally {
      setReauthBusy(false);
    }
  }

  async function handlePassphraseChange(event) {
    event.preventDefault();
    setFormError("");
    setSuccessMessage("");
    setVaultError("");

    const passErr = validateVaultPassphraseInput(newPassphrase);
    if (passErr) {
      setFormError(passErr);
      return;
    }
    if (newPassphrase !== confirmPassphrase) {
      setFormError("New vault passphrases do not match.");
      return;
    }

    const res = await changeVaultPassphrase(newPassphrase);
    if (res.ok) {
      setNewPassphrase("");
      setConfirmPassphrase("");
      setSuccessMessage(
        `Vault Passphrase rotated (key envelope v${res.envelope?.keyVersion || ""}). Your existing assets stay decryptable using the same Vault Master Key.`
      );
    } else if (res.error?.code === "RECENT_AUTH_REQUIRED") {
      setReauthErr(
        "Confirm your account login password in Step 1 before rotating the key envelope."
      );
      document.getElementById(reauthId)?.focus();
    }
  }

  const summary = vaultStatus?.vaultSummary;

  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-6 px-4 py-12 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1.5">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Client-Side Key Management
          </p>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">
            Vault Encryption &amp; Passphrase Settings
          </h1>
        </div>

        <button
          type="button"
          onClick={lockVault}
          className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-amber-400/50 bg-amber-500/15 px-4 py-2 text-sm font-semibold text-amber-200 hover:bg-amber-500/25"
        >
          <Lock className="size-4" aria-hidden="true" />
          <span>Lock Vault</span>
        </button>
      </div>

      {/* Cryptographic Posture */}
      <section className="estate-card rounded-2xl p-6 space-y-4">
        <div className="flex items-center gap-2.5 border-b border-[var(--border-subtle)] pb-4">
          <ShieldCheck
            className="size-5 text-[var(--accent-emerald-bright)]"
            aria-hidden="true"
          />
          <h2 className="text-base font-semibold text-[var(--text-primary)]">
            Cryptographic Envelope Posture
          </h2>
        </div>

        <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs text-[var(--text-muted)]">Cipher Suite</dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              {summary?.encryptionAlgorithm || "AES-256-GCM"} (v
              {summary?.encryptionVersion || 1})
            </dd>
          </div>
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs text-[var(--text-muted)]">
              Key Wrapping KDF
            </dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              {(summary?.kdfAlgorithm || "argon2id").toUpperCase()} · 64 MiB
            </dd>
          </div>
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs text-[var(--text-muted)]">
              Envelope Version
            </dt>
            <dd className="mt-1 text-sm font-semibold text-emerald-300">
              Key Envelope v{summary?.keyVersion || 1}
            </dd>
          </div>
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs text-[var(--text-muted)]">Last Updated</dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              {formatDateTime(summary?.updatedAt)}
            </dd>
          </div>
        </dl>
      </section>

      {/* Re-auth */}
      <form
        onSubmit={handleReauth}
        noValidate
        className="estate-card space-y-4 rounded-2xl p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-[var(--text-primary)]">
              1. Confirm Account Password Before Key Changes
            </h2>
            <p className="text-xs text-[var(--text-secondary)]">
              Rewrapping your Vault Master Key requires both an unlocked vault
              and recent account password confirmation.
            </p>
          </div>
          {reauthUntil ? (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-3 py-1 text-xs font-semibold text-emerald-200">
              <CheckCircle2 className="size-3.5" aria-hidden="true" />
              Confirmed
            </span>
          ) : null}
        </div>

        {reauthMsg ? <StatusAlert variant="success" message={reauthMsg} /> : null}
        {reauthErr ? <StatusAlert variant="error" message={reauthErr} /> : null}

        <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <div className="flex-1 space-y-1.5">
            <label
              htmlFor={reauthId}
              className="block text-xs font-medium text-[var(--text-primary)]"
            >
              Account Password
            </label>
            <div className="relative flex items-center">
              <input
                id={reauthId}
                type={showReauthPassword ? "text" : "password"}
                autoComplete="current-password"
                value={reauthPassword}
                onChange={(e) => setReauthPassword(e.target.value)}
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
            className="inline-flex min-h-11 shrink-0 items-center justify-center rounded-xl bg-emerald-500 px-5 py-2 text-sm font-semibold text-[var(--accent-emerald-ink)] hover:bg-emerald-400 disabled:opacity-60"
          >
            {reauthBusy ? "Verifying..." : "Verify Account Password"}
          </button>
        </div>
      </form>

      {/* Change Vault Passphrase */}
      <form
        onSubmit={handlePassphraseChange}
        noValidate
        className="estate-card space-y-4 rounded-2xl p-6"
      >
        <div className="flex items-start gap-3">
          <KeyRound
            className="mt-0.5 size-5 shrink-0 text-emerald-400"
            aria-hidden="true"
          />
          <div>
            <h2 className="text-base font-semibold text-[var(--text-primary)]">
              2. Change Vault Passphrase (Rewrap Same VMK)
            </h2>
            <p className="text-xs text-[var(--text-secondary)]">
              Generates a fresh Argon2id salt and fresh AES-GCM IV locally to
              rewrap your active Vault Master Key without altering existing
              asset records.
            </p>
          </div>
        </div>

        {successMessage ? (
          <StatusAlert
            variant="success"
            title="Vault Passphrase Updated"
            message={successMessage}
          />
        ) : null}
        {formError ? <StatusAlert variant="error" message={formError} /> : null}
        {vaultError ? (
          <StatusAlert variant="error" message={vaultError} />
        ) : null}

        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label
              htmlFor={newPassId}
              className="block text-xs font-medium text-[var(--text-primary)]"
            >
              New Vault Passphrase *
            </label>
            <div className="relative flex items-center">
              <input
                id={newPassId}
                type={showPassphrase ? "text" : "password"}
                autoComplete="new-password"
                value={newPassphrase}
                onChange={(e) => {
                  setNewPassphrase(e.target.value);
                  if (formError) setFormError("");
                }}
                placeholder={`At least ${VAULT_PASSPHRASE_MIN_LENGTH} characters`}
                className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 pr-11 text-sm text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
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
              htmlFor={confirmPassId}
              className="block text-xs font-medium text-[var(--text-primary)]"
            >
              Confirm New Vault Passphrase *
            </label>
            <input
              id={confirmPassId}
              type={showPassphrase ? "text" : "password"}
              autoComplete="new-password"
              value={confirmPassphrase}
              onChange={(e) => {
                setConfirmPassphrase(e.target.value);
                if (formError) setFormError("");
              }}
              placeholder="Repeat passphrase"
              className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 text-sm text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
            />
          </div>
        </div>

        <button
          type="submit"
          disabled={vaultBusy}
          className="inline-flex min-h-11 w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] hover:bg-emerald-400 disabled:opacity-60"
        >
          <KeyRound className="size-4" aria-hidden="true" />
          <span>
            {vaultBusy
              ? "Deriving New Wrapping Key..."
              : "Rewrap Vault Master Key with New Passphrase"}
          </span>
        </button>
      </form>

      {/* Honest Browser-Based Encryption Security Notice & Future Shamir Extension */}
      <section className="rounded-2xl border border-amber-500/35 bg-amber-500/10 p-5 text-xs text-amber-100 space-y-2">
        <div className="flex items-center gap-2 font-semibold text-amber-300">
          <AlertTriangle className="size-4 shrink-0" aria-hidden="true" />
          <span>Browser-Based Encryption Boundaries &amp; Future Recovery</span>
        </div>
        <p>
          Client-side AES-256-GCM encryption ensures the database and backend
          servers never handle your plaintext Vault Master Key or sensitive
          asset content. However, browser security still relies on a clean
          endpoint device, trusted browser extensions, and verified HTTPS frontend
          delivery.
        </p>
        <p>
          Every vault asset now uses its own 256-bit Data Encryption Key (DEK)
          wrapped under your private owner Vault Master Key (VMK). Authorized emergency
          inheritance shares only a separate Emergency ReleaseKEK wrapped over
          explicitly permitted DEKs—never your global owner VMK.
        </p>
      </section>

      <div>
        <Link
          to="/vault"
          className="text-sm font-medium text-[var(--accent-emerald-bright)] hover:underline"
        >
          &larr; Return to Digital Asset Vault
        </Link>
      </div>
    </div>
  );
}
