import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  CheckCircle2,
  FileKey2,
  Fingerprint,
  KeyRound,
  Laptop,
  Lock,
  LogOut,
  MonitorSmartphone,
  ShieldCheck,
  Users,
} from "lucide-react";
import StatusAlert from "../components/StatusAlert";
import { useAppLock } from "../hooks/useAppLock";
import { useAuth } from "../hooks/useAuth";
import { useVault } from "../hooks/useVault";
import { extractApiError } from "../services/api";
import { requestPasswordReset } from "../services/authService";
import { formatDateTime } from "../utils/dateFormat";

/**
 * Account security overview providing quick governance links and verified
 * password reset / logout controls.
 */
export default function SecuritySettingsPage() {
  const { user, logout } = useAuth();
  const { appLockStatus, isAppLockEnabled, lockNow } = useAppLock();
  const { isVaultInitialized, isVaultUnlocked, vaultStatus } = useVault();
  const navigate = useNavigate();

  const [resetMessage, setResetMessage] = useState("");
  const [resetError, setResetError] = useState("");
  const [sendingReset, setSendingReset] = useState(false);
  const [signingOut, setSigningOut] = useState(false);

  useEffect(() => {
    document.title = "Security Settings | Digital Estate Planner";
  }, []);

  async function handleSendPasswordReset() {
    if (!user?.email) return;
    setResetMessage("");
    setResetError("");
    setSendingReset(true);

    try {
      const result = await requestPasswordReset(user.email);
      setResetMessage(
        result?.message ||
          "A single-use password reset link has been sent to your email address."
      );
    } catch (error) {
      const parsed = extractApiError(
        error,
        "Unable to send password reset email right now."
      );
      setResetError(parsed.message);
    } finally {
      setSendingReset(false);
    }
  }

  async function handleSignOut() {
    setSigningOut(true);
    try {
      await logout();
      navigate("/login", {
        state: { notice: "You have signed out cleanly." },
      });
    } finally {
      setSigningOut(false);
    }
  }

  return (
    <div className="mx-auto flex max-w-5xl flex-col gap-8 px-4 py-12 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Account Protection
          </p>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">
            Security Settings
          </h1>
          <p className="max-w-[60ch] text-sm text-[var(--text-secondary)]">
            Review your verification posture, manage active server sessions, and
            revoke trusted browser credentials.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {isAppLockEnabled ? (
            <button
              type="button"
              onClick={() => lockNow("session")}
              className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-amber-400/50 bg-amber-500/15 px-4 py-2 text-sm font-semibold text-amber-200 transition-colors hover:bg-amber-500/25"
            >
              <Lock className="size-4" aria-hidden="true" />
              <span>Lock Now</span>
            </button>
          ) : null}

          <button
            type="button"
            disabled={signingOut}
            onClick={handleSignOut}
            className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-semibold text-[var(--text-primary)] transition-colors hover:border-rose-400/70 hover:text-rose-200 disabled:opacity-60"
          >
            <LogOut className="size-4" aria-hidden="true" />
            <span>{signingOut ? "Signing Out..." : "Sign Out"}</span>
          </button>
        </div>
      </div>

      {resetMessage ? (
        <StatusAlert
          variant="success"
          title="Password Reset Link Sent"
          message={resetMessage}
        />
      ) : null}

      {resetError ? (
        <StatusAlert
          variant="error"
          title="Unable to Send Reset Link"
          message={resetError}
        />
      ) : null}

      {/* Account Posture Details */}
      <section
        aria-labelledby="security-posture-heading"
        className="estate-card rounded-2xl p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck
              className="size-5 text-[var(--accent-emerald-bright)]"
              aria-hidden="true"
            />
            <h2
              id="security-posture-heading"
              className="text-lg font-semibold text-[var(--text-primary)]"
            >
              Credential &amp; Verification Status
            </h2>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/50 bg-emerald-500/15 px-3 py-1 text-xs font-semibold text-[var(--accent-emerald-bright)]">
            <CheckCircle2 className="size-3.5" aria-hidden="true" />
            <span>Active Session Verified</span>
          </span>
        </div>

        <dl className="mt-4 grid gap-4 sm:grid-cols-3">
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs font-medium text-[var(--text-muted)]">
              Verified Email
            </dt>
            <dd className="mt-1 break-all text-sm font-semibold text-[var(--text-primary)]">
              {user?.email}
            </dd>
          </div>
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs font-medium text-[var(--text-muted)]">
              Password Last Changed
            </dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              {user?.passwordChangedAt
                ? formatDateTime(user.passwordChangedAt)
                : "Original registration password"}
            </dd>
          </div>
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs font-medium text-[var(--text-muted)]">
              Session Storage
            </dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--accent-emerald-bright)]">
              MongoDB Server-Side Cookie
            </dd>
          </div>
        </dl>
      </section>

      {/* Management Cards */}
      <div className="grid gap-5 md:grid-cols-2">
        <article className="estate-card flex flex-col justify-between gap-5 rounded-2xl p-6">
          <div className="space-y-2.5">
            <span className="inline-flex size-10 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
              <Fingerprint className="size-5" aria-hidden="true" />
            </span>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                App Lock &amp; Biometrics
              </h2>
              <span className="rounded-full border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-0.5 text-xs font-medium text-[var(--accent-emerald-bright)]">
                {isAppLockEnabled ? "Enabled" : "Disabled"}
              </span>
            </div>
            <p className="text-sm text-[var(--text-secondary)]">
              Manage WebAuthn passkeys ({appLockStatus?.activePasskeyCount || 0}),
              6-digit fallback PIN (
              {appLockStatus?.hasPinConfigured ? "configured" : "not set"}), and
              5-minute inactivity enforcement.
            </p>
          </div>
          <Link
            to="/security/app-lock"
            className="inline-flex min-h-11 items-center justify-center rounded-xl bg-emerald-500 px-4 py-2 text-sm font-semibold text-[var(--accent-emerald-ink)] no-underline transition-colors hover:bg-emerald-400"
          >
            Manage App Lock &amp; Passkeys
          </Link>
        </article>

        <article className="estate-card flex flex-col justify-between gap-5 rounded-2xl p-6">
          <div className="space-y-2.5">
            <span className="inline-flex size-10 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
              <FileKey2 className="size-5" aria-hidden="true" />
            </span>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                Vault Keys &amp; Passphrase
              </h2>
              <span className="rounded-full border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-0.5 text-xs font-medium text-[var(--accent-emerald-bright)]">
                {!isVaultInitialized
                  ? "Unset"
                  : isVaultUnlocked
                    ? "Unlocked"
                    : "Locked"}
              </span>
            </div>
            <p className="text-sm text-[var(--text-secondary)]">
              Client-side AES-256-GCM Master Key wrapped via Argon2id (
              {vaultStatus?.vaultSummary?.totalAssets ?? 0} assets stored).
            </p>
          </div>
          <Link
            to="/vault/settings"
            className="inline-flex min-h-11 items-center justify-center rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-semibold text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70 hover:text-[var(--accent-emerald-bright)]"
          >
            Manage Vault Passphrase
          </Link>
        </article>

        <article className="estate-card flex flex-col justify-between gap-5 rounded-2xl p-6">
          <div className="space-y-2.5">
            <span className="inline-flex size-10 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
              <Users className="size-5" aria-hidden="true" />
            </span>
            <h2 className="text-lg font-semibold text-[var(--text-primary)]">
              Recovery Key &amp; Contacts
            </h2>
            <p className="text-sm text-[var(--text-secondary)]">
              Register or rotate your verified ECDH P-256 recipient public key
              and manage trusted recovery participants.
            </p>
          </div>
          <Link
            to="/recovery-key"
            className="inline-flex min-h-11 items-center justify-center rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-semibold text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70 hover:text-[var(--accent-emerald-bright)]"
          >
            Manage Recipient Key
          </Link>
        </article>

        <article className="estate-card flex flex-col justify-between gap-5 rounded-2xl p-6">
          <div className="space-y-2.5">
            <span className="inline-flex size-10 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
              <MonitorSmartphone className="size-5" aria-hidden="true" />
            </span>
            <h2 className="text-lg font-semibold text-[var(--text-primary)]">
              Active Sessions
            </h2>
            <p className="text-sm text-[var(--text-secondary)]">
              Inspect every browser currently signed into your account and revoke
              individual or all sessions.
            </p>
          </div>
          <Link
            to="/security/sessions"
            className="inline-flex min-h-11 items-center justify-center rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-semibold text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70 hover:text-[var(--accent-emerald-bright)]"
          >
            Manage Active Sessions
          </Link>
        </article>

        <article className="estate-card flex flex-col justify-between gap-5 rounded-2xl p-6">
          <div className="space-y-2.5">
            <span className="inline-flex size-10 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
              <Laptop className="size-5" aria-hidden="true" />
            </span>
            <h2 className="text-lg font-semibold text-[var(--text-primary)]">
              Trusted Devices
            </h2>
            <p className="text-sm text-[var(--text-secondary)]">
              Review browsers permitted to bypass email OTP on login and revoke
              lost or shared devices.
            </p>
          </div>
          <Link
            to="/security/devices"
            className="inline-flex min-h-11 items-center justify-center rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-semibold text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70 hover:text-[var(--accent-emerald-bright)]"
          >
            Manage Trusted Devices
          </Link>
        </article>

        <article className="estate-card flex flex-col justify-between gap-5 rounded-2xl p-6">
          <div className="space-y-2.5">
            <span className="inline-flex size-10 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
              <KeyRound className="size-5" aria-hidden="true" />
            </span>
            <h2 className="text-lg font-semibold text-[var(--text-primary)]">
              Password Rotation
            </h2>
            <p className="text-sm text-[var(--text-secondary)]">
              Request a single-use reset link via email. Completing a reset
              revokes all sessions and trusted devices.
            </p>
          </div>
          <button
            type="button"
            disabled={sendingReset}
            onClick={handleSendPasswordReset}
            className="inline-flex min-h-11 items-center justify-center rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-semibold text-[var(--text-primary)] transition-colors hover:border-emerald-400/70 hover:text-[var(--accent-emerald-bright)] disabled:cursor-not-allowed disabled:opacity-60"
          >
            {sendingReset ? "Sending Link..." : "Email Password Reset Link"}
          </button>
        </article>
      </div>
    </div>
  );
}
