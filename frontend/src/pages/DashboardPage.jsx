import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  CheckCircle2,
  FileKey2,
  Fingerprint,
  KeyRound,
  Lock,
  MonitorSmartphone,
  Shield,
  ShieldCheck,
  TimerReset,
  Users,
} from "lucide-react";
import ApiHealthCard from "../components/ApiHealthCard";
import DeadMansSwitchDashboardCard from "../components/DeadMansSwitchDashboardCard";
import StatusAlert from "../components/StatusAlert";
import { useApiHealth } from "../hooks/useApiHealth";
import { useAppLock } from "../hooks/useAppLock";
import { useAuth } from "../hooks/useAuth";
import { useVault } from "../hooks/useVault";
import { extractApiError } from "../services/api";
import { fetchProtectedAppLockDemo } from "../services/appLockService";
import { formatDateTime } from "../utils/dateFormat";

const UPCOMING_ROADMAP_MODULES = [
  {
    title: "Controlled Emergency Key Reconstruction & Release",
    status: "Planned · Future Phase",
    detail:
      "Multi-party quorum approval, cooling-off verification, and authorized threshold reconstruction & selective asset release.",
    icon: TimerReset,
  },
];

/**
 * Authenticated workspace dashboard displaying verified account posture,
 * Phase 2 security controls, Phase 3 App Lock, Phase 4 Digital Asset Vault summary,
 * live system health, and upcoming Phase 5 roadmap.
 */
export default function DashboardPage() {
  const { user } = useAuth();
  const { appLockStatus, isAppLockEnabled, unlockMethod, lockNow } =
    useAppLock();
  const { isVaultInitialized, isVaultUnlocked, vaultStatus } = useVault();
  const health = useApiHealth();
  const [probeBusy, setProbeBusy] = useState(false);
  const [probeResult, setProbeResult] = useState(null);
  const [probeError, setProbeError] = useState("");

  useEffect(() => {
    document.title = "Dashboard | Digital Estate Planner";
  }, []);

  async function handleRunProtectedProbe() {
    setProbeBusy(true);
    setProbeError("");
    try {
      const data = await fetchProtectedAppLockDemo();
      setProbeResult(data?.protectedResource || null);
    } catch (err) {
      const parsed = extractApiError(
        err,
        "Unable to reach protected App Lock endpoint."
      );
      setProbeError(parsed.message);
      setProbeResult(null);
    } finally {
      setProbeBusy(false);
    }
  }

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-8 px-4 py-12 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Authenticated Workspace
          </p>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">
            Welcome back, {user?.name || "Estate Owner"}
          </h1>
          <p className="max-w-[60ch] text-sm text-[var(--text-secondary)]">
            Your server-side session is active. Manage your sessions, trusted
            browsers, and account security posture below.
          </p>
        </div>

        <div className="flex flex-wrap gap-3">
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
          <Link
            to="/vault"
            className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-4 py-2 text-sm font-semibold text-[var(--accent-emerald-ink)] no-underline transition-colors hover:bg-[#34d399]"
          >
            <FileKey2 className="size-4" aria-hidden="true" />
            <span>Open Digital Asset Vault</span>
          </Link>
          <Link
            to="/security/app-lock"
            className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-medium text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70"
          >
            <Fingerprint className="size-4" aria-hidden="true" />
            <span>App Lock Settings</span>
          </Link>
          <Link
            to="/security"
            className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-medium text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70"
          >
            <Shield className="size-4" aria-hidden="true" />
            <span>Security Settings</span>
          </Link>
          <Link
            to="/dead-mans-switch"
            className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-medium text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70"
          >
            <TimerReset className="size-4" aria-hidden="true" />
            <span>Check-In Switch</span>
          </Link>
          <Link
            to="/security/sessions"
            className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-medium text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70"
          >
            <MonitorSmartphone className="size-4" aria-hidden="true" />
            <span>Active Sessions</span>
          </Link>
        </div>
      </div>

      {/* Verified Account Summary */}
      <section
        aria-labelledby="account-overview-heading"
        className="estate-card rounded-2xl p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[var(--border-subtle)] pb-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck
              className="size-5 text-[var(--accent-emerald-bright)]"
              aria-hidden="true"
            />
            <h2
              id="account-overview-heading"
              className="text-lg font-semibold text-[var(--text-primary)]"
            >
              Account &amp; Authentication Status
            </h2>
          </div>

          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/50 bg-emerald-500/15 px-3 py-1 text-xs font-semibold text-[var(--accent-emerald-bright)]">
            <CheckCircle2 className="size-3.5" aria-hidden="true" />
            <span>Email Verified</span>
          </span>
        </div>

        <dl className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs font-medium text-[var(--text-muted)]">
              Account Holder
            </dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              {user?.name}
            </dd>
          </div>
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs font-medium text-[var(--text-muted)]">
              Email Address
            </dt>
            <dd className="mt-1 break-all text-sm font-semibold text-[var(--text-primary)]">
              {user?.email}
            </dd>
          </div>
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs font-medium text-[var(--text-muted)]">
              Account Status
            </dt>
            <dd className="mt-1 text-sm font-semibold capitalize text-[var(--accent-emerald-bright)]">
              {user?.accountStatus || "active"}
            </dd>
          </div>
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs font-medium text-[var(--text-muted)]">
              Member Since
            </dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              {formatDateTime(user?.createdAt)}
            </dd>
          </div>
        </dl>
      </section>

      <ApiHealthCard health={health} />

      {/* Phase 3 App Lock Posture & Backend Enforcement Verification */}
      <section
        aria-labelledby="app-lock-dashboard-heading"
        className="estate-card rounded-2xl p-6 space-y-4"
      >
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-4">
          <div className="space-y-1">
            <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
              Phase 3 · Backend-Enforced Workspace Lock
            </p>
            <h2
              id="app-lock-dashboard-heading"
              className="text-lg font-semibold text-[var(--text-primary)]"
            >
              App Lock &amp; Biometric Unlock Posture
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              disabled={probeBusy}
              onClick={handleRunProtectedProbe}
              className="inline-flex min-h-10 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)] transition-colors hover:border-emerald-400/70 disabled:opacity-60"
            >
              {probeBusy
                ? "Verifying..."
                : "Test Backend Lock Guard"}
            </button>
            <Link
              to="/security/app-lock"
              className="inline-flex min-h-10 items-center gap-2 rounded-xl bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-[var(--accent-emerald-ink)] no-underline transition-colors hover:bg-emerald-400"
            >
              Configure App Lock
            </Link>
          </div>
        </div>

        <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs font-medium text-[var(--text-muted)]">
              App Lock Status
            </dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              {isAppLockEnabled ? (
                <span className="text-emerald-300">Active &amp; Enforced</span>
              ) : (
                <span className="text-amber-300">Not Yet Enabled</span>
              )}
            </dd>
          </div>
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs font-medium text-[var(--text-muted)]">
              Reopen &amp; Inactivity
            </dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              Locked on reload ·{" "}
              {Math.round((appLockStatus?.inactivityTimeoutSeconds || 300) / 60)}{" "}
              min idle
            </dd>
          </div>
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs font-medium text-[var(--text-muted)]">
              Passkeys &amp; PIN
            </dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              {appLockStatus?.activePasskeyCount || 0} passkey(s) ·{" "}
              {appLockStatus?.hasPinConfigured ? "PIN set" : "No PIN"}
            </dd>
          </div>
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs font-medium text-[var(--text-muted)]">
              Current Grant Method
            </dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              {unlockMethod || (isAppLockEnabled ? "Verified" : "Unrestricted")}
            </dd>
          </div>
        </dl>

        {probeError ? (
          <StatusAlert
            variant="error"
            title="Protected API Rejected Request"
            message={probeError}
          />
        ) : null}

        {probeResult ? (
          <StatusAlert
            variant="success"
            title="Protected Endpoint Verified (/api/app-lock/protected-demo)"
            message={`Server confirmed unlock status (${probeResult.appLockEnabled ? `App Lock active via ${probeResult.unlockMethod}` : "App Lock disabled"}) at ${formatDateTime(probeResult.verifiedAt)}.`}
          />
        ) : null}
      </section>

      {/* Phase 4 Encrypted Digital Asset Vault Summary */}
      <section
        aria-labelledby="vault-dashboard-heading"
        className="estate-card rounded-2xl p-6 space-y-4"
      >
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-4">
          <div className="space-y-1">
            <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
              Phase 4 · AES-256-GCM Digital Asset Vault
            </p>
            <h2
              id="vault-dashboard-heading"
              className="text-lg font-semibold text-[var(--text-primary)]"
            >
              Encrypted Asset &amp; Document Vault
            </h2>
          </div>

          <Link
            to="/vault"
            className="inline-flex min-h-10 items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-[var(--accent-emerald-ink)] no-underline transition-colors hover:bg-emerald-400"
          >
            <FileKey2 className="size-4" aria-hidden="true" />
            <span>
              {!isVaultInitialized
                ? "Initialize Encrypted Vault"
                : isVaultUnlocked
                  ? "Browse Decrypted Assets"
                  : "Unlock Vault"}
            </span>
          </Link>
        </div>

        <dl className="grid gap-4 sm:grid-cols-3">
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs font-medium text-[var(--text-muted)]">
              Vault Status
            </dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              {!isVaultInitialized ? (
                <span className="text-amber-300">Not Initialized</span>
              ) : isVaultUnlocked ? (
                <span className="text-emerald-300">Unlocked in Memory</span>
              ) : (
                <span className="text-amber-200">
                  Locked (Passphrase Needed)
                </span>
              )}
            </dd>
          </div>
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs font-medium text-[var(--text-muted)]">
              Stored Encrypted Assets
            </dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              {vaultStatus?.vaultSummary?.totalAssets ?? 0} encrypted records
            </dd>
          </div>
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs font-medium text-[var(--text-muted)]">
              Cipher &amp; KDF Envelope
            </dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              AES-256-GCM · Argon2id (Client-Side)
            </dd>
          </div>
        </dl>
      </section>

      {/* Phase 5 Trusted Contacts & Shamir Recovery Setup */}
      <section
        aria-labelledby="trusted-contacts-dashboard-heading"
        className="estate-card rounded-2xl p-6 space-y-4"
      >
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-4">
          <div className="space-y-1">
            <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
              Phase 5 · Trusted Contacts &amp; Shamir Key Sharing
            </p>
            <h2
              id="trusted-contacts-dashboard-heading"
              className="text-lg font-semibold text-[var(--text-primary)]"
            >
              Estate Contacts &amp; Threshold Key Distribution
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <Link
              to="/contacts"
              className="inline-flex min-h-10 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70"
            >
              <Users className="size-4" aria-hidden="true" />
              <span>Trusted Contacts</span>
            </Link>
            <Link
              to="/recovery"
              className="inline-flex min-h-10 items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-[var(--accent-emerald-ink)] no-underline transition-colors hover:bg-emerald-400"
            >
              <KeyRound className="size-4" aria-hidden="true" />
              <span>Key Sharing &amp; Thresholds</span>
            </Link>
          </div>
        </div>

        <p className="text-sm text-[var(--text-secondary)]">
          Invite verified trusted contacts, separate contact permissions across
          Emergency Contacts and Recovery Participants, verify ECDH P-256 recipient
          public keys, and divide your Vault Master Key via client-side Shamir&apos;s
          Secret Sharing (default 3-of-5 quorum).
        </p>
      </section>

      {/* Phase 6 Dead-Man's Switch Check-In Posture */}
      <DeadMansSwitchDashboardCard />

      <section aria-labelledby="roadmap-modules-heading" className="space-y-4">
        <div className="space-y-1">
          <h2
            id="roadmap-modules-heading"
            className="text-xl font-semibold text-[var(--text-primary)]"
          >
            Upcoming Estate Continuity Modules
          </h2>
          <p className="text-sm text-[var(--text-secondary)]">
            Scheduled for future phases. Automatic Shamir key reconstruction and
            live inheritance transfer remain intentionally inactive during Phase 6.
          </p>
        </div>

        <div className="grid gap-5 sm:grid-cols-2">
          {UPCOMING_ROADMAP_MODULES.map((item) => {
            const Icon = item.icon;
            return (
              <article
                key={item.title}
                className="estate-card flex flex-col justify-between gap-4 rounded-2xl p-6"
              >
                <div className="space-y-3">
                  <div className="flex items-center justify-between gap-3">
                    <span className="inline-flex size-10 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
                      <Icon className="size-5" aria-hidden="true" />
                    </span>
                    <span className="rounded-full border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-xs font-medium text-[var(--text-secondary)]">
                      {item.status}
                    </span>
                  </div>
                  <h3 className="text-lg font-semibold text-[var(--text-primary)]">
                    {item.title}
                  </h3>
                  <p className="text-sm text-[var(--text-secondary)]">
                    {item.detail}
                  </p>
                </div>
              </article>
            );
          })}
        </div>
      </section>
    </div>
  );
}
