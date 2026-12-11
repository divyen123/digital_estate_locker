import { useEffect } from "react";
import { Link } from "react-router-dom";
import {
  CheckCircle2,
  FileKey2,
  KeyRound,
  MonitorSmartphone,
  Shield,
  ShieldCheck,
  TimerReset,
  Users,
} from "lucide-react";
import ApiHealthCard from "../components/ApiHealthCard";
import { useApiHealth } from "../hooks/useApiHealth";
import { useAuth } from "../hooks/useAuth";
import { formatDateTime } from "../utils/dateFormat";

const UPCOMING_ROADMAP_MODULES = [
  {
    title: "Digital Asset Vault",
    status: "Planned · Phase 3",
    detail:
      "Encrypted credential, subscription, and recovery directive storage (AES-256-GCM).",
    icon: FileKey2,
  },
  {
    title: "Trusted Contacts & Quorum",
    status: "Planned · Phase 4",
    detail:
      "Verified contact invitations, role separation, and emergency approval rules.",
    icon: Users,
  },
  {
    title: "Shamir Key Shares",
    status: "Planned · Phase 4",
    detail:
      "Threshold secret splitting across custodians with zero single-point key exposure.",
    icon: KeyRound,
  },
  {
    title: "Dead-Man's Switch",
    status: "Planned · Phase 5",
    detail:
      "Liveness check-in cadence, escalating warnings, grace period, and cooling-off veto.",
    icon: TimerReset,
  },
];

/**
 * Authenticated workspace dashboard displaying verified account posture,
 * Phase 2 security controls, live system health, and Phase 3–5 roadmap.
 */
export default function DashboardPage() {
  const { user } = useAuth();
  const health = useApiHealth();

  useEffect(() => {
    document.title = "Dashboard | Digital Estate Planner";
  }, []);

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
          <Link
            to="/security"
            className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-4 py-2 text-sm font-semibold text-[var(--accent-emerald-ink)] no-underline transition-colors hover:bg-[#34d399]"
          >
            <Shield className="size-4" aria-hidden="true" />
            <span>Security Settings</span>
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

      <section aria-labelledby="roadmap-modules-heading" className="space-y-4">
        <div className="space-y-1">
          <h2
            id="roadmap-modules-heading"
            className="text-xl font-semibold text-[var(--text-primary)]"
          >
            Upcoming Estate Continuity Modules
          </h2>
          <p className="text-sm text-[var(--text-secondary)]">
            Scheduled for Phases 3–5. These modules are intentionally inactive
            in Phase 2.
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
