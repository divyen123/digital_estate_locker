import { useEffect } from "react";
import { Link } from "react-router-dom";
import {
  FileKey2,
  KeyRound,
  ShieldAlert,
  TimerReset,
  Users,
} from "lucide-react";
import ApiHealthCard from "../components/ApiHealthCard";
import PlaceholderBanner from "../components/PlaceholderBanner";
import { useApiHealth } from "../hooks/useApiHealth";

const WORKSPACE_MODULES = [
  {
    title: "Digital Asset Vault",
    status: "Not Active · Phase 3",
    detail:
      "Encrypted credential, subscription, and recovery directive storage (AES-256-GCM).",
    icon: FileKey2,
  },
  {
    title: "Trusted Contacts & Quorum",
    status: "Not Active · Phase 4",
    detail:
      "Verified contact invitations, role separation, and emergency approval rules.",
    icon: Users,
  },
  {
    title: "Shamir Key Shares",
    status: "Not Active · Phase 4",
    detail:
      "Threshold secret splitting across custodians with zero single-point key exposure.",
    icon: KeyRound,
  },
  {
    title: "Dead-Man's Switch",
    status: "Not Active · Phase 5",
    detail:
      "Liveness check-in cadence, escalating warnings, grace period, and cooling-off veto.",
    icon: TimerReset,
  },
];

/**
 * Phase 1 Dashboard UI Placeholder.
 * Displays real backend/database health telemetry alongside structural
 * placeholders for upcoming estate-management modules.
 */
export default function DashboardPage() {
  const health = useApiHealth();

  useEffect(() => {
    document.title = "Dashboard Placeholder | Digital Estate Planner";
  }, []);

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-8 px-4 py-12 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Workspace Shell
          </p>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">
            Digital Estate Dashboard Preview
          </h1>
          <p className="max-w-[60ch] text-sm text-[var(--text-secondary)]">
            Structural command center placeholder demonstrating layout, live API
            health checks, and planned estate module boundaries.
          </p>
        </div>

        <div className="flex flex-wrap gap-3">
          <Link
            to="/login"
            className="inline-flex min-h-10 items-center rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-medium text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70"
          >
            Sign In Placeholder
          </Link>
          <Link
            to="/"
            className="inline-flex min-h-10 items-center rounded-xl border border-[var(--border-subtle)] px-4 py-2 text-sm font-medium text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--text-primary)]"
          >
            Back to Landing Page
          </Link>
        </div>
      </div>

      <PlaceholderBanner
        title="Phase 1 Workspace Preview — No Vault Operations Active"
        description="Authentication, App Lock PIN, encrypted asset storage, and emergency workflows are unimplemented in Phase 1. Only live backend and MongoDB health telemetry below is active."
      />

      <ApiHealthCard health={health} />

      <section aria-labelledby="planned-modules-heading" className="space-y-4">
        <div className="flex items-center gap-2">
          <ShieldAlert
            className="size-5 text-[var(--accent-emerald-bright)]"
            aria-hidden="true"
          />
          <h2
            id="planned-modules-heading"
            className="text-xl font-semibold text-[var(--text-primary)]"
          >
            Module Readiness (Future Phases)
          </h2>
        </div>

        <div className="grid gap-5 sm:grid-cols-2">
          {WORKSPACE_MODULES.map((item) => {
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
