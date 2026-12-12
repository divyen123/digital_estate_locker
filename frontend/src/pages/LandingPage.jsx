import { useEffect } from "react";
import { Link } from "react-router-dom";
import { ArrowRight, LockKeyhole, ShieldCheck } from "lucide-react";
import ApiHealthCard from "../components/ApiHealthCard";
import FeatureCard from "../components/FeatureCard";
import { useApiHealth } from "../hooks/useApiHealth";
import { useAuth } from "../hooks/useAuth";
import {
  CONTINUITY_SCENARIOS,
  FEATURE_PREVIEW_MODULES,
  HOW_IT_WORKS_STEPS,
} from "../utils/estatePreviewData";

/**
 * Primary public landing page communicating platform purpose, active Phase 2
 * authentication status, planned architecture modules, and live API telemetry.
 */
export default function LandingPage() {
  const health = useApiHealth();
  const { isAuthenticated } = useAuth();

  useEffect(() => {
    document.title =
      "Digital Estate Planner | Your Digital Life. Protected Beyond Tomorrow.";
  }, []);

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-20 px-4 py-12 sm:px-6 sm:py-16 lg:px-8">
      {/* Hero Section */}
      <section
        aria-labelledby="hero-heading"
        className="grid items-center gap-10 lg:grid-cols-12"
      >
        <div className="space-y-6 lg:col-span-7">
          <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-1.5 text-xs font-semibold text-[var(--accent-emerald-bright)]">
            <span
              className="status-pulse size-2 rounded-full bg-[var(--accent-emerald-bright)]"
              aria-hidden="true"
            />
            <span>Phase 6 Dead-Man&apos;s Switch &amp; Check-Ins Active</span>
          </div>

          <h1
            id="hero-heading"
            className="hero-headline font-bold tracking-tight text-[var(--text-primary)]"
          >
            Your Digital Life.{" "}
            <span className="text-[var(--accent-emerald-bright)]">
              Protected Beyond Tomorrow.
            </span>
          </h1>

          <p className="max-w-[60ch] text-base text-[var(--text-secondary)] sm:text-lg">
            Digital Estate Planner is a security-engineered digital continuity
            platform. Organize vital digital accounts, cryptographic recovery
            instructions, and threshold emergency access for trusted contacts—so
            life events never lock loved ones out of what matters.
          </p>

          <div className="flex flex-wrap items-center gap-3.5 pt-1">
            {isAuthenticated ? (
              <>
                <Link
                  to="/dashboard"
                  className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] no-underline transition-colors hover:bg-[#34d399]"
                >
                  <span>Open Dashboard</span>
                  <ArrowRight className="size-4" aria-hidden="true" />
                </Link>
                <Link
                  to="/security"
                  className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-5 py-2.5 text-sm font-semibold text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70 hover:text-[var(--accent-emerald-bright)]"
                >
                  <span>Security Settings</span>
                </Link>
              </>
            ) : (
              <>
                <Link
                  to="/register"
                  className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] no-underline transition-colors hover:bg-[#34d399]"
                >
                  <span>Create Estate Account</span>
                  <ArrowRight className="size-4" aria-hidden="true" />
                </Link>
                <Link
                  to="/login"
                  className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-5 py-2.5 text-sm font-semibold text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70 hover:text-[var(--accent-emerald-bright)]"
                >
                  <span>Sign In</span>
                </Link>
              </>
            )}

            <a
              href="#how-it-works"
              className="inline-flex min-h-11 items-center px-3 py-2 text-sm font-medium text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
            >
              How it works
            </a>
          </div>
        </div>

        {/* Hero Continuity Scenarios Panel */}
        <aside
          aria-labelledby="continuity-panel-title"
          className="estate-card rounded-2xl p-6 lg:col-span-5"
        >
          <div className="flex items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-4">
            <div className="flex items-center gap-2.5">
              <LockKeyhole
                className="size-5 text-[var(--accent-emerald-bright)]"
                aria-hidden="true"
              />
              <h2
                id="continuity-panel-title"
                className="text-base font-semibold text-[var(--text-primary)]"
              >
                Prepared For Critical Scenarios
              </h2>
            </div>
            <span className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 text-xs font-medium text-[var(--text-muted)]">
              Blueprint
            </span>
          </div>

          <ul className="mt-4 space-y-3 list-none p-0">
            {CONTINUITY_SCENARIOS.map((scenario) => (
              <li
                key={scenario.title}
                className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3.5"
              >
                <p className="text-sm font-semibold text-[var(--text-primary)]">
                  {scenario.title}
                </p>
                <p className="mt-1 text-xs text-[var(--text-secondary)]">
                  {scenario.description}
                </p>
              </li>
            ))}
          </ul>
        </aside>
      </section>

      {/* Short Project Introduction */}
      <section
        aria-labelledby="introduction-heading"
        className="estate-card rounded-2xl p-6 sm:p-8"
      >
        <div className="grid gap-6 lg:grid-cols-12 lg:items-center">
          <div className="space-y-3 lg:col-span-8">
            <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
              Purpose-Built Continuity Architecture
            </p>
            <h2
              id="introduction-heading"
              className="text-2xl font-bold text-[var(--text-primary)] sm:text-3xl"
            >
              Controlled Digital Governance — Not Another Document Wallet
            </h2>
            <p className="max-w-[65ch] text-sm text-[var(--text-secondary)] sm:text-base">
              Standard cloud drives and file lockers solve everyday storage, not
              catastrophic recovery or inheritance governance. Digital Estate
              Planner combines encrypted credential vaults, threshold secret
              splitting, automated check-ins, and verified quorum approval so
              sensitive access stays sealed during normal life and transfers
              predictably only when predefined safeguards are met.
            </p>
          </div>

          <div className="flex flex-col gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 lg:col-span-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
              <ShieldCheck
                className="size-5 text-[var(--accent-emerald-bright)]"
                aria-hidden="true"
              />
              <span>Phase 6 Security Scope</span>
            </div>
            <p className="text-xs text-[var(--text-secondary)]">
              Active now: Argon2id accounts, MongoDB sessions, CSRF protection,
              device OTP, WebAuthn &amp; PIN App Lock, client-side AES-256-GCM
              Digital Asset Vault, Trusted Contacts with Shamir&apos;s Secret
              Sharing, and Dead-Man&apos;s Switch check-ins &amp; emergency
              reviews.
            </p>
          </div>
        </div>
      </section>

      {/* Live API & MongoDB Health Verification */}
      <ApiHealthCard health={health} />

      {/* Feature Preview Cards */}
      <section aria-labelledby="features-heading" className="space-y-6">
        <div className="max-w-2xl space-y-2">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Architectural Differentiators
          </p>
          <h2
            id="features-heading"
            className="text-2xl font-bold text-[var(--text-primary)] sm:text-3xl"
          >
            Security &amp; Inheritance Modules
          </h2>
          <p className="text-sm text-[var(--text-secondary)] sm:text-base">
            Phases 2–6 (Auth, App Lock, Encrypted Vault, Trusted Contacts &amp;
            Shamir Sharing, Dead-Man&apos;s Switch &amp; Emergency Review) are
            active; automated key reconstruction &amp; inheritance transfer follow
            in future phases.
          </p>
        </div>

        <div className="grid gap-5 sm:grid-cols-2 lg:grid-cols-4">
          {FEATURE_PREVIEW_MODULES.map((module) => (
            <FeatureCard
              key={module.id}
              title={module.title}
              phase={module.phase}
              description={module.description}
              icon={module.icon}
            />
          ))}
        </div>
      </section>

      {/* How It Works */}
      <section
        id="how-it-works"
        aria-labelledby="how-it-works-heading"
        className="space-y-6 pb-4"
      >
        <div className="max-w-2xl space-y-2">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Controlled Release Lifecycle
          </p>
          <h2
            id="how-it-works-heading"
            className="text-2xl font-bold text-[var(--text-primary)] sm:text-3xl"
          >
            How Emergency Continuity Works
          </h2>
          <p className="text-sm text-[var(--text-secondary)] sm:text-base">
            Designed around defense-in-depth safeguards that prevent both
            permanent lockout and premature release.
          </p>
        </div>

        <ol className="grid gap-5 list-none p-0 md:grid-cols-2 lg:grid-cols-4">
          {HOW_IT_WORKS_STEPS.map((step) => (
            <li
              key={step.stepNumber}
              className="estate-card flex flex-col gap-3 rounded-2xl p-6"
            >
              <span className="inline-flex w-fit items-center rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 font-mono text-xs font-bold text-[var(--accent-emerald-bright)]">
                STEP {step.stepNumber}
              </span>
              <h3 className="text-base font-semibold text-[var(--text-primary)]">
                {step.title}
              </h3>
              <p className="text-sm text-[var(--text-secondary)]">
                {step.description}
              </p>
            </li>
          ))}
        </ol>
      </section>
    </div>
  );
}
