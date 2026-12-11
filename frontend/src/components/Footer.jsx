import { Link } from "react-router-dom";
import { ShieldCheck } from "lucide-react";

/**
 * Semantic page footer summarizing platform purpose and Phase 1 scope boundaries.
 */
export default function Footer() {
  return (
    <footer className="border-t border-[var(--border-subtle)] bg-[var(--bg-surface)]/80">
      <div className="mx-auto flex max-w-6xl flex-col gap-8 px-4 py-10 sm:px-6 lg:flex-row lg:items-center lg:justify-between lg:px-8">
        <div className="max-w-lg space-y-2.5">
          <div className="inline-flex items-center gap-2 text-base font-semibold text-[var(--text-primary)]">
            <ShieldCheck
              className="size-5 text-[var(--accent-emerald-bright)]"
              aria-hidden="true"
            />
            <span>Digital Estate Planner</span>
          </div>
          <p className="text-sm text-[var(--text-secondary)]">
            Your Digital Life. Protected Beyond Tomorrow. Built as a controlled
            emergency-continuity platform for critical digital assets and
            trusted-contact governance.
          </p>
          <p className="text-xs text-[var(--text-muted)]">
            Phase 1 Foundation: Architecture, responsive UI placeholders, API
            health telemetry, and MongoDB connectivity. Authentication and
            cryptographic workflows are not active yet.
          </p>
        </div>

        <nav aria-label="Footer" className="flex flex-wrap gap-x-6 gap-y-3 text-sm">
          <Link
            to="/"
            className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
          >
            Overview
          </Link>
          <Link
            to="/dashboard"
            className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
          >
            Dashboard Preview
          </Link>
          <Link
            to="/login"
            className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
          >
            Sign In Placeholder
          </Link>
          <Link
            to="/register"
            className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
          >
            Register Placeholder
          </Link>
        </nav>
      </div>
    </footer>
  );
}
