import { Link } from "react-router-dom";
import { ShieldCheck } from "lucide-react";
import { useAuth } from "../hooks/useAuth";

/**
 * Semantic page footer summarizing platform purpose and Phase 2 capabilities.
 */
export default function Footer() {
  const { isAuthenticated } = useAuth();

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
            Phase 6 Active: Argon2id authentication, server-side MongoDB
            sessions, WebAuthn passkeys &amp; 6-digit PIN App Lock, client-side
            AES-256-GCM Digital Asset Vault, Trusted Contacts with Shamir&apos;s
            Secret Sharing, and Dead-Man&apos;s Switch check-ins with controlled
            emergency reviews. Automated key release remains future-phase.
          </p>
        </div>

        <nav aria-label="Footer" className="flex flex-wrap gap-x-6 gap-y-3 text-sm">
          <Link
            to="/"
            className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
          >
            Overview
          </Link>
          {isAuthenticated ? (
            <>
              <Link
                to="/dashboard"
                className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
              >
                Dashboard
              </Link>
              <Link
                to="/vault"
                className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
              >
                Digital Asset Vault
              </Link>
              <Link
                to="/contacts"
                className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
              >
                Trusted Contacts
              </Link>
              <Link
                to="/recovery"
                className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
              >
                Key Sharing
              </Link>
              <Link
                to="/dead-mans-switch"
                className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
              >
                Dead-Man&apos;s Switch
              </Link>
              <Link
                to="/emergency-review"
                className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
              >
                Emergency Reviews
              </Link>
              <Link
                to="/security"
                className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
              >
                Security Settings
              </Link>
              <Link
                to="/security/app-lock"
                className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
              >
                App Lock
              </Link>
              <Link
                to="/security/sessions"
                className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
              >
                Active Sessions
              </Link>
            </>
          ) : (
            <>
              <Link
                to="/login"
                className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
              >
                Sign In
              </Link>
              <Link
                to="/register"
                className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
              >
                Create Account
              </Link>
              <Link
                to="/forgot-password"
                className="inline-flex min-h-10 items-center text-[var(--text-secondary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
              >
                Reset Password
              </Link>
            </>
          )}
        </nav>
      </div>
    </footer>
  );
}
