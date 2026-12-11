import { useEffect } from "react";
import { Link } from "react-router-dom";
import { Fingerprint, KeyRound, Lock } from "lucide-react";
import PlaceholderBanner from "../components/PlaceholderBanner";

/**
 * Phase 1 Login UI Placeholder.
 * Authentication, Argon2id verification, server-side sessions, and WebAuthn
 * passkeys are intentionally unimplemented in Phase 1.
 */
export default function LoginPage() {
  useEffect(() => {
    document.title = "Sign In Placeholder | Digital Estate Planner";
  }, []);

  return (
    <div className="mx-auto flex max-w-lg flex-col gap-6 px-4 py-12 sm:px-6 sm:py-16">
      <PlaceholderBanner
        title="Phase 1 UI Placeholder — Authentication Not Implemented"
        description="This screen previews the planned sign-in layout. Credential submission, Argon2id verification, server-side sessions, and WebAuthn passkeys will be added in Phase 2."
      />

      <section
        aria-labelledby="login-heading"
        className="estate-card rounded-2xl p-6 sm:p-8"
      >
        <div className="space-y-2 border-b border-[var(--border-subtle)] pb-5">
          <div className="inline-flex size-11 items-center justify-center rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
            <Lock className="size-5" aria-hidden="true" />
          </div>
          <h1
            id="login-heading"
            className="text-2xl font-bold text-[var(--text-primary)]"
          >
            Sign In to Digital Estate Planner
          </h1>
          <p className="text-sm text-[var(--text-secondary)]">
            Preview of the multi-layer access screen for vault owners.
          </p>
        </div>

        <form className="mt-6 space-y-5" onSubmit={(e) => e.preventDefault()}>
          <div className="space-y-1.5">
            <label
              htmlFor="login-email"
              className="block text-sm font-medium text-[var(--text-primary)]"
            >
              Email Address
            </label>
            <input
              id="login-email"
              type="email"
              inputMode="email"
              autoComplete="email"
              disabled
              placeholder="owner@example.com (disabled in Phase 1)"
              className="w-full cursor-not-allowed rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-secondary)] opacity-75"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="login-password"
              className="block text-sm font-medium text-[var(--text-primary)]"
            >
              Master Password
            </label>
            <p id="login-password-hint" className="text-xs text-[var(--text-muted)]">
              Will be verified with Argon2id and HTTP-only server sessions in Phase 2.
            </p>
            <input
              id="login-password"
              type="password"
              autoComplete="current-password"
              aria-describedby="login-password-hint"
              disabled
              placeholder="Disabled in Phase 1"
              className="w-full cursor-not-allowed rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-secondary)] opacity-75"
            />
          </div>

          <div className="space-y-3 pt-2">
            <button
              type="button"
              disabled
              className="inline-flex min-h-11 w-full cursor-not-allowed items-center justify-center gap-2 rounded-xl bg-[var(--accent-emerald)]/50 px-4 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] opacity-70"
            >
              <KeyRound className="size-4" aria-hidden="true" />
              <span>Sign In (Scheduled for Phase 2)</span>
            </button>

            <button
              type="button"
              disabled
              className="inline-flex min-h-11 w-full cursor-not-allowed items-center justify-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2.5 text-sm font-semibold text-[var(--text-secondary)] opacity-70"
            >
              <Fingerprint className="size-4" aria-hidden="true" />
              <span>Sign In with Passkey (Scheduled for Phase 2)</span>
            </button>
          </div>
        </form>

        <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-subtle)] pt-5 text-sm">
          <Link
            to="/register"
            className="font-medium text-[var(--accent-emerald-bright)] no-underline hover:underline"
          >
            Go to Register Placeholder
          </Link>
          <Link
            to="/dashboard"
            className="font-medium text-[var(--text-secondary)] no-underline hover:text-[var(--text-primary)]"
          >
            View Dashboard Preview
          </Link>
        </div>
      </section>
    </div>
  );
}
