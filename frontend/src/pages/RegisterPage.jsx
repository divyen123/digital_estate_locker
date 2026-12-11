import { useEffect } from "react";
import { Link } from "react-router-dom";
import { ShieldPlus, UserPlus } from "lucide-react";
import PlaceholderBanner from "../components/PlaceholderBanner";

/**
 * Phase 1 Register UI Placeholder.
 * Account creation, Argon2id password hashing, and key derivation setup are
 * intentionally unimplemented in Phase 1.
 */
export default function RegisterPage() {
  useEffect(() => {
    document.title = "Register Placeholder | Digital Estate Planner";
  }, []);

  return (
    <div className="mx-auto flex max-w-lg flex-col gap-6 px-4 py-12 sm:px-6 sm:py-16">
      <PlaceholderBanner
        title="Phase 1 UI Placeholder — Registration Not Implemented"
        description="This screen previews the planned estate onboarding form. User persistence, Argon2id hashing, and recovery initialization will be implemented in Phase 2."
      />

      <section
        aria-labelledby="register-heading"
        className="estate-card rounded-2xl p-6 sm:p-8"
      >
        <div className="space-y-2 border-b border-[var(--border-subtle)] pb-5">
          <div className="inline-flex size-11 items-center justify-center rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
            <ShieldPlus className="size-5" aria-hidden="true" />
          </div>
          <h1
            id="register-heading"
            className="text-2xl font-bold text-[var(--text-primary)]"
          >
            Create Your Digital Estate
          </h1>
          <p className="text-sm text-[var(--text-secondary)]">
            Preview of account initialization for Digital Estate Planner.
          </p>
        </div>

        <form className="mt-6 space-y-5" onSubmit={(e) => e.preventDefault()}>
          <div className="space-y-1.5">
            <label
              htmlFor="register-name"
              className="block text-sm font-medium text-[var(--text-primary)]"
            >
              Full Name
            </label>
            <input
              id="register-name"
              type="text"
              autoComplete="name"
              disabled
              placeholder="Alex Morgan (disabled in Phase 1)"
              className="w-full cursor-not-allowed rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-secondary)] opacity-75"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="register-email"
              className="block text-sm font-medium text-[var(--text-primary)]"
            >
              Email Address
            </label>
            <input
              id="register-email"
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
              htmlFor="register-password"
              className="block text-sm font-medium text-[var(--text-primary)]"
            >
              Master Passphrase
            </label>
            <p
              id="register-password-hint"
              className="text-xs text-[var(--text-muted)]"
            >
              Future phases will derive vault protection keys and store only an Argon2id verifier.
            </p>
            <input
              id="register-password"
              type="password"
              autoComplete="new-password"
              aria-describedby="register-password-hint"
              disabled
              placeholder="Disabled in Phase 1"
              className="w-full cursor-not-allowed rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-secondary)] opacity-75"
            />
          </div>

          <button
            type="button"
            disabled
            className="inline-flex min-h-11 w-full cursor-not-allowed items-center justify-center gap-2 rounded-xl bg-[var(--accent-emerald)]/50 px-4 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] opacity-70"
          >
            <UserPlus className="size-4" aria-hidden="true" />
            <span>Create Estate Account (Scheduled for Phase 2)</span>
          </button>
        </form>

        <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-subtle)] pt-5 text-sm">
          <Link
            to="/login"
            className="font-medium text-[var(--accent-emerald-bright)] no-underline hover:underline"
          >
            Go to Sign In Placeholder
          </Link>
          <Link
            to="/"
            className="font-medium text-[var(--text-secondary)] no-underline hover:text-[var(--text-primary)]"
          >
            Return to Overview
          </Link>
        </div>
      </section>
    </div>
  );
}
