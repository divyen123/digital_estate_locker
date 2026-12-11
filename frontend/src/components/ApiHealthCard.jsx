import {
  AlertTriangle,
  CheckCircle2,
  Database,
  RefreshCw,
  Server,
} from "lucide-react";

/**
 * Displays real-time Phase 1 connectivity status retrieved from
 * GET /api/health and GET /api/health/database.
 */
export default function ApiHealthCard({ health }) {
  const {
    loading,
    apiConnected,
    apiMessage,
    dbConnected,
    dbStatusLabel,
    dbMessage,
    error,
    lastCheckedAt,
    apiBaseUrl,
    refresh,
  } = health;

  return (
    <section
      aria-labelledby="system-connectivity-heading"
      className="estate-card rounded-2xl p-5 sm:p-6"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-4">
        <div className="space-y-1">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Phase 1 Live Telemetry
          </p>
          <h2
            id="system-connectivity-heading"
            className="text-lg font-semibold text-[var(--text-primary)]"
          >
            Backend &amp; Database Connectivity
          </h2>
          <p className="text-xs text-[var(--text-muted)]">
            Target endpoint:{" "}
            <code className="rounded bg-[var(--bg-surface)] px-1.5 py-0.5 text-[var(--text-secondary)]">
              {apiBaseUrl}
            </code>
          </p>
        </div>

        <button
          type="button"
          onClick={refresh}
          disabled={loading}
          className="inline-flex min-h-10 items-center gap-2 rounded-lg border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)] transition-colors hover:border-emerald-400/70 hover:text-[var(--accent-emerald-bright)] disabled:cursor-not-allowed disabled:opacity-60"
        >
          <RefreshCw
            className={`size-4 ${loading ? "motion-safe:animate-spin" : ""}`}
            aria-hidden="true"
          />
          <span>{loading ? "Checking..." : "Refresh Check"}</span>
        </button>
      </div>

      {error ? (
        <div
          role="status"
          className="mt-4 flex items-start gap-3 rounded-xl border border-amber-500/45 bg-amber-950/30 p-3.5 text-sm text-amber-100"
        >
          <AlertTriangle
            className="mt-0.5 size-5 shrink-0 text-amber-300"
            aria-hidden="true"
          />
          <div className="space-y-1">
            <p className="font-semibold">Backend API Unreachable</p>
            <p className="text-xs text-amber-200/90">{error}</p>
          </div>
        </div>
      ) : null}

      <div className="mt-4 grid gap-3 sm:grid-cols-2">
        <div className="flex items-start gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
          <Server
            className="mt-0.5 size-5 shrink-0 text-[var(--text-secondary)]"
            aria-hidden="true"
          />
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium text-[var(--text-muted)]">
                Express API (<code>/api/health</code>)
              </span>
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
                  loading
                    ? "border-[var(--border-subtle)] bg-[var(--bg-card)] text-[var(--text-secondary)]"
                    : apiConnected
                      ? "border-emerald-500/50 bg-emerald-500/15 text-[var(--accent-emerald-bright)]"
                      : "border-rose-500/50 bg-rose-500/15 text-rose-300"
                }`}
              >
                {apiConnected ? (
                  <CheckCircle2 className="size-3.5" aria-hidden="true" />
                ) : (
                  <AlertTriangle className="size-3.5" aria-hidden="true" />
                )}
                <span>
                  {loading ? "Checking" : apiConnected ? "Online" : "Offline"}
                </span>
              </span>
            </div>
            <p className="text-sm text-[var(--text-primary)]">
              {loading
                ? "Verifying Express API response..."
                : apiMessage || "No response received from Express server."}
            </p>
          </div>
        </div>

        <div className="flex items-start gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
          <Database
            className="mt-0.5 size-5 shrink-0 text-[var(--text-secondary)]"
            aria-hidden="true"
          />
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium text-[var(--text-muted)]">
                MongoDB (<code>/api/health/database</code>)
              </span>
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
                  loading
                    ? "border-[var(--border-subtle)] bg-[var(--bg-card)] text-[var(--text-secondary)]"
                    : dbConnected
                      ? "border-emerald-500/50 bg-emerald-500/15 text-[var(--accent-emerald-bright)]"
                      : "border-amber-500/50 bg-amber-500/15 text-amber-300"
                }`}
              >
                {dbConnected ? (
                  <CheckCircle2 className="size-3.5" aria-hidden="true" />
                ) : (
                  <AlertTriangle className="size-3.5" aria-hidden="true" />
                )}
                <span>
                  {loading
                    ? "Checking"
                    : dbConnected
                      ? "Connected"
                      : dbStatusLabel === "disconnected"
                        ? "Disconnected"
                        : "Unavailable"}
                </span>
              </span>
            </div>
            <p className="text-sm text-[var(--text-primary)]">
              {loading
                ? "Checking Mongoose connection state..."
                : dbConnected
                  ? "Database connection established via MONGODB_URI."
                  : dbMessage ||
                    "Configure MONGODB_URI in backend/.env and ensure MongoDB is running."}
            </p>
          </div>
        </div>
      </div>

      {lastCheckedAt ? (
        <p className="mt-3 text-xs text-[var(--text-muted)]">
          Last checked at {lastCheckedAt}
        </p>
      ) : null}
    </section>
  );
}
