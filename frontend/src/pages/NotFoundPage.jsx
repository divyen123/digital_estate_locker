import { useEffect } from "react";
import { Link } from "react-router-dom";
import { ArrowLeft, Compass } from "lucide-react";

/**
 * Fallback route view for unrecognized client paths.
 */
export default function NotFoundPage() {
  useEffect(() => {
    document.title = "Page Not Found | Digital Estate Planner";
  }, []);

  return (
    <div className="mx-auto flex max-w-xl flex-col items-start gap-5 px-4 py-20 sm:px-6">
      <span className="inline-flex size-12 items-center justify-center rounded-2xl border border-emerald-500/40 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
        <Compass className="size-6" aria-hidden="true" />
      </span>
      <h1 className="text-3xl font-bold text-[var(--text-primary)]">
        Page Not Found
      </h1>
      <p className="text-sm text-[var(--text-secondary)]">
        The requested route does not exist in the Phase 1 Digital Estate Planner
        shell.
      </p>
      <Link
        to="/"
        className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] no-underline transition-colors hover:bg-[#34d399]"
      >
        <ArrowLeft className="size-4" aria-hidden="true" />
        <span>Return to Overview</span>
      </Link>
    </div>
  );
}
