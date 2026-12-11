import { Navigate } from "react-router-dom";
import { ShieldCheck } from "lucide-react";
import { useAuth } from "../hooks/useAuth";

/**
 * Redirects already-authenticated users away from guest-only screens
 * (/login, /register) to /dashboard.
 */
export default function PublicOnlyRoute({ children }) {
  const { isAuthenticated, loading } = useAuth();

  if (loading) {
    return (
      <div className="mx-auto flex max-w-md flex-col items-center gap-3 px-4 py-24 text-center">
        <span className="inline-flex size-12 items-center justify-center rounded-2xl border border-emerald-500/40 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
          <ShieldCheck
            className="size-6 motion-safe:animate-pulse"
            aria-hidden="true"
          />
        </span>
        <p className="text-sm font-medium text-[var(--text-secondary)]">
          Checking session status...
        </p>
      </div>
    );
  }

  if (isAuthenticated) {
    return <Navigate to="/dashboard" replace />;
  }

  return children;
}
