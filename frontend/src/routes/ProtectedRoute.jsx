import { Navigate, useLocation } from "react-router-dom";
import { ShieldCheck } from "lucide-react";
import { useAuth } from "../hooks/useAuth";

/**
 * UX route guard redirecting unauthenticated users to /login while awaiting
 * authoritative session verification from GET /api/auth/me.
 */
export default function ProtectedRoute({ children }) {
  const { isAuthenticated, loading } = useAuth();
  const location = useLocation();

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
          Verifying your session...
        </p>
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" replace state={{ from: location }} />;
  }

  return children;
}
