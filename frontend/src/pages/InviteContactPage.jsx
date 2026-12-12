import { useEffect } from "react";
import { Link, useNavigate } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import InviteContactPanel from "../components/InviteContactPanel";
import StatusAlert from "../components/StatusAlert";
import { useAppLock } from "../hooks/useAppLock";

export default function InviteContactPage() {
  const { isAppLockEnabled } = useAppLock();
  const navigate = useNavigate();

  useEffect(() => {
    document.title = "Invite Trusted Contact | Digital Estate Planner";
  }, []);

  return (
    <div className="mx-auto max-w-4xl space-y-6 px-4 py-10 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          to="/contacts"
          className="inline-flex min-h-10 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70 hover:text-[var(--accent-emerald-bright)]"
        >
          <ArrowLeft className="size-4" aria-hidden="true" />
          <span>Back to Trusted Contacts</span>
        </Link>
      </div>

      {!isAppLockEnabled ? (
        <div className="estate-card rounded-2xl p-6 space-y-4">
          <StatusAlert
            variant="warning"
            title="Enable App Lock First"
            message="Sending and managing trusted contact invitations requires Phase 3 App Lock (Passkey or 6-digit PIN) to be active."
          />
          <Link
            to="/security/app-lock"
            className="inline-flex min-h-11 items-center justify-center rounded-xl bg-emerald-500 px-4 py-2 text-sm font-semibold text-[var(--accent-emerald-ink)] no-underline hover:bg-emerald-400"
          >
            Configure App Lock
          </Link>
        </div>
      ) : (
        <InviteContactPanel
          onInvited={() => {
            setTimeout(() => navigate("/contacts"), 800);
          }}
        />
      )}
    </div>
  );
}
