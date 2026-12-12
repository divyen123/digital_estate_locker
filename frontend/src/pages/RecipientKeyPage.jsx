import { useEffect } from "react";
import { Link } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import RecipientKeyCard from "../components/RecipientKeyCard";

export default function RecipientKeyPage() {
  useEffect(() => {
    document.title = "Recovery Recipient Key | Digital Estate Planner";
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

      <RecipientKeyCard />
    </div>
  );
}
