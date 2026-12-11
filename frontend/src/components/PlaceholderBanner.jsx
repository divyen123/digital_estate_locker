import { Info } from "lucide-react";

/**
 * Explicitly communicates Phase 1 placeholder boundaries so users never confuse
 * preview UI surfaces with active authentication or cryptographic operations.
 */
export default function PlaceholderBanner({ title, description }) {
  return (
    <div
      role="note"
      className="flex items-start gap-3.5 rounded-xl border border-emerald-500/40 bg-emerald-950/35 p-4 text-sm text-emerald-100"
    >
      <Info
        className="mt-0.5 size-5 shrink-0 text-[var(--accent-emerald-bright)]"
        aria-hidden="true"
      />
      <div className="space-y-1">
        <p className="font-semibold text-[var(--text-primary)]">{title}</p>
        <p className="text-[var(--text-secondary)]">{description}</p>
      </div>
    </div>
  );
}
