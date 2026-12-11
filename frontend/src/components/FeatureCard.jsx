/**
 * Reusable dark-navy architectural feature preview card.
 */
export default function FeatureCard({ title, phase, description, icon: Icon }) {
  return (
    <article className="estate-card flex min-h-44 flex-col justify-between gap-4 rounded-2xl p-6">
      <div className="space-y-3.5">
        <div className="flex items-center justify-between gap-3">
          <span className="inline-flex size-10 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
            <Icon className="size-5" aria-hidden="true" />
          </span>
          <span className="inline-flex items-center rounded-full border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-xs font-medium text-[var(--text-secondary)]">
            {phase}
          </span>
        </div>

        <h3 className="text-lg font-semibold text-[var(--text-primary)]">
          {title}
        </h3>
        <p className="text-sm text-[var(--text-secondary)]">{description}</p>
      </div>
    </article>
  );
}
