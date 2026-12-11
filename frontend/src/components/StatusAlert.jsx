import { AlertTriangle, CheckCircle2, Info } from "lucide-react";

const VARIANT_STYLES = {
  error: {
    container: "border-rose-500/50 bg-rose-950/35 text-rose-100",
    iconColor: "text-rose-300",
    Icon: AlertTriangle,
    role: "alert",
  },
  success: {
    container: "border-emerald-500/45 bg-emerald-950/35 text-emerald-100",
    iconColor: "text-[var(--accent-emerald-bright)]",
    Icon: CheckCircle2,
    role: "status",
  },
  info: {
    container: "border-amber-500/45 bg-amber-950/30 text-amber-100",
    iconColor: "text-amber-300",
    Icon: Info,
    role: "status",
  },
};

/**
 * Accessible status/error message banner combining icon and text semantics.
 */
export default function StatusAlert({
  variant = "info",
  title,
  message,
  children,
}) {
  const style = VARIANT_STYLES[variant] || VARIANT_STYLES.info;
  const Icon = style.Icon;

  return (
    <div
      role={style.role}
      className={`flex items-start gap-3 rounded-xl border p-4 text-sm ${style.container}`}
    >
      <Icon
        className={`mt-0.5 size-5 shrink-0 ${style.iconColor}`}
        aria-hidden="true"
      />
      <div className="min-w-0 flex-1 space-y-1">
        {title ? <p className="font-semibold">{title}</p> : null}
        {message ? <p className="text-xs sm:text-sm opacity-95">{message}</p> : null}
        {children}
      </div>
    </div>
  );
}
