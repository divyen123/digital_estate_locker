export function formatDateTime(isoValue) {
  if (!isoValue) {
    return "Not recorded";
  }
  const date = new Date(isoValue);
  if (Number.isNaN(date.getTime())) {
    return "Not recorded";
  }
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/**
 * Formats remaining duration strictly from a real backend UTC timestamp (`targetIso`).
 */
export function formatCountdownFromUtc(targetIso, nowMs) {
  if (!targetIso) return "Not scheduled";
  const targetMs = new Date(targetIso).getTime();
  if (Number.isNaN(targetMs)) return "Not scheduled";

  const diffMs = targetMs - nowMs;
  if (diffMs <= 0) {
    return "Deadline elapsed";
  }

  const totalMinutes = Math.floor(diffMs / 60_000);
  const days = Math.floor(totalMinutes / (60 * 24));
  const hours = Math.floor((totalMinutes % (60 * 24)) / 60);
  const minutes = totalMinutes % 60;

  if (days > 0) {
    return `${days}d ${hours}h remaining`;
  }
  if (hours > 0) {
    return `${hours}h ${minutes}m remaining`;
  }
  return `${Math.max(1, minutes)}m remaining`;
}
