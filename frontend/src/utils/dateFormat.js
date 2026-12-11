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
