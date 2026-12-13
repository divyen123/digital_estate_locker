import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  ArrowRight,
  BellRing,
  ShieldAlert,
  ShieldCheck,
  TimerReset,
} from "lucide-react";
import StatusAlert from "../components/StatusAlert";
import { extractApiError } from "../services/api";
import { fetchEmergencyReviews } from "../services/deadMansSwitchApiService";
import { formatDateTime } from "../utils/dateFormat";

const REVIEW_STATUS_BADGE = {
  pending_emergency_review: {
    label: "Pending Emergency Review",
    className: "border-rose-500/55 bg-rose-500/15 text-rose-200",
  },
  cancelled: {
    label: "Cancelled by Owner",
    className: "border-emerald-500/45 bg-emerald-500/15 text-emerald-300",
  },
  closed: {
    label: "Closed",
    className: "border-slate-500/45 bg-slate-500/10 text-slate-300",
  },
};

async function loadAllReviews(signal) {
  try {
    const res = await fetchEmergencyReviews(signal);
    return {
      ownerReviews: res?.ownerReviews || [],
      contactReviews: res?.contactReviews || [],
      error: "",
    };
  } catch (err) {
    if (signal?.aborted || err.name === "CanceledError") {
      return { ownerReviews: [], contactReviews: [], error: "" };
    }
    const parsed = extractApiError(
      err,
      "Unable to load emergency review records."
    );
    return { ownerReviews: [], contactReviews: [], error: parsed.message };
  }
}

/**
 * Unified Emergency Reviews hub showing owner-initiated reviews (with cancel links)
 * and incoming trusted-contact emergency notifications without exposing vault contents.
 */
export default function EmergencyReviewsPage() {
  const [ownerReviews, setOwnerReviews] = useState([]);
  const [contactReviews, setContactReviews] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");

  useEffect(() => {
    document.title = "Emergency Reviews | Digital Estate Planner";
    let active = true;
    const controller = new AbortController();
    loadAllReviews(controller.signal).then((res) => {
      if (!active || controller.signal.aborted) return;
      setOwnerReviews(res.ownerReviews);
      setContactReviews(res.contactReviews);
      setLoadError(res.error);
      setLoading(false);
    });
    return () => {
      active = false;
      controller.abort();
    };
  }, []);

  return (
    <div className="mx-auto max-w-6xl space-y-8 px-4 py-10 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Phase 6 · Controlled Emergency Review
          </p>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">
            Emergency Reviews &amp; Safety Alerts
          </h1>
          <p className="max-w-[66ch] text-sm text-[var(--text-secondary)]">
            Inspect active or historical emergency review cases for your estate
            and respond to emergency review notices from estates that designated
            you as an emergency notification contact.
          </p>
        </div>

        <div className="flex flex-wrap gap-2.5">
          <Link
            to="/dead-mans-switch"
            className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] no-underline hover:border-emerald-400/70"
          >
            <TimerReset className="size-4" aria-hidden="true" />
            <span>Dead-Man&apos;s Switch Settings</span>
          </Link>
          <Link
            to="/emergency-access"
            className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-4 py-2 text-xs font-semibold text-[var(--accent-emerald-ink)] no-underline hover:bg-[#34d399]"
          >
            <ShieldAlert className="size-4" aria-hidden="true" />
            <span>Emergency Access &amp; Recovery</span>
          </Link>
        </div>
      </div>

      <StatusAlert
        variant="info"
        title="No Automatic Vault or Key Access"
        message="Emergency review only confirms escalation status and trusted-contact acknowledgement. Encrypted vault assets, document files, and Shamir shares remain sealed."
      />

      {loadError ? (
        <StatusAlert variant="error" title="Unavailable" message={loadError} />
      ) : null}

      {loading ? (
        <div className="estate-card rounded-2xl p-6 text-sm text-[var(--text-secondary)]">
          Loading emergency review cases...
        </div>
      ) : (
        <div className="space-y-8">
          {/* Owner's Emergency Reviews */}
          <section className="estate-card rounded-2xl p-6 space-y-4">
            <div className="flex items-center gap-2 border-b border-[var(--border-subtle)] pb-3">
              <ShieldAlert
                className="size-5 text-[var(--accent-emerald-bright)]"
                aria-hidden="true"
              />
              <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                Your Estate Emergency Reviews ({ownerReviews.length})
              </h2>
            </div>

            {ownerReviews.length === 0 ? (
              <p className="text-sm text-[var(--text-secondary)]">
                No emergency reviews have been initiated for your account.
              </p>
            ) : (
              <ul className="grid gap-4 sm:grid-cols-2 list-none p-0 m-0">
                {ownerReviews.map((review) => {
                  const badge =
                    REVIEW_STATUS_BADGE[review.status] ||
                    REVIEW_STATUS_BADGE.pending_emergency_review;
                  return (
                    <li
                      key={review.id}
                      className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 flex flex-col justify-between gap-4"
                    >
                      <div className="space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold ${badge.className}`}
                          >
                            {badge.label}
                          </span>
                          <span className="text-xs text-[var(--text-muted)]">
                            {formatDateTime(review.initiatedAt)}
                          </span>
                        </div>
                        <p className="text-sm font-medium text-[var(--text-primary)]">
                          {review.reason}
                        </p>
                        <p className="text-xs text-[var(--text-muted)]">
                          Missed deadline:{" "}
                          {formatDateTime(review.missedCheckInAt)} · Contact
                          alerts sent: {review.notificationsSentCount}
                        </p>
                      </div>

                      <Link
                        to={`/emergency-review/${review.id}`}
                        className="inline-flex min-h-10 items-center justify-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-card)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] no-underline hover:border-emerald-400/70"
                      >
                        <span>
                          {review.status === "pending_emergency_review"
                            ? "Inspect or Cancel Review"
                            : "View Review Record"}
                        </span>
                        <ArrowRight className="size-4" aria-hidden="true" />
                      </Link>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>

          {/* Trusted-Contact Incoming Reviews */}
          <section className="estate-card rounded-2xl p-6 space-y-4">
            <div className="flex items-center gap-2 border-b border-[var(--border-subtle)] pb-3">
              <BellRing
                className="size-5 text-[var(--accent-emerald-bright)]"
                aria-hidden="true"
              />
              <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                Incoming Contact Emergency Notices ({contactReviews.length})
              </h2>
            </div>

            {contactReviews.length === 0 ? (
              <p className="text-sm text-[var(--text-secondary)]">
                No emergency review notices are currently assigned to you as a
                designated contact.
              </p>
            ) : (
              <ul className="grid gap-4 sm:grid-cols-2 list-none p-0 m-0">
                {contactReviews.map((review) => {
                  const badge =
                    REVIEW_STATUS_BADGE[review.status] ||
                    REVIEW_STATUS_BADGE.pending_emergency_review;
                  return (
                    <li
                      key={review.id}
                      className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 flex flex-col justify-between gap-4"
                    >
                      <div className="space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold ${badge.className}`}
                          >
                            {badge.label}
                          </span>
                          <span className="text-xs text-[var(--text-muted)]">
                            {formatDateTime(review.initiatedAt)}
                          </span>
                        </div>
                        <p className="text-base font-semibold text-[var(--text-primary)]">
                          Estate of {review.ownerName}
                        </p>
                        <p className="text-xs text-[var(--text-secondary)]">
                          {review.myResponse ? (
                            <span className="inline-flex items-center gap-1 text-emerald-300">
                              <ShieldCheck className="size-3.5" aria-hidden="true" />
                              You responded: {review.myResponse.responseType}
                            </span>
                          ) : (
                            "Awaiting your acknowledgement"
                          )}
                        </p>
                      </div>

                      <Link
                        to={`/emergency-review/${review.id}`}
                        className="inline-flex min-h-10 items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-[var(--accent-emerald-ink)] no-underline hover:bg-emerald-400"
                      >
                        <span>Open Contact Notice</span>
                        <ArrowRight className="size-4" aria-hidden="true" />
                      </Link>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
