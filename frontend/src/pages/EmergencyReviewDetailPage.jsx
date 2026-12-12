import { useCallback, useEffect, useId, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  ArrowLeft,
  Ban,
  CheckCircle2,
  Lock,
  MessageSquareCheck,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import ConfirmDialog from "../components/ConfirmDialog";
import RecentAuthCard from "../components/RecentAuthCard";
import StatusAlert from "../components/StatusAlert";
import { extractApiError } from "../services/api";
import {
  cancelEmergencyReview,
  fetchEmergencyReviewDetail,
  respondToEmergencyReview,
} from "../services/deadMansSwitchApiService";
import { formatDateTime } from "../utils/dateFormat";
import { ROLE_LABELS } from "../utils/trustedContactRoles";

const RESPONSE_OPTIONS = [
  {
    value: "acknowledged",
    label: "Acknowledge Notice — Confirmed receipt of emergency review alert",
  },
  {
    value: "status_note",
    label: "Provide Status Update — Record contact coordination note",
  },
  {
    value: "needs_assistance",
    label: "Flag Follow-Up Needed — Unable to verify owner's status",
  },
];

async function loadReviewDetail(reviewId, signal) {
  try {
    const res = await fetchEmergencyReviewDetail(reviewId, signal);
    return { data: res, error: "" };
  } catch (err) {
    if (signal?.aborted || err.name === "CanceledError") {
      return { data: null, error: "" };
    }
    const parsed = extractApiError(
      err,
      "Unable to open this emergency review."
    );
    return { data: null, error: parsed.message };
  }
}

/**
 * Role-isolated Emergency Review detail view supporting owner inspection & cancellation
 * and authorized trusted-contact acknowledgement (never granting vault/key access).
 */
export default function EmergencyReviewDetailPage() {
  const { reviewId } = useParams();
  const [payload, setPayload] = useState(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");

  const [reauthUntil, setReauthUntil] = useState(null);
  const [cancelReason, setCancelReason] = useState("");
  const [confirmCancelOpen, setConfirmCancelOpen] = useState(false);
  const [cancelBusy, setCancelBusy] = useState(false);

  const [responseType, setResponseType] = useState("acknowledged");
  const [responseNote, setResponseNote] = useState("");
  const [respondBusy, setRespondBusy] = useState(false);

  const [actionError, setActionError] = useState("");
  const [actionNotice, setActionNotice] = useState("");

  const cancelReasonId = useId();
  const responseNoteId = useId();

  const applyReviewDetail = useCallback((res) => {
    if (res.data) {
      setPayload(res.data);
      const existingResp = res.data.review?.myResponse;
      if (existingResp) {
        setResponseType(existingResp.responseType);
        setResponseNote(existingResp.note || "");
      }
    }
    setLoadError(res.error);
    setLoading(false);
  }, []);

  const refresh = useCallback(
    async (signal) => {
      const res = await loadReviewDetail(reviewId, signal);
      if (signal?.aborted) return;
      applyReviewDetail(res);
    },
    [reviewId, applyReviewDetail]
  );

  useEffect(() => {
    document.title = "Emergency Review Case | Digital Estate Planner";
    let active = true;
    const controller = new AbortController();
    loadReviewDetail(reviewId, controller.signal).then((res) => {
      if (!active || controller.signal.aborted) return;
      applyReviewDetail(res);
    });
    return () => {
      active = false;
      controller.abort();
    };
  }, [reviewId, applyReviewDetail]);

  async function handleOwnerCancel() {
    setCancelBusy(true);
    setActionError("");
    setActionNotice("");
    try {
      const res = await cancelEmergencyReview(reviewId, cancelReason.trim());
      setConfirmCancelOpen(false);
      setActionNotice(
        res?.message || "Emergency review cancelled and schedule reset."
      );
      await refresh();
    } catch (err) {
      const parsed = extractApiError(
        err,
        "Unable to cancel this emergency review."
      );
      setActionError(parsed.message);
      setConfirmCancelOpen(false);
    } finally {
      setCancelBusy(false);
    }
  }

  async function handleContactRespond(event) {
    event.preventDefault();
    setRespondBusy(true);
    setActionError("");
    setActionNotice("");

    try {
      const res = await respondToEmergencyReview(reviewId, {
        responseType,
        note: responseNote.trim(),
      });
      setActionNotice(
        res?.message || "Emergency review acknowledgement recorded."
      );
      await refresh();
    } catch (err) {
      const parsed = extractApiError(
        err,
        "Unable to submit emergency review response."
      );
      setActionError(parsed.message);
    } finally {
      setRespondBusy(false);
    }
  }

  const review = payload?.review;
  const isOwner = review?.viewerRole === "owner";

  return (
    <div className="mx-auto max-w-5xl space-y-6 px-4 py-10 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          to="/emergency-review"
          className="inline-flex min-h-10 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)] no-underline hover:border-emerald-400/70"
        >
          <ArrowLeft className="size-4" aria-hidden="true" />
          <span>Back to Emergency Reviews</span>
        </Link>

        {isOwner ? (
          <Link
            to="/dead-mans-switch"
            className="inline-flex min-h-10 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)] no-underline hover:border-emerald-400/70"
          >
            <span>Dead-Man&apos;s Switch Console</span>
          </Link>
        ) : null}
      </div>

      {loading ? (
        <div className="estate-card rounded-2xl p-6 text-sm text-[var(--text-secondary)]">
          Loading emergency review case...
        </div>
      ) : loadError ? (
        <StatusAlert variant="error" title="Access Unavailable" message={loadError} />
      ) : review ? (
        <div className="space-y-6">
          {actionError ? (
            <StatusAlert
              variant="error"
              title="Action Rejected"
              message={actionError}
            />
          ) : null}
          {actionNotice ? (
            <StatusAlert
              variant="success"
              title="Updated"
              message={actionNotice}
            />
          ) : null}

          <section className="estate-card rounded-2xl p-6 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-4">
              <div className="space-y-1">
                <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
                  {isOwner
                    ? "Owner Emergency Review View"
                    : "Designated Contact Emergency Notice"}
                </p>
                <h1 className="text-2xl font-bold text-[var(--text-primary)]">
                  {isOwner
                    ? "Controlled Emergency Review Case"
                    : `Emergency Notice — ${review.ownerName}`}
                </h1>
              </div>

              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${
                  review.status === "pending_emergency_review"
                    ? "border-rose-500/55 bg-rose-500/15 text-rose-200"
                    : review.status === "cancelled"
                      ? "border-emerald-500/45 bg-emerald-500/15 text-emerald-300"
                      : "border-slate-500/45 bg-slate-500/10 text-slate-300"
                }`}
              >
                <ShieldAlert className="size-4" aria-hidden="true" />
                {review.status.replace(/_/g, " ")}
              </span>
            </div>

            <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 flex items-start gap-3">
              <Lock className="mt-0.5 size-5 shrink-0 text-amber-300" aria-hidden="true" />
              <p className="text-xs sm:text-sm text-amber-100">
                <strong>Strict Vault Isolation:</strong> This emergency review{" "}
                <strong>does not grant access</strong> to encrypted vault assets,
                documents, credentials, or Shamir recovery shares. Vault secrets
                remain cryptographically sealed.
              </p>
            </div>

            <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                <dt className="text-xs font-medium text-[var(--text-muted)]">
                  Reason for Initiation
                </dt>
                <dd className="mt-1 text-xs sm:text-sm font-semibold text-[var(--text-primary)]">
                  {review.reason}
                </dd>
              </div>
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                <dt className="text-xs font-medium text-[var(--text-muted)]">
                  Missed Check-In Deadline
                </dt>
                <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
                  {formatDateTime(review.missedCheckInAt)}
                </dd>
              </div>
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                <dt className="text-xs font-medium text-[var(--text-muted)]">
                  Grace Period Expiry
                </dt>
                <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
                  {formatDateTime(review.gracePeriodExpiredAt)}
                </dd>
              </div>
            </dl>

            {review.status === "cancelled" ? (
              <StatusAlert
                variant="success"
                title="Emergency Review Cancelled"
                message={`Cancelled at ${formatDateTime(review.cancelledAt)}. ${review.cancellationReason || review.cancellationNotice || ""}`}
              />
            ) : null}
          </section>

          {isOwner ? (
            <>
              {review.status === "pending_emergency_review" ? (
                <>
                  <RecentAuthCard
                    confirmedUntil={reauthUntil}
                    onConfirmed={setReauthUntil}
                    description="Cancelling an active emergency review directly requires confirming your account password within the last 5 minutes."
                  />

                  <section className="estate-card rounded-2xl p-6 space-y-4">
                    <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                      Owner Recovery &amp; Cancellation
                    </h2>
                    <p className="text-sm text-[var(--text-secondary)]">
                      Cancelling immediately stops this review, halts pending
                      follow-up reminders, resets your Dead-Man&apos;s Switch
                      check-in timer, and sends a safety cancellation notice to
                      every contact previously alerted.
                    </p>

                    <div className="space-y-1.5">
                      <label
                        htmlFor={cancelReasonId}
                        className="block text-xs font-medium text-[var(--text-secondary)]"
                      >
                        Optional Cancellation Note (for audit log)
                      </label>
                      <input
                        id={cancelReasonId}
                        type="text"
                        maxLength={300}
                        value={cancelReason}
                        onChange={(e) => setCancelReason(e.target.value)}
                        placeholder="Example: Confirmed safe after traveling."
                        className="estate-input"
                      />
                    </div>

                    <button
                      type="button"
                      disabled={cancelBusy}
                      onClick={() => setConfirmCancelOpen(true)}
                      className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] hover:bg-emerald-400 disabled:opacity-60"
                    >
                      <Ban className="size-4" aria-hidden="true" />
                      <span>Cancel Emergency Review &amp; Confirm Safe</span>
                    </button>
                  </section>
                </>
              ) : null}

              <div className="grid gap-6 lg:grid-cols-2">
                <section className="estate-card rounded-2xl p-6 space-y-3">
                  <h2 className="text-base font-semibold text-[var(--text-primary)]">
                    Eligible Contacts Alerted ({(review.notifiedContacts || []).length})
                  </h2>
                  {(review.notifiedContacts || []).length === 0 ? (
                    <p className="text-xs text-[var(--text-secondary)]">
                      No emergency contacts were eligible at initiation.
                    </p>
                  ) : (
                    <ul className="space-y-2 list-none p-0 m-0">
                      {review.notifiedContacts.map((c) => (
                        <li
                          key={c.trustedContactId}
                          className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3 text-xs"
                        >
                          <div className="font-semibold text-[var(--text-primary)]">
                            {c.displayName}
                          </div>
                          <div className="text-[var(--text-muted)]">
                            {ROLE_LABELS[c.role] || c.role}
                            {c.relationship ? ` · ${c.relationship}` : ""}
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>

                <section className="estate-card rounded-2xl p-6 space-y-3">
                  <h2 className="text-base font-semibold text-[var(--text-primary)]">
                    Contact Acknowledgements ({(payload?.responses || []).length})
                  </h2>
                  {(payload?.responses || []).length === 0 ? (
                    <p className="text-xs text-[var(--text-secondary)]">
                      No contact responses recorded yet.
                    </p>
                  ) : (
                    <ul className="space-y-2 list-none p-0 m-0">
                      {payload.responses.map((resp) => (
                        <li
                          key={resp.id}
                          className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3 text-xs space-y-1"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold text-[var(--text-primary)]">
                              {resp.contactDisplayName}
                            </span>
                            <span className="text-emerald-300 capitalize">
                              {resp.responseType.replace(/_/g, " ")}
                            </span>
                          </div>
                          {resp.note ? (
                            <p className="text-[var(--text-secondary)]">
                              {resp.note}
                            </p>
                          ) : null}
                          <p className="text-[var(--text-muted)]">
                            {formatDateTime(resp.respondedAt)}
                          </p>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>
              </div>
            </>
          ) : (
            /* Authorized Trusted Contact View */
            <div className="space-y-6">
              {review.ownerInstructions ? (
                <section className="estate-card rounded-2xl p-6 space-y-2">
                  <h2 className="text-base font-semibold text-[var(--text-primary)]">
                    Owner&apos;s Emergency Review Instructions
                  </h2>
                  <p className="whitespace-pre-wrap text-sm text-[var(--text-secondary)]">
                    {review.ownerInstructions}
                  </p>
                </section>
              ) : null}

              <section className="estate-card rounded-2xl p-6 space-y-4">
                <div className="flex items-center gap-2">
                  <MessageSquareCheck
                    className="size-5 text-[var(--accent-emerald-bright)]"
                    aria-hidden="true"
                  />
                  <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                    Acknowledge Notification
                  </h2>
                </div>

                {review.myResponse ? (
                  <StatusAlert
                    variant="success"
                    title="Your Latest Response"
                    message={`Submitted (${review.myResponse.responseType.replace(/_/g, " ")}) on ${formatDateTime(review.myResponse.respondedAt)}.`}
                  />
                ) : null}

                {review.status !== "pending_emergency_review" ? (
                  <p className="text-sm text-[var(--text-secondary)]">
                    This emergency review is {review.status}; no further
                    contact responses can be submitted.
                  </p>
                ) : (
                  <form
                    onSubmit={handleContactRespond}
                    className="space-y-4"
                    noValidate
                  >
                    <fieldset className="space-y-2">
                      <legend className="text-xs font-medium text-[var(--text-secondary)]">
                        Response Type
                      </legend>
                      {RESPONSE_OPTIONS.map((opt) => (
                        <label
                          key={opt.value}
                          className={`flex cursor-pointer items-center gap-2.5 rounded-xl border p-3 text-xs font-medium ${
                            responseType === opt.value
                              ? "border-emerald-400 bg-emerald-500/10 text-[var(--text-primary)]"
                              : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)]"
                          }`}
                        >
                          <input
                            type="radio"
                            name="responseType"
                            checked={responseType === opt.value}
                            onChange={() => setResponseType(opt.value)}
                            className="size-4 accent-emerald-400"
                          />
                          <span>{opt.label}</span>
                        </label>
                      ))}
                    </fieldset>

                    <div className="space-y-1.5">
                      <label
                        htmlFor={responseNoteId}
                        className="block text-xs font-medium text-[var(--text-secondary)]"
                      >
                        Optional Note
                      </label>
                      <textarea
                        id={responseNoteId}
                        rows={2}
                        maxLength={500}
                        value={responseNote}
                        onChange={(e) => setResponseNote(e.target.value)}
                        placeholder="Record verification status or coordination notes."
                        className="estate-input"
                      />
                    </div>

                    <button
                      type="submit"
                      disabled={respondBusy}
                      className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] hover:bg-emerald-400 disabled:opacity-60"
                    >
                      {respondBusy ? (
                        <span>Saving Response...</span>
                      ) : (
                        <>
                          <CheckCircle2 className="size-4" aria-hidden="true" />
                          <span>
                            {review.myResponse
                              ? "Update Acknowledgement"
                              : "Submit Acknowledgement"}
                          </span>
                        </>
                      )}
                    </button>
                  </form>
                )}

                <p className="flex items-center gap-1.5 text-xs text-[var(--text-muted)]">
                  <ShieldCheck className="size-3.5 text-emerald-300" aria-hidden="true" />
                  <span>
                    Contacts cannot modify owner check-in settings or cancel this
                    review.
                  </span>
                </p>
              </section>
            </div>
          )}
        </div>
      ) : null}

      <ConfirmDialog
        open={confirmCancelOpen}
        busy={cancelBusy}
        title="Cancel Active Emergency Review?"
        description="This cancels the pending emergency review, notifies every contact who already received an emergency alert, and resets your Dead-Man's Switch deadline."
        confirmLabel="Cancel Emergency Review"
        onConfirm={handleOwnerCancel}
        onCancel={() => setConfirmCancelOpen(false)}
      />
    </div>
  );
}
