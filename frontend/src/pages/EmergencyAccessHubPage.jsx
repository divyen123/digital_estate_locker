import { useCallback, useEffect, useId, useState } from "react";
import { Link } from "react-router-dom";
import {
  ArrowRight,
  FileWarning,
  Send,
  Settings2,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import StatusAlert from "../components/StatusAlert";
import { extractApiError } from "../services/api";
import {
  createEmergencyAccessRequest,
  fetchEmergencyRequests,
} from "../services/emergencyAccessApiService";
import { formatDateTime } from "../utils/dateFormat";

const STATUS_BADGE = {
  pending_review: {
    label: "Pending Verification & Quorum",
    className: "border-amber-400/55 bg-amber-500/15 text-amber-200",
  },
  waiting_period: {
    label: "Mandatory Waiting Period",
    className: "border-sky-400/55 bg-sky-500/15 text-sky-200",
  },
  recovery_authorized: {
    label: "Recovery Authorized",
    className: "border-emerald-400/55 bg-emerald-500/15 text-emerald-300",
  },
  rejected: {
    label: "Rejected",
    className: "border-rose-400/55 bg-rose-500/15 text-rose-200",
  },
  disputed: {
    label: "Disputed / Flagged",
    className: "border-rose-500/65 bg-rose-500/20 text-rose-200",
  },
  cancelled: {
    label: "Cancelled by Owner",
    className: "border-slate-500/55 bg-slate-500/15 text-slate-300",
  },
};

function generateClientIdempotencyKey() {
  const bytes = crypto.getRandomValues(new Uint8Array(12));
  return `req_${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

async function loadEmergencyHub(signal) {
  try {
    const res = await fetchEmergencyRequests(signal);
    return { data: res, error: "" };
  } catch (err) {
    if (signal?.aborted || err.name === "CanceledError") {
      return { data: null, error: "" };
    }
    const parsed = extractApiError(
      err,
      "Unable to load emergency access requests."
    );
    return { data: null, error: parsed.message };
  }
}

/**
 * Unified Phase 7 Emergency Access Hub showing owner incoming/historical requests
 * and allowing eligible emergency contacts to initiate new requests or review pending cases.
 */
export default function EmergencyAccessHubPage() {
  const [payload, setPayload] = useState(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");

  const [selectedOwnerId, setSelectedOwnerId] = useState("");
  const [claimedEmergencyType, setClaimedEmergencyType] = useState("incapacity");
  const [reason, setReason] = useState("");
  const [supportingInfo, setSupportingInfo] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const [submitNotice, setSubmitNotice] = useState("");

  const ownerSelectId = useId();
  const typeSelectId = useId();
  const reasonId = useId();
  const supportingId = useId();

  const refreshHub = useCallback(async () => {
    const res = await loadEmergencyHub();
    if (res.data) {
      setPayload(res.data);
      const estates = res.data.eligibleOwnerEstates || [];
      setSelectedOwnerId((prev) =>
        prev || (estates[0]?.ownerUserId ? estates[0].ownerUserId : "")
      );
    }
    if (res.error) setLoadError(res.error);
    setLoading(false);
  }, []);

  useEffect(() => {
    document.title = "Emergency Access & Inheritance | Digital Estate Planner";
    let active = true;
    const controller = new AbortController();

    loadEmergencyHub(controller.signal).then((res) => {
      if (!active || controller.signal.aborted) return;
      if (res.data) {
        setPayload(res.data);
        const estates = res.data.eligibleOwnerEstates || [];
        if (estates[0]?.ownerUserId) {
          setSelectedOwnerId(estates[0].ownerUserId);
        }
      }
      setLoadError(res.error);
      setLoading(false);
    });

    return () => {
      active = false;
      controller.abort();
    };
  }, []);

  async function handleSubmitRequest(event) {
    event.preventDefault();
    setSubmitError("");
    setSubmitNotice("");

    if (!selectedOwnerId) {
      setSubmitError("Select an estate that designated you for emergency access.");
      return;
    }

    setSubmitting(true);
    try {
      const res = await createEmergencyAccessRequest({
        ownerUserId: selectedOwnerId,
        claimedEmergencyType,
        reason,
        supportingInfo,
        idempotencyKey: generateClientIdempotencyKey(),
      });
      setReason("");
      setSupportingInfo("");
      setSubmitNotice(
        res?.message || "Emergency access request submitted cleanly."
      );
      await refreshHub();
    } catch (err) {
      const parsed = extractApiError(
        err,
        "Unable to submit emergency access request."
      );
      setSubmitError(parsed.message);
    } finally {
      setSubmitting(false);
    }
  }

  const ownerRequests = payload?.ownerRequests || [];
  const contactRequests = payload?.contactRequests || [];
  const eligibleEstates = payload?.eligibleOwnerEstates || [];
  const pendingOwnerCount = ownerRequests.filter((r) =>
    ["pending_review", "waiting_period", "recovery_authorized"].includes(
      r.status
    )
  ).length;

  return (
    <div className="mx-auto max-w-6xl space-y-8 px-4 py-10 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Phase 7 · Controlled Emergency Access &amp; Inheritance
          </p>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">
            Emergency Access Requests &amp; Recovery
          </h1>
          <p className="max-w-[68ch] text-sm text-[var(--text-secondary)]">
            Manage emergency access requests against your estate, or initiate and
            review multi-party requests for estates where you are an active eligible
            trusted contact.
          </p>
        </div>

        <Link
          to="/emergency-access/settings"
          className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-4 py-2 text-sm font-semibold text-[var(--accent-emerald-ink)] no-underline transition-colors hover:bg-[#34d399]"
        >
          <Settings2 className="size-4" aria-hidden="true" />
          <span>Emergency Access Policy</span>
        </Link>
      </div>

      {payload?.legalNotice ? (
        <StatusAlert
          variant="info"
          title="Multi-Stage Safeguarding Enforced"
          message={payload.legalNotice}
        />
      ) : null}

      {loadError ? (
        <StatusAlert variant="error" title="Unavailable" message={loadError} />
      ) : null}

      {loading ? (
        <div className="estate-card rounded-2xl p-6 text-sm text-[var(--text-secondary)]">
          Loading emergency access requests and estate eligibility...
        </div>
      ) : (
        <div className="space-y-8">
          {/* Owner Section */}
          <section className="estate-card rounded-2xl p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-4">
              <div className="flex items-center gap-2.5">
                <ShieldCheck
                  className="size-5 text-[var(--accent-emerald-bright)]"
                  aria-hidden="true"
                />
                <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                  Requests Against Your Estate ({ownerRequests.length})
                </h2>
              </div>
              {pendingOwnerCount > 0 ? (
                <span className="rounded-full border border-rose-500/50 bg-rose-500/15 px-3 py-1 text-xs font-semibold text-rose-200">
                  {pendingOwnerCount} Active Request(s) — Cancel Anytime If Safe
                </span>
              ) : null}
            </div>

            {ownerRequests.length === 0 ? (
              <p className="text-sm text-[var(--text-secondary)]">
                No emergency access requests have been filed against your estate.
                Configure eligible contacts, verification, waiting period, and
                category exclusions inside{" "}
                <Link
                  to="/emergency-access/settings"
                  className="font-semibold text-[var(--accent-emerald-bright)] underline"
                >
                  Emergency Access Settings
                </Link>
                .
              </p>
            ) : (
              <div className="space-y-3">
                {ownerRequests.map((reqItem) => {
                  const badge =
                    STATUS_BADGE[reqItem.status] || STATUS_BADGE.pending_review;
                  return (
                    <article
                      key={reqItem.id}
                      className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4"
                    >
                      <div className="space-y-1 text-xs">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold capitalize text-[var(--text-primary)]">
                            {reqItem.claimedEmergencyType} Request by{" "}
                            {reqItem.requesterName || "Trusted Contact"}
                          </span>
                          <span
                            className={`rounded-full border px-2.5 py-0.5 font-medium ${badge.className}`}
                          >
                            {badge.label}
                          </span>
                        </div>
                        <p className="text-[var(--text-secondary)]">
                          Verification: <strong>{reqItem.verification?.status}</strong> ·
                          Approvals: <strong>{reqItem.approvalsCount}/{reqItem.requiredApprovalThreshold}</strong> ·
                          Submitted: {formatDateTime(reqItem.createdAt)}
                        </p>
                      </div>

                      <Link
                        to={`/emergency-access/requests/${reqItem.id}`}
                        className="inline-flex min-h-10 items-center gap-1.5 rounded-xl border border-[var(--border-control)] bg-[#070b14]/60 px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)] no-underline hover:border-emerald-400/70"
                      >
                        <span>Inspect / Cancel</span>
                        <ArrowRight className="size-3.5" aria-hidden="true" />
                      </Link>
                    </article>
                  );
                })}
              </div>
            )}
          </section>

          {/* Trusted Contact Section: Initiate Request */}
          <section className="estate-card rounded-2xl p-6 space-y-5">
            <div className="flex items-center gap-2.5 border-b border-[var(--border-subtle)] pb-4">
              <FileWarning
                className="size-5 text-amber-300"
                aria-hidden="true"
              />
              <div>
                <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                  Submit Emergency Access Request (Trusted Contact)
                </h2>
                <p className="text-xs text-[var(--text-secondary)]">
                  Submitting a request notifies the owner immediately and starts
                  independent verification and multi-party approval. You cannot
                  approve or verify your own request.
                </p>
              </div>
            </div>

            {eligibleEstates.length === 0 ? (
              <p className="text-sm text-[var(--text-muted)]">
                No estate currently has Emergency Access enabled with your account
                designated as an eligible contact.
              </p>
            ) : (
              <form onSubmit={handleSubmitRequest} className="space-y-4">
                <div className="grid gap-4 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <label
                      htmlFor={ownerSelectId}
                      className="block text-sm font-medium text-[var(--text-primary)]"
                    >
                      Target Estate
                    </label>
                    <select
                      id={ownerSelectId}
                      value={selectedOwnerId}
                      onChange={(e) => setSelectedOwnerId(e.target.value)}
                      className="w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-primary)]"
                    >
                      {eligibleEstates.map((est) => (
                        <option key={est.ownerUserId} value={est.ownerUserId}>
                          {est.ownerName} ({est.approvalThreshold} approvals ·{" "}
                          {est.waitingPeriodDays}d wait)
                          {est.hasActiveRequest ? " [Active Request Exists]" : ""}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="space-y-1.5">
                    <label
                      htmlFor={typeSelectId}
                      className="block text-sm font-medium text-[var(--text-primary)]"
                    >
                      Claimed Emergency Situation
                    </label>
                    <select
                      id={typeSelectId}
                      value={claimedEmergencyType}
                      onChange={(e) => setClaimedEmergencyType(e.target.value)}
                      className="w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-primary)]"
                    >
                      <option value="incapacity">
                        Long-Term Incapacitation (Medical / Unreachable)
                      </option>
                      <option value="death">Unexpected Death / Bereavement</option>
                    </select>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor={reasonId}
                    className="block text-sm font-medium text-[var(--text-primary)]"
                  >
                    Reason for Emergency Access Request
                  </label>
                  <textarea
                    id={reasonId}
                    required
                    minLength={10}
                    maxLength={1000}
                    rows={3}
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    placeholder="Explain clearly why emergency access is necessary and which estate responsibilities need attention."
                    className="w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-primary)]"
                  />
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor={supportingId}
                    className="block text-sm font-medium text-[var(--text-primary)]"
                  >
                    Supporting Verification Reference (Optional)
                  </label>
                  <textarea
                    id={supportingId}
                    maxLength={1500}
                    rows={2}
                    value={supportingInfo}
                    onChange={(e) => setSupportingInfo(e.target.value)}
                    placeholder="Optional reference details for the independent reviewer (e.g., family executor contact or case reference). Note: this does not verify automatically."
                    className="w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-primary)]"
                  />
                </div>

                {submitError ? (
                  <StatusAlert
                    variant="error"
                    title="Request Not Accepted"
                    message={submitError}
                  />
                ) : null}
                {submitNotice ? (
                  <StatusAlert
                    variant="success"
                    title="Request Submitted"
                    message={submitNotice}
                  />
                ) : null}

                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={submitting}
                    className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-[#34d399] disabled:opacity-60"
                  >
                    <Send className="size-4" aria-hidden="true" />
                    <span>
                      {submitting
                        ? "Submitting Request..."
                        : "Submit Emergency Request"}
                    </span>
                  </button>
                </div>
              </form>
            )}
          </section>

          {/* Contact Section: Requests You Participate In */}
          <section className="estate-card rounded-2xl p-6 space-y-4">
            <div className="flex items-center gap-2.5 border-b border-[var(--border-subtle)] pb-4">
              <ShieldAlert className="size-5 text-sky-300" aria-hidden="true" />
              <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                Incoming Contact Emergency Requests ({contactRequests.length})
              </h2>
            </div>

            {contactRequests.length === 0 ? (
              <p className="text-sm text-[var(--text-muted)]">
                No emergency access requests from estates that trust you.
              </p>
            ) : (
              <div className="space-y-3">
                {contactRequests.map((reqItem) => {
                  const badge =
                    STATUS_BADGE[reqItem.status] || STATUS_BADGE.pending_review;
                  return (
                    <article
                      key={reqItem.id}
                      className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4"
                    >
                      <div className="space-y-1 text-xs">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold text-[var(--text-primary)]">
                            {reqItem.ownerName || "Estate Owner"} ·{" "}
                            <span className="capitalize">
                              {reqItem.claimedEmergencyType}
                            </span>{" "}
                            Request
                          </span>
                          <span
                            className={`rounded-full border px-2.5 py-0.5 font-medium ${badge.className}`}
                          >
                            {badge.label}
                          </span>
                        </div>
                        <p className="text-[var(--text-secondary)]">
                          Requester: {reqItem.requesterName || "Contact"} ·
                          Verification: <strong>{reqItem.verification?.status}</strong> ·
                          Approvals: <strong>{reqItem.approvalsCount}/{reqItem.requiredApprovalThreshold}</strong> ·
                          {formatDateTime(reqItem.createdAt)}
                        </p>
                      </div>

                      <Link
                        to={`/emergency-access/requests/${reqItem.id}`}
                        className="inline-flex min-h-10 items-center gap-1.5 rounded-xl border border-emerald-400/50 bg-emerald-500/15 px-3.5 py-2 text-xs font-semibold text-emerald-200 no-underline hover:bg-emerald-500/25"
                      >
                        <span>Open Governance &amp; Recovery</span>
                        <ArrowRight className="size-3.5" aria-hidden="true" />
                      </Link>
                    </article>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
