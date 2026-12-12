import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  ShieldAlert,
  TimerReset,
} from "lucide-react";
import StatusAlert from "./StatusAlert";
import { extractApiError } from "../services/api";
import {
  fetchDeadMansSwitchStatus,
  submitOwnerCheckIn,
} from "../services/deadMansSwitchApiService";
import { formatCountdownFromUtc, formatDateTime } from "../utils/dateFormat";

function generateCheckInIdempotencyKey() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `chk_${crypto.randomUUID()}`;
  }
  return `chk_${Date.now()}_${Math.random().toString(16).slice(2)}`;
}

const STATUS_BADGES = {
  disabled: {
    label: "Inactive",
    className: "border-slate-500/45 bg-slate-500/10 text-slate-300",
  },
  active: {
    label: "Active Monitoring",
    className: "border-emerald-500/45 bg-emerald-500/15 text-emerald-300",
  },
  grace_period: {
    label: "Grace Period Active",
    className: "border-amber-500/55 bg-amber-500/15 text-amber-200",
  },
  pending_emergency_review: {
    label: "Pending Emergency Review",
    className: "border-rose-500/55 bg-rose-500/15 text-rose-200",
  },
};

async function loadStatusData(signal) {
  try {
    const res = await fetchDeadMansSwitchStatus(signal);
    return { data: res, error: "" };
  } catch (err) {
    if (signal?.aborted || err.name === "CanceledError") {
      return { data: null, error: "" };
    }
    const parsed = extractApiError(
      err,
      "Unable to load Dead-Man's Switch check-in status."
    );
    return { data: null, error: parsed.message };
  }
}

/**
 * Dashboard Dead-Man's Switch posture widget displaying real backend schedule data
 * and one-click authenticated safety check-in.
 */
export default function DeadMansSwitchDashboardCard() {
  const [statusData, setStatusData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [checkInBusy, setCheckInBusy] = useState(false);
  const [checkInError, setCheckInError] = useState("");
  const [checkInMessage, setCheckInMessage] = useState("");
  const [nowMs, setNowMs] = useState(() => Date.now());

  const applyStatusResult = useCallback((res) => {
    if (res.data) {
      setStatusData(res.data);
      setNowMs(Date.now());
    }
    setLoadError(res.error);
    setLoading(false);
  }, []);

  useEffect(() => {
    let active = true;
    const controller = new AbortController();

    loadStatusData(controller.signal).then((res) => {
      if (!active || controller.signal.aborted) return;
      applyStatusResult(res);
    });

    const timer = setInterval(() => {
      setNowMs(Date.now());
    }, 60_000);

    return () => {
      active = false;
      controller.abort();
      clearInterval(timer);
    };
  }, [applyStatusResult]);

  async function handleQuickCheckIn() {
    setCheckInBusy(true);
    setCheckInError("");
    setCheckInMessage("");

    try {
      const res = await submitOwnerCheckIn(generateCheckInIdempotencyKey());
      setStatusData((prev) => ({
        ...(prev || {}),
        configuration: res.configuration,
        activeMissedEvent: null,
        activeReview: null,
      }));
      setNowMs(Date.now());
      setCheckInMessage(res.message || "Safety check-in confirmed.");
    } catch (err) {
      const parsed = extractApiError(
        err,
        "Unable to confirm check-in at this time."
      );
      setCheckInError(parsed.message);
    } finally {
      setCheckInBusy(false);
    }
  }

  const config = statusData?.configuration;
  const badge =
    STATUS_BADGES[config?.status || "disabled"] || STATUS_BADGES.disabled;

  return (
    <section
      aria-labelledby="dms-dashboard-heading"
      className="estate-card rounded-2xl p-6 space-y-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-4">
        <div className="space-y-1">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Phase 6 · Dead-Man&apos;s Switch &amp; Check-Ins
          </p>
          <div className="flex flex-wrap items-center gap-2.5">
            <h2
              id="dms-dashboard-heading"
              className="text-lg font-semibold text-[var(--text-primary)]"
            >
              Periodic Liveness Check-In &amp; Emergency Continuity
            </h2>
            {!loading && config ? (
              <span
                className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${badge.className}`}
              >
                {badge.label}
              </span>
            ) : null}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {config?.enabled ? (
            <button
              type="button"
              disabled={checkInBusy}
              onClick={handleQuickCheckIn}
              className="inline-flex min-h-10 items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-emerald-400 disabled:opacity-60"
            >
              <CheckCircle2 className="size-4" aria-hidden="true" />
              <span>
                {checkInBusy ? "Recording Check-In..." : "I'm Safe – Check In Now"}
              </span>
            </button>
          ) : null}
          <Link
            to="/dead-mans-switch"
            className="inline-flex min-h-10 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70"
          >
            <TimerReset className="size-4" aria-hidden="true" />
            <span>Configure Check-Ins</span>
          </Link>
          {config?.status === "pending_emergency_review" ||
          statusData?.activeReview ? (
            <Link
              to="/emergency-review"
              className="inline-flex min-h-10 items-center gap-2 rounded-xl border border-rose-400/55 bg-rose-500/15 px-4 py-2 text-xs font-semibold text-rose-200 no-underline transition-colors hover:bg-rose-500/25"
            >
              <ShieldAlert className="size-4" aria-hidden="true" />
              <span>Review Active Case</span>
            </Link>
          ) : null}
        </div>
      </div>

      {loadError ? (
        <StatusAlert variant="error" title="Status Unavailable" message={loadError} />
      ) : null}
      {checkInError ? (
        <StatusAlert variant="error" title="Check-In Rejected" message={checkInError} />
      ) : null}
      {checkInMessage ? (
        <StatusAlert variant="success" title="Check-In Recorded" message={checkInMessage} />
      ) : null}

      {config?.status === "grace_period" ? (
        <StatusAlert
          variant="info"
          title="Missed Check-In — Grace Period Active"
          message={`Your scheduled deadline (${formatDateTime(config.missedCheckInAt)}) passed. Confirm "I'm Safe – Check In Now" before ${formatDateTime(config.gracePeriodEndsAt)} (${formatCountdownFromUtc(config.gracePeriodEndsAt, nowMs)}) to prevent initiating an emergency review.`}
        />
      ) : null}

      {config?.status === "pending_emergency_review" ? (
        <StatusAlert
          variant="error"
          title="Controlled Emergency Review Initiated"
          message="Your grace period elapsed and eligible emergency contacts were alerted. Your encrypted vault and Shamir shares remain sealed. Confirm I'm Safe or cancel from Emergency Review anytime."
        />
      ) : null}

      {loading ? (
        <p className="text-sm text-[var(--text-secondary)]">
          Loading Dead-Man&apos;s Switch posture...
        </p>
      ) : config ? (
        <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs font-medium text-[var(--text-muted)]">
              Check-In Schedule
            </dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              {config.enabled
                ? `Every ${config.checkInIntervalDays} days (${config.gracePeriodDays}d grace)`
                : "Disabled"}
            </dd>
          </div>
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="text-xs font-medium text-[var(--text-muted)]">
              Last Successful Check-In
            </dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              {formatDateTime(config.lastCheckInAt)}
            </dd>
          </div>
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="flex items-center gap-1.5 text-xs font-medium text-[var(--text-muted)]">
              <Clock className="size-3.5" aria-hidden="true" />
              <span>
                {config.status === "grace_period"
                  ? "Grace Period Expiry"
                  : "Next Scheduled Check-In"}
              </span>
            </dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--accent-emerald-bright)]">
              {config.enabled
                ? config.status === "grace_period"
                  ? `${formatDateTime(config.gracePeriodEndsAt)} (${formatCountdownFromUtc(config.gracePeriodEndsAt, nowMs)})`
                  : config.status === "pending_emergency_review"
                    ? "Paused (Review Active)"
                    : `${formatDateTime(config.nextCheckInDueAt)} (${formatCountdownFromUtc(config.nextCheckInDueAt, nowMs)})`
                : "Not scheduled"}
            </dd>
          </div>
          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
            <dt className="flex items-center gap-1.5 text-xs font-medium text-[var(--text-muted)]">
              <AlertTriangle className="size-3.5 text-amber-300" aria-hidden="true" />
              <span>Emergency Alert Recipients</span>
            </dt>
            <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              {statusData?.eligibleEmergencyContactCount ?? 0} verified contact(s) ·
              No automatic key release
            </dd>
          </div>
        </dl>
      ) : null}
    </section>
  );
}
