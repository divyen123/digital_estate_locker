import { useCallback, useEffect, useId, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  Clock,
  History,
  Mail,
  Power,
  PowerOff,
  Save,
  ShieldAlert,
  ShieldCheck,
  TimerReset,
  Users,
} from "lucide-react";
import ConfirmDialog from "../components/ConfirmDialog";
import RecentAuthCard from "../components/RecentAuthCard";
import StatusAlert from "../components/StatusAlert";
import { extractApiError } from "../services/api";
import {
  disableDeadMansSwitch,
  enableDeadMansSwitch,
  fetchDeadMansSwitchOverview,
  submitOwnerCheckIn,
  updateDeadMansSwitchSettings,
} from "../services/deadMansSwitchApiService";
import { formatCountdownFromUtc, formatDateTime } from "../utils/dateFormat";
import { ROLE_LABELS } from "../utils/trustedContactRoles";

const INTERVAL_OPTIONS = [
  { value: 7, label: "Every 7 days" },
  { value: 14, label: "Every 14 days" },
  { value: 30, label: "Every 30 days (Default)" },
  { value: 60, label: "Every 60 days" },
  { value: 90, label: "Every 90 days" },
];

const GRACE_OPTIONS = [
  { value: 7, label: "7 days" },
  { value: 14, label: "14 days (Default)" },
  { value: 30, label: "30 days" },
];

const REMINDER_OFFSET_OPTIONS = [
  { value: 7, label: "7 days before deadline" },
  { value: 3, label: "3 days before deadline" },
  { value: 1, label: "1 day before deadline" },
  { value: 0, label: "On due date (within 24h)" },
];

const GRACE_CADENCE_OPTIONS = [
  { value: 1, label: "Daily follow-up during grace period" },
  { value: 3, label: "Every 3 days during grace period (Default)" },
  { value: 7, label: "Every 7 days during grace period" },
  { value: 0, label: "Initial missed notice + final 24h alert only" },
];

const SWITCH_STAGE_COPY = {
  disabled: {
    badge: "Disabled",
    badgeClass: "border-slate-500/45 bg-slate-500/10 text-slate-300",
    summary:
      "Periodic liveness check-ins are turned off. Enable whenever you want automated check-in reminders and emergency review detection.",
  },
  active: {
    badge: "Active · Scheduled",
    badgeClass: "border-emerald-500/45 bg-emerald-500/15 text-emerald-300",
    summary:
      "Your safety schedule is active. Reminders notify you ahead of your deadline; your grace period starts only if a check-in is missed.",
  },
  grace_period: {
    badge: "Grace Period Active",
    badgeClass: "border-amber-500/55 bg-amber-500/15 text-amber-200",
    summary:
      "Your check-in deadline passed. No contacts have been notified for an emergency review yet—confirm 'I'm Safe' before grace expiry.",
  },
  pending_emergency_review: {
    badge: "Pending Emergency Review",
    badgeClass: "border-rose-500/55 bg-rose-500/15 text-rose-200",
    summary:
      "Your grace period elapsed and designated emergency contacts received an alert. Vault contents and Shamir key shares remain locked and unreleased.",
  },
};

function generateIdempotencyKey() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `chk_${crypto.randomUUID()}`;
  }
  return `chk_${Date.now()}_${Math.random().toString(16).slice(2)}`;
}

async function loadWorkspace(signal) {
  try {
    const res = await fetchDeadMansSwitchOverview(signal);
    return { data: res, error: "" };
  } catch (err) {
    if (signal?.aborted || err.name === "CanceledError") {
      return { data: null, error: "" };
    }
    const parsed = extractApiError(
      err,
      "Unable to load Dead-Man's Switch configuration."
    );
    return { data: null, error: parsed.message };
  }
}

/**
 * Dead-Man's Switch configuration, live safety check-in console, reminder & grace policy
 * editor, eligible contact boundary inspection, and audit/notification history.
 */
export default function DeadMansSwitchPage() {
  const [overview, setOverview] = useState(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [nowMs, setNowMs] = useState(() => Date.now());

  const [form, setForm] = useState({
    checkInIntervalDays: 30,
    gracePeriodDays: 14,
    reminderDaysBefore: [3, 1, 0],
    emailEnabled: true,
    graceReminderCadenceDays: 3,
    emergencyInstructions: "",
  });

  const [reauthUntil, setReauthUntil] = useState(null);
  const [toggleBusy, setToggleBusy] = useState(false);
  const [saveBusy, setSaveBusy] = useState(false);
  const [checkInBusy, setCheckInBusy] = useState(false);
  const [confirmDisableOpen, setConfirmDisableOpen] = useState(false);

  const [actionError, setActionError] = useState("");
  const [actionSuccess, setActionSuccess] = useState("");

  const cadenceId = useId();
  const instructionsId = useId();

  const applyConfigToForm = useCallback((cfg) => {
    if (!cfg) return;
    setForm({
      checkInIntervalDays: cfg.checkInIntervalDays ?? 30,
      gracePeriodDays: cfg.gracePeriodDays ?? 14,
      reminderDaysBefore: Array.isArray(cfg.reminderDaysBefore)
        ? cfg.reminderDaysBefore
        : [3, 1, 0],
      emailEnabled: Boolean(cfg.notificationPreferences?.email ?? true),
      graceReminderCadenceDays:
        cfg.notificationPreferences?.graceReminderCadenceDays ?? 3,
      emergencyInstructions: cfg.emergencyInstructions || "",
    });
  }, []);

  const applyWorkspaceResult = useCallback(
    (res) => {
      if (res.data) {
        setOverview(res.data);
        applyConfigToForm(res.data.configuration);
        setNowMs(Date.now());
      }
      setLoadError(res.error);
      setLoading(false);
    },
    [applyConfigToForm]
  );

  const refreshAll = useCallback(
    async (signal) => {
      const res = await loadWorkspace(signal);
      if (signal?.aborted) return;
      applyWorkspaceResult(res);
    },
    [applyWorkspaceResult]
  );

  useEffect(() => {
    document.title =
      "Dead-Man's Switch & Check-Ins | Digital Estate Planner";
    let active = true;
    const controller = new AbortController();

    loadWorkspace(controller.signal).then((res) => {
      if (!active || controller.signal.aborted) return;
      applyWorkspaceResult(res);
    });

    const timer = setInterval(() => {
      setNowMs(Date.now());
    }, 60_000);

    return () => {
      active = false;
      controller.abort();
      clearInterval(timer);
    };
  }, [applyWorkspaceResult]);

  function handleToggleReminderDay(day) {
    setForm((prev) => {
      const exists = prev.reminderDaysBefore.includes(day);
      const next = exists
        ? prev.reminderDaysBefore.filter((d) => d !== day)
        : [...prev.reminderDaysBefore, day];
      return {
        ...prev,
        reminderDaysBefore: next.sort((a, b) => b - a),
      };
    });
  }

  async function handleEnable() {
    setToggleBusy(true);
    setActionError("");
    setActionSuccess("");
    try {
      const res = await enableDeadMansSwitch();
      setActionSuccess(res?.message || "Dead-Man's Switch enabled.");
      await refreshAll();
    } catch (err) {
      const parsed = extractApiError(err, "Unable to enable Dead-Man's Switch.");
      setActionError(parsed.message);
    } finally {
      setToggleBusy(false);
    }
  }

  async function handleConfirmDisable() {
    setToggleBusy(true);
    setActionError("");
    setActionSuccess("");
    try {
      const res = await disableDeadMansSwitch();
      setConfirmDisableOpen(false);
      setActionSuccess(res?.message || "Dead-Man's Switch disabled.");
      await refreshAll();
    } catch (err) {
      const parsed = extractApiError(err, "Unable to disable Dead-Man's Switch.");
      setActionError(parsed.message);
      setConfirmDisableOpen(false);
    } finally {
      setToggleBusy(false);
    }
  }

  async function handleSaveSettings(event) {
    event.preventDefault();
    setSaveBusy(true);
    setActionError("");
    setActionSuccess("");

    try {
      const res = await updateDeadMansSwitchSettings({
        checkInIntervalDays: Number(form.checkInIntervalDays),
        gracePeriodDays: Number(form.gracePeriodDays),
        reminderDaysBefore: form.reminderDaysBefore,
        notificationPreferences: {
          email: Boolean(form.emailEnabled),
          graceReminderCadenceDays: Number(form.graceReminderCadenceDays),
        },
        emergencyInstructions: form.emergencyInstructions.trim(),
      });
      setActionSuccess(res?.message || "Check-in policy saved.");
      await refreshAll();
    } catch (err) {
      const parsed = extractApiError(
        err,
        "Unable to save Dead-Man's Switch settings."
      );
      setActionError(parsed.message);
    } finally {
      setSaveBusy(false);
    }
  }

  async function handleCheckIn() {
    setCheckInBusy(true);
    setActionError("");
    setActionSuccess("");

    try {
      const res = await submitOwnerCheckIn(generateIdempotencyKey());
      setActionSuccess(
        res?.message || "Check-in confirmed and next deadline scheduled."
      );
      await refreshAll();
    } catch (err) {
      const parsed = extractApiError(err, "Unable to record safety check-in.");
      setActionError(parsed.message);
    } finally {
      setCheckInBusy(false);
    }
  }

  const config = overview?.configuration;
  const stageMeta =
    SWITCH_STAGE_COPY[config?.status || "disabled"] ||
    SWITCH_STAGE_COPY.disabled;

  return (
    <div className="mx-auto max-w-6xl space-y-8 px-4 py-10 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Phase 6 · Emergency Continuity &amp; Liveness Monitoring
          </p>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">
            Dead-Man&apos;s Switch &amp; Periodic Check-Ins
          </h1>
          <p className="max-w-[66ch] text-sm text-[var(--text-secondary)]">
            Schedule recurring safety check-ins and a grace period. If you
            remain unreachable, eligible emergency contacts receive an emergency
            review alert—never your vault keys, assets, or Shamir shares.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Link
            to="/emergency-review"
            className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] no-underline hover:border-emerald-400/70"
          >
            <ShieldAlert className="size-4" aria-hidden="true" />
            <span>Emergency Reviews</span>
          </Link>
          <Link
            to="/contacts"
            className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] no-underline hover:border-emerald-400/70"
          >
            <Users className="size-4" aria-hidden="true" />
            <span>Manage Contacts</span>
          </Link>
        </div>
      </div>

      <StatusAlert
        variant="info"
        title="Security Boundary: Emergency Detection Only (Zero Key Release)"
        message="Enabling Dead-Man's Switch or missing a scheduled check-in NEVER decrypts your Digital Asset Vault, NEVER reconstructs your Vault Master Key, and NEVER automatically transmits Shamir key shares."
      />

      {loadError ? (
        <StatusAlert variant="error" title="Unavailable" message={loadError} />
      ) : null}
      {actionError ? (
        <StatusAlert variant="error" title="Action Failed" message={actionError} />
      ) : null}
      {actionSuccess ? (
        <StatusAlert variant="success" title="Confirmed" message={actionSuccess} />
      ) : null}

      {loading ? (
        <div className="estate-card rounded-2xl p-6 text-sm text-[var(--text-secondary)]">
          Loading Dead-Man&apos;s Switch configuration...
        </div>
      ) : config ? (
        <>
          {/* Live Status & Check-In Panel */}
          <section className="estate-card rounded-2xl p-6 space-y-5">
            <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-4">
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-2.5">
                  <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                    Current Switch Status
                  </h2>
                  <span
                    className={`inline-flex items-center rounded-full border px-3 py-0.5 text-xs font-semibold ${stageMeta.badgeClass}`}
                  >
                    {stageMeta.badge}
                  </span>
                </div>
                <p className="max-w-[65ch] text-xs sm:text-sm text-[var(--text-secondary)]">
                  {stageMeta.summary}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2.5">
                {config.enabled ? (
                  <>
                    <button
                      type="button"
                      disabled={checkInBusy}
                      onClick={handleCheckIn}
                      className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] hover:bg-emerald-400 disabled:opacity-60"
                    >
                      <CheckCircle2 className="size-4" aria-hidden="true" />
                      <span>
                        {checkInBusy
                          ? "Confirming..."
                          : "I'm Safe – Check In Now"}
                      </span>
                    </button>
                    <button
                      type="button"
                      disabled={toggleBusy}
                      onClick={() => setConfirmDisableOpen(true)}
                      className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-rose-500/45 bg-rose-500/10 px-4 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-500/20 disabled:opacity-60"
                    >
                      <PowerOff className="size-4" aria-hidden="true" />
                      <span>Disable Switch</span>
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    disabled={toggleBusy}
                    onClick={handleEnable}
                    className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] hover:bg-emerald-400 disabled:opacity-60"
                  >
                    <Power className="size-4" aria-hidden="true" />
                    <span>
                      {toggleBusy ? "Enabling..." : "Enable Dead-Man's Switch"}
                    </span>
                  </button>
                )}
              </div>
            </div>

            {overview?.activeReview ? (
              <div className="rounded-xl border border-rose-500/50 bg-rose-950/30 p-4 flex flex-wrap items-center justify-between gap-4">
                <div className="space-y-1">
                  <p className="text-sm font-semibold text-rose-100">
                    Active Emergency Review In Progress
                  </p>
                  <p className="text-xs text-rose-200/90">
                    Initiated {formatDateTime(overview.activeReview.initiatedAt)}{" "}
                    · {overview.activeReview.notificationsSentCount} eligible
                    contact(s) alerted. Confirming check-in or clicking Review
                    Details cancels it immediately.
                  </p>
                </div>
                <Link
                  to={`/emergency-review/${overview.activeReview.id}`}
                  className="inline-flex min-h-10 items-center gap-2 rounded-xl border border-rose-400/60 bg-rose-600 px-4 py-2 text-xs font-semibold text-white no-underline hover:bg-rose-500"
                >
                  Open &amp; Cancel Review
                </Link>
              </div>
            ) : null}

            <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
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
                  <span>Next Check-In Deadline</span>
                </dt>
                <dd className="mt-1 text-sm font-semibold text-[var(--accent-emerald-bright)]">
                  {config.enabled && config.nextCheckInDueAt
                    ? `${formatDateTime(config.nextCheckInDueAt)} (${formatCountdownFromUtc(config.nextCheckInDueAt, nowMs)})`
                    : "Not scheduled"}
                </dd>
              </div>

              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                <dt className="text-xs font-medium text-[var(--text-muted)]">
                  Frequency &amp; Grace Period
                </dt>
                <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
                  Every {config.checkInIntervalDays}d · {config.gracePeriodDays}d
                  grace
                </dd>
              </div>

              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                <dt className="text-xs font-medium text-[var(--text-muted)]">
                  {config.status === "grace_period"
                    ? "Grace Period Ends"
                    : "Emergency Review State"}
                </dt>
                <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
                  {config.status === "grace_period"
                    ? `${formatDateTime(config.gracePeriodEndsAt)} (${formatCountdownFromUtc(config.gracePeriodEndsAt, nowMs)})`
                    : overview?.activeReview
                      ? "Pending Review"
                      : "None active"}
                </dd>
              </div>
            </dl>
          </section>

          <RecentAuthCard
            confirmedUntil={reauthUntil}
            onConfirmed={setReauthUntil}
            description="Enabling, disabling, or modifying Dead-Man's Switch intervals, grace periods, and instructions requires confirming your account password within the last 5 minutes."
          />

          <div className="grid gap-6 lg:grid-cols-12">
            {/* Settings Form */}
            <section className="estate-card rounded-2xl p-6 space-y-6 lg:col-span-7">
              <div className="flex items-center gap-2 border-b border-[var(--border-subtle)] pb-4">
                <TimerReset
                  className="size-5 text-[var(--accent-emerald-bright)]"
                  aria-hidden="true"
                />
                <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                  Check-In, Reminder &amp; Grace Settings
                </h2>
              </div>

              <form onSubmit={handleSaveSettings} className="space-y-6" noValidate>
                <fieldset className="space-y-2.5">
                  <legend className="text-sm font-semibold text-[var(--text-primary)]">
                    Check-In Frequency
                  </legend>
                  <div className="grid gap-2.5 sm:grid-cols-3">
                    {INTERVAL_OPTIONS.map((opt) => {
                      const active = form.checkInIntervalDays === opt.value;
                      return (
                        <label
                          key={opt.value}
                          className={`flex cursor-pointer items-center gap-2 rounded-xl border p-3 text-xs font-medium transition-colors ${
                            active
                              ? "border-emerald-400 bg-emerald-500/10 text-[var(--text-primary)]"
                              : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:border-emerald-400/50"
                          }`}
                        >
                          <input
                            type="radio"
                            name="checkInIntervalDays"
                            checked={active}
                            onChange={() =>
                              setForm((prev) => ({
                                ...prev,
                                checkInIntervalDays: opt.value,
                              }))
                            }
                            className="size-4 accent-emerald-400"
                          />
                          <span>{opt.label}</span>
                        </label>
                      );
                    })}
                  </div>
                </fieldset>

                <fieldset className="space-y-2.5">
                  <legend className="text-sm font-semibold text-[var(--text-primary)]">
                    Grace Period After Missed Check-In
                  </legend>
                  <p className="text-xs text-[var(--text-muted)]">
                    Starts only after a scheduled deadline passes. Eligible
                    contacts are alerted only if this full grace window expires
                    without check-in or cancellation.
                  </p>
                  <div className="grid gap-2.5 sm:grid-cols-3">
                    {GRACE_OPTIONS.map((opt) => {
                      const active = form.gracePeriodDays === opt.value;
                      return (
                        <label
                          key={opt.value}
                          className={`flex cursor-pointer items-center gap-2 rounded-xl border p-3 text-xs font-medium transition-colors ${
                            active
                              ? "border-emerald-400 bg-emerald-500/10 text-[var(--text-primary)]"
                              : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:border-emerald-400/50"
                          }`}
                        >
                          <input
                            type="radio"
                            name="gracePeriodDays"
                            checked={active}
                            onChange={() =>
                              setForm((prev) => ({
                                ...prev,
                                gracePeriodDays: opt.value,
                              }))
                            }
                            className="size-4 accent-emerald-400"
                          />
                          <span>{opt.label}</span>
                        </label>
                      );
                    })}
                  </div>
                </fieldset>

                <fieldset className="space-y-2.5">
                  <legend className="text-sm font-semibold text-[var(--text-primary)]">
                    Upcoming Deadline Reminders
                  </legend>
                  <div className="grid gap-2.5 sm:grid-cols-2">
                    {REMINDER_OFFSET_OPTIONS.map((opt) => {
                      const checked = form.reminderDaysBefore.includes(opt.value);
                      return (
                        <label
                          key={opt.value}
                          className={`flex cursor-pointer items-center gap-2.5 rounded-xl border p-3 text-xs font-medium transition-colors ${
                            checked
                              ? "border-emerald-400 bg-emerald-500/10 text-[var(--text-primary)]"
                              : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)]"
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => handleToggleReminderDay(opt.value)}
                            className="size-4 accent-emerald-400"
                          />
                          <span>{opt.label}</span>
                        </label>
                      );
                    })}
                  </div>
                </fieldset>

                <div className="space-y-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                  <div className="flex items-center justify-between gap-3">
                    <label className="flex cursor-pointer items-center gap-2.5 text-sm font-medium text-[var(--text-primary)]">
                      <input
                        type="checkbox"
                        checked={form.emailEnabled}
                        onChange={(e) =>
                          setForm((prev) => ({
                            ...prev,
                            emailEnabled: e.target.checked,
                          }))
                        }
                        className="size-4 accent-emerald-400"
                      />
                      <Mail
                        className="size-4 text-[var(--accent-emerald-bright)]"
                        aria-hidden="true"
                      />
                      <span>Send email reminders &amp; status notices</span>
                    </label>
                  </div>

                  <div className="space-y-1.5">
                    <label
                      htmlFor={cadenceId}
                      className="block text-xs font-medium text-[var(--text-secondary)]"
                    >
                      Grace-Period Follow-Up Reminder Cadence
                    </label>
                    <select
                      id={cadenceId}
                      value={form.graceReminderCadenceDays}
                      onChange={(e) =>
                        setForm((prev) => ({
                          ...prev,
                          graceReminderCadenceDays: Number(e.target.value),
                        }))
                      }
                      className="estate-input"
                    >
                      {GRACE_CADENCE_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor={instructionsId}
                    className="block text-sm font-semibold text-[var(--text-primary)]"
                  >
                    Emergency Review Guidance for Contacts (Non-Sensitive)
                  </label>
                  <textarea
                    id={instructionsId}
                    rows={3}
                    maxLength={1000}
                    value={form.emergencyInstructions}
                    onChange={(e) =>
                      setForm((prev) => ({
                        ...prev,
                        emergencyInstructions: e.target.value,
                      }))
                    }
                    placeholder="Example: Please try calling my backup phone and verify with my family attorney before pursuing further estate steps."
                    className="estate-input"
                  />
                  <p className="flex items-center gap-1.5 text-xs text-amber-300/90">
                    <AlertTriangle className="size-3.5 shrink-0" aria-hidden="true" />
                    <span>
                      Never enter passwords, Vault passphrases, Shamir shares, or
                      private keys here. Shown only inside authenticated contact
                      emergency reviews.
                    </span>
                  </p>
                </div>

                <button
                  type="submit"
                  disabled={saveBusy}
                  className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] hover:bg-emerald-400 disabled:opacity-60"
                >
                  <Save className="size-4" aria-hidden="true" />
                  <span>{saveBusy ? "Saving Policy..." : "Save Switch Settings"}</span>
                </button>
              </form>
            </section>

            {/* Right Column: Eligible Emergency Contacts + Recent History */}
            <div className="space-y-6 lg:col-span-5">
              <section className="estate-card rounded-2xl p-6 space-y-4">
                <div className="flex items-center justify-between gap-2 border-b border-[var(--border-subtle)] pb-3">
                  <div className="flex items-center gap-2">
                    <Bell
                      className="size-5 text-[var(--accent-emerald-bright)]"
                      aria-hidden="true"
                    />
                    <h2 className="text-base font-semibold text-[var(--text-primary)]">
                      Emergency Alert Recipients
                    </h2>
                  </div>
                  <Link
                    to="/contacts"
                    className="text-xs font-semibold text-[var(--accent-emerald-bright)] no-underline hover:underline"
                  >
                    Edit Roles
                  </Link>
                </div>

                <p className="text-xs text-[var(--text-secondary)]">
                  Only verified active Emergency Contacts (and contacts
                  explicitly enabled by you for emergency alerts) are notified
                  after grace expiry. Recovery Participants do{" "}
                  <strong>not</strong> automatically receive emergency alerts or
                  key shares here.
                </p>

                {(overview?.eligibleContacts || []).length === 0 ? (
                  <StatusAlert
                    variant="info"
                    title="No Emergency Alert Contacts Configured"
                    message="Designate at least one Emergency Contact (or enable Emergency Review Notifications in Contact Details) so someone is alerted if an emergency review starts."
                  />
                ) : (
                  <ul className="space-y-2.5 list-none p-0 m-0">
                    {overview.eligibleContacts.map((contact) => (
                      <li
                        key={contact.id}
                        className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-sm font-semibold text-[var(--text-primary)]">
                            {contact.displayName}
                          </span>
                          <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/45 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
                            <ShieldCheck className="size-3.5" aria-hidden="true" />
                            {ROLE_LABELS[contact.role] || contact.role}
                          </span>
                        </div>
                        <p className="mt-1 text-xs text-[var(--text-muted)]">
                          {contact.contactEmail}
                          {contact.relationship
                            ? ` · ${contact.relationship}`
                            : ""}
                        </p>
                      </li>
                    ))}
                  </ul>
                )}

                {overview?.otherContactsCount > 0 ? (
                  <p className="text-xs text-[var(--text-muted)]">
                    {overview.otherContactsCount} other trusted/recovery
                    contact(s) are intentionally excluded from emergency review
                    notifications.
                  </p>
                ) : null}
              </section>

              <section className="estate-card rounded-2xl p-6 space-y-4">
                <div className="flex items-center gap-2 border-b border-[var(--border-subtle)] pb-3">
                  <History
                    className="size-5 text-[var(--accent-emerald-bright)]"
                    aria-hidden="true"
                  />
                  <h2 className="text-base font-semibold text-[var(--text-primary)]">
                    Recent Safety Check-Ins
                  </h2>
                </div>

                {(overview?.recentCheckIns || []).length === 0 ? (
                  <p className="text-xs text-[var(--text-secondary)]">
                    No check-in confirmations recorded yet.
                  </p>
                ) : (
                  <ul className="space-y-2.5 list-none p-0 m-0">
                    {overview.recentCheckIns.map((entry) => (
                      <li
                        key={entry.id}
                        className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3 text-xs space-y-1"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-[var(--text-primary)] capitalize">
                            {entry.checkInType.replace(/_/g, " ")}
                          </span>
                          <span className="text-emerald-300">
                            {formatDateTime(entry.checkedInAt)}
                          </span>
                        </div>
                        <p className="text-[var(--text-muted)]">
                          Next deadline set: {formatDateTime(entry.newDueAt)}
                        </p>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            </div>
          </div>

          {/* Audit & Notification Delivery Logs */}
          <div className="grid gap-6 lg:grid-cols-2">
            <section className="estate-card rounded-2xl p-6 space-y-4">
              <h2 className="text-base font-semibold text-[var(--text-primary)]">
                Tracked Email Delivery Log
              </h2>
              {(overview?.recentNotifications || []).length === 0 ? (
                <p className="text-xs text-[var(--text-secondary)]">
                  No Dead-Man&apos;s Switch emails have been triggered yet.
                </p>
              ) : (
                <ul className="space-y-2 list-none p-0 m-0">
                  {overview.recentNotifications.map((item) => (
                    <li
                      key={item.id}
                      className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3 text-xs space-y-1"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-[var(--text-primary)]">
                          {item.notificationType.replace(/_/g, " ")}
                        </span>
                        <span className="rounded-full border border-[var(--border-control)] px-2 py-0.5 text-[11px] uppercase text-[var(--accent-emerald-bright)]">
                          {item.status}
                        </span>
                      </div>
                      <p className="text-[var(--text-muted)]">
                        Recipient: {item.recipientEmail} ({item.recipientRole}) ·{" "}
                        {formatDateTime(item.sentAt || item.createdAt)}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="estate-card rounded-2xl p-6 space-y-4">
              <h2 className="text-base font-semibold text-[var(--text-primary)]">
                Immutable Security Audit Log
              </h2>
              {(overview?.auditLogs || []).length === 0 ? (
                <p className="text-xs text-[var(--text-secondary)]">
                  No audit events recorded yet.
                </p>
              ) : (
                <ul className="space-y-2 list-none p-0 m-0 max-h-80 overflow-y-auto pr-1">
                  {overview.auditLogs.map((log) => (
                    <li
                      key={log.id}
                      className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3 text-xs space-y-1"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-[var(--accent-emerald-bright)]">
                          {log.eventType}
                        </span>
                        <span className="text-[var(--text-muted)]">
                          {formatDateTime(log.createdAt)}
                        </span>
                      </div>
                      <p className="text-[var(--text-secondary)]">{log.details}</p>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>
        </>
      ) : null}

      <ConfirmDialog
        open={confirmDisableOpen}
        busy={toggleBusy}
        title="Disable Dead-Man's Switch?"
        description="Disabling stops upcoming check-in deadlines and suppresses pending reminder notifications. If an emergency review is currently active, it will also be cancelled and informed contacts notified."
        confirmLabel="Disable Dead-Man's Switch"
        onConfirm={handleConfirmDisable}
        onCancel={() => setConfirmDisableOpen(false)}
      />
    </div>
  );
}
