import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { MonitorSmartphone, RefreshCw, Trash2 } from "lucide-react";
import ConfirmDialog from "../components/ConfirmDialog";
import StatusAlert from "../components/StatusAlert";
import { useAuth } from "../hooks/useAuth";
import { extractApiError } from "../services/api";
import {
  fetchActiveSessions,
  revokeAllSessions,
  revokeSessionById,
} from "../services/securityService";
import { formatDateTime } from "../utils/dateFormat";

async function queryActiveSessions(signal) {
  try {
    const data = await fetchActiveSessions(signal);
    return {
      sessions: Array.isArray(data?.sessions) ? data.sessions : [],
      error: "",
    };
  } catch (err) {
    if (err.name === "CanceledError" || err.code === "ERR_CANCELED") {
      return null;
    }
    const parsed = extractApiError(
      err,
      "Unable to load active sessions right now."
    );
    return {
      sessions: [],
      error: parsed.message,
    };
  }
}

/**
 * Displays active MongoDB-backed sessions for the authenticated user and
 * supports individual or global session revocation via native <dialog> confirmation.
 */
export default function ActiveSessionsPage() {
  const [sessions, setSessions] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [statusMessage, setStatusMessage] = useState("");
  const [confirmState, setConfirmState] = useState({
    open: false,
    mode: null, // "single" | "all"
    targetSession: null,
  });
  const [revoking, setRevoking] = useState(false);

  const navigate = useNavigate();
  const { clearAuth } = useAuth();

  useEffect(() => {
    document.title = "Active Sessions | Digital Estate Planner";
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    queryActiveSessions(controller.signal).then((result) => {
      if (result && !controller.signal.aborted) {
        setSessions(result.sessions);
        setError(result.error);
        setLoading(false);
      }
    });
    return () => controller.abort();
  }, []);

  async function handleRefresh() {
    setLoading(true);
    setError("");
    setStatusMessage("");
    const result = await queryActiveSessions();
    if (result) {
      setSessions(result.sessions);
      setError(result.error);
      setLoading(false);
    }
  }

  async function handleConfirmRevoke() {
    setRevoking(true);
    setError("");
    setStatusMessage("");

    try {
      if (confirmState.mode === "all") {
        await revokeAllSessions();
        clearAuth();
        navigate("/login", {
          replace: true,
          state: {
            notice: "All active sessions have been revoked. Please sign in again.",
          },
        });
        return;
      }

      if (confirmState.mode === "single" && confirmState.targetSession) {
        const result = await revokeSessionById(confirmState.targetSession.id);
        if (result?.revokedCurrent) {
          clearAuth();
          navigate("/login", {
            replace: true,
            state: {
              notice: "Your current session was revoked. Please sign in again.",
            },
          });
          return;
        }

        setSessions((prev) =>
          prev.filter((item) => item.id !== confirmState.targetSession.id)
        );
        setStatusMessage("Selected session revoked successfully.");
      }
    } catch (err) {
      const parsed = extractApiError(
        err,
        "Unable to revoke session right now."
      );
      setError(parsed.message);
    } finally {
      setRevoking(false);
      setConfirmState({ open: false, mode: null, targetSession: null });
    }
  }

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 py-12 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Session Governance
          </p>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">
            Active Sessions
          </h1>
          <p className="max-w-[62ch] text-sm text-[var(--text-secondary)]">
            Inspect active server-side sessions stored in MongoDB. Revoking a
            session immediately terminates access for that browser.
          </p>
        </div>

        <div className="flex flex-wrap gap-3">
          <button
            type="button"
            disabled={loading}
            onClick={handleRefresh}
            className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-medium text-[var(--text-primary)] transition-colors hover:border-emerald-400/70 disabled:opacity-60"
          >
            <RefreshCw
              className={`size-4 ${loading ? "motion-safe:animate-spin" : ""}`}
              aria-hidden="true"
            />
            <span>Refresh</span>
          </button>

          <button
            type="button"
            disabled={loading || sessions.length === 0}
            onClick={() =>
              setConfirmState({
                open: true,
                mode: "all",
                targetSession: null,
              })
            }
            className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-rose-500/50 bg-rose-950/40 px-4 py-2 text-sm font-semibold text-rose-200 transition-colors hover:bg-rose-900/50 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Trash2 className="size-4" aria-hidden="true" />
            <span>Revoke All Sessions</span>
          </button>
        </div>
      </div>

      {statusMessage ? (
        <StatusAlert variant="success" title="Session Updated" message={statusMessage} />
      ) : null}

      {error ? (
        <StatusAlert variant="error" title="Error" message={error} />
      ) : null}

      <div
        tabIndex={0}
        role="region"
        aria-labelledby="sessions-table-caption"
        className="table-wrapper"
      >
        <table className="security-table">
          <caption
            id="sessions-table-caption"
            className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-3 text-left text-sm font-semibold text-[var(--text-primary)]"
          >
            <span className="inline-flex items-center gap-2">
              <MonitorSmartphone
                className="size-4 text-[var(--accent-emerald-bright)]"
                aria-hidden="true"
              />
              <span>Active Authenticated Sessions ({sessions.length})</span>
            </span>
          </caption>
          <thead>
            <tr>
              <th scope="col">Browser / Client</th>
              <th scope="col">IP Address</th>
              <th scope="col">Last Activity</th>
              <th scope="col">Expires</th>
              <th scope="col">Action</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={5} className="text-center text-[var(--text-secondary)]">
                  Loading active sessions...
                </td>
              </tr>
            ) : sessions.length === 0 ? (
              <tr>
                <td colSpan={5} className="text-center text-[var(--text-secondary)]">
                  No active sessions found.
                </td>
              </tr>
            ) : (
              sessions.map((sessionItem) => (
                <tr key={sessionItem.id}>
                  <th scope="row" className="font-semibold text-[var(--text-primary)]">
                    <div className="flex flex-wrap items-center gap-2">
                      <span>{sessionItem.deviceName}</span>
                      {sessionItem.isCurrent ? (
                        <span className="rounded-full border border-emerald-500/50 bg-emerald-500/15 px-2.5 py-0.5 text-xs font-semibold text-[var(--accent-emerald-bright)]">
                          Current Session
                        </span>
                      ) : null}
                    </div>
                  </th>
                  <td data-label="IP Address" className="text-[var(--text-secondary)] font-mono text-xs">
                    {sessionItem.ipAddress}
                  </td>
                  <td data-label="Last Activity" className="text-[var(--text-secondary)]">
                    {formatDateTime(sessionItem.lastActivityAt)}
                  </td>
                  <td data-label="Expires" className="text-[var(--text-secondary)]">
                    {formatDateTime(sessionItem.expiresAt)}
                  </td>
                  <td data-label="Action">
                    <button
                      type="button"
                      onClick={() =>
                        setConfirmState({
                          open: true,
                          mode: "single",
                          targetSession: sessionItem,
                        })
                      }
                      className="inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-rose-500/45 bg-rose-950/35 px-3 py-1.5 text-xs font-semibold text-rose-200 transition-colors hover:bg-rose-900/50"
                    >
                      <Trash2 className="size-3.5" aria-hidden="true" />
                      <span>
                        {sessionItem.isCurrent ? "Revoke (Sign Out)" : "Revoke"}
                      </span>
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <div className="flex flex-wrap gap-4 text-sm">
        <Link
          to="/security"
          className="font-medium text-[var(--accent-emerald-bright)] no-underline hover:underline"
        >
          Back to Security Settings
        </Link>
        <Link
          to="/security/devices"
          className="font-medium text-[var(--text-secondary)] no-underline hover:text-[var(--text-primary)]"
        >
          Manage Trusted Devices
        </Link>
      </div>

      <ConfirmDialog
        open={confirmState.open}
        title={
          confirmState.mode === "all"
            ? "Revoke all active sessions?"
            : confirmState.targetSession?.isCurrent
              ? "Revoke your current session?"
              : "Revoke selected session?"
        }
        description={
          confirmState.mode === "all"
            ? "Every signed-in browser—including this session—will be logged out immediately."
            : confirmState.targetSession?.isCurrent
              ? "Revoking your current session will sign you out of this browser immediately."
              : `This will terminate the session for ${confirmState.targetSession?.deviceName || "this device"}.`
        }
        confirmLabel={
          confirmState.mode === "all" ? "Revoke All Sessions" : "Revoke Session"
        }
        busy={revoking}
        onConfirm={handleConfirmRevoke}
        onCancel={() =>
          setConfirmState({ open: false, mode: null, targetSession: null })
        }
      />
    </div>
  );
}
