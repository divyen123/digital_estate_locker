import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Laptop, RefreshCw, ShieldOff } from "lucide-react";
import ConfirmDialog from "../components/ConfirmDialog";
import StatusAlert from "../components/StatusAlert";
import { useAppLock } from "../hooks/useAppLock";
import { extractApiError } from "../services/api";
import {
  fetchTrustedDevices,
  revokeTrustedDeviceById,
} from "../services/securityService";
import { formatDateTime } from "../utils/dateFormat";

async function queryTrustedDevices(signal) {
  try {
    const data = await fetchTrustedDevices(signal);
    return {
      devices: Array.isArray(data?.devices) ? data.devices : [],
      error: "",
    };
  } catch (err) {
    if (err.name === "CanceledError" || err.code === "ERR_CANCELED") {
      return null;
    }
    const parsed = extractApiError(
      err,
      "Unable to load trusted devices right now."
    );
    return {
      devices: [],
      error: parsed.message,
    };
  }
}

/**
 * Displays browsers granted trusted-device status and allows users to revoke
 * individual device credentials immediately.
 */
export default function TrustedDevicesPage() {
  const { clearLocalUnlock } = useAppLock();
  const [devices, setDevices] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [statusMessage, setStatusMessage] = useState("");
  const [targetDevice, setTargetDevice] = useState(null);
  const [revoking, setRevoking] = useState(false);

  useEffect(() => {
    document.title = "Trusted Devices | Digital Estate Planner";
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    queryTrustedDevices(controller.signal).then((result) => {
      if (result && !controller.signal.aborted) {
        setDevices(result.devices);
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
    const result = await queryTrustedDevices();
    if (result) {
      setDevices(result.devices);
      setError(result.error);
      setLoading(false);
    }
  }

  async function handleConfirmRevoke() {
    if (!targetDevice) return;
    setRevoking(true);
    setError("");
    setStatusMessage("");

    try {
      const res = await revokeTrustedDeviceById(targetDevice.id);
      setDevices((prev) => prev.filter((item) => item.id !== targetDevice.id));
      if (res?.relocked) {
        clearLocalUnlock();
      }
      setStatusMessage(
        `Trusted device "${targetDevice.deviceName}" has been revoked. Future sign-ins from that browser will require email OTP.`
      );
    } catch (err) {
      const parsed = extractApiError(
        err,
        "Unable to revoke trusted device right now."
      );
      setError(parsed.message);
    } finally {
      setRevoking(false);
      setTargetDevice(null);
    }
  }

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 py-12 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Device Recognition
          </p>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">
            Trusted Devices
          </h1>
          <p className="max-w-[62ch] text-sm text-[var(--text-secondary)]">
            Browsers listed here hold a cryptographic trusted-device cookie and
            do not require email OTP on sign-in until expired or revoked.
          </p>
        </div>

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
      </div>

      {statusMessage ? (
        <StatusAlert
          variant="success"
          title="Trusted Device Revoked"
          message={statusMessage}
        />
      ) : null}

      {error ? (
        <StatusAlert variant="error" title="Error" message={error} />
      ) : null}

      <div
        tabIndex={0}
        role="region"
        aria-labelledby="devices-table-caption"
        className="table-wrapper"
      >
        <table className="security-table">
          <caption
            id="devices-table-caption"
            className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-3 text-left text-sm font-semibold text-[var(--text-primary)]"
          >
            <span className="inline-flex items-center gap-2">
              <Laptop
                className="size-4 text-[var(--accent-emerald-bright)]"
                aria-hidden="true"
              />
              <span>Trusted Browser Credentials ({devices.length})</span>
            </span>
          </caption>
          <thead>
            <tr>
              <th scope="col">Device / Browser</th>
              <th scope="col">Last IP Address</th>
              <th scope="col">Last Used</th>
              <th scope="col">Expires</th>
              <th scope="col">Action</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={5} className="text-center text-[var(--text-secondary)]">
                  Loading trusted devices...
                </td>
              </tr>
            ) : devices.length === 0 ? (
              <tr>
                <td colSpan={5} className="text-center text-[var(--text-secondary)]">
                  No trusted devices registered. New browsers will prompt for
                  email OTP verification on sign-in.
                </td>
              </tr>
            ) : (
              devices.map((device) => (
                <tr key={device.id}>
                  <th scope="row" className="font-semibold text-[var(--text-primary)]">
                    <div className="flex flex-wrap items-center gap-2">
                      <span>{device.deviceName}</span>
                      {device.isCurrent ? (
                        <span className="rounded-full border border-emerald-500/50 bg-emerald-500/15 px-2.5 py-0.5 text-xs font-semibold text-[var(--accent-emerald-bright)]">
                          Current Browser
                        </span>
                      ) : null}
                    </div>
                  </th>
                  <td data-label="Last IP Address" className="text-[var(--text-secondary)] font-mono text-xs">
                    {device.ipAddress}
                  </td>
                  <td data-label="Last Used" className="text-[var(--text-secondary)]">
                    {formatDateTime(device.lastUsedAt)}
                  </td>
                  <td data-label="Expires" className="text-[var(--text-secondary)]">
                    {formatDateTime(device.expiresAt)}
                  </td>
                  <td data-label="Action">
                    <button
                      type="button"
                      onClick={() => setTargetDevice(device)}
                      className="inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-rose-500/45 bg-rose-950/35 px-3 py-1.5 text-xs font-semibold text-rose-200 transition-colors hover:bg-rose-900/50"
                    >
                      <ShieldOff className="size-3.5" aria-hidden="true" />
                      <span>Revoke Trust</span>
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
          to="/security/sessions"
          className="font-medium text-[var(--text-secondary)] no-underline hover:text-[var(--text-primary)]"
        >
          Manage Active Sessions
        </Link>
      </div>

      <ConfirmDialog
        open={Boolean(targetDevice)}
        title="Revoke trusted device?"
        description={`"${targetDevice?.deviceName || "This browser"}" will immediately lose trusted status and require an email OTP code on its next sign-in.`}
        confirmLabel="Revoke Trust"
        busy={revoking}
        onConfirm={handleConfirmRevoke}
        onCancel={() => setTargetDevice(null)}
      />
    </div>
  );
}
