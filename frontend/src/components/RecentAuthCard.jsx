import { useId, useState } from "react";
import { CheckCircle2, KeyRound } from "lucide-react";
import PasswordField from "./PasswordField";
import StatusAlert from "./StatusAlert";
import { extractApiError } from "../services/api";
import { reauthenticatePassword } from "../services/authService";

/**
 * Reusable step-up account password confirmation widget required before sensitive
 * recipient-key rotations, role changes, contact removals, threshold updates,
 * or Shamir share-set generation/revocation.
 */
export default function RecentAuthCard({
  title = "Confirm Account Password",
  description = "Step-up verification is required within the last 5 minutes before modifying recovery keys, roles, or share sets.",
  confirmedUntil = null,
  onConfirmed,
  compact = false,
}) {
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const passwordId = useId();
  const headingId = useId();

  async function handleConfirm(event) {
    event.preventDefault();
    setError("");
    setMessage("");

    if (!password) {
      setError("Enter your account password to confirm this action.");
      return;
    }

    setBusy(true);
    try {
      const res = await reauthenticatePassword(password);
      setPassword("");
      setMessage("Account password confirmed for the next 5 minutes.");
      onConfirmed?.(res?.reauthenticatedUntil || new Date().toISOString());
    } catch (err) {
      const parsed = extractApiError(err, "Incorrect account password.");
      setError(parsed.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section
      aria-labelledby={headingId}
      className={`rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] ${
        compact ? "p-4" : "p-5"
      } space-y-3`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <KeyRound
            className="size-4 text-[var(--accent-emerald-bright)]"
            aria-hidden="true"
          />
          <h3
            id={headingId}
            className="text-sm font-semibold text-[var(--text-primary)]"
          >
            {title}
          </h3>
        </div>
        {confirmedUntil ? (
          <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/45 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
            <CheckCircle2 className="size-3.5" aria-hidden="true" />
            Verified
          </span>
        ) : null}
      </div>

      <p className="text-xs text-[var(--text-secondary)]">{description}</p>

      {error ? (
        <StatusAlert variant="error" title="Verification Failed" message={error} />
      ) : null}
      {message ? (
        <StatusAlert variant="success" title="Identity Confirmed" message={message} />
      ) : null}

      <form onSubmit={handleConfirm} className="space-y-3" noValidate>
        <PasswordField
          id={passwordId}
          name="reauthPassword"
          label="Account Password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="current-password"
          placeholder="Enter account login password"
          required={false}
          enterKeyHint="done"
        />

        <button
          type="submit"
          disabled={busy}
          className="inline-flex min-h-11 items-center justify-center rounded-xl border border-[var(--border-control)] bg-[var(--bg-card)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] transition-colors hover:border-emerald-400/70 disabled:opacity-60"
        >
          {busy ? "Confirming..." : "Confirm Account Password"}
        </button>
      </form>
    </section>
  );
}
