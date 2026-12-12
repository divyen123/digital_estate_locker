import { useEffect, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import {
  CheckCircle2,
  KeyRound,
  MailCheck,
  ShieldAlert,
  UserCheck,
  XCircle,
} from "lucide-react";
import StatusAlert from "../components/StatusAlert";
import { useAuth } from "../hooks/useAuth";
import { extractApiError } from "../services/api";
import {
  acceptContactInvitation,
  declineContactInvitation,
  inspectContactInvitation,
} from "../services/trustedContactsApiService";
import { formatDateTime } from "../utils/dateFormat";
import { ROLE_LABELS } from "../utils/trustedContactRoles";

async function queryInvitationDetails(token) {
  if (!token) {
    return {
      data: null,
      recipientStatus: null,
      error: "Missing invitation token in link.",
      code: "MISSING_TOKEN",
    };
  }
  try {
    const res = await inspectContactInvitation(token);
    return {
      data: res?.invitation || null,
      recipientStatus: res?.recipientStatus || null,
      error: "",
      code: "",
    };
  } catch (err) {
    const parsed = extractApiError(
      err,
      "Unable to inspect this trusted contact invitation."
    );
    return {
      data: null,
      recipientStatus: null,
      error: parsed.message,
      code: parsed.code,
    };
  }
}

/**
 * Single-use Trusted Contact invitation review, verification, and acceptance screen.
 * Requires the contact to be signed into the matching invited account email.
 */
export default function InvitationResponsePage() {
  const location = useLocation();
  const navigate = useNavigate();
  const { user, logout } = useAuth();

  const token = new URLSearchParams(location.search).get("token") || "";

  const [loading, setLoading] = useState(true);
  const [invitation, setInvitation] = useState(null);
  const [recipientStatus, setRecipientStatus] = useState(null);
  const [inspectError, setInspectError] = useState("");
  const [inspectCode, setInspectCode] = useState("");

  const [actionBusy, setActionBusy] = useState(false);
  const [actionError, setActionError] = useState("");
  const [decisionResult, setDecisionResult] = useState(null);

  useEffect(() => {
    document.title = "Respond to Invitation | Digital Estate Planner";
    let active = true;

    queryInvitationDetails(token).then((res) => {
      if (!active) return;
      setInvitation(res.data);
      setRecipientStatus(res.recipientStatus);
      setInspectError(res.error);
      setInspectCode(res.code);
      setLoading(false);
    });

    return () => {
      active = false;
    };
  }, [token]);

  async function handleAccept() {
    setActionError("");
    setActionBusy(true);
    try {
      const res = await acceptContactInvitation(token);
      setDecisionResult({
        type: "accepted",
        message: res?.message || "Invitation accepted.",
        hasActiveRecipientKey: Boolean(
          res?.recipientStatus?.hasActiveRecipientKey
        ),
        assignedRole: invitation?.assignedRole,
      });
    } catch (err) {
      const parsed = extractApiError(err, "Unable to accept invitation.");
      setActionError(parsed.message);
    } finally {
      setActionBusy(false);
    }
  }

  async function handleDecline() {
    setActionError("");
    setActionBusy(true);
    try {
      const res = await declineContactInvitation(token);
      setDecisionResult({
        type: "declined",
        message: res?.message || "Invitation declined.",
      });
    } catch (err) {
      const parsed = extractApiError(err, "Unable to decline invitation.");
      setActionError(parsed.message);
    } finally {
      setActionBusy(false);
    }
  }

  async function handleSwitchAccount() {
    await logout();
    navigate("/login", { state: { from: location } });
  }

  return (
    <div className="mx-auto max-w-2xl px-4 py-12 sm:px-6">
      <section
        aria-labelledby="invite-response-heading"
        className="estate-card rounded-2xl p-6 sm:p-8 space-y-6"
      >
        <div className="flex items-start gap-3 border-b border-[var(--border-subtle)] pb-4">
          <span className="inline-flex size-11 shrink-0 items-center justify-center rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
            <MailCheck className="size-5" aria-hidden="true" />
          </span>
          <div className="space-y-1">
            <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
              Phase 5 · Trusted Contact Invitation
            </p>
            <h1
              id="invite-response-heading"
              className="text-2xl font-semibold text-[var(--text-primary)]"
            >
              Review Trusted Contact Invitation
            </h1>
            <p className="text-sm text-[var(--text-secondary)]">
              Signed in as <strong className="text-[var(--text-primary)]">{user?.email}</strong>
            </p>
          </div>
        </div>

        {loading ? (
          <p role="status" className="text-sm text-[var(--text-secondary)]">
            Validating single-use invitation token...
          </p>
        ) : decisionResult ? (
          <div className="space-y-5">
            <StatusAlert
              variant={decisionResult.type === "accepted" ? "success" : "info"}
              title={
                decisionResult.type === "accepted"
                  ? "Invitation Accepted"
                  : "Invitation Declined"
              }
              message={decisionResult.message}
            />

            {decisionResult.type === "accepted" &&
            decisionResult.assignedRole === "recovery_participant" &&
            !decisionResult.hasActiveRecipientKey ? (
              <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 space-y-3">
                <div className="flex items-center gap-2 text-amber-200 font-semibold text-sm">
                  <KeyRound className="size-4" aria-hidden="true" />
                  <span>Next Step: Register Your Recipient Public Key</span>
                </div>
                <p className="text-xs text-amber-100/90 leading-relaxed">
                  You accepted the <strong>Recovery Participant</strong> role. Before the vault
                  owner can assign an encrypted Shamir key share to you, generate and verify your
                  ECDH P-256 public keypair.
                </p>
                <Link
                  to="/recovery-key"
                  className="inline-flex min-h-10 items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-[var(--accent-emerald-ink)] no-underline transition-colors hover:bg-emerald-400"
                >
                  Register Recipient Public Key
                </Link>
              </div>
            ) : null}

            <div className="flex flex-wrap gap-3">
              <Link
                to="/contacts"
                className="inline-flex min-h-11 items-center justify-center rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-semibold text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70"
              >
                Open Trusted Contacts
              </Link>
              <Link
                to="/dashboard"
                className="inline-flex min-h-11 items-center justify-center rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card)] px-4 py-2 text-sm font-semibold text-[var(--text-secondary)] no-underline hover:text-[var(--text-primary)]"
              >
                Return to Dashboard
              </Link>
            </div>
          </div>
        ) : inspectError ? (
          <div className="space-y-4">
            <StatusAlert
              variant="error"
              title="Cannot Open Invitation"
              message={inspectError}
            />
            {inspectCode === "INVITATION_EMAIL_MISMATCH" ? (
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 space-y-3">
                <p className="text-sm text-[var(--text-secondary)]">
                  To protect private estate relationships, invitations can only be viewed or
                  accepted while authenticated as the exact invited email address.
                </p>
                <button
                  type="button"
                  onClick={handleSwitchAccount}
                  className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-emerald-400"
                >
                  Sign Out &amp; Switch Account
                </button>
              </div>
            ) : null}
          </div>
        ) : invitation ? (
          <div className="space-y-5">
            {actionError ? (
              <StatusAlert
                variant="error"
                title="Action Failed"
                message={actionError}
              />
            ) : null}

            <dl className="grid gap-4 sm:grid-cols-2">
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                <dt className="text-xs font-medium text-[var(--text-muted)]">
                  Invited By
                </dt>
                <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
                  {invitation.ownerName}
                </dd>
              </div>
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                <dt className="text-xs font-medium text-[var(--text-muted)]">
                  Proposed Role
                </dt>
                <dd className="mt-1 text-sm font-semibold text-[var(--accent-emerald-bright)]">
                  {ROLE_LABELS[invitation.assignedRole] || invitation.assignedRole}
                </dd>
              </div>
              {invitation.relationship ? (
                <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                  <dt className="text-xs font-medium text-[var(--text-muted)]">
                    Relationship Label
                  </dt>
                  <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
                    {invitation.relationship}
                  </dd>
                </div>
              ) : null}
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                <dt className="text-xs font-medium text-[var(--text-muted)]">
                  Invitation Expires
                </dt>
                <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
                  {formatDateTime(invitation.expiresAt)}
                </dd>
              </div>
            </dl>

            {invitation.personalNote ? (
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                <p className="text-xs font-medium text-[var(--text-muted)]">
                  Note from {invitation.ownerName}
                </p>
                <p className="mt-1 text-sm text-[var(--text-primary)]">
                  {invitation.personalNote}
                </p>
              </div>
            ) : null}

            <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 flex items-start gap-3">
              <ShieldAlert
                className="size-4 shrink-0 text-[var(--accent-emerald-bright)] mt-0.5"
                aria-hidden="true"
              />
              <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                Accepting confirms your identity match and trusted relationship only. It does
                not disclose any encrypted assets or vault contents.
                {invitation.assignedRole === "recovery_participant" &&
                !recipientStatus?.hasActiveRecipientKey
                  ? " You will also be prompted to register an ECDH public key so encrypted key shares can be assigned to you."
                  : ""}
              </p>
            </div>

            <div className="flex flex-wrap gap-3 pt-1">
              <button
                type="button"
                disabled={actionBusy}
                onClick={handleAccept}
                className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-emerald-400 disabled:opacity-60"
              >
                <CheckCircle2 className="size-4" aria-hidden="true" />
                <span>
                  {actionBusy ? "Submitting..." : "Accept Invitation"}
                </span>
              </button>

              <button
                type="button"
                disabled={actionBusy}
                onClick={handleDecline}
                className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-rose-500/45 bg-rose-500/10 px-5 py-2.5 text-sm font-semibold text-rose-200 transition-colors hover:bg-rose-500/20 disabled:opacity-60"
              >
                <XCircle className="size-4" aria-hidden="true" />
                <span>Decline</span>
              </button>

              <Link
                to="/dashboard"
                className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-medium text-[var(--text-primary)] no-underline hover:border-emerald-400/70"
              >
                <UserCheck className="size-4" aria-hidden="true" />
                <span>Decide Later</span>
              </Link>
            </div>
          </div>
        ) : null}
      </section>
    </div>
  );
}
