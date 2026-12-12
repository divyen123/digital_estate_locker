import { useCallback, useEffect, useId, useState } from "react";
import { Link } from "react-router-dom";
import {
  CheckCircle2,
  KeyRound,
  MailPlus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserCheck,
  Users,
} from "lucide-react";
import ConfirmDialog from "../components/ConfirmDialog";
import InviteContactPanel from "../components/InviteContactPanel";
import RecentAuthCard from "../components/RecentAuthCard";
import RecipientKeyCard from "../components/RecipientKeyCard";
import StatusAlert from "../components/StatusAlert";
import { useAppLock } from "../hooks/useAppLock";
import { useVault } from "../hooks/useVault";
import { extractApiError } from "../services/api";
import {
  fetchIncomingTrustRelationships,
  fetchSentInvitations,
  fetchTrustedContacts,
  removeTrustedContact,
  resendTrustedInvitation,
  revokeTrustedInvitation,
} from "../services/trustedContactsApiService";
import { formatDateTime } from "../utils/dateFormat";
import {
  INVITATION_STATUS_BADGES,
  ROLE_LABELS,
  formatKeyFingerprint,
} from "../utils/trustedContactRoles";

async function loadTrustedContactsWorkspace(isAppLockEnabled, signal) {
  try {
    const incomingPromise = fetchIncomingTrustRelationships(signal);
    const ownerPromises = isAppLockEnabled
      ? [fetchTrustedContacts(signal), fetchSentInvitations(signal)]
      : [Promise.resolve(null), Promise.resolve(null)];

    const [incomingRes, contactsRes, invitationsRes] = await Promise.all([
      incomingPromise,
      ...ownerPromises,
    ]);

    return {
      contacts: contactsRes?.contacts || [],
      invitations: invitationsRes?.invitations || [],
      incoming: incomingRes || { pendingInvitationCount: 0, relationships: [] },
      error: "",
    };
  } catch (err) {
    if (signal?.aborted || err.name === "CanceledError") {
      return {
        contacts: [],
        invitations: [],
        incoming: { pendingInvitationCount: 0, relationships: [] },
        error: "",
      };
    }
    const parsed = extractApiError(
      err,
      "Unable to load trusted contacts workspace."
    );
    return {
      contacts: [],
      invitations: [],
      incoming: { pendingInvitationCount: 0, relationships: [] },
      error: parsed.message,
    };
  }
}

/**
 * Trusted Contacts dashboard covering owner estate circle management
 * (invite, resend, revoke, remove, key readiness) and recipient incoming trust view.
 */
export default function TrustedContactsPage() {
  const { isAppLockEnabled } = useAppLock();
  const { isVaultInitialized } = useVault();

  const [activeTab, setActiveTab] = useState("owner");
  const [contacts, setContacts] = useState([]);
  const [invitations, setInvitations] = useState([]);
  const [incoming, setIncoming] = useState({
    pendingInvitationCount: 0,
    relationships: [],
  });
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [actionNotice, setActionNotice] = useState("");
  const [actionError, setActionError] = useState("");
  const [showInviteForm, setShowInviteForm] = useState(false);

  const [reauthNeeded, setReauthNeeded] = useState(false);
  const [reauthUntil, setReauthUntil] = useState(null);
  const [busyId, setBusyId] = useState(null);

  const [confirmDialog, setConfirmDialog] = useState({
    open: false,
    type: null, // "revoke" | "remove"
    target: null,
  });

  const contactsCapId = useId();
  const invitesCapId = useId();

  const reloadWorkspace = useCallback(async () => {
    setLoading(true);
    const res = await loadTrustedContactsWorkspace(isAppLockEnabled);
    setContacts(res.contacts);
    setInvitations(res.invitations);
    setIncoming(res.incoming);
    if (res.error) setLoadError(res.error);
    setLoading(false);
  }, [isAppLockEnabled]);

  useEffect(() => {
    document.title = "Trusted Contacts | Digital Estate Planner";
    let active = true;
    const controller = new AbortController();

    loadTrustedContactsWorkspace(isAppLockEnabled, controller.signal).then(
      (res) => {
        if (!active || controller.signal.aborted) return;
        setContacts(res.contacts);
        setInvitations(res.invitations);
        setIncoming(res.incoming);
        setLoadError(res.error);
        setLoading(false);
      }
    );

    return () => {
      active = false;
      controller.abort();
    };
  }, [isAppLockEnabled]);

  async function handleResend(invitation) {
    setActionError("");
    setActionNotice("");
    setBusyId(invitation.id);
    try {
      const res = await resendTrustedInvitation(invitation.id);
      setActionNotice(res?.message || "Fresh invitation link sent.");
      await reloadWorkspace();
    } catch (err) {
      const parsed = extractApiError(err, "Unable to resend invitation.");
      setActionError(parsed.message);
    } finally {
      setBusyId(null);
    }
  }

  async function handleConfirmedDestructiveAction() {
    if (!confirmDialog.target) return;
    setActionError("");
    setActionNotice("");
    setBusyId(confirmDialog.target.id);

    try {
      if (confirmDialog.type === "revoke") {
        const res = await revokeTrustedInvitation(confirmDialog.target.id);
        setActionNotice(res?.message || "Invitation revoked.");
      } else if (confirmDialog.type === "remove") {
        const res = await removeTrustedContact(confirmDialog.target.id);
        setActionNotice(res?.message || "Trusted contact removed.");
        setReauthNeeded(false);
      }
      setConfirmDialog({ open: false, type: null, target: null });
      await reloadWorkspace();
    } catch (err) {
      const parsed = extractApiError(err, "Action failed.");
      setActionError(parsed.message);
      if (parsed.code === "RECENT_AUTH_REQUIRED") {
        setReauthNeeded(true);
      }
      setConfirmDialog({ open: false, type: null, target: null });
    } finally {
      setBusyId(null);
    }
  }

  const recoveryParticipantCount = contacts.filter(
    (c) => c.role === "recovery_participant"
  ).length;
  const emergencyContactCount = contacts.filter(
    (c) => c.role === "emergency_contact"
  ).length;
  const pendingInvitationsCount = invitations.filter(
    (i) => i.status === "pending"
  ).length;

  return (
    <div className="mx-auto max-w-6xl space-y-6 px-4 py-10 sm:px-6 lg:px-8">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-6">
        <div className="space-y-1.5">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Phase 5 · Trusted Contacts &amp; Key Sharing
          </p>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">
            Trusted Contacts
          </h1>
          <p className="max-w-2xl text-sm text-[var(--text-secondary)]">
            Invite verified individuals, assign explicit estate roles, track recipient public-key
            readiness, and coordinate Shamir recovery threshold participants.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {isAppLockEnabled ? (
            <button
              type="button"
              onClick={() => {
                setActiveTab("owner");
                setShowInviteForm((prev) => !prev);
              }}
              className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-emerald-400"
            >
              <MailPlus className="size-4" aria-hidden="true" />
              <span>{showInviteForm ? "Hide Invite Form" : "Invite Contact"}</span>
            </button>
          ) : null}

          <Link
            to="/recovery"
            className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-semibold text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70 hover:text-[var(--accent-emerald-bright)]"
          >
            <KeyRound className="size-4" aria-hidden="true" />
            <span>Key Sharing &amp; Thresholds</span>
          </Link>

          <Link
            to="/recovery-key"
            className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-semibold text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70"
          >
            <ShieldCheck className="size-4" aria-hidden="true" />
            <span>My Recipient Key</span>
          </Link>
        </div>
      </div>

      {/* Tablist switcher */}
      <div
        role="tablist"
        aria-label="Trusted contacts workspace views"
        className="flex flex-wrap gap-2 border-b border-[var(--border-subtle)] pb-2"
      >
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "owner"}
          onClick={() => setActiveTab("owner")}
          className={`relative inline-flex min-h-10 items-center gap-2 rounded-xl px-4 py-2 text-sm font-semibold transition-colors ${
            activeTab === "owner"
              ? "bg-emerald-500/15 text-[var(--accent-emerald-bright)] border border-emerald-500/45"
              : "bg-[var(--bg-surface)] text-[var(--text-secondary)] border border-[var(--border-subtle)] hover:text-[var(--text-primary)]"
          }`}
        >
          <Users className="size-4" aria-hidden="true" />
          <span>My Estate Contacts ({contacts.length})</span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "incoming"}
          onClick={() => setActiveTab("incoming")}
          className={`relative inline-flex min-h-10 items-center gap-2 rounded-xl px-4 py-2 text-sm font-semibold transition-colors ${
            activeTab === "incoming"
              ? "bg-emerald-500/15 text-[var(--accent-emerald-bright)] border border-emerald-500/45"
              : "bg-[var(--bg-surface)] text-[var(--text-secondary)] border border-[var(--border-subtle)] hover:text-[var(--text-primary)]"
          }`}
        >
          <UserCheck className="size-4" aria-hidden="true" />
          <span>
            Incoming Trust &amp; Keys ({incoming.relationships?.length || 0})
          </span>
        </button>
      </div>

      {loadError ? (
        <StatusAlert variant="error" title="Load Error" message={loadError} />
      ) : null}
      {actionError ? (
        <StatusAlert variant="error" title="Action Error" message={actionError} />
      ) : null}
      {actionNotice ? (
        <StatusAlert variant="success" title="Updated" message={actionNotice} />
      ) : null}

      {reauthNeeded ? (
        <RecentAuthCard
          confirmedUntil={reauthUntil}
          onConfirmed={(until) => {
            setReauthUntil(until);
            setReauthNeeded(false);
            setActionError("");
          }}
          description="Confirm your account password to authorize removing an accepted trusted contact."
        />
      ) : null}

      {activeTab === "owner" ? (
        !isAppLockEnabled ? (
          <div className="estate-card rounded-2xl p-6 space-y-4">
            <StatusAlert
              variant="warning"
              title="Enable App Lock Before Managing Owner Estate Contacts"
              message="To protect invitation management and future Shamir recovery configuration, enable a passkey or 6-digit PIN in App Lock settings."
            />
            <Link
              to="/security/app-lock"
              className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] no-underline hover:bg-emerald-400"
            >
              Configure App Lock
            </Link>
          </div>
        ) : (
          <div className="space-y-6">
            {/* Summary cards */}
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <article className="estate-card rounded-2xl p-5">
                <p className="text-xs font-medium text-[var(--text-muted)]">
                  Verified Contacts
                </p>
                <p className="mt-2 text-2xl font-bold text-[var(--text-primary)]">
                  {contacts.length}
                </p>
              </article>
              <article className="estate-card rounded-2xl p-5">
                <p className="text-xs font-medium text-[var(--text-muted)]">
                  Recovery Participants
                </p>
                <p className="mt-2 text-2xl font-bold text-[var(--accent-emerald-bright)]">
                  {recoveryParticipantCount}
                </p>
              </article>
              <article className="estate-card rounded-2xl p-5">
                <p className="text-xs font-medium text-[var(--text-muted)]">
                  Emergency Contacts
                </p>
                <p className="mt-2 text-2xl font-bold text-[var(--text-primary)]">
                  {emergencyContactCount}
                </p>
              </article>
              <article className="estate-card rounded-2xl p-5">
                <p className="text-xs font-medium text-[var(--text-muted)]">
                  Pending Invitations
                </p>
                <p className="mt-2 text-2xl font-bold text-amber-300">
                  {pendingInvitationsCount}
                </p>
              </article>
            </div>

            {!isVaultInitialized ? (
              <StatusAlert
                variant="info"
                title="Vault Not Yet Initialized"
                message="You can invite and verify Trusted Contacts now. Once ready to generate Shamir key shares, initialize your encrypted Digital Asset Vault under Vault -> Initialize."
              />
            ) : null}

            {showInviteForm ? (
              <InviteContactPanel
                onInvited={() => reloadWorkspace()}
                onCancel={() => setShowInviteForm(false)}
              />
            ) : null}

            {/* Verified Contacts Table */}
            <section className="space-y-3" aria-labelledby={contactsCapId}>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h2
                  id={contactsCapId}
                  className="text-lg font-semibold text-[var(--text-primary)]"
                >
                  Accepted Trusted Contacts ({contacts.length})
                </h2>
                <Link
                  to="/contacts/invite"
                  className="text-xs font-semibold text-[var(--accent-emerald-bright)] hover:underline"
                >
                  Open Dedicated Invite Page
                </Link>
              </div>

              {loading ? (
                <div className="estate-card rounded-2xl p-6 text-sm text-[var(--text-secondary)]">
                  Loading trusted contacts...
                </div>
              ) : contacts.length === 0 ? (
                <div className="estate-card rounded-2xl p-6 space-y-2">
                  <p className="text-sm font-medium text-[var(--text-primary)]">
                    No verified trusted contacts yet
                  </p>
                  <p className="text-xs text-[var(--text-secondary)]">
                    Click <strong>Invite Contact</strong> above to send a single-use invitation link.
                  </p>
                </div>
              ) : (
                <div
                  tabIndex={0}
                  role="region"
                  aria-labelledby={contactsCapId}
                  className="table-wrapper"
                >
                  <table className="security-table">
                    <thead>
                      <tr>
                        <th scope="col">Contact</th>
                        <th scope="col">Email</th>
                        <th scope="col">Relationship</th>
                        <th scope="col">Status</th>
                        <th scope="col">Assigned Role</th>
                        <th scope="col">Recipient Key</th>
                        <th scope="col">Added / Updated</th>
                        <th scope="col">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {contacts.map((contact) => (
                        <tr key={contact.id}>
                          <th scope="row" className="text-left font-semibold text-[var(--text-primary)]">
                            {contact.displayName}
                          </th>
                          <td data-label="Email" className="text-[var(--text-secondary)]">
                            {contact.contactEmail}
                          </td>
                          <td data-label="Relationship" className="text-[var(--text-secondary)]">
                            {contact.relationship || "—"}
                          </td>
                          <td data-label="Status">
                            <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/45 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
                              <CheckCircle2 className="size-3" aria-hidden="true" />
                              Accepted
                            </span>
                          </td>
                          <td data-label="Role" className="font-medium text-[var(--text-primary)]">
                            {ROLE_LABELS[contact.role] || contact.role}
                          </td>
                          <td data-label="Recipient Key">
                            {contact.recipientKey?.hasActiveKey ? (
                              <span
                                title={contact.recipientKey.keyFingerprint}
                                className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-xs text-emerald-300"
                              >
                                v{contact.recipientKey.keyVersion} · Verified
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/10 px-2.5 py-0.5 text-xs text-amber-200">
                                <ShieldAlert className="size-3" aria-hidden="true" />
                                Awaiting Key
                              </span>
                            )}
                          </td>
                          <td data-label="Dates" className="text-xs text-[var(--text-muted)]">
                            <div>Added: {formatDateTime(contact.createdAt)}</div>
                            <div>Updated: {formatDateTime(contact.updatedAt)}</div>
                          </td>
                          <td data-label="Actions">
                            <div className="flex flex-wrap gap-2">
                              <Link
                                to={`/contacts/${contact.id}`}
                                className="inline-flex min-h-9 items-center justify-center rounded-lg border border-[var(--border-control)] bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-semibold text-[var(--text-primary)] no-underline hover:border-emerald-400/70"
                              >
                                Details &amp; Role
                              </Link>
                              <button
                                type="button"
                                disabled={busyId === contact.id}
                                onClick={() =>
                                  setConfirmDialog({
                                    open: true,
                                    type: "remove",
                                    target: contact,
                                  })
                                }
                                className="inline-flex min-h-9 items-center gap-1 rounded-lg border border-rose-500/45 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/20 disabled:opacity-60"
                              >
                                <Trash2 className="size-3.5" aria-hidden="true" />
                                <span>Remove</span>
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            {/* Invitations Tracker Table */}
            <section className="space-y-3" aria-labelledby={invitesCapId}>
              <h2
                id={invitesCapId}
                className="text-lg font-semibold text-[var(--text-primary)]"
              >
                Sent Invitations History ({invitations.length})
              </h2>

              {invitations.length === 0 ? (
                <div className="estate-card rounded-2xl p-6 text-sm text-[var(--text-secondary)]">
                  No invitations sent yet.
                </div>
              ) : (
                <div
                  tabIndex={0}
                  role="region"
                  aria-labelledby={invitesCapId}
                  className="table-wrapper"
                >
                  <table className="security-table">
                    <thead>
                      <tr>
                        <th scope="col">Contact</th>
                        <th scope="col">Email</th>
                        <th scope="col">Role</th>
                        <th scope="col">Status</th>
                        <th scope="col">Sent / Status Date</th>
                        <th scope="col">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {invitations.map((invite) => {
                        const badge =
                          INVITATION_STATUS_BADGES[invite.status] ||
                          INVITATION_STATUS_BADGES.pending;
                        const actionable = ["pending", "expired"].includes(
                          invite.status
                        );
                        return (
                          <tr key={invite.id}>
                            <th scope="row" className="text-left font-semibold text-[var(--text-primary)]">
                              {invite.contactName}
                            </th>
                            <td data-label="Email" className="text-[var(--text-secondary)]">
                              {invite.invitedEmail}
                            </td>
                            <td data-label="Role" className="text-[var(--text-primary)]">
                              {ROLE_LABELS[invite.assignedRole] || invite.assignedRole}
                            </td>
                            <td data-label="Status">
                              <span
                                className={`inline-flex rounded-full border px-2.5 py-0.5 text-xs font-medium ${badge.className}`}
                              >
                                {badge.label}
                              </span>
                            </td>
                            <td data-label="Timestamps" className="text-xs text-[var(--text-muted)]">
                              <div>Added: {formatDateTime(invite.createdAt)}</div>
                              <div>Updated: {formatDateTime(invite.updatedAt)}</div>
                            </td>
                            <td data-label="Actions">
                              {actionable ? (
                                <div className="flex flex-wrap gap-2">
                                  <button
                                    type="button"
                                    disabled={busyId === invite.id}
                                    onClick={() => handleResend(invite)}
                                    className="inline-flex min-h-9 items-center gap-1 rounded-lg border border-[var(--border-control)] bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-semibold text-[var(--text-primary)] hover:border-emerald-400/70 disabled:opacity-60"
                                  >
                                    <RefreshCw className="size-3" aria-hidden="true" />
                                    <span>Resend</span>
                                  </button>
                                  <button
                                    type="button"
                                    disabled={busyId === invite.id}
                                    onClick={() =>
                                      setConfirmDialog({
                                        open: true,
                                        type: "revoke",
                                        target: invite,
                                      })
                                    }
                                    className="inline-flex min-h-9 items-center gap-1 rounded-lg border border-rose-500/45 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/20 disabled:opacity-60"
                                  >
                                    <span>Revoke</span>
                                  </button>
                                </div>
                              ) : (
                                <span className="text-xs text-[var(--text-muted)]">
                                  Finalized
                                </span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        )
      ) : (
        /* Incoming Trust & Recipient Public Key View */
        <div className="space-y-6">
          {incoming.pendingInvitationCount > 0 ? (
            <StatusAlert
              variant="info"
              title="Pending Invitations Waiting for Your Response"
              message={`You have ${incoming.pendingInvitationCount} pending trusted-contact invitation(s) addressed to your email. Open the invitation link sent to your email inbox to review and respond.`}
            />
          ) : null}

          <section className="estate-card rounded-2xl p-6 space-y-4">
            <h2 className="text-lg font-semibold text-[var(--text-primary)]">
              Estates That Designate You ({incoming.relationships?.length || 0})
            </h2>
            <p className="text-xs text-[var(--text-secondary)]">
              You only see accounts where you explicitly verified and accepted an invitation.
              Holding an assigned Shamir share does not grant unilateral access or reconstruct a VMK.
            </p>

            {(incoming.relationships || []).length === 0 ? (
              <p className="text-sm text-[var(--text-muted)]">
                No verified incoming trusted relationships yet.
              </p>
            ) : (
              <div className="grid gap-4 sm:grid-cols-2">
                {incoming.relationships.map((rel) => (
                  <article
                    key={rel.id}
                    className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 space-y-2"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                          {rel.ownerName}
                        </h3>
                        <p className="text-xs text-[var(--text-muted)]">
                          {rel.ownerEmail}
                        </p>
                      </div>
                      <span className="rounded-full border border-emerald-500/45 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
                        {ROLE_LABELS[rel.role] || rel.role}
                      </span>
                    </div>
                    {rel.relationship ? (
                      <p className="text-xs text-[var(--text-secondary)]">
                        Relationship: {rel.relationship}
                      </p>
                    ) : null}
                    {rel.shareAssignment ? (
                      <p className="text-xs font-medium text-emerald-300">
                        Assigned Encrypted Share #{rel.shareAssignment.shareIndex} · Vault Key v
                        {rel.shareAssignment.vaultKeyVersion} · Verified Recipient Key v
                        {rel.shareAssignment.recipientKeyVersion}
                      </p>
                    ) : rel.role === "recovery_participant" ? (
                      <p className="text-xs text-amber-200">
                        No active encrypted share assigned yet.
                      </p>
                    ) : null}
                  </article>
                ))}
              </div>
            )}
          </section>

          <RecipientKeyCard
            onKeyReady={(keyDoc) => {
              if (keyDoc) {
                setActionNotice(
                  `Verified recipient key v${keyDoc.keyVersion} (${formatKeyFingerprint(keyDoc.keyFingerprint)}) active.`
                );
              }
            }}
          />
        </div>
      )}

      <ConfirmDialog
        open={confirmDialog.open}
        busy={Boolean(busyId)}
        title={
          confirmDialog.type === "revoke"
            ? "Revoke Pending Invitation?"
            : "Remove Accepted Trusted Contact?"
        }
        description={
          confirmDialog.type === "revoke"
            ? `Revoking ${confirmDialog.target?.contactName || ""}'s invitation invalidates their email token immediately so it can no longer be accepted.`
            : `Removing ${confirmDialog.target?.displayName || ""} revokes their role. If they participated in your active Shamir share set, that share set will be invalidated immediately and must be regenerated (note: removal prevents future recovery use but cannot erase ciphertext copies a contact may previously have saved).`
        }
        confirmLabel={
          confirmDialog.type === "revoke" ? "Revoke Invitation" : "Remove Contact"
        }
        onConfirm={handleConfirmedDestructiveAction}
        onCancel={() =>
          setConfirmDialog({ open: false, type: null, target: null })
        }
      />
    </div>
  );
}
