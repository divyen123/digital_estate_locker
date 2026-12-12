import { useEffect, useId, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  ArrowLeft,
  Save,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import ConfirmDialog from "../components/ConfirmDialog";
import RecentAuthCard from "../components/RecentAuthCard";
import StatusAlert from "../components/StatusAlert";
import { extractApiError } from "../services/api";
import {
  fetchTrustedContactDetail,
  removeTrustedContact,
  updateTrustedContact,
} from "../services/trustedContactsApiService";
import { formatDateTime } from "../utils/dateFormat";
import {
  CONTACT_ROLE_OPTIONS,
  ROLE_LABELS,
  formatKeyFingerprint,
} from "../utils/trustedContactRoles";

async function loadContactRecord(contactId, signal) {
  try {
    const res = await fetchTrustedContactDetail(contactId, signal);
    return { contact: res?.contact || null, error: "" };
  } catch (err) {
    if (signal?.aborted || err.name === "CanceledError") {
      return { contact: null, error: "" };
    }
    const parsed = extractApiError(err, "Unable to load contact details.");
    return { contact: null, error: parsed.message };
  }
}

export default function ContactDetailPage() {
  const { contactId } = useParams();
  const navigate = useNavigate();

  const [contact, setContact] = useState(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");

  const [form, setForm] = useState({
    displayName: "",
    relationship: "",
    personalNote: "",
    role: "trusted_contact",
    receiveEmergencyNotifications: false,
  });
  const [reauthUntil, setReauthUntil] = useState(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState("");
  const [saveNotice, setSaveNotice] = useState("");
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [removing, setRemoving] = useState(false);

  const nameId = useId();
  const relId = useId();
  const noteId = useId();

  useEffect(() => {
    document.title = "Contact Details & Permissions | Digital Estate Planner";
    let active = true;
    const controller = new AbortController();

    loadContactRecord(contactId, controller.signal).then((res) => {
      if (!active || controller.signal.aborted) return;
      if (res.contact) {
        setContact(res.contact);
        setForm({
          displayName: res.contact.displayName || "",
          relationship: res.contact.relationship || "",
          personalNote: res.contact.personalNote || "",
          role: res.contact.role || "trusted_contact",
          receiveEmergencyNotifications: Boolean(
            res.contact.receiveEmergencyNotifications
          ),
        });
      }
      setLoadError(res.error);
      setLoading(false);
    });

    return () => {
      active = false;
      controller.abort();
    };
  }, [contactId]);

  const roleDemotionWarning =
    contact?.role === "recovery_participant" &&
    form.role !== "recovery_participant" &&
    Boolean(contact?.activeShareAssignment);

  async function handleSave(event) {
    event.preventDefault();
    setSaveError("");
    setSaveNotice("");
    setSaving(true);

    try {
      const res = await updateTrustedContact(contactId, {
        displayName: form.displayName.trim(),
        relationship: form.relationship.trim(),
        personalNote: form.personalNote.trim(),
        role: form.role,
        receiveEmergencyNotifications: Boolean(
          form.receiveEmergencyNotifications
        ),
      });
      setContact(res?.contact || contact);
      setSaveNotice(res?.message || "Contact updated cleanly.");
    } catch (err) {
      const parsed = extractApiError(err, "Unable to update contact permissions.");
      setSaveError(parsed.message);
    } finally {
      setSaving(false);
    }
  }

  async function handleRemove() {
    setSaveError("");
    setRemoving(true);
    try {
      const res = await removeTrustedContact(contactId);
      setConfirmRemove(false);
      navigate("/contacts", {
        replace: true,
        state: { notice: res?.message || "Contact removed." },
      });
    } catch (err) {
      const parsed = extractApiError(err, "Unable to remove contact.");
      setSaveError(parsed.message);
      setConfirmRemove(false);
    } finally {
      setRemoving(false);
    }
  }

  return (
    <div className="mx-auto max-w-4xl space-y-6 px-4 py-10 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          to="/contacts"
          className="inline-flex min-h-10 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)] no-underline hover:border-emerald-400/70"
        >
          <ArrowLeft className="size-4" aria-hidden="true" />
          <span>Back to Trusted Contacts</span>
        </Link>

        {contact ? (
          <button
            type="button"
            disabled={removing}
            onClick={() => setConfirmRemove(true)}
            className="inline-flex min-h-10 items-center gap-2 rounded-xl border border-rose-500/45 bg-rose-500/10 px-4 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-500/20 disabled:opacity-60"
          >
            <Trash2 className="size-4" aria-hidden="true" />
            <span>Remove Contact</span>
          </button>
        ) : null}
      </div>

      {loading ? (
        <div className="estate-card rounded-2xl p-6 text-sm text-[var(--text-secondary)]">
          Loading trusted contact details...
        </div>
      ) : loadError ? (
        <StatusAlert variant="error" title="Unavailable" message={loadError} />
      ) : contact ? (
        <div className="space-y-6">
          <section className="estate-card rounded-2xl p-6 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[var(--border-subtle)] pb-4">
              <div>
                <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
                  Verified Contact Profile
                </p>
                <h1 className="text-2xl font-bold text-[var(--text-primary)]">
                  {contact.displayName}
                </h1>
                <p className="text-sm text-[var(--text-secondary)]">
                  {contact.contactEmail}
                </p>
              </div>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/45 bg-emerald-500/10 px-3 py-1 text-xs font-semibold text-emerald-300">
                <ShieldCheck className="size-4" aria-hidden="true" />
                {ROLE_LABELS[contact.role] || contact.role}
              </span>
            </div>

            <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                <dt className="text-xs font-medium text-[var(--text-muted)]">
                  Accepted &amp; Verified
                </dt>
                <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
                  {formatDateTime(contact.verifiedAt)}
                </dd>
              </div>
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                <dt className="text-xs font-medium text-[var(--text-muted)]">
                  Recipient Public Key
                </dt>
                <dd className="mt-1 text-xs font-mono font-semibold text-emerald-300 break-all">
                  {contact.recipientKey?.hasActiveKey
                    ? `v${contact.recipientKey.keyVersion} · ${formatKeyFingerprint(contact.recipientKey.keyFingerprint)}`
                    : "Not yet registered by recipient"}
                </dd>
              </div>
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                <dt className="text-xs font-medium text-[var(--text-muted)]">
                  Active Key Share Status
                </dt>
                <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
                  {contact.activeShareAssignment
                    ? `Share #${contact.activeShareAssignment.shareIndex} (Key v${contact.activeShareAssignment.recipientKeyVersion})`
                    : "No active share assigned"}
                </dd>
              </div>
            </dl>
          </section>

          <RecentAuthCard
            confirmedUntil={reauthUntil}
            onConfirmed={setReauthUntil}
            description="Changing contact roles or removing a contact requires account password confirmation within the last 5 minutes."
          />

          <section className="estate-card rounded-2xl p-6 space-y-5">
            <h2 className="text-lg font-semibold text-[var(--text-primary)]">
              Contact Permissions &amp; Metadata
            </h2>

            {saveError ? (
              <StatusAlert variant="error" title="Update Failed" message={saveError} />
            ) : null}
            {saveNotice ? (
              <StatusAlert variant="success" title="Saved" message={saveNotice} />
            ) : null}

            {roleDemotionWarning ? (
              <StatusAlert
                variant="warning"
                title="Active Share Set Will Be Invalidated"
                message="This contact currently holds a share in your active Shamir recovery share set. Saving a non-participant role will revoke that share set immediately until you regenerate fresh shares."
              />
            ) : null}

            <form onSubmit={handleSave} className="space-y-5" noValidate>
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label
                    htmlFor={nameId}
                    className="block text-sm font-medium text-[var(--text-primary)]"
                  >
                    Display Name
                  </label>
                  <input
                    id={nameId}
                    type="text"
                    required
                    value={form.displayName}
                    onChange={(e) =>
                      setForm((prev) => ({ ...prev, displayName: e.target.value }))
                    }
                    className="estate-input"
                  />
                </div>
                <div className="space-y-1.5">
                  <label
                    htmlFor={relId}
                    className="block text-sm font-medium text-[var(--text-primary)]"
                  >
                    Relationship
                  </label>
                  <input
                    id={relId}
                    type="text"
                    maxLength={80}
                    value={form.relationship}
                    onChange={(e) =>
                      setForm((prev) => ({ ...prev, relationship: e.target.value }))
                    }
                    className="estate-input"
                  />
                </div>
              </div>

              <fieldset className="space-y-3">
                <legend className="text-sm font-medium text-[var(--text-primary)]">
                  Assigned Role
                </legend>
                <div className="grid gap-3 md:grid-cols-3">
                  {CONTACT_ROLE_OPTIONS.map((option) => {
                    const checked = form.role === option.value;
                    return (
                      <label
                        key={option.value}
                        className={`flex cursor-pointer flex-col gap-1.5 rounded-xl border-2 p-4 transition-colors ${
                          checked
                            ? "border-emerald-400 bg-emerald-500/10"
                            : "border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-emerald-400/50"
                        }`}
                      >
                        <span className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
                          <input
                            type="radio"
                            name="contactRole"
                            value={option.value}
                            checked={checked}
                            onChange={() =>
                              setForm((prev) => ({
                                ...prev,
                                role: option.value,
                                receiveEmergencyNotifications:
                                  option.value === "emergency_contact"
                                    ? true
                                    : false,
                              }))
                            }
                            className="size-4 accent-emerald-400"
                          />
                          <span>{option.label}</span>
                        </span>
                        <span className="text-xs leading-relaxed text-[var(--text-secondary)]">
                          {option.description}
                        </span>
                      </label>
                    );
                  })}
                </div>
              </fieldset>

              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 space-y-2">
                <label className="flex cursor-pointer items-start gap-2.5 text-sm font-medium text-[var(--text-primary)]">
                  <input
                    type="checkbox"
                    checked={form.receiveEmergencyNotifications}
                    onChange={(e) =>
                      setForm((prev) => ({
                        ...prev,
                        receiveEmergencyNotifications: e.target.checked,
                      }))
                    }
                    className="mt-0.5 size-4 accent-emerald-400"
                  />
                  <span>
                    Eligible for Dead-Man&apos;s Switch Emergency Review Alerts
                  </span>
                </label>
                <p className="text-xs text-[var(--text-secondary)]">
                  Enabled automatically for Emergency Contacts. Keeps Recovery
                  Participants and general Trusted Contacts excluded unless
                  explicitly enabled by you. Never grants vault or key share
                  access.
                </p>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor={noteId}
                  className="block text-sm font-medium text-[var(--text-primary)]"
                >
                  Personal Note
                </label>
                <textarea
                  id={noteId}
                  rows={2}
                  maxLength={500}
                  value={form.personalNote}
                  onChange={(e) =>
                    setForm((prev) => ({ ...prev, personalNote: e.target.value }))
                  }
                  className="estate-input"
                />
                <p className="flex items-center gap-1.5 text-xs text-[var(--text-muted)]">
                  <ShieldAlert className="size-3.5 text-amber-300" aria-hidden="true" />
                  <span>Only the vault owner controls contact permissions and recovery roles.</span>
                </p>
              </div>

              <button
                type="submit"
                disabled={saving}
                className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] hover:bg-emerald-400 disabled:opacity-60"
              >
                <Save className="size-4" aria-hidden="true" />
                <span>{saving ? "Saving Changes..." : "Save Permissions & Details"}</span>
              </button>
            </form>
          </section>
        </div>
      ) : null}

      <ConfirmDialog
        open={confirmRemove}
        busy={removing}
        title="Remove Trusted Contact?"
        description={`Confirm removing ${contact?.displayName || "this contact"}. If they hold an active Shamir recovery share, the active share set will be revoked immediately and require regeneration.`}
        confirmLabel="Remove Contact"
        onConfirm={handleRemove}
        onCancel={() => setConfirmRemove(false)}
      />
    </div>
  );
}
