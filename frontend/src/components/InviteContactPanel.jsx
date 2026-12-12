import { useId, useState } from "react";
import { MailPlus, ShieldAlert } from "lucide-react";
import StatusAlert from "./StatusAlert";
import { extractApiError } from "../services/api";
import { inviteTrustedContact } from "../services/trustedContactsApiService";
import { CONTACT_ROLE_OPTIONS } from "../utils/trustedContactRoles";
import { validateEmailInput, validateNameInput } from "../utils/validation";

/**
 * Form component for inviting another registered Digital Estate Planner user
 * as a Trusted Contact, Recovery Participant, or Emergency Contact.
 */
export default function InviteContactPanel({ onInvited, onCancel }) {
  const [form, setForm] = useState({
    email: "",
    name: "",
    relationship: "",
    personalNote: "",
    assignedRole: "trusted_contact",
  });
  const [fieldErrors, setFieldErrors] = useState({});
  const [submitError, setSubmitError] = useState("");
  const [submitSuccess, setSubmitSuccess] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const headingId = useId();
  const emailId = useId();
  const nameId = useId();
  const relId = useId();
  const noteId = useId();

  function updateField(key, value) {
    setForm((prev) => ({ ...prev, [key]: value }));
    setFieldErrors((prev) => ({ ...prev, [key]: "" }));
    setSubmitError("");
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setSubmitError("");
    setSubmitSuccess("");

    const emailErr = validateEmailInput(form.email);
    const nameErr = validateNameInput(form.name);
    const nextErrors = { email: emailErr, name: nameErr };
    setFieldErrors(nextErrors);

    if (emailErr || nameErr) {
      return;
    }

    setSubmitting(true);
    try {
      const res = await inviteTrustedContact({
        email: form.email.trim(),
        name: form.name.trim(),
        relationship: form.relationship.trim(),
        personalNote: form.personalNote.trim(),
        assignedRole: form.assignedRole,
      });

      setSubmitSuccess(
        res?.message || `Invitation dispatched to ${form.email.trim()}.`
      );
      setForm({
        email: "",
        name: "",
        relationship: "",
        personalNote: "",
        assignedRole: "trusted_contact",
      });
      onInvited?.(res?.invitation || null);
    } catch (err) {
      const parsed = extractApiError(err, "Unable to create trusted contact invitation.");
      setSubmitError(parsed.message);
      if (Object.keys(parsed.fieldErrors).length > 0) {
        setFieldErrors((prev) => ({ ...prev, ...parsed.fieldErrors }));
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section
      aria-labelledby={headingId}
      className="estate-card rounded-2xl p-6 space-y-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[var(--border-subtle)] pb-4">
        <div className="space-y-1">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Invite Estate Contact
          </p>
          <h2
            id={headingId}
            className="text-lg font-semibold text-[var(--text-primary)]"
          >
            Send Single-Use Trusted Contact Invitation
          </h2>
          <p className="text-xs text-[var(--text-secondary)]">
            Invite another verified Digital Estate Planner account. Trust is only established
            after the recipient signs in with matching credentials and explicitly accepts.
          </p>
        </div>

        {onCancel ? (
          <button
            type="button"
            onClick={onCancel}
            className="inline-flex min-h-10 items-center justify-center rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)] hover:border-emerald-400/70"
          >
            Close
          </button>
        ) : null}
      </div>

      {submitError ? (
        <StatusAlert variant="error" title="Invitation Not Sent" message={submitError} />
      ) : null}
      {submitSuccess ? (
        <StatusAlert variant="success" title="Invitation Sent" message={submitSuccess} />
      ) : null}

      <form onSubmit={handleSubmit} className="space-y-5" noValidate>
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label
              htmlFor={emailId}
              className="block text-sm font-medium text-[var(--text-primary)]"
            >
              Contact Email Address <span className="text-emerald-400" aria-hidden="true">*</span>
            </label>
            <input
              id={emailId}
              name="email"
              type="email"
              autoComplete="email"
              autoCapitalize="none"
              spellCheck={false}
              required
              value={form.email}
              onChange={(e) => updateField("email", e.target.value)}
              placeholder="contact@example.com"
              aria-invalid={fieldErrors.email ? "true" : undefined}
              className="estate-input"
            />
            {fieldErrors.email ? (
              <p className="text-xs font-medium text-rose-300">{fieldErrors.email}</p>
            ) : null}
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor={nameId}
              className="block text-sm font-medium text-[var(--text-primary)]"
            >
              Display Name <span className="text-emerald-400" aria-hidden="true">*</span>
            </label>
            <input
              id={nameId}
              name="name"
              type="text"
              autoComplete="name"
              required
              value={form.name}
              onChange={(e) => updateField("name", e.target.value)}
              placeholder="e.g., Priya Nair"
              aria-invalid={fieldErrors.name ? "true" : undefined}
              className="estate-input"
            />
            {fieldErrors.name ? (
              <p className="text-xs font-medium text-rose-300">{fieldErrors.name}</p>
            ) : null}
          </div>
        </div>

        <div className="space-y-1.5">
          <label
            htmlFor={relId}
            className="block text-sm font-medium text-[var(--text-primary)]"
          >
            Relationship Label (Optional)
          </label>
          <input
            id={relId}
            name="relationship"
            type="text"
            maxLength={80}
            value={form.relationship}
            onChange={(e) => updateField("relationship", e.target.value)}
            placeholder="e.g., Spouse, Sibling, Estate Attorney, Colleague"
            className="estate-input"
          />
        </div>

        <fieldset className="space-y-3">
          <legend className="text-sm font-medium text-[var(--text-primary)]">
            Assigned Contact Role <span className="text-emerald-400" aria-hidden="true">*</span>
          </legend>

          <div className="grid gap-3 md:grid-cols-3">
            {CONTACT_ROLE_OPTIONS.map((option) => {
              const checked = form.assignedRole === option.value;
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
                      name="assignedRole"
                      value={option.value}
                      checked={checked}
                      onChange={() => updateField("assignedRole", option.value)}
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

        <div className="space-y-1.5">
          <label
            htmlFor={noteId}
            className="block text-sm font-medium text-[var(--text-primary)]"
          >
            Personal Note for Recipient (Optional)
          </label>
          <textarea
            id={noteId}
            name="personalNote"
            rows={2}
            maxLength={500}
            value={form.personalNote}
            onChange={(e) => updateField("personalNote", e.target.value)}
            placeholder="Optional context included in the invitation email..."
            className="estate-input"
          />
          <p className="flex items-center gap-1.5 text-xs text-[var(--text-muted)]">
            <ShieldAlert className="size-3.5 shrink-0 text-amber-300" aria-hidden="true" />
            <span>
              Never put vault passphrases, PINs, or cryptographic secrets inside invitation notes.
            </span>
          </p>
        </div>

        <button
          type="submit"
          disabled={submitting}
          className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
        >
          <MailPlus className="size-4" aria-hidden="true" />
          <span>{submitting ? "Sending Invitation..." : "Send Trusted Invitation"}</span>
        </button>
      </form>
    </section>
  );
}
