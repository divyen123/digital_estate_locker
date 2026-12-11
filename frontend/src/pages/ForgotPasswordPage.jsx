import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { KeyRound, Mail } from "lucide-react";
import StatusAlert from "../components/StatusAlert";
import { extractApiError } from "../services/api";
import { requestPasswordReset } from "../services/authService";
import { validateEmailInput } from "../utils/validation";

/**
 * Forgot-password request page issuing rate-limited, single-use reset links
 * via Nodemailer without exposing account existence.
 */
export default function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const [emailError, setEmailError] = useState("");
  const [submitError, setSubmitError] = useState("");
  const [successMessage, setSuccessMessage] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const emailRef = useRef(null);

  useEffect(() => {
    document.title = "Forgot Password | Digital Estate Planner";
  }, []);

  async function handleSubmit(event) {
    event.preventDefault();
    setSubmitError("");
    setSuccessMessage("");

    const validationErr = validateEmailInput(email);
    if (validationErr) {
      setEmailError(validationErr);
      emailRef.current?.focus();
      return;
    }

    setSubmitting(true);
    try {
      const result = await requestPasswordReset(email.trim());
      setSuccessMessage(
        result?.message ||
          "If an account exists for that email, a password reset link has been sent."
      );
      setEmail("");
    } catch (error) {
      const parsed = extractApiError(
        error,
        "Unable to process password reset request."
      );
      setSubmitError(parsed.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="mx-auto flex max-w-lg flex-col gap-6 px-4 py-12 sm:px-6 sm:py-16">
      <section
        aria-labelledby="forgot-password-heading"
        className="estate-card rounded-2xl p-6 sm:p-8"
      >
        <div className="space-y-2 border-b border-[var(--border-subtle)] pb-5">
          <div className="inline-flex size-11 items-center justify-center rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
            <KeyRound className="size-5" aria-hidden="true" />
          </div>
          <h1
            id="forgot-password-heading"
            className="text-2xl font-bold text-[var(--text-primary)]"
          >
            Reset Your Password
          </h1>
          <p className="text-sm text-[var(--text-secondary)]">
            Enter your account email to receive a single-use password reset
            link. Resetting your password revokes all active sessions and
            trusted devices.
          </p>
        </div>

        <div className="mt-5 space-y-4">
          {successMessage ? (
            <StatusAlert
              variant="success"
              title="Reset Request Processed"
              message={successMessage}
            />
          ) : null}

          {submitError ? (
            <StatusAlert
              variant="error"
              title="Request Failed"
              message={submitError}
            />
          ) : null}
        </div>

        <form
          className="mt-6 space-y-5"
          method="POST"
          noValidate
          onSubmit={handleSubmit}
        >
          <div className="space-y-1.5">
            <label
              htmlFor="forgot-email"
              className="block text-sm font-medium text-[var(--text-primary)]"
            >
              Email Address{" "}
              <span className="text-emerald-400" aria-hidden="true">
                *
              </span>
            </label>
            <input
              ref={emailRef}
              id="forgot-email"
              name="email"
              type="email"
              inputMode="email"
              autoComplete="email"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              enterKeyHint="done"
              required
              value={email}
              onChange={(e) => {
                setEmail(e.target.value);
                if (emailError) setEmailError("");
                setSubmitError("");
              }}
              aria-invalid={emailError ? "true" : undefined}
              aria-describedby={emailError ? "forgot-email-error" : undefined}
              placeholder="owner@example.com"
              className="estate-input"
            />
            {emailError ? (
              <p
                id="forgot-email-error"
                className="text-xs font-medium text-rose-300"
              >
                {emailError}
              </p>
            ) : null}
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="inline-flex min-h-12 w-full items-center justify-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-[#34d399] disabled:cursor-not-allowed disabled:opacity-65"
          >
            <Mail className="size-4" aria-hidden="true" />
            <span>
              {submitting ? "Sending Reset Link..." : "Send Reset Link"}
            </span>
          </button>
        </form>

        <div className="mt-6 border-t border-[var(--border-subtle)] pt-5 text-sm">
          <Link
            to="/login"
            className="font-medium text-[var(--accent-emerald-bright)] no-underline hover:underline"
          >
            Back to Sign In
          </Link>
        </div>
      </section>
    </div>
  );
}
