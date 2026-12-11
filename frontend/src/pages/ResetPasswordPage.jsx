import { useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Check, LockKeyhole } from "lucide-react";
import PasswordField from "../components/PasswordField";
import StatusAlert from "../components/StatusAlert";
import { useAuth } from "../hooks/useAuth";
import { extractApiError } from "../services/api";
import { confirmPasswordReset } from "../services/authService";
import {
  getPasswordRequirements,
  validateStrongPassword,
} from "../utils/validation";

/**
 * Password reset confirmation screen. Requires a valid reset token from email
 * and never logs the user in automatically after updating the password.
 */
export default function ResetPasswordPage() {
  const [searchParams] = useSearchParams();
  const token = searchParams.get("token")?.trim() || "";

  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [fieldErrors, setFieldErrors] = useState({});
  const [submitError, setSubmitError] = useState("");
  const [successMessage, setSuccessMessage] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const passwordRef = useRef(null);
  const confirmRef = useRef(null);
  const { clearAuth } = useAuth();

  useEffect(() => {
    document.title = "Set New Password | Digital Estate Planner";
  }, []);

  const requirements = getPasswordRequirements(password);
  const hasValidTokenParam = /^[0-9a-f]{32,128}$/i.test(token);

  async function handleSubmit(event) {
    event.preventDefault();
    setSubmitError("");

    const pwdErr = validateStrongPassword(password);
    const confirmErr = !confirmPassword
      ? "Please confirm your new password."
      : confirmPassword !== password
        ? "Passwords do not match."
        : "";

    setFieldErrors({ password: pwdErr, confirmPassword: confirmErr });

    if (pwdErr) {
      passwordRef.current?.focus();
      return;
    }
    if (confirmErr) {
      confirmRef.current?.focus();
      return;
    }

    setSubmitting(true);
    try {
      const result = await confirmPasswordReset({
        token,
        password,
        confirmPassword,
      });

      clearAuth();
      setSuccessMessage(
        result?.message ||
          "Your password has been reset. Please sign in with your new password."
      );
      setPassword("");
      setConfirmPassword("");
    } catch (error) {
      const parsed = extractApiError(
        error,
        "Unable to reset password. Request a new reset link."
      );
      setSubmitError(parsed.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="mx-auto flex max-w-lg flex-col gap-6 px-4 py-12 sm:px-6 sm:py-16">
      <section
        aria-labelledby="reset-password-heading"
        className="estate-card rounded-2xl p-6 sm:p-8"
      >
        <div className="space-y-2 border-b border-[var(--border-subtle)] pb-5">
          <div className="inline-flex size-11 items-center justify-center rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
            <LockKeyhole className="size-5" aria-hidden="true" />
          </div>
          <h1
            id="reset-password-heading"
            className="text-2xl font-bold text-[var(--text-primary)]"
          >
            Choose a New Password
          </h1>
          <p className="text-sm text-[var(--text-secondary)]">
            Resetting your password invalidates all existing sessions and
            trusted devices. You will need to sign in again afterward.
          </p>
        </div>

        <div className="mt-5 space-y-4">
          {!hasValidTokenParam && !successMessage ? (
            <StatusAlert
              variant="error"
              title="Missing or Invalid Reset Link"
              message="This password reset link is incomplete or invalid. Request a new reset link below."
            >
              <div className="pt-2">
                <Link
                  to="/forgot-password"
                  className="text-xs font-semibold text-[var(--accent-emerald-bright)] no-underline hover:underline"
                >
                  Request a new password reset link
                </Link>
              </div>
            </StatusAlert>
          ) : null}

          {successMessage ? (
            <StatusAlert
              variant="success"
              title="Password Updated"
              message={successMessage}
            >
              <div className="pt-2">
                <Link
                  to="/login"
                  className="inline-flex min-h-10 items-center rounded-lg bg-[var(--accent-emerald)] px-4 py-2 text-xs font-semibold text-[var(--accent-emerald-ink)] no-underline hover:bg-[#34d399]"
                >
                  Sign In with New Password
                </Link>
              </div>
            </StatusAlert>
          ) : null}

          {submitError ? (
            <StatusAlert
              variant="error"
              title="Password Reset Failed"
              message={submitError}
            />
          ) : null}
        </div>

        {hasValidTokenParam && !successMessage ? (
          <form
            className="mt-6 space-y-5"
            method="POST"
            noValidate
            onSubmit={handleSubmit}
          >
            <PasswordField
              inputRef={passwordRef}
              id="reset-new-password"
              name="password"
              label="New Password"
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
                if (fieldErrors.password) {
                  setFieldErrors((prev) => ({ ...prev, password: "" }));
                }
                setSubmitError("");
              }}
              autoComplete="new-password"
              enterKeyHint="next"
              placeholder="Create a strong new password"
              error={fieldErrors.password}
            />

            <ul
              aria-label="Password strength requirements"
              className="grid gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3.5 text-xs list-none m-0"
            >
              {requirements.map((req) => (
                <li
                  key={req.label}
                  className={`flex items-center gap-2 ${
                    req.met
                      ? "text-[var(--accent-emerald-bright)]"
                      : "text-[var(--text-muted)]"
                  }`}
                >
                  <Check
                    className={`size-3.5 shrink-0 ${
                      req.met ? "opacity-100" : "opacity-35"
                    }`}
                    aria-hidden="true"
                  />
                  <span>{req.label}</span>
                </li>
              ))}
            </ul>

            <PasswordField
              inputRef={confirmRef}
              id="reset-confirm-password"
              name="confirmPassword"
              label="Confirm New Password"
              value={confirmPassword}
              onChange={(e) => {
                setConfirmPassword(e.target.value);
                if (fieldErrors.confirmPassword) {
                  setFieldErrors((prev) => ({ ...prev, confirmPassword: "" }));
                }
                setSubmitError("");
              }}
              autoComplete="new-password"
              enterKeyHint="done"
              placeholder="Re-enter your new password"
              error={fieldErrors.confirmPassword}
            />

            <button
              type="submit"
              disabled={submitting}
              className="inline-flex min-h-12 w-full items-center justify-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-[#34d399] disabled:cursor-not-allowed disabled:opacity-65"
            >
              <span>
                {submitting ? "Updating Password..." : "Reset Password"}
              </span>
            </button>
          </form>
        ) : null}

        <div className="mt-6 border-t border-[var(--border-subtle)] pt-5 text-sm">
          <Link
            to="/login"
            className="font-medium text-[var(--text-secondary)] no-underline hover:text-[var(--text-primary)]"
          >
            Return to Sign In
          </Link>
        </div>
      </section>
    </div>
  );
}
