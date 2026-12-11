import { useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { MailCheck, Send } from "lucide-react";
import StatusAlert from "../components/StatusAlert";
import { extractApiError } from "../services/api";
import {
  resendVerificationEmail,
  verifyEmailToken,
} from "../services/authService";
import { validateEmailInput } from "../utils/validation";

/**
 * Email verification confirmation page + rate-limited resend verification form.
 */
export default function VerifyEmailPage() {
  const [searchParams] = useSearchParams();
  const token = searchParams.get("token")?.trim() || "";

  const [verifyState, setVerifyState] = useState({
    status: token ? "verifying" : "idle", // idle | verifying | success | error
    message: "",
  });

  const [email, setEmail] = useState("");
  const [emailError, setEmailError] = useState("");
  const [resendMessage, setResendMessage] = useState("");
  const [resendError, setResendError] = useState("");
  const [resending, setResending] = useState(false);

  const attemptedTokenRef = useRef("");

  useEffect(() => {
    document.title = "Verify Email | Digital Estate Planner";
  }, []);

  useEffect(() => {
    if (!token || attemptedTokenRef.current === token) {
      return;
    }
    attemptedTokenRef.current = token;

    verifyEmailToken(token)
      .then((data) => {
        setVerifyState({
          status: "success",
          message:
            data?.message ||
            "Your email address has been verified. You may now sign in.",
        });
      })
      .catch((error) => {
        const parsed = extractApiError(
          error,
          "Verification link is invalid or has expired."
        );
        setVerifyState({
          status: "error",
          message: parsed.message,
        });
      });
  }, [token]);

  async function handleResend(event) {
    event.preventDefault();
    setResendMessage("");
    setResendError("");

    const validationErr = validateEmailInput(email);
    if (validationErr) {
      setEmailError(validationErr);
      return;
    }

    setResending(true);
    try {
      const result = await resendVerificationEmail(email.trim());
      setResendMessage(
        result?.message ||
          "If an unverified account matches that email, a new verification link has been sent."
      );
      setEmail("");
    } catch (error) {
      const parsed = extractApiError(
        error,
        "Unable to resend verification email right now."
      );
      setResendError(parsed.message);
    } finally {
      setResending(false);
    }
  }

  return (
    <div className="mx-auto flex max-w-lg flex-col gap-6 px-4 py-12 sm:px-6 sm:py-16">
      <section
        aria-labelledby="verify-email-heading"
        className="estate-card rounded-2xl p-6 sm:p-8"
      >
        <div className="space-y-2 border-b border-[var(--border-subtle)] pb-5">
          <div className="inline-flex size-11 items-center justify-center rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
            <MailCheck className="size-5" aria-hidden="true" />
          </div>
          <h1
            id="verify-email-heading"
            className="text-2xl font-bold text-[var(--text-primary)]"
          >
            Email Verification
          </h1>
          <p className="text-sm text-[var(--text-secondary)]">
            Verify your email address to activate sign-in access.
          </p>
        </div>

        <div className="mt-6 space-y-5">
          {verifyState.status === "verifying" ? (
            <StatusAlert
              variant="info"
              title="Verifying Token..."
              message="Validating your verification link with the server."
            />
          ) : null}

          {verifyState.status === "success" ? (
            <StatusAlert
              variant="success"
              title="Email Verified"
              message={verifyState.message}
            >
              <div className="pt-2">
                <Link
                  to="/login"
                  className="inline-flex min-h-10 items-center rounded-lg bg-[var(--accent-emerald)] px-4 py-2 text-xs font-semibold text-[var(--accent-emerald-ink)] no-underline hover:bg-[#34d399]"
                >
                  Sign In to Your Account
                </Link>
              </div>
            </StatusAlert>
          ) : null}

          {verifyState.status === "error" ? (
            <StatusAlert
              variant="error"
              title="Verification Failed"
              message={verifyState.message}
            />
          ) : null}

          {verifyState.status !== "success" ? (
            <form
              method="POST"
              noValidate
              onSubmit={handleResend}
              className="space-y-4 border-t border-[var(--border-subtle)] pt-5"
            >
              <div className="space-y-1">
                <h2 className="text-base font-semibold text-[var(--text-primary)]">
                  Resend Verification Email
                </h2>
                <p className="text-xs text-[var(--text-secondary)]">
                  Enter the email address you registered with to request a new
                  verification link.
                </p>
              </div>

              {resendMessage ? (
                <StatusAlert
                  variant="success"
                  title="Verification Request Processed"
                  message={resendMessage}
                />
              ) : null}

              {resendError ? (
                <StatusAlert
                  variant="error"
                  title="Resend Failed"
                  message={resendError}
                />
              ) : null}

              <div className="space-y-1.5">
                <label
                  htmlFor="resend-verify-email"
                  className="block text-sm font-medium text-[var(--text-primary)]"
                >
                  Email Address
                </label>
                <input
                  id="resend-verify-email"
                  name="email"
                  type="email"
                  inputMode="email"
                  autoComplete="email"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  required
                  value={email}
                  onChange={(e) => {
                    setEmail(e.target.value);
                    if (emailError) setEmailError("");
                    setResendError("");
                  }}
                  aria-invalid={emailError ? "true" : undefined}
                  aria-describedby={
                    emailError ? "resend-verify-email-error" : undefined
                  }
                  placeholder="owner@example.com"
                  className="estate-input"
                />
                {emailError ? (
                  <p
                    id="resend-verify-email-error"
                    className="text-xs font-medium text-rose-300"
                  >
                    {emailError}
                  </p>
                ) : null}
              </div>

              <button
                type="submit"
                disabled={resending}
                className="inline-flex min-h-11 w-full items-center justify-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2.5 text-sm font-semibold text-[var(--text-primary)] transition-colors hover:border-emerald-400/70 hover:text-[var(--accent-emerald-bright)] disabled:cursor-not-allowed disabled:opacity-60"
              >
                <Send className="size-4" aria-hidden="true" />
                <span>
                  {resending ? "Sending Link..." : "Resend Verification Link"}
                </span>
              </button>
            </form>
          ) : null}
        </div>

        <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-subtle)] pt-5 text-sm">
          <Link
            to="/login"
            className="font-medium text-[var(--accent-emerald-bright)] no-underline hover:underline"
          >
            Back to Sign In
          </Link>
          <Link
            to="/register"
            className="font-medium text-[var(--text-secondary)] no-underline hover:text-[var(--text-primary)]"
          >
            Create Account
          </Link>
        </div>
      </section>
    </div>
  );
}
