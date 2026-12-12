import { useEffect, useRef, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { KeyRound, Lock } from "lucide-react";
import PasswordField from "../components/PasswordField";
import StatusAlert from "../components/StatusAlert";
import { useAuth } from "../hooks/useAuth";
import { extractApiError } from "../services/api";
import { loginUser } from "../services/authService";
import { validateEmailInput } from "../utils/validation";

/**
 * Login page authenticating via server-side sessions and routing unrecognized
 * browsers through mandatory second-factor email OTP verification.
 */
export default function LoginPage() {
  const [form, setForm] = useState({ email: "", password: "" });
  const [fieldErrors, setFieldErrors] = useState({});
  const [submitError, setSubmitError] = useState("");
  const [errorCode, setErrorCode] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const emailRef = useRef(null);
  const passwordRef = useRef(null);
  const navigate = useNavigate();
  const location = useLocation();
  const { setAuthenticatedUser } = useAuth();

  const fromLocation = location.state?.from;
  const redirectTo = fromLocation?.pathname
    ? `${fromLocation.pathname}${fromLocation.search || ""}`
    : "/dashboard";
  const statusNotice = location.state?.notice || "";

  useEffect(() => {
    document.title = "Sign In | Digital Estate Planner";
  }, []);

  async function handleSubmit(event) {
    event.preventDefault();
    setSubmitError("");
    setErrorCode("");

    const emailErr = validateEmailInput(form.email);
    const passwordErr = form.password ? "" : "Password is required.";
    const nextErrors = {
      email: emailErr,
      password: passwordErr,
    };

    setFieldErrors(nextErrors);

    if (emailErr) {
      emailRef.current?.focus();
      return;
    }
    if (passwordErr) {
      passwordRef.current?.focus();
      return;
    }

    setSubmitting(true);
    try {
      const result = await loginUser({
        email: form.email.trim(),
        password: form.password,
      });

      if (result?.requiresDeviceVerification) {
        navigate("/verify-device", {
          state: { from: redirectTo },
        });
        return;
      }

      if (result?.user) {
        setAuthenticatedUser(result.user);
        navigate(redirectTo, { replace: true });
      }
    } catch (error) {
      const parsed = extractApiError(
        error,
        "Unable to sign in. Please verify your credentials."
      );
      setSubmitError(parsed.message);
      setErrorCode(parsed.code);
      if (Object.keys(parsed.fieldErrors).length > 0) {
        setFieldErrors((prev) => ({ ...prev, ...parsed.fieldErrors }));
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="mx-auto flex max-w-lg flex-col gap-6 px-4 py-12 sm:px-6 sm:py-16">
      <section
        aria-labelledby="login-heading"
        className="estate-card rounded-2xl p-6 sm:p-8"
      >
        <div className="space-y-2 border-b border-[var(--border-subtle)] pb-5">
          <div className="inline-flex size-11 items-center justify-center rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
            <Lock className="size-5" aria-hidden="true" />
          </div>
          <h1
            id="login-heading"
            className="text-2xl font-bold text-[var(--text-primary)]"
          >
            Sign In to Digital Estate Planner
          </h1>
          <p className="text-sm text-[var(--text-secondary)]">
            Protected by Argon2id verification, server-side MongoDB sessions,
            and new-device OTP checks.
          </p>
        </div>

        <div className="mt-5 space-y-4">
          {statusNotice ? (
            <StatusAlert variant="success" title="Update" message={statusNotice} />
          ) : null}

          {submitError ? (
            <StatusAlert variant="error" title="Sign-In Blocked" message={submitError}>
              {errorCode === "EMAIL_NOT_VERIFIED" ? (
                <div className="pt-2">
                  <Link
                    to="/verify-email"
                    className="text-xs font-semibold text-[var(--accent-emerald-bright)] no-underline hover:underline"
                  >
                    Resend email verification link
                  </Link>
                </div>
              ) : null}
            </StatusAlert>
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
              htmlFor="login-email"
              className="block text-sm font-medium text-[var(--text-primary)]"
            >
              Email Address{" "}
              <span className="text-emerald-400" aria-hidden="true">
                *
              </span>
            </label>
            <input
              ref={emailRef}
              id="login-email"
              name="email"
              type="email"
              inputMode="email"
              autoComplete="email"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              enterKeyHint="next"
              required
              value={form.email}
              onChange={(e) => {
                setForm((prev) => ({ ...prev, email: e.target.value }));
                if (fieldErrors.email) {
                  setFieldErrors((prev) => ({ ...prev, email: "" }));
                }
                setSubmitError("");
              }}
              aria-invalid={fieldErrors.email ? "true" : undefined}
              aria-describedby={fieldErrors.email ? "login-email-error" : undefined}
              placeholder="owner@example.com"
              className="estate-input"
            />
            {fieldErrors.email ? (
              <p
                id="login-email-error"
                className="text-xs font-medium text-rose-300"
              >
                {fieldErrors.email}
              </p>
            ) : null}
          </div>

          <PasswordField
            inputRef={passwordRef}
            id="login-password"
            name="password"
            label="Password"
            value={form.password}
            onChange={(e) => {
              setForm((prev) => ({ ...prev, password: e.target.value }));
              if (fieldErrors.password) {
                setFieldErrors((prev) => ({ ...prev, password: "" }));
              }
              setSubmitError("");
            }}
            autoComplete="current-password"
            enterKeyHint="done"
            placeholder="Enter your password"
            error={fieldErrors.password}
          />

          <div className="flex justify-end">
            <Link
              to="/forgot-password"
              className="text-xs font-medium text-[var(--accent-emerald-bright)] no-underline hover:underline"
            >
              Forgot your password?
            </Link>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="inline-flex min-h-12 w-full items-center justify-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-[#34d399] disabled:cursor-not-allowed disabled:opacity-65"
          >
            <KeyRound className="size-4" aria-hidden="true" />
            <span>{submitting ? "Authenticating..." : "Sign In"}</span>
          </button>
        </form>

        <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-subtle)] pt-5 text-sm">
          <Link
            to="/register"
            className="font-medium text-[var(--accent-emerald-bright)] no-underline hover:underline"
          >
            Create an estate account
          </Link>
          <Link
            to="/verify-email"
            className="font-medium text-[var(--text-secondary)] no-underline hover:text-[var(--text-primary)]"
          >
            Verify email
          </Link>
        </div>
      </section>
    </div>
  );
}
