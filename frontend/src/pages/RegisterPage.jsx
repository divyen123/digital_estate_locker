import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Check, ShieldPlus, UserPlus } from "lucide-react";
import PasswordField from "../components/PasswordField";
import StatusAlert from "../components/StatusAlert";
import { extractApiError } from "../services/api";
import { registerUser } from "../services/authService";
import {
  getPasswordRequirements,
  validateEmailInput,
  validateNameInput,
  validateStrongPassword,
} from "../utils/validation";

/**
 * Account registration page supporting backend validation, Argon2id hashing,
 * and email verification onboarding.
 */
export default function RegisterPage() {
  const [form, setForm] = useState({
    name: "",
    email: "",
    password: "",
    confirmPassword: "",
  });
  const [touched, setTouched] = useState({});
  const [fieldErrors, setFieldErrors] = useState({});
  const [submitError, setSubmitError] = useState("");
  const [successMessage, setSuccessMessage] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const nameRef = useRef(null);
  const emailRef = useRef(null);
  const passwordRef = useRef(null);
  const confirmRef = useRef(null);

  useEffect(() => {
    document.title = "Create Estate Account | Digital Estate Planner";
  }, []);

  const requirements = getPasswordRequirements(form.password);

  function validateField(fieldName, values = form) {
    if (fieldName === "name") return validateNameInput(values.name);
    if (fieldName === "email") return validateEmailInput(values.email);
    if (fieldName === "password") return validateStrongPassword(values.password);
    if (fieldName === "confirmPassword") {
      if (!values.confirmPassword) return "Please confirm your password.";
      if (values.confirmPassword !== values.password) {
        return "Passwords do not match.";
      }
      return "";
    }
    return "";
  }

  function handleChange(field) {
    return (event) => {
      const nextValue = event.target.value;
      const nextForm = { ...form, [field]: nextValue };
      setForm(nextForm);
      setSubmitError("");

      // Clear active field errors immediately as user fixes input
      if (fieldErrors[field]) {
        const nextErr = validateField(field, nextForm);
        setFieldErrors((prev) => ({
          ...prev,
          [field]: nextErr,
        }));
      }
      if (field === "password" && fieldErrors.confirmPassword) {
        const confirmErr = validateField("confirmPassword", nextForm);
        setFieldErrors((prev) => ({
          ...prev,
          confirmPassword: confirmErr,
        }));
      }
    };
  }

  function handleBlur(field) {
    return () => {
      if (!form[field] && !touched[field]) {
        return;
      }
      setTouched((prev) => ({ ...prev, [field]: true }));
      const err = validateField(field);
      setFieldErrors((prev) => ({ ...prev, [field]: err }));
    };
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setSubmitError("");
    setSuccessMessage("");

    const nextErrors = {
      name: validateField("name"),
      email: validateField("email"),
      password: validateField("password"),
      confirmPassword: validateField("confirmPassword"),
    };

    setFieldErrors(nextErrors);
    setTouched({
      name: true,
      email: true,
      password: true,
      confirmPassword: true,
    });

    if (nextErrors.name) {
      nameRef.current?.focus();
      return;
    }
    if (nextErrors.email) {
      emailRef.current?.focus();
      return;
    }
    if (nextErrors.password) {
      passwordRef.current?.focus();
      return;
    }
    if (nextErrors.confirmPassword) {
      confirmRef.current?.focus();
      return;
    }

    setSubmitting(true);
    try {
      const result = await registerUser({
        name: form.name.trim(),
        email: form.email.trim(),
        password: form.password,
        confirmPassword: form.confirmPassword,
      });

      setSuccessMessage(
        result?.message ||
          "If this email is eligible, a verification link has been sent to your inbox."
      );
      setForm({ name: "", email: "", password: "", confirmPassword: "" });
      setTouched({});
      setFieldErrors({});
    } catch (error) {
      const parsed = extractApiError(
        error,
        "Unable to complete registration right now."
      );
      setSubmitError(parsed.message);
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
        aria-labelledby="register-heading"
        className="estate-card rounded-2xl p-6 sm:p-8"
      >
        <div className="space-y-2 border-b border-[var(--border-subtle)] pb-5">
          <div className="inline-flex size-11 items-center justify-center rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
            <ShieldPlus className="size-5" aria-hidden="true" />
          </div>
          <h1
            id="register-heading"
            className="text-2xl font-bold text-[var(--text-primary)]"
          >
            Create Your Digital Estate
          </h1>
          <p className="text-sm text-[var(--text-secondary)]">
            Register an account secured with Argon2id hashing and mandatory
            email verification before your first sign-in.
          </p>
        </div>

        <div className="mt-5 space-y-4">
          {successMessage ? (
            <StatusAlert
              variant="success"
              title="Check Your Email to Verify"
              message={successMessage}
            >
              <div className="flex flex-wrap gap-4 pt-2 text-xs font-semibold">
                <Link
                  to="/verify-email"
                  className="text-[var(--accent-emerald-bright)] no-underline hover:underline"
                >
                  Need to resend verification?
                </Link>
                <Link
                  to="/login"
                  className="text-[var(--text-primary)] no-underline hover:underline"
                >
                  Proceed to Sign In
                </Link>
              </div>
            </StatusAlert>
          ) : null}

          {submitError ? (
            <StatusAlert variant="error" title="Registration Error" message={submitError} />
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
              htmlFor="register-name"
              className="block text-sm font-medium text-[var(--text-primary)]"
            >
              Full Name{" "}
              <span className="text-emerald-400" aria-hidden="true">
                *
              </span>
            </label>
            <input
              ref={nameRef}
              id="register-name"
              name="name"
              type="text"
              autoComplete="name"
              enterKeyHint="next"
              required
              value={form.name}
              onChange={handleChange("name")}
              onBlur={handleBlur("name")}
              aria-invalid={fieldErrors.name ? "true" : undefined}
              aria-describedby={fieldErrors.name ? "register-name-error" : undefined}
              placeholder="Alex Morgan"
              className="estate-input"
            />
            {fieldErrors.name ? (
              <p
                id="register-name-error"
                className="text-xs font-medium text-rose-300"
              >
                {fieldErrors.name}
              </p>
            ) : null}
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="register-email"
              className="block text-sm font-medium text-[var(--text-primary)]"
            >
              Email Address{" "}
              <span className="text-emerald-400" aria-hidden="true">
                *
              </span>
            </label>
            <input
              ref={emailRef}
              id="register-email"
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
              onChange={handleChange("email")}
              onBlur={handleBlur("email")}
              aria-invalid={fieldErrors.email ? "true" : undefined}
              aria-describedby={
                fieldErrors.email ? "register-email-error" : undefined
              }
              placeholder="owner@example.com"
              className="estate-input"
            />
            {fieldErrors.email ? (
              <p
                id="register-email-error"
                className="text-xs font-medium text-rose-300"
              >
                {fieldErrors.email}
              </p>
            ) : null}
          </div>

          <PasswordField
            inputRef={passwordRef}
            id="register-password"
            name="password"
            label="Account Password"
            value={form.password}
            onChange={handleChange("password")}
            onBlur={handleBlur("password")}
            autoComplete="new-password"
            enterKeyHint="next"
            placeholder="Create a strong password"
            hint="Use 8–128 characters combining upper/lowercase, digits, and symbols."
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
            id="register-confirm-password"
            name="confirmPassword"
            label="Confirm Password"
            value={form.confirmPassword}
            onChange={handleChange("confirmPassword")}
            onBlur={handleBlur("confirmPassword")}
            autoComplete="new-password"
            enterKeyHint="done"
            placeholder="Re-enter your password"
            error={fieldErrors.confirmPassword}
          />

          <button
            type="submit"
            disabled={submitting}
            className="inline-flex min-h-12 w-full items-center justify-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-[#34d399] disabled:cursor-not-allowed disabled:opacity-65"
          >
            <UserPlus className="size-4" aria-hidden="true" />
            <span>
              {submitting ? "Creating Account..." : "Create Estate Account"}
            </span>
          </button>
        </form>

        <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-subtle)] pt-5 text-sm">
          <Link
            to="/login"
            className="font-medium text-[var(--accent-emerald-bright)] no-underline hover:underline"
          >
            Already have an account? Sign In
          </Link>
          <Link
            to="/verify-email"
            className="font-medium text-[var(--text-secondary)] no-underline hover:text-[var(--text-primary)]"
          >
            Resend verification
          </Link>
        </div>
      </section>
    </div>
  );
}
