import { useEffect, useRef, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { RefreshCw, ShieldCheck } from "lucide-react";
import StatusAlert from "../components/StatusAlert";
import { useAuth } from "../hooks/useAuth";
import { extractApiError } from "../services/api";
import { resendDeviceOtp, verifyNewDevice } from "../services/authService";
import { validateOtpInput } from "../utils/validation";

/**
 * Second-factor email OTP verification screen for unrecognized browsers/devices.
 * Offers opt-in trusted-device registration upon verification success.
 */
export default function VerifyDevicePage() {
  const [otp, setOtp] = useState("");
  const [trustDevice, setTrustDevice] = useState(false);
  const [otpError, setOtpError] = useState("");
  const [submitError, setSubmitError] = useState("");
  const [resendMessage, setResendMessage] = useState("");
  const [cooldown, setCooldown] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [resending, setResending] = useState(false);

  const otpInputRef = useRef(null);
  const navigate = useNavigate();
  const location = useLocation();
  const { setAuthenticatedUser } = useAuth();

  const redirectTo = location.state?.from || "/dashboard";

  useEffect(() => {
    document.title = "Verify New Device | Digital Estate Planner";
  }, []);

  useEffect(() => {
    if (cooldown <= 0) {
      return undefined;
    }
    const timer = setTimeout(() => setCooldown((prev) => prev - 1), 1000);
    return () => clearTimeout(timer);
  }, [cooldown]);

  async function handleSubmit(event) {
    event.preventDefault();
    setSubmitError("");
    setResendMessage("");

    const validationErr = validateOtpInput(otp);
    if (validationErr) {
      setOtpError(validationErr);
      otpInputRef.current?.focus();
      return;
    }

    setSubmitting(true);
    try {
      const result = await verifyNewDevice({
        otp: otp.trim(),
        trustDevice,
      });

      if (result?.user) {
        setAuthenticatedUser(result.user);
        navigate(redirectTo, { replace: true });
      }
    } catch (error) {
      const parsed = extractApiError(
        error,
        "Unable to verify code. Please try again."
      );
      setSubmitError(parsed.message);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleResend() {
    setSubmitError("");
    setResendMessage("");
    setResending(true);

    try {
      const result = await resendDeviceOtp();
      setResendMessage(
        result?.message ||
          "A new 6-digit verification code has been sent to your email."
      );
      setCooldown(30);
    } catch (error) {
      const parsed = extractApiError(
        error,
        "Unable to resend verification code."
      );
      setSubmitError(parsed.message);
    } finally {
      setResending(false);
    }
  }

  return (
    <div className="mx-auto flex max-w-lg flex-col gap-6 px-4 py-12 sm:px-6 sm:py-16">
      <section
        aria-labelledby="verify-device-heading"
        className="estate-card rounded-2xl p-6 sm:p-8"
      >
        <div className="space-y-2 border-b border-[var(--border-subtle)] pb-5">
          <div className="inline-flex size-11 items-center justify-center rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
            <ShieldCheck className="size-5" aria-hidden="true" />
          </div>
          <h1
            id="verify-device-heading"
            className="text-2xl font-bold text-[var(--text-primary)]"
          >
            Verify Unrecognized Device
          </h1>
          <p className="text-sm text-[var(--text-secondary)]">
            Enter the 6-digit one-time verification code sent to your email
            address. Codes expire after 5 minutes.
          </p>
        </div>

        <div className="mt-5 space-y-4">
          {resendMessage ? (
            <StatusAlert
              variant="success"
              title="New Code Sent"
              message={resendMessage}
            />
          ) : null}

          {submitError ? (
            <StatusAlert
              variant="error"
              title="Device Verification Failed"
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
              htmlFor="device-otp"
              className="block text-sm font-medium text-[var(--text-primary)]"
            >
              6-Digit Verification Code{" "}
              <span className="text-emerald-400" aria-hidden="true">
                *
              </span>
            </label>
            <p id="device-otp-hint" className="text-xs text-[var(--text-muted)]">
              Check your email inbox for the 6-digit numeric security code.
            </p>
            <input
              ref={otpInputRef}
              id="device-otp"
              name="otp"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              enterKeyHint="done"
              maxLength={6}
              pattern="\d{6}"
              required
              value={otp}
              onChange={(e) => {
                const digitsOnly = e.target.value.replace(/\D/g, "").slice(0, 6);
                setOtp(digitsOnly);
                if (otpError) setOtpError("");
                setSubmitError("");
              }}
              aria-invalid={otpError ? "true" : undefined}
              aria-describedby={
                otpError ? "device-otp-hint device-otp-error" : "device-otp-hint"
              }
              placeholder="123456"
              className="estate-input font-mono tracking-[0.25em]"
            />
            {otpError ? (
              <p
                id="device-otp-error"
                className="text-xs font-medium text-rose-300"
              >
                {otpError}
              </p>
            ) : null}
          </div>

          <div className="flex items-start gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3.5">
            <input
              id="trust-this-device"
              name="trustDevice"
              type="checkbox"
              checked={trustDevice}
              onChange={(e) => setTrustDevice(e.target.checked)}
              className="mt-1 size-4 shrink-0 accent-emerald-500"
            />
            <label
              htmlFor="trust-this-device"
              className="cursor-pointer text-sm text-[var(--text-secondary)]"
            >
              <span className="block font-medium text-[var(--text-primary)]">
                Trust this browser for 30 days
              </span>
              <span className="text-xs text-[var(--text-muted)]">
                Only select on a private device you control. You can revoke
                trusted devices anytime in Security Settings.
              </span>
            </label>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="inline-flex min-h-12 w-full items-center justify-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-4 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-[#34d399] disabled:cursor-not-allowed disabled:opacity-65"
          >
            <ShieldCheck className="size-4" aria-hidden="true" />
            <span>{submitting ? "Verifying..." : "Verify Device & Sign In"}</span>
          </button>

          <button
            type="button"
            disabled={resending || cooldown > 0}
            onClick={handleResend}
            className="inline-flex min-h-11 w-full items-center justify-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2.5 text-sm font-medium text-[var(--text-primary)] transition-colors hover:border-emerald-400/70 hover:text-[var(--accent-emerald-bright)] disabled:cursor-not-allowed disabled:opacity-60"
          >
            <RefreshCw
              className={`size-4 ${resending ? "motion-safe:animate-spin" : ""}`}
              aria-hidden="true"
            />
            <span>
              {resending
                ? "Sending New Code..."
                : cooldown > 0
                  ? `Resend Code (${cooldown}s)`
                  : "Resend Verification Code"}
            </span>
          </button>
        </form>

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
