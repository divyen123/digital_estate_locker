import { useEffect, useId, useState } from "react";
import {
  CheckCircle2,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  ShieldAlert,
} from "lucide-react";
import PasswordField from "./PasswordField";
import RecentAuthCard from "./RecentAuthCard";
import StatusAlert from "./StatusAlert";
import { useAuth } from "../hooks/useAuth";
import { extractApiError } from "../services/api";
import {
  RECIPIENT_KEY_PASSPHRASE_MIN_LENGTH,
  generateRecipientKeyPair,
  solveKeyPossessionChallenge,
  unwrapRecipientPrivateKey,
  validateKeyPassphrase,
  wrapRecipientPrivateKey,
} from "../services/recipientKeyService";
import {
  fetchMyRecipientKey,
  registerRecipientPublicKey,
  requestRecipientKeyChallenge,
  rotateRecipientPublicKey,
} from "../services/trustedContactsApiService";
import { formatDateTime } from "../utils/dateFormat";
import { formatKeyFingerprint } from "../utils/trustedContactRoles";

async function loadMyKeyRecord(signal) {
  try {
    const res = await fetchMyRecipientKey(signal);
    return { recipientKey: res?.recipientKey || null, error: "" };
  } catch (err) {
    if (signal?.aborted || err.name === "CanceledError") {
      return { recipientKey: null, error: "" };
    }
    const parsed = extractApiError(
      err,
      "Unable to load recipient public key posture."
    );
    return { recipientKey: null, error: parsed.message };
  }
}

/**
 * Manages the authenticated user's verified ECDH P-256 recipient encryption keypair,
 * proof-of-possession registration/rotation, and passphrase-protected key wrapping.
 */
export default function RecipientKeyCard({ onKeyReady }) {
  const { user } = useAuth();
  const [recipientKey, setRecipientKey] = useState(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");

  const [reauthUntil, setReauthUntil] = useState(null);
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [confirmPassphrase, setConfirmPassphrase] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState("");
  const [successMsg, setSuccessMsg] = useState("");

  const [verifyPassphrase, setVerifyPassphrase] = useState("");
  const [verifyingLocal, setVerifyingLocal] = useState(false);
  const [verifyResult, setVerifyResult] = useState("");
  const [verifyError, setVerifyError] = useState("");

  const passId = useId();
  const confirmId = useId();
  const testPassId = useId();
  const cardHeadingId = useId();

  useEffect(() => {
    let active = true;
    const controller = new AbortController();

    loadMyKeyRecord(controller.signal).then((res) => {
      if (!active || controller.signal.aborted) return;
      setRecipientKey(res.recipientKey);
      setLoadError(res.error);
      setLoading(false);
    });

    return () => {
      active = false;
      controller.abort();
    };
  }, []);

  async function handleRegisterOrRotate(event) {
    event.preventDefault();
    setFormError("");
    setSuccessMsg("");

    const passErr = validateKeyPassphrase(keyPassphrase);
    if (passErr) {
      setFormError(passErr);
      return;
    }
    if (keyPassphrase !== confirmPassphrase) {
      setFormError("Key protection passphrases do not match.");
      return;
    }

    setSubmitting(true);

    try {
      const generatedKeyPair = await generateRecipientKeyPair();

      const challengeRes = await requestRecipientKeyChallenge(
        generatedKeyPair.publicKeySpkiB64
      );
      const challenge = challengeRes?.challenge;
      if (!challenge) {
        throw new Error("Server did not return a key-possession challenge.");
      }

      const proof = await solveKeyPossessionChallenge({
        privateKey: generatedKeyPair.keyPair.privateKey,
        challenge,
      });

      const keyVersion = challenge.nextKeyVersion || (recipientKey ? recipientKey.keyVersion + 1 : 1);
      const envelope = await wrapRecipientPrivateKey({
        privateKey: generatedKeyPair.keyPair.privateKey,
        passphrase: keyPassphrase,
        userId: user.id,
        keyVersion,
        keyFingerprint: generatedKeyPair.keyFingerprint,
      });

      const payload = {
        challengeId: proof.challengeId,
        proofB64: proof.proofB64,
        publicKeySpkiB64: generatedKeyPair.publicKeySpkiB64,
        keyFingerprint: generatedKeyPair.keyFingerprint,
        ...envelope,
      };

      const apiRes = recipientKey
        ? await rotateRecipientPublicKey(payload)
        : await registerRecipientPublicKey(payload);

      setRecipientKey(apiRes?.recipientKey || null);
      setKeyPassphrase("");
      setConfirmPassphrase("");
      setSuccessMsg(
        apiRes?.message ||
          "Verified ECDH P-256 public key registered cleanly."
      );
      onKeyReady?.(apiRes?.recipientKey || null);
    } catch (err) {
      const parsed = err?.response
        ? extractApiError(err, "Unable to register recipient public key.")
        : {
            message:
              err?.message || "Browser key generation or proof verification failed.",
          };
      setFormError(parsed.message);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleVerifyPrivateKeyOwnership(event) {
    event.preventDefault();
    setVerifyResult("");
    setVerifyError("");
    if (!verifyPassphrase || !recipientKey) {
      setVerifyError("Enter your key protection passphrase to verify local unwrap.");
      return;
    }

    setVerifyingLocal(true);
    try {
      const localPrivateKey = await unwrapRecipientPrivateKey({
        recipientKeyDoc: recipientKey,
        passphrase: verifyPassphrase,
      });
      if (localPrivateKey) {
        setVerifyResult(
          `Private key unwrapped in browser RAM cleanly for v${recipientKey.keyVersion} (${formatKeyFingerprint(recipientKey.keyFingerprint)}). Reference cleared.`
        );
      }
      setVerifyPassphrase("");
    } catch (err) {
      setVerifyError(
        err?.message || "Incorrect key protection passphrase."
      );
    } finally {
      setVerifyingLocal(false);
    }
  }

  return (
    <section
      aria-labelledby={cardHeadingId}
      className="estate-card rounded-2xl p-6 space-y-6"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-4">
        <div className="space-y-1">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Phase 5 · Recipient Public-Key Infrastructure
          </p>
          <h2
            id={cardHeadingId}
            className="text-xl font-semibold text-[var(--text-primary)]"
          >
            Your Recovery Recipient Keypair (ECDH P-256)
          </h2>
          <p className="max-w-2xl text-sm text-[var(--text-secondary)]">
            When you participate as a Recovery Participant for someone else, their Shamir key share
            is encrypted strictly to your verified ECDH P-256 public key. Your private decryption
            key is generated and Argon2id-wrapped inside your browser—never transmitted in plaintext.
          </p>
        </div>

        {recipientKey ? (
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/45 bg-emerald-500/10 px-3 py-1 text-xs font-semibold text-emerald-300">
            <ShieldCheck className="size-4" aria-hidden="true" />
            Verified v{recipientKey.keyVersion}
          </span>
        ) : (
          <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/45 bg-amber-500/10 px-3 py-1 text-xs font-semibold text-amber-200">
            <ShieldAlert className="size-4" aria-hidden="true" />
            Not Yet Registered
          </span>
        )}
      </div>

      {loadError ? (
        <StatusAlert variant="error" title="Key Status Error" message={loadError} />
      ) : null}

      {loading ? (
        <p className="text-sm text-[var(--text-secondary)]">
          Checking active recipient public key...
        </p>
      ) : recipientKey ? (
        <div className="space-y-4">
          <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
              <dt className="text-xs font-medium text-[var(--text-muted)]">
                Algorithm &amp; Version
              </dt>
              <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
                {recipientKey.keyAlgorithm} · v{recipientKey.keyVersion}
              </dd>
            </div>
            <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
              <dt className="text-xs font-medium text-[var(--text-muted)]">
                SHA-256 Key Fingerprint
              </dt>
              <dd className="mt-1 font-mono text-xs font-semibold text-emerald-300 break-all">
                {formatKeyFingerprint(recipientKey.keyFingerprint)}
              </dd>
            </div>
            <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
              <dt className="text-xs font-medium text-[var(--text-muted)]">
                Ownership Verified
              </dt>
              <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
                {formatDateTime(recipientKey.possessionVerifiedAt)}
              </dd>
            </div>
          </dl>

          <form
            onSubmit={handleVerifyPrivateKeyOwnership}
            className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 space-y-3"
            noValidate
          >
            <div className="flex items-center gap-2">
              <CheckCircle2
                className="size-4 text-[var(--accent-emerald-bright)]"
                aria-hidden="true"
              />
              <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                Test Local Private Key Ownership
              </h3>
            </div>
            <p className="text-xs text-[var(--text-secondary)]">
              Verify you can unwrap your Argon2id-encrypted private key envelope locally in browser memory.
            </p>
            {verifyError ? (
              <StatusAlert
                variant="error"
                title="Unwrap Failed"
                message={verifyError}
              />
            ) : null}
            {verifyResult ? (
              <StatusAlert
                variant="success"
                title="Key Possession Verified"
                message={verifyResult}
              />
            ) : null}

            <PasswordField
              id={testPassId}
              name="verifyKeyPassphrase"
              label="Key Protection Passphrase"
              value={verifyPassphrase}
              onChange={(e) => setVerifyPassphrase(e.target.value)}
              autoComplete="off"
              placeholder="Enter passphrase protecting this recipient key"
              required={false}
            />
            <button
              type="submit"
              disabled={verifyingLocal}
              className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-card)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] transition-colors hover:border-emerald-400/70 disabled:opacity-60"
            >
              <KeyRound className="size-4" aria-hidden="true" />
              <span>
                {verifyingLocal ? "Unwrapping in Browser..." : "Verify Local Key Unwrap"}
              </span>
            </button>
          </form>
        </div>
      ) : null}

      <div className="space-y-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5">
        <div className="flex items-center gap-2">
          <RefreshCw
            className="size-4 text-[var(--accent-emerald-bright)]"
            aria-hidden="true"
          />
          <h3 className="text-base font-semibold text-[var(--text-primary)]">
            {recipientKey
              ? "Rotate Recipient Public Key"
              : "Register Verified Recipient Public Key"}
          </h3>
        </div>

        {recipientKey ? (
          <StatusAlert
            variant="warning"
            title="Key Rotation Invalidates Old Encrypted Shares"
            message="Rotating your ECDH public key marks your prior key superseded and invalidates any existing owner share sets tied to the old version, requiring vault owners to regenerate shares for your new key."
          />
        ) : null}

        <RecentAuthCard
          compact
          confirmedUntil={reauthUntil}
          onConfirmed={setReauthUntil}
          description="Confirm your account login password before submitting a newly verified recipient public key or key rotation."
        />

        {formError ? (
          <StatusAlert
            variant="error"
            title="Recipient Key Error"
            message={formError}
          />
        ) : null}
        {successMsg ? (
          <StatusAlert
            variant="success"
            title="Recipient Key Active"
            message={successMsg}
          />
        ) : null}

        <form onSubmit={handleRegisterOrRotate} className="space-y-4" noValidate>
          <PasswordField
            id={passId}
            name="keyProtectionPassphrase"
            label="Key Protection Passphrase"
            hint={`Minimum ${RECIPIENT_KEY_PASSPHRASE_MIN_LENGTH} characters. Used strictly in-browser to wrap your PKCS8 private key with Argon2id + AES-256-GCM. Cannot be recovered by the server.`}
            value={keyPassphrase}
            onChange={(e) => setKeyPassphrase(e.target.value)}
            autoComplete="new-password"
            placeholder="Choose a dedicated passphrase for this encryption keypair"
          />

          <PasswordField
            id={confirmId}
            name="confirmKeyPassphrase"
            label="Confirm Key Protection Passphrase"
            value={confirmPassphrase}
            onChange={(e) => setConfirmPassphrase(e.target.value)}
            autoComplete="new-password"
            placeholder="Re-enter your key protection passphrase"
          />

          <button
            type="submit"
            disabled={submitting}
            className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
          >
            <ShieldCheck className="size-4" aria-hidden="true" />
            <span>
              {submitting
                ? "Generating Keypair & Proving Possession..."
                : recipientKey
                  ? "Generate & Rotate Keypair"
                  : "Generate & Verify Public Key"}
            </span>
          </button>
        </form>
      </div>
    </section>
  );
}
