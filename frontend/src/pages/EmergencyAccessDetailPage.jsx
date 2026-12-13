import { useCallback, useEffect, useId, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  AlertTriangle,
  ArrowLeft,
  Ban,
  CheckCircle2,
  Clock,
  Download,
  Flag,
  KeyRound,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Unlock,
} from "lucide-react";
import ConfirmDialog from "../components/ConfirmDialog";
import PasswordField from "../components/PasswordField";
import RecentAuthCard from "../components/RecentAuthCard";
import StatusAlert from "../components/StatusAlert";
import { useAppLock } from "../hooks/useAppLock";
import { useAuth } from "../hooks/useAuth";
import { extractApiError } from "../services/api";
import { fetchCurrentUser } from "../services/authService";
import {
  cancelEmergencyRequest,
  contributeEmergencyShare,
  disputeEmergencyRequest,
  downloadEmergencyRecoveryFile,
  fetchEmergencyRequestDetail,
  fetchShareForContribution,
  submitEmergencyDecision,
  submitEmergencyVerification,
  unlockEmergencyRecoveryPackage,
} from "../services/emergencyAccessApiService";
import { unwrapRecipientPrivateKey } from "../services/recipientKeyService";
import {
  createEmergencyShareContributionPayload,
  reconstructReleaseKekFromContributions,
} from "../services/shamirShareService";
import {
  decryptAssetRecord,
  decryptDownloadedFile,
} from "../services/vaultCryptoService";
import { unwrapAssetDekFromEmergencyGrant } from "../services/vaultKeyService";
import {
  revokeAllObjectUrls,
  revokeSingleObjectUrl,
  trackObjectUrl,
} from "../services/vaultUnlockService";
import { formatDateTime } from "../utils/dateFormat";

const VERIFICATION_METHOD_OPTIONS = [
  {
    value: "manual_document_review",
    label: "Manual Document Review (Attested Notice / Certificate Inspected)",
  },
  {
    value: "trusted_verifier_review",
    label: "Trusted Verifier Direct Review",
  },
  {
    value: "external_confirmation_attestation",
    label: "Manual Attestation of External Written Confirmation",
  },
  {
    value: "legal_notice_review",
    label: "Legal / Executor Notice Inspection",
  },
];

async function loadRequestWorkspace(requestId, signal) {
  try {
    const detail = await fetchEmergencyRequestDetail(requestId, signal);
    return { detail, error: "" };
  } catch (err) {
    if (signal?.aborted || err.name === "CanceledError") {
      return { detail: null, error: "" };
    }
    const parsed = extractApiError(
      err,
      "Unable to inspect this emergency access request."
    );
    return { detail: null, error: parsed.message };
  }
}

/**
 * Full governance, verification, quorum decision, dispute/cancellation,
 * client-side Shamir share contribution, and policy-scoped decrypted asset
 * viewer for a single Phase 7 Emergency Access request.
 */
export default function EmergencyAccessDetailPage() {
  const { requestId } = useParams();
  const { isAuthenticated } = useAuth();
  const { isAppLocked } = useAppLock();

  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [actionError, setActionError] = useState("");
  const [actionNotice, setActionNotice] = useState("");

  // Verification form
  const [verifyMethod, setVerifyMethod] = useState("manual_document_review");
  const [verifyOutcome, setVerifyOutcome] = useState("passed");
  const [evidenceSummary, setEvidenceSummary] = useState("");
  const [reviewNotes, setReviewNotes] = useState("");
  const [verifying, setVerifying] = useState(false);

  // Decision & Cancel / Dispute
  const [decisionNote, setDecisionNote] = useState("");
  const [deciding, setDeciding] = useState(false);
  const [actionReason, setActionReason] = useState("");
  const [reauthUntil, setReauthUntil] = useState(null);
  const [confirmState, setConfirmState] = useState({ open: false, action: null });
  const [terminating, setTerminating] = useState(false);

  // Shamir share contribution
  const [contribMeta, setContribMeta] = useState(null);
  const [contribTargetId, setContribTargetId] = useState("");
  const [contribPassphrase, setContribPassphrase] = useState("");
  const [contributing, setContributing] = useState(false);

  // RAM-only recovered ReleaseKEK & policy-scoped asset DEKs / decrypted assets
  const [unlockPassphrase, setUnlockPassphrase] = useState("");
  const [unlockingVault, setUnlockingVault] = useState(false);
  const [recoveredState, setRecoveredState] = useState(null); // { releaseKek, dekByAssetId, ownerUserId, assets, policySummary, shareSet }
  const [downloadingFileId, setDownloadingFileId] = useState(null);

  const methodId = useId();
  const outcomeId = useId();
  const evidenceId = useId();
  const notesId = useId();
  const decisionNoteId = useId();
  const reasonId = useId();
  const contribTargetIdInput = useId();
  const contribPassId = useId();
  const unlockPassId = useId();

  const clearRecoveredSession = useCallback(() => {
    revokeAllObjectUrls();
    setRecoveredState(null);
    setUnlockPassphrase("");
    setContribPassphrase("");
  }, []);

  // Automatically clear RAM-recovered ReleaseKEK, unwrapped DEKs, and blob URLs
  // when session drops, App Lock engages, or navigating away.
  useEffect(() => {
    if (!isAuthenticated || isAppLocked) {
      Promise.resolve().then(() => clearRecoveredSession());
    }
    return () => {
      clearRecoveredSession();
    };
  }, [isAuthenticated, isAppLocked, clearRecoveredSession]);

  // Independent 5-minute inactivity timeout + 60-second session validity check
  // while recovered keys/plaintext reside in RAM (even if recipient App Lock is off).
  useEffect(() => {
    if (!recoveredState) return undefined;

    const RECOVERY_IDLE_MS = 5 * 60 * 1000;
    let idleTimer = setTimeout(() => {
      clearRecoveredSession();
      setActionNotice(
        "Recovered ReleaseKEK and decrypted assets were cleared automatically after 5 minutes of inactivity."
      );
    }, RECOVERY_IDLE_MS);

    const resetIdleTimer = () => {
      clearTimeout(idleTimer);
      idleTimer = setTimeout(() => {
        clearRecoveredSession();
        setActionNotice(
          "Recovered ReleaseKEK and decrypted assets were cleared automatically after 5 minutes of inactivity."
        );
      }, RECOVERY_IDLE_MS);
    };

    const events = ["mousedown", "keydown", "touchstart", "scroll"];
    for (const evt of events) {
      window.addEventListener(evt, resetIdleTimer, { passive: true });
    }

    const sessionCheckInterval = setInterval(async () => {
      try {
        const res = await fetchCurrentUser();
        if (!res?.user) {
          clearRecoveredSession();
        }
      } catch {
        clearRecoveredSession();
      }
    }, 60 * 1000);

    return () => {
      clearTimeout(idleTimer);
      clearInterval(sessionCheckInterval);
      for (const evt of events) {
        window.removeEventListener(evt, resetIdleTimer);
      }
    };
  }, [recoveredState, clearRecoveredSession]);

  const reloadDetail = useCallback(async () => {
    const res = await loadRequestWorkspace(requestId);
    if (res.detail) {
      setDetail(res.detail);
      if (res.detail.permissions?.canContributeShare) {
        try {
          const meta = await fetchShareForContribution(requestId);
          setContribMeta(meta);
          const targets = meta?.eligibleTargetRecipients || [];
          const preferred =
            targets.find((t) => t.isRequester) || targets[0] || null;
          setContribTargetId((prev) => prev || preferred?.userId || "");
        } catch {
          setContribMeta(null);
        }
      } else {
        setContribMeta(null);
      }
    }
    if (res.error) setLoadError(res.error);
    setLoading(false);
  }, [requestId]);

  useEffect(() => {
    document.title = "Emergency Request Detail | Digital Estate Planner";
    let active = true;
    const controller = new AbortController();

    loadRequestWorkspace(requestId, controller.signal).then(async (res) => {
      if (!active || controller.signal.aborted) return;
      if (res.detail) {
        setDetail(res.detail);
        if (res.detail.permissions?.canContributeShare) {
          try {
            const meta = await fetchShareForContribution(
              requestId,
              controller.signal
            );
            if (!active || controller.signal.aborted) return;
            setContribMeta(meta);
            const targets = meta?.eligibleTargetRecipients || [];
            const preferred =
              targets.find((t) => t.isRequester) || targets[0] || null;
            if (preferred?.userId) setContribTargetId(preferred.userId);
          } catch {
            // Ignored if share unavailable yet
          }
        }
      }
      setLoadError(res.error);
      setLoading(false);
    });

    return () => {
      active = false;
      controller.abort();
    };
  }, [requestId]);

  async function handleVerificationSubmit(event) {
    event.preventDefault();
    setActionError("");
    setActionNotice("");
    setVerifying(true);
    try {
      const res = await submitEmergencyVerification(requestId, {
        method: verifyMethod,
        outcome: verifyOutcome,
        evidenceSummary,
        reviewNotes,
      });
      setActionNotice(
        res?.message || "Independent verification outcome recorded."
      );
      setEvidenceSummary("");
      setReviewNotes("");
      await reloadDetail();
    } catch (err) {
      const parsed = extractApiError(
        err,
        "Unable to submit independent verification."
      );
      setActionError(parsed.message);
    } finally {
      setVerifying(false);
    }
  }

  async function handleDecision(decisionValue) {
    setActionError("");
    setActionNotice("");
    setDeciding(true);
    try {
      const res = await submitEmergencyDecision(requestId, {
        decision: decisionValue,
        reason: decisionNote,
      });
      setActionNotice(res?.message || `Decision '${decisionValue}' recorded.`);
      setDecisionNote("");
      await reloadDetail();
    } catch (err) {
      const parsed = extractApiError(err, "Unable to record decision.");
      setActionError(parsed.message);
    } finally {
      setDeciding(false);
    }
  }

  async function handleConfirmedTerminalAction() {
    const actionType = confirmState.action;
    setConfirmState({ open: false, action: null });
    if (!actionType) return;

    setActionError("");
    setActionNotice("");
    setTerminating(true);
    try {
      const res =
        actionType === "cancel"
          ? await cancelEmergencyRequest(requestId, { reason: actionReason })
          : await disputeEmergencyRequest(requestId, { reason: actionReason });
      setActionNotice(
        res?.message ||
          (actionType === "cancel"
            ? "Emergency request cancelled."
            : "Emergency request disputed.")
      );
      setActionReason("");
      clearRecoveredSession();
      await reloadDetail();
    } catch (err) {
      const parsed = extractApiError(
        err,
        actionType === "cancel"
          ? "Unable to cancel emergency request."
          : "Unable to dispute emergency request."
      );
      setActionError(parsed.message);
    } finally {
      setTerminating(false);
    }
  }

  async function handleContributeShare(event) {
    event.preventDefault();
    setActionError("");
    setActionNotice("");

    if (!contribMeta?.myShare || !contribMeta?.myRecipientKey) {
      setActionError(
        "Your verified Recipient Public Key or active share metadata is missing."
      );
      return;
    }

    const targetRecipient = (contribMeta.eligibleTargetRecipients || []).find(
      (r) => r.userId === contribTargetId
    );
    if (!targetRecipient) {
      setActionError("Select a valid target authorized recipient.");
      return;
    }

    setContributing(true);
    try {
      const contributorPrivateKey = await unwrapRecipientPrivateKey({
        recipientKeyDoc: contribMeta.myRecipientKey,
        passphrase: contribPassphrase,
      });

      const payload = await createEmergencyShareContributionPayload({
        requestId,
        sourceShareDoc: contribMeta.myShare,
        contributorPrivateKey,
        targetRecipient,
      });

      const res = await contributeEmergencyShare(requestId, payload);
      setContribPassphrase("");
      setActionNotice(
        res?.message || "Encrypted Shamir share contributed successfully."
      );
      await reloadDetail();
    } catch (err) {
      const parsed = extractApiError(
        err,
        err?.message || "Unable to unwrap or contribute share."
      );
      setActionError(parsed.message);
    } finally {
      setContributing(false);
    }
  }

  async function handleUnlockRecoveredVault(event) {
    event.preventDefault();
    setActionError("");
    setActionNotice("");
    setUnlockingVault(true);

    try {
      const pkg = await unlockEmergencyRecoveryPackage(requestId);
      const targetPrivateKey = await unwrapRecipientPrivateKey({
        recipientKeyDoc: pkg.myRecipientKey,
        passphrase: unlockPassphrase,
      });

      const releaseKek = await reconstructReleaseKekFromContributions({
        contributions: pkg.contributions,
        targetPrivateKey,
        shareSet: pkg.shareSet,
      });

      const dekByAssetId = new Map();
      for (const grant of pkg.permittedGrants || []) {
        const dekKey = await unwrapAssetDekFromEmergencyGrant({
          grant,
          releaseKek,
        });
        dekByAssetId.set(String(grant.assetId), dekKey);
      }

      const decryptedAssets = await Promise.all(
        (pkg.permittedAssets || []).map(async (asset) => {
          const dekKey = dekByAssetId.get(String(asset.id));
          if (!dekKey) {
            return {
              ...asset,
              decryptedOk: false,
              decryptedTitle: "[No Cryptographic Grant Available]",
              decryptedFields: {},
              decryptedFiles: [],
            };
          }
          return decryptAssetRecord({
            dekKey,
            asset,
            userId: pkg.ownerUserId,
          });
        })
      );

      setUnlockPassphrase("");
      setRecoveredState({
        releaseKek,
        dekByAssetId,
        ownerUserId: pkg.ownerUserId,
        assets: decryptedAssets,
        policySummary: pkg.policyReleaseSummary,
        shareSet: pkg.shareSet,
        legalNotice: pkg.legalNotice,
      });
      setActionNotice(
        `Emergency ReleaseKEK (v${pkg.shareSet.releaseKekVersion}) reconstructed in browser RAM from ${pkg.shareSet.threshold} shares. Decrypted ${decryptedAssets.length} policy-permitted v2 record(s); owner global VMK remains private.`
      );
    } catch (err) {
      const parsed = extractApiError(
        err,
        err?.message || "Unable to reconstruct ReleaseKEK or decrypt permitted records."
      );
      setActionError(parsed.message);
    } finally {
      setUnlockingVault(false);
    }
  }

  async function handleDownloadRecoveryFile(asset, fileMeta) {
    const dekKey = recoveredState?.dekByAssetId?.get(String(asset.id));
    if (!dekKey) {
      setActionError("No unwrapped DEK available in memory for this asset.");
      return;
    }
    setActionError("");
    setDownloadingFileId(fileMeta.id);

    try {
      const encryptedBuf = await downloadEmergencyRecoveryFile(
        requestId,
        asset.id,
        fileMeta.id
      );

      const { decryptedBlob, decryptedFileName } = await decryptDownloadedFile({
        dekKey,
        asset,
        encryptedArrayBuffer: encryptedBuf,
        fileMeta,
        userId: recoveredState.ownerUserId,
        assetId: asset.id,
      });

      const objUrl = trackObjectUrl(URL.createObjectURL(decryptedBlob));
      const anchor = document.createElement("a");
      anchor.href = objUrl;
      anchor.download = decryptedFileName || "recovered-document";
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => revokeSingleObjectUrl(objUrl), 5000);
    } catch (err) {
      const parsed = extractApiError(
        err,
        "Unable to download or decrypt attachment."
      );
      setActionError(parsed.message);
    } finally {
      setDownloadingFileId(null);
    }
  }

  const reqData = detail?.request || null;
  const perms = detail?.permissions || {};
  const decisions = detail?.decisions || [];
  const contributions = detail?.contributions || [];
  const shareSetSummary = detail?.shareSetSummary || null;
  const auditLogs = detail?.auditLogs || [];

  return (
    <div className="mx-auto max-w-5xl space-y-8 px-4 py-10 sm:px-6 lg:px-8">
      <div>
        <Link
          to="/emergency-access"
          className="inline-flex min-h-9 items-center gap-1.5 text-xs font-semibold text-[var(--accent-emerald-bright)] no-underline hover:underline"
        >
          <ArrowLeft className="size-3.5" aria-hidden="true" />
          <span>Back to Emergency Access Hub</span>
        </Link>
      </div>

      {loadError ? (
        <StatusAlert variant="error" title="Unavailable" message={loadError} />
      ) : null}
      {actionError ? (
        <StatusAlert variant="error" title="Action Blocked" message={actionError} />
      ) : null}
      {actionNotice ? (
        <StatusAlert variant="success" title="Updated" message={actionNotice} />
      ) : null}

      {loading || !reqData ? (
        <div className="estate-card rounded-2xl p-6 text-sm text-[var(--text-secondary)]">
          {loadError ? "Unable to render request details." : "Loading emergency request details..."}
        </div>
      ) : (
        <div className="space-y-8">
          {/* Top Overview */}
          <section className="estate-card rounded-2xl p-6 space-y-5">
            <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-4">
              <div className="space-y-1">
                <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
                  Emergency Access Case · {reqData.claimedEmergencyType}
                </p>
                <h1 className="text-2xl font-bold text-[var(--text-primary)]">
                  {reqData.ownerName || "Estate Owner"} — Request by{" "}
                  {reqData.requesterName || "Trusted Contact"}
                </h1>
              </div>

              <span className="rounded-full border border-emerald-400/50 bg-emerald-500/15 px-3.5 py-1 text-xs font-semibold uppercase tracking-wide text-[var(--accent-emerald-bright)]">
                {reqData.status.replace(/_/g, " ")}
              </span>
            </div>

            <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4 text-xs">
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3.5">
                <dt className="text-[var(--text-muted)]">Verification</dt>
                <dd className="mt-1 text-sm font-semibold capitalize text-[var(--text-primary)]">
                  {reqData.verification?.status} ({reqData.verification?.outcome})
                </dd>
              </div>
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3.5">
                <dt className="text-[var(--text-muted)]">Approval Quorum</dt>
                <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
                  {reqData.approvalsCount} / {reqData.requiredApprovalThreshold} approved
                </dd>
              </div>
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3.5">
                <dt className="text-[var(--text-muted)]">Waiting Period</dt>
                <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
                  {reqData.waitingPeriodEndsAt
                    ? `Ends ${formatDateTime(reqData.waitingPeriodEndsAt)}`
                    : `${reqData.waitingPeriodDays} day(s) once approved`}
                </dd>
              </div>
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3.5">
                <dt className="text-[var(--text-muted)]">Submitted</dt>
                <dd className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
                  {formatDateTime(reqData.createdAt)}
                </dd>
              </div>
            </dl>

            <div className="space-y-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 text-xs">
              <div className="font-semibold text-[var(--text-primary)]">
                Claimed Reason
              </div>
              <p className="text-[var(--text-secondary)]">{reqData.reason}</p>
              {reqData.supportingInfo ? (
                <>
                  <div className="pt-2 font-semibold text-[var(--text-primary)]">
                    Submitted Supporting Reference (Not Conclusive Proof)
                  </div>
                  <p className="text-[var(--text-secondary)]">
                    {reqData.supportingInfo}
                  </p>
                </>
              ) : null}
            </div>

            {reqData.verification?.status !== "pending" ? (
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 text-xs space-y-1">
                <div className="font-semibold text-[var(--text-primary)]">
                  Verification Record · {reqData.verification.method} · Reviewer:{" "}
                  {reqData.verification.reviewerName || "Authorized Verifier"} (
                  {formatDateTime(reqData.verification.reviewedAt)})
                </div>
                <p className="text-[var(--text-secondary)]">
                  Evidence Reviewed: {reqData.verification.evidenceSummary}
                </p>
                {reqData.verification.reviewNotes ? (
                  <p className="text-[var(--text-muted)]">
                    Notes: {reqData.verification.reviewNotes}
                  </p>
                ) : null}
                <p className="text-amber-200/90">
                  Non-conclusive notice: manual verification records safeguard
                  workflow state and do not establish legal status.
                </p>
              </div>
            ) : null}
          </section>

          {/* Independent Verification Form (Authorized Non-Requester Verifiers) */}
          {perms.canVerify ? (
            <section className="estate-card rounded-2xl p-6 space-y-4">
              <div className="flex items-center gap-2">
                <ShieldCheck className="size-5 text-[var(--accent-emerald-bright)]" aria-hidden="true" />
                <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                  Submit Independent Verification Review
                </h2>
              </div>
              <StatusAlert
                variant="warning"
                title="Manual Review Required (Not Legally Conclusive)"
                message="A missed Dead-Man's Switch check-in or emergency review notice is NOT proof of death or incapacity. Record independent manual verification carefully."
              />

              <form onSubmit={handleVerificationSubmit} className="space-y-4">
                <div className="grid gap-4 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <label htmlFor={methodId} className="block text-sm font-medium text-[var(--text-primary)]">
                      Verification Method
                    </label>
                    <select
                      id={methodId}
                      value={verifyMethod}
                      onChange={(e) => setVerifyMethod(e.target.value)}
                      className="w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-primary)]"
                    >
                      {VERIFICATION_METHOD_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="space-y-1.5">
                    <label htmlFor={outcomeId} className="block text-sm font-medium text-[var(--text-primary)]">
                      Verification Outcome
                    </label>
                    <select
                      id={outcomeId}
                      value={verifyOutcome}
                      onChange={(e) => setVerifyOutcome(e.target.value)}
                      className="w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-primary)]"
                    >
                      <option value="passed">Passed — Evidence Reviewed &amp; Confirmed</option>
                      <option value="failed">Failed — Reject Request</option>
                    </select>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label htmlFor={evidenceId} className="block text-sm font-medium text-[var(--text-primary)]">
                    Summary of Reviewed Evidence
                  </label>
                  <textarea
                    id={evidenceId}
                    required
                    minLength={8}
                    maxLength={500}
                    rows={2}
                    value={evidenceSummary}
                    onChange={(e) => setEvidenceSummary(e.target.value)}
                    placeholder="Describe non-sensitive verification artifacts reviewed (minimum 8 characters)."
                    className="w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-primary)]"
                  />
                </div>

                <div className="space-y-1.5">
                  <label htmlFor={notesId} className="block text-sm font-medium text-[var(--text-primary)]">
                    Reviewer Notes (Optional)
                  </label>
                  <input
                    id={notesId}
                    type="text"
                    maxLength={1000}
                    value={reviewNotes}
                    onChange={(e) => setReviewNotes(e.target.value)}
                    className="w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-primary)]"
                  />
                </div>

                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={verifying}
                    className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] hover:bg-[#34d399] disabled:opacity-60"
                  >
                    <CheckCircle2 className="size-4" aria-hidden="true" />
                    <span>
                      {verifying ? "Recording..." : "Submit Verification Record"}
                    </span>
                  </button>
                </div>
              </form>
            </section>
          ) : null}

          {/* Multi-Party Approval Panel */}
          <section className="estate-card rounded-2xl p-6 space-y-4">
            <h2 className="text-lg font-semibold text-[var(--text-primary)]">
              Multi-Party Contact Decisions ({decisions.length})
            </h2>

            {decisions.length === 0 ? (
              <p className="text-xs text-[var(--text-muted)]">
                No distinct contact approval or rejection votes recorded yet.
              </p>
            ) : (
              <div className="space-y-2">
                {decisions.map((dec) => (
                  <div
                    key={dec.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2.5 text-xs"
                  >
                    <div>
                      <span className="font-semibold text-[var(--text-primary)]">
                        {dec.voterName || "Trusted Contact"}
                      </span>{" "}
                      voted{" "}
                      <strong
                        className={
                          dec.decision === "approve"
                            ? "text-emerald-300"
                            : "text-rose-300"
                        }
                      >
                        {dec.decision.toUpperCase()}
                      </strong>
                      {dec.reason ? ` — "${dec.reason}"` : ""}
                    </div>
                    <span className="text-[var(--text-muted)]">
                      {formatDateTime(dec.decidedAt)}
                    </span>
                  </div>
                ))}
              </div>
            )}

            {perms.canDecide ? (
              <div className="space-y-3 border-t border-[var(--border-subtle)] pt-4">
                <div className="space-y-1.5">
                  <label htmlFor={decisionNoteId} className="block text-sm font-medium text-[var(--text-primary)]">
                    Decision Note (Optional)
                  </label>
                  <input
                    id={decisionNoteId}
                    type="text"
                    maxLength={500}
                    value={decisionNote}
                    onChange={(e) => setDecisionNote(e.target.value)}
                    placeholder="Record reason for approving or rejecting this request"
                    className="w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2 text-sm text-[var(--text-primary)]"
                  />
                </div>
                <div className="flex flex-wrap gap-3">
                  <button
                    type="button"
                    disabled={deciding}
                    onClick={() => handleDecision("approve")}
                    className="inline-flex min-h-10 items-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-4 py-2 text-xs font-semibold text-[var(--accent-emerald-ink)] hover:bg-[#34d399] disabled:opacity-60"
                  >
                    <CheckCircle2 className="size-4" aria-hidden="true" />
                    <span>Approve Request</span>
                  </button>
                  <button
                    type="button"
                    disabled={deciding}
                    onClick={() => handleDecision("reject")}
                    className="inline-flex min-h-10 items-center gap-2 rounded-xl border border-rose-500/50 bg-rose-500/15 px-4 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-500/25 disabled:opacity-60"
                  >
                    <Ban className="size-4" aria-hidden="true" />
                    <span>Reject Request</span>
                  </button>
                </div>
              </div>
            ) : perms.isRequester && reqData.status === "pending_review" ? (
              <p className="text-xs text-amber-200">
                Self-approval safeguard: as requester, you cannot approve or verify
                your own request.
              </p>
            ) : null}
          </section>

          {/* Owner Cancellation & Suspicious Request Dispute */}
          {perms.canCancel || perms.canDispute ? (
            <section className="estate-card rounded-2xl p-6 space-y-4">
              <div className="flex items-center gap-2">
                <Clock className="size-5 text-amber-300" aria-hidden="true" />
                <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                  Owner Protection &amp; Dispute Controls
                </h2>
              </div>

              {perms.canCancel ? (
                <RecentAuthCard
                  title="Confirm Password Before Cancelling Request"
                  description="Cancelling an emergency request requires account password step-up within the last 5 minutes."
                  confirmedUntil={reauthUntil}
                  onConfirmed={setReauthUntil}
                  compact
                />
              ) : null}

              <div className="space-y-1.5">
                <label htmlFor={reasonId} className="block text-sm font-medium text-[var(--text-primary)]">
                  Cancellation or Dispute Reason
                </label>
                <input
                  id={reasonId}
                  type="text"
                  maxLength={500}
                  value={actionReason}
                  onChange={(e) => setActionReason(e.target.value)}
                  placeholder="Optional explanation recorded in immutable audit history"
                  className="w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2 text-sm text-[var(--text-primary)]"
                />
              </div>

              <div className="flex flex-wrap gap-3">
                {perms.canCancel ? (
                  <button
                    type="button"
                    disabled={terminating}
                    onClick={() =>
                      setConfirmState({ open: true, action: "cancel" })
                    }
                    className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-4 py-2 text-sm font-semibold text-[var(--accent-emerald-ink)] hover:bg-[#34d399] disabled:opacity-60"
                  >
                    <Ban className="size-4" aria-hidden="true" />
                    <span>Cancel Emergency Request</span>
                  </button>
                ) : null}

                {perms.canDispute ? (
                  <button
                    type="button"
                    disabled={terminating}
                    onClick={() =>
                      setConfirmState({ open: true, action: "dispute" })
                    }
                    className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-rose-500/50 bg-rose-500/15 px-4 py-2 text-sm font-semibold text-rose-200 hover:bg-rose-500/25 disabled:opacity-60"
                  >
                    <Flag className="size-4" aria-hidden="true" />
                    <span>Flag Suspicious / Dispute</span>
                  </button>
                ) : null}
              </div>
            </section>
          ) : null}

          {/* Controlled Shamir Share Contribution */}
          {shareSetSummary ? (
            <section className="estate-card rounded-2xl p-6 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-4">
                <div className="flex items-center gap-2">
                  <KeyRound className="size-5 text-[var(--accent-emerald-bright)]" aria-hidden="true" />
                  <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                    Controlled Shamir Key Reconstruction Progress
                  </h2>
                </div>
                <span className="text-xs font-semibold text-emerald-300">
                  {shareSetSummary.contributedCount} / {shareSetSummary.threshold}{" "}
                  Required Shares Contributed (Bound ShareSet v
                  {shareSetSummary.vaultKeyVersion})
                </span>
              </div>

              {contributions.length > 0 ? (
                <div className="space-y-2">
                  {contributions.map((c) => (
                    <div
                      key={c.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2 text-xs"
                    >
                      <span>
                        <strong>{c.contributorName || "Participant"}</strong>{" "}
                        contributed ECIES-wrapped Share #{c.shareIndex}
                      </span>
                      <span className="text-[var(--text-muted)]">
                        {formatDateTime(c.contributedAt)}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-[var(--text-muted)]">
                  No participant Shamir shares have been contributed yet. Recovery
                  participants may contribute strictly after verification, approvals,
                  and waiting period have all completed.
                </p>
              )}

              {perms.canContributeShare && contribMeta ? (
                <form
                  onSubmit={handleContributeShare}
                  className="space-y-4 border-t border-[var(--border-subtle)] pt-4"
                >
                  <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                    Contribute Your Encrypted Shamir Share (#{contribMeta.myShare?.shareIndex})
                  </h3>
                  <p className="text-xs text-[var(--text-secondary)]">
                    Your share is decrypted strictly inside your browser RAM using
                    your Key Protection Passphrase and immediately re-encrypted for the
                    selected authorized recipient. Plaintext shares never touch the server.
                  </p>

                  {contribMeta.eligibleTargetRecipients?.length === 0 ? (
                    <StatusAlert
                      variant="warning"
                      title="No Target Recipient Has Registered a Recipient Public Key"
                      message="An authorized recipient must register an ECDH P-256 public key on /recovery-key before shares can be wrapped for them."
                    />
                  ) : (
                    <>
                      <div className="grid gap-4 sm:grid-cols-2">
                        <div className="space-y-1.5">
                          <label
                            htmlFor={contribTargetIdInput}
                            className="block text-sm font-medium text-[var(--text-primary)]"
                          >
                            Authorized Target Recipient
                          </label>
                          <select
                            id={contribTargetIdInput}
                            value={contribTargetId}
                            onChange={(e) => setContribTargetId(e.target.value)}
                            className="w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-primary)]"
                          >
                            {contribMeta.eligibleTargetRecipients.map((r) => (
                              <option key={r.userId} value={r.userId}>
                                {r.displayName} ({r.isRequester ? "Requester" : r.role})
                              </option>
                            ))}
                          </select>
                        </div>

                        <PasswordField
                          id={contribPassId}
                          label="Your Key Protection Passphrase"
                          value={contribPassphrase}
                          onChange={(e) => setContribPassphrase(e.target.value)}
                          autoComplete="off"
                          placeholder="Unwrap your local ECDH P-256 key"
                        />
                      </div>

                      <div className="flex justify-end">
                        <button
                          type="submit"
                          disabled={contributing}
                          className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] hover:bg-[#34d399] disabled:opacity-60"
                        >
                          <ShieldCheck className="size-4" aria-hidden="true" />
                          <span>
                            {contributing
                              ? "Encrypting & Contributing..."
                              : "Contribute Encrypted Share"}
                          </span>
                        </button>
                      </div>
                    </>
                  )}
                </form>
              ) : null}
            </section>
          ) : null}

          {/* Authorized Recipient Unlock & Policy-Filtered Vault Viewer */}
          {perms.canUnlockRecoveryVault && !recoveredState ? (
            <section className="estate-card rounded-2xl p-6 space-y-4">
              <div className="flex items-center gap-2">
                <Unlock className="size-5 text-[var(--accent-emerald-bright)]" aria-hidden="true" />
                <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                  Reconstruct ReleaseKEK &amp; Decrypt Policy-Permitted Assets
                </h2>
              </div>
              <p className="text-xs text-[var(--text-secondary)]">
                Shamir quorum met ({shareSetSummary?.contributionsTargetedToMeCount}/
                {shareSetSummary?.threshold}). Enter your Recipient Key Protection
                Passphrase to combine the shares into the owner&apos;s{" "}
                <strong>Emergency ReleaseKEK</strong> strictly in browser RAM and unwrap
                ONLY permitted asset DEK grants. The owner&apos;s global Vault Master Key
                never leaves owner control.
              </p>

              <form onSubmit={handleUnlockRecoveredVault} className="space-y-4">
                <PasswordField
                  id={unlockPassId}
                  label="Your Recipient Key Protection Passphrase"
                  value={unlockPassphrase}
                  onChange={(e) => setUnlockPassphrase(e.target.value)}
                  autoComplete="off"
                  placeholder="Enter passphrase protecting your ECDH P-256 key"
                />
                <button
                  type="submit"
                  disabled={unlockingVault}
                  className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] hover:bg-[#34d399] disabled:opacity-60"
                >
                  <Unlock className="size-4" aria-hidden="true" />
                  <span>
                    {unlockingVault
                      ? "Reconstructing ReleaseKEK in RAM..."
                      : "Reconstruct ReleaseKEK & Decrypt Permitted Assets"}
                  </span>
                </button>
              </form>
            </section>
          ) : null}

          {recoveredState ? (
            <section className="estate-card rounded-2xl p-6 space-y-5 border-emerald-400/50">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-4">
                <div>
                  <h2 className="text-lg font-semibold text-[var(--accent-emerald-bright)]">
                    Authorized Policy-Scoped Estate Access (ReleaseKEK v
                    {recoveredState.shareSet?.releaseKekVersion})
                  </h2>
                  <p className="text-xs text-[var(--text-secondary)]">
                    Showing {recoveredState.assets.length} cryptographically granted record(s).{" "}
                    {recoveredState.policySummary?.privateWithheldCount || 0}{" "}
                    owner record(s) remain cryptographically excluded without DEK grants.
                    {recoveredState.policySummary?.missingGrantCount > 0
                      ? ` (${recoveredState.policySummary.missingGrantCount} permitted record(s) still lack active v2 grants.)`
                      : ""}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={clearRecoveredSession}
                  className="inline-flex min-h-10 items-center gap-1.5 rounded-xl border border-amber-400/50 bg-amber-500/15 px-3.5 py-2 text-xs font-semibold text-amber-200 hover:bg-amber-500/25"
                >
                  <Lock className="size-3.5" aria-hidden="true" />
                  <span>Clear Recovered Key &amp; Seal View</span>
                </button>
              </div>

              {recoveredState.legalNotice ? (
                <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-3.5 text-xs text-amber-100 flex items-start gap-2.5">
                  <AlertTriangle className="size-4 shrink-0 mt-0.5 text-amber-300" aria-hidden="true" />
                  <span>{recoveredState.legalNotice}</span>
                </div>
              ) : null}

              {recoveredState.policySummary?.recoveryInstructions ? (
                <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 text-xs space-y-1">
                  <div className="font-semibold text-[var(--text-primary)]">
                    Owner Emergency Recovery Instructions
                  </div>
                  <p className="text-[var(--text-secondary)]">
                    {recoveredState.policySummary.recoveryInstructions}
                  </p>
                </div>
              ) : null}

              {recoveredState.assets.length === 0 ? (
                <p className="text-sm text-[var(--text-muted)]">
                  The owner&apos;s release policy permitted 0 vault assets under current
                  category/asset exclusions.
                </p>
              ) : (
                <div className="space-y-4">
                  {recoveredState.assets.map((asset) => (
                    <article
                      key={asset.id}
                      className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 space-y-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h3 className="text-base font-semibold text-[var(--text-primary)]">
                          {asset.decryptedTitle}
                        </h3>
                        <span className="rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
                          {asset.category}
                        </span>
                      </div>

                      {asset.decryptedOk ? (
                        <dl className="grid gap-2 sm:grid-cols-2 text-xs">
                          {Object.entries(asset.decryptedFields || {}).map(
                            ([fieldKey, fieldVal]) =>
                              fieldVal ? (
                                <div
                                  key={fieldKey}
                                  className="rounded-lg border border-[var(--border-subtle)] bg-[#070b14]/50 p-2.5"
                                >
                                  <dt className="font-medium capitalize text-[var(--text-muted)]">
                                    {fieldKey}
                                  </dt>
                                  <dd className="mt-0.5 break-words text-[var(--text-primary)]">
                                    {String(fieldVal)}
                                  </dd>
                                </div>
                              ) : null
                          )}
                        </dl>
                      ) : (
                        <p className="text-xs text-rose-300">
                          {asset.decryptedTitle}
                        </p>
                      )}

                      {Array.isArray(asset.decryptedFiles) &&
                      asset.decryptedFiles.length > 0 ? (
                        <div className="space-y-2 border-t border-[var(--border-subtle)] pt-3">
                          <div className="text-xs font-semibold text-[var(--text-primary)]">
                            Permitted Encrypted Documents ({asset.decryptedFiles.length})
                          </div>
                          <div className="flex flex-wrap gap-2">
                            {asset.decryptedFiles.map((fileMeta) => (
                              <button
                                key={fileMeta.id}
                                type="button"
                                disabled={downloadingFileId === fileMeta.id}
                                onClick={() =>
                                  handleDownloadRecoveryFile(asset, fileMeta)
                                }
                                className="inline-flex min-h-9 items-center gap-1.5 rounded-lg border border-[var(--border-control)] bg-[#070b14]/60 px-3 py-1.5 text-xs font-semibold text-[var(--text-primary)] hover:border-emerald-400/70 disabled:opacity-60"
                              >
                                <Download className="size-3.5" aria-hidden="true" />
                                <span>
                                  {downloadingFileId === fileMeta.id
                                    ? "Decrypting..."
                                    : fileMeta.decryptedName || "Download Document"}
                                </span>
                              </button>
                            ))}
                          </div>
                        </div>
                      ) : null}
                    </article>
                  ))}
                </div>
              )}
            </section>
          ) : null}

          {/* Audit Timeline */}
          {auditLogs.length > 0 ? (
            <section className="estate-card rounded-2xl p-6 space-y-3">
              <div className="flex items-center gap-2">
                <ShieldAlert className="size-4 text-[var(--accent-emerald-bright)]" aria-hidden="true" />
                <h2 className="text-base font-semibold text-[var(--text-primary)]">
                  Immutable Audit Timeline
                </h2>
              </div>
              <div className="space-y-2">
                {auditLogs.map((log) => (
                  <div
                    key={log.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2 text-xs"
                  >
                    <div>
                      <span className="font-semibold text-[var(--accent-emerald-bright)]">
                        {log.eventType}
                      </span>{" "}
                      <span className="text-[var(--text-secondary)]">
                        · {log.details}
                      </span>
                    </div>
                    <span className="text-[var(--text-muted)]">
                      {formatDateTime(log.createdAt)}
                    </span>
                  </div>
                ))}
              </div>
            </section>
          ) : null}
        </div>
      )}

      <ConfirmDialog
        open={confirmState.open}
        busy={terminating}
        title={
          confirmState.action === "cancel"
            ? "Cancel Emergency Access Request?"
            : "Dispute & Halt Emergency Request?"
        }
        description={
          confirmState.action === "cancel"
            ? "Cancelling immediately invalidates pending authorizations, suppresses pending alerts, and clears any contributed recovery shares for this request."
            : "Flagging or disputing this request immediately marks it disputed and permanently prevents this request from reaching key recovery."
        }
        confirmLabel={
          confirmState.action === "cancel"
            ? "Confirm Cancellation"
            : "Confirm Dispute"
        }
        onConfirm={handleConfirmedTerminalAction}
        onCancel={() => setConfirmState({ open: false, action: null })}
      />
    </div>
  );
}
