import { useCallback, useEffect, useId, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  CheckCircle2,
  History,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  Users,
} from "lucide-react";
import ConfirmDialog from "../components/ConfirmDialog";
import RecentAuthCard from "../components/RecentAuthCard";
import StatusAlert from "../components/StatusAlert";
import { useVault } from "../hooks/useVault";
import { extractApiError } from "../services/api";
import { splitAndEncryptKeyShares } from "../services/shamirShareService";
import {
  fetchRecoveryConfiguration,
  fetchTrustedContactAuditLogs,
  prepareRecoveryShareSet,
  revokeRecoveryShareSet,
  updateRecoveryConfiguration,
  uploadRecoveryShareSet,
} from "../services/trustedContactsApiService";
import { getUnlockedVmk } from "../services/vaultUnlockService";
import { formatDateTime } from "../utils/dateFormat";
import {
  KEY_SHARING_EXPLANATION,
  formatKeyFingerprint,
  getRecommendedThreshold,
} from "../utils/trustedContactRoles";

async function loadRecoveryWorkspaceData(signal) {
  try {
    const [configRes, auditRes] = await Promise.all([
      fetchRecoveryConfiguration(signal),
      fetchTrustedContactAuditLogs(30, signal),
    ]);
    return {
      configData: configRes || null,
      auditLogs: auditRes?.auditLogs || [],
      error: "",
    };
  } catch (err) {
    if (signal?.aborted || err.name === "CanceledError") {
      return { configData: null, auditLogs: [], error: "" };
    }
    const parsed = extractApiError(
      err,
      "Unable to load recovery configuration and share-set posture."
    );
    return { configData: null, auditLogs: [], error: parsed.message };
  }
}

const PRESET_CONFIGURATIONS = [
  { total: 3, threshold: 2, label: "2-of-3 Quorum" },
  { total: 4, threshold: 3, label: "3-of-4 Quorum" },
  { total: 5, threshold: 3, label: "3-of-5 Default" },
  { total: 6, threshold: 4, label: "4-of-6 Quorum" },
  { total: 7, threshold: 4, label: "4-of-7 Quorum" },
];

export default function RecoverySharingPage() {
  const { ensureReleaseKekInitialized } = useVault();
  const [configData, setConfigData] = useState(null);
  const [auditLogs, setAuditLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");

  const [selectedThreshold, setSelectedThreshold] = useState(3);
  const [selectedTotal, setSelectedTotal] = useState(5);
  const [selectedParticipantIds, setSelectedParticipantIds] = useState([]);

  const [reauthUntil, setReauthUntil] = useState(null);
  const [savingConfig, setSavingConfig] = useState(false);
  const [generatingShares, setGeneratingShares] = useState(false);
  const [revokingShares, setRevokingShares] = useState(false);

  const [confirmGenerateOpen, setConfirmGenerateOpen] = useState(false);
  const [confirmRevokeOpen, setConfirmRevokeOpen] = useState(false);

  const [actionError, setActionError] = useState("");
  const [actionNotice, setActionNotice] = useState("");
  const [generationConfirmation, setGenerationConfirmation] = useState(null);

  const thresholdId = useId();
  const totalId = useId();
  const setsCapId = useId();
  const auditCapId = useId();

  const applyLoadedConfig = useCallback((data) => {
    if (!data?.configuration) return;
    setSelectedThreshold(data.configuration.requiredThreshold || 3);
    setSelectedTotal(data.configuration.totalParticipants || 5);
    const savedIds = data.configuration.participantContactIds || [];
    if (savedIds.length > 0) {
      setSelectedParticipantIds(savedIds);
    } else {
      const ready = (data.eligibleParticipants || [])
        .filter((p) => p.hasActiveKey)
        .map((p) => p.id);
      setSelectedParticipantIds(ready);
    }
  }, []);

  const reloadAll = useCallback(async () => {
    const res = await loadRecoveryWorkspaceData();
    if (res.configData) {
      setConfigData(res.configData);
      applyLoadedConfig(res.configData);
    }
    setAuditLogs(res.auditLogs || []);
    if (res.error) setLoadError(res.error);
    setLoading(false);
  }, [applyLoadedConfig]);

  useEffect(() => {
    document.title = "Key Sharing & Thresholds | Digital Estate Planner";
    let active = true;
    const controller = new AbortController();

    loadRecoveryWorkspaceData(controller.signal).then((res) => {
      if (!active || controller.signal.aborted) return;
      if (res.configData) {
        setConfigData(res.configData);
        applyLoadedConfig(res.configData);
      }
      setAuditLogs(res.auditLogs || []);
      setLoadError(res.error);
      setLoading(false);
    });

    return () => {
      active = false;
      controller.abort();
    };
  }, [applyLoadedConfig]);

  const eligibleParticipants = configData?.eligibleParticipants || [];
  const readyParticipants = eligibleParticipants.filter((p) => p.hasActiveKey);
  const awaitingKeyParticipants = eligibleParticipants.filter(
    (p) => !p.hasActiveKey
  );
  const activeShareSet = configData?.activeShareSet || null;
  const activeEmergencyShareSet = configData?.activeEmergencyShareSet || null;
  const vaultMeta = configData?.vault || null;
  const recentShareSets = configData?.recentShareSets || [];
  const configuration = configData?.configuration || null;

  const participantMap = new Map(
    eligibleParticipants.map((p) => [p.id, p])
  );

  function toggleParticipantSelection(contactId) {
    setActionError("");
    setSelectedParticipantIds((prev) => {
      const next = prev.includes(contactId)
        ? prev.filter((id) => id !== contactId)
        : [...prev, contactId];
      if (next.length >= 2) {
        setSelectedTotal(next.length);
        setSelectedThreshold((curr) =>
          Math.max(2, Math.min(curr, next.length))
        );
      }
      return next;
    });
  }

  function applyPreset(total, threshold) {
    setActionError("");
    setSelectedTotal(total);
    setSelectedThreshold(threshold);
    if (readyParticipants.length >= total) {
      setSelectedParticipantIds(
        readyParticipants.slice(0, total).map((p) => p.id)
      );
    }
  }

  async function handleSaveConfiguration(event) {
    event.preventDefault();
    setActionError("");
    setActionNotice("");

    if (selectedThreshold < 2) {
      setActionError("Required threshold must be at least 2 shares.");
      return;
    }
    if (selectedThreshold > selectedTotal) {
      setActionError(
        "Required threshold cannot exceed total participant count."
      );
      return;
    }
    if (
      selectedParticipantIds.length > 0 &&
      selectedParticipantIds.length !== selectedTotal
    ) {
      setActionError(
        `Select exactly ${selectedTotal} verified Recovery Participants to match the configured total participant count.`
      );
      return;
    }

    setSavingConfig(true);
    try {
      const res = await updateRecoveryConfiguration({
        requiredThreshold: Number(selectedThreshold),
        totalParticipants: Number(selectedTotal),
        participantContactIds: selectedParticipantIds,
      });
      setActionNotice(res?.message || "Recovery configuration saved.");
      await reloadAll();
    } catch (err) {
      const parsed = extractApiError(
        err,
        "Unable to update recovery threshold configuration."
      );
      setActionError(parsed.message);
    } finally {
      setSavingConfig(false);
    }
  }

  async function handleConfirmedGenerateShares() {
    setConfirmGenerateOpen(false);
    setActionError("");
    setActionNotice("");
    setGenerationConfirmation(null);

    const activeParticipantsToShare = selectedParticipantIds
      .map((id) => participantMap.get(id))
      .filter((p) => p && p.hasActiveKey);

    if (activeParticipantsToShare.length < 2) {
      setActionError(
        "Select at least 2 verified Recovery Participants with active public keys."
      );
      return;
    }
    if (selectedThreshold < 2 || selectedThreshold > activeParticipantsToShare.length) {
      setActionError(
        "Required threshold shares must be between 2 and your selected key-verified participants."
      );
      return;
    }

    const vmkKey = getUnlockedVmk();
    if (!vmkKey) {
      setActionError("Unlock your vault before generating Emergency ReleaseKEK Shamir shares.");
      return;
    }

    if (vaultMeta?.releaseKekRotationRequired) {
      setActionError(
        "Emergency asset exclusions changed since the last ReleaseKEK rotation. Rotate ReleaseKEK and rebuild grants in Emergency Access Settings before regenerating emergency shares."
      );
      return;
    }

    setGeneratingShares(true);
    try {
      const { releaseKek } = await ensureReleaseKekInitialized();
      const prepRes = await prepareRecoveryShareSet({
        shareTargetType: "emergency_release_kek",
      });
      const allocation = prepRes?.allocation;
      if (!allocation) {
        throw new Error("Server failed to pre-allocate emergency shareSetId.");
      }

      const encryptedBundle = await splitAndEncryptKeyShares({
        secretKey: releaseKek,
        allocation,
        threshold: Number(selectedThreshold),
        participants: activeParticipantsToShare,
      });

      const uploadRes = await uploadRecoveryShareSet(encryptedBundle);
      setActionNotice(
        uploadRes?.message || "Encrypted key shares generated cleanly."
      );
      setGenerationConfirmation({
        shareSet: uploadRes?.shareSet || null,
        assignments: activeParticipantsToShare.map((p, idx) => ({
          shareIndex: idx + 1,
          displayName: p.displayName,
          contactEmail: p.contactEmail,
          keyFingerprint: p.recipientKey?.keyFingerprint || "",
          keyVersion: p.recipientKey?.keyVersion || 1,
        })),
      });
      await reloadAll();
    } catch (err) {
      const parsed = err?.response
        ? extractApiError(err, "Unable to upload encrypted recovery key shares.")
        : { message: err?.message || "Client-side share generation failed." };
      setActionError(parsed.message);
    } finally {
      setGeneratingShares(false);
    }
  }

  async function handleConfirmedRevokeShareSet(targetSet = null) {
    const setToRevoke = targetSet || activeEmergencyShareSet || activeShareSet;
    if (!setToRevoke) return;
    setConfirmRevokeOpen(false);
    setActionError("");
    setActionNotice("");
    setRevokingShares(true);

    try {
      const res = await revokeRecoveryShareSet(setToRevoke.id);
      setActionNotice(res?.message || "Active share set revoked.");
      setGenerationConfirmation(null);
      await reloadAll();
    } catch (err) {
      const parsed = extractApiError(err, "Unable to revoke share set.");
      setActionError(parsed.message);
    } finally {
      setRevokingShares(false);
    }
  }

  return (
    <div className="mx-auto max-w-6xl space-y-6 px-4 py-10 sm:px-6 lg:px-8">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-6">
        <div className="space-y-2 max-w-3xl">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Phase 5 · Shamir&apos;s Secret Sharing &amp; Quorum Policy
          </p>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">
            Recovery Key Sharing Setup
          </h1>
          <p className="text-sm leading-relaxed text-[var(--text-secondary)]">
            {KEY_SHARING_EXPLANATION}
          </p>
        </div>

        <Link
          to="/contacts"
          className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-semibold text-[var(--text-primary)] no-underline hover:border-emerald-400/70"
        >
          <Users className="size-4" aria-hidden="true" />
          <span>Manage Trusted Contacts</span>
        </Link>
      </div>

      {loadError ? (
        <StatusAlert variant="error" title="Load Error" message={loadError} />
      ) : null}
      {actionError ? (
        <StatusAlert variant="error" title="Operation Blocked" message={actionError} />
      ) : null}
      {actionNotice ? (
        <StatusAlert variant="success" title="Share Policy Updated" message={actionNotice} />
      ) : null}

      {loading ? (
        <div className="estate-card rounded-2xl p-6 text-sm text-[var(--text-secondary)]">
          Loading Shamir recovery configuration...
        </div>
      ) : (
        <div className="space-y-6">
          {/* Status KPI cards */}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <article className="estate-card rounded-2xl p-5">
              <p className="text-xs font-medium text-[var(--text-muted)]">
                Key-Verified Recovery Participants
              </p>
              <p className="mt-2 text-2xl font-bold text-[var(--accent-emerald-bright)]">
                {readyParticipants.length}
                <span className="ml-1.5 text-xs font-normal text-[var(--text-muted)]">
                  of {eligibleParticipants.length} assigned role
                </span>
              </p>
            </article>

            <article className="estate-card rounded-2xl p-5">
              <p className="text-xs font-medium text-[var(--text-muted)]">
                Configured Threshold
              </p>
              <p className="mt-2 text-2xl font-bold text-[var(--text-primary)]">
                {configuration?.requiredThreshold || 3}-of-
                {configuration?.totalParticipants || 5}
              </p>
            </article>

            <article className="estate-card rounded-2xl p-5">
              <p className="text-xs font-medium text-[var(--text-muted)]">
                Emergency ReleaseKEK Share Set
              </p>
              <p className="mt-2 text-lg font-bold">
                {activeEmergencyShareSet ? (
                  <span className="text-emerald-300">
                    Active ReleaseKEK v{activeEmergencyShareSet.releaseKekVersion} (
                    {activeEmergencyShareSet.threshold}-of-
                    {activeEmergencyShareSet.totalShares})
                  </span>
                ) : configuration?.emergencyNeedsRegeneration ? (
                  <span className="text-amber-300">Needs Regeneration</span>
                ) : (
                  <span className="text-slate-300">Not Yet Generated</span>
                )}
              </p>
            </article>

            <article className="estate-card rounded-2xl p-5">
              <p className="text-xs font-medium text-[var(--text-muted)]">
                ReleaseKEK Rotation Posture
              </p>
              <p className="mt-2 text-sm font-semibold text-[var(--text-primary)]">
                {vaultMeta?.releaseKekRotationRequired ? (
                  <span className="text-amber-300">
                    Rotation Required (Scope Changed)
                  </span>
                ) : vaultMeta?.hasReleaseKek ? (
                  <span className="text-emerald-300">
                    ReleaseKEK v{vaultMeta.releaseKekVersion} Ready
                  </span>
                ) : (
                  <span className="text-slate-300">
                    Initializes on first share generation
                  </span>
                )}
              </p>
              <p className="mt-1 text-xs text-[var(--text-muted)]">
                {activeEmergencyShareSet
                  ? `Generated ${formatDateTime(activeEmergencyShareSet.createdAt)}`
                  : recentShareSets[0]
                    ? `Latest: ${formatDateTime(recentShareSets[0].createdAt)} (${recentShareSets[0].status})`
                    : "Never generated"}
              </p>
            </article>
          </div>

          {vaultMeta?.releaseKekRotationRequired ? (
            <StatusAlert
              variant="warning"
              title="Emergency ReleaseKEK Rotation Required"
              message="Permitted emergency assets were narrowed or excluded. Visit Emergency Access Settings (/emergency-access/settings) to rotate your Emergency ReleaseKEK and re-sync grants before generating a new emergency share set."
            />
          ) : null}

          {activeShareSet ? (
            <StatusAlert
              variant="info"
              title="Legacy Global-VMK Share Set Detected"
              message={`You still have an older Phase 5 global-VMK share set (v${activeShareSet.vaultKeyVersion}). Phase 7 emergency inheritance strictly blocks global-VMK share sets to protect excluded assets. Generate an Emergency ReleaseKEK share set below and optionally revoke the legacy VMK set.`}
            />
          ) : null}

          {(configuration?.emergencyNeedsRegeneration || !activeEmergencyShareSet) &&
          !vaultMeta?.releaseKekRotationRequired ? (
            <StatusAlert
              variant="warning"
              title="Emergency Share Set Required"
              message="Your participant list, contact role, ReleaseKEK version, or threshold requires generating an active Emergency ReleaseKEK share set below so Phase 7 emergency access can reconstruct only permitted asset DEKs."
            />
          ) : null}

          {awaitingKeyParticipants.length > 0 ? (
            <StatusAlert
              variant="info"
              title="Participants Still Missing Public Encryption Keys"
              message={`${awaitingKeyParticipants.map((p) => p.displayName).join(", ")} accepted the Recovery Participant role, but still need to sign in and register a verified ECDH P-256 public key under My Recipient Key (/recovery-key).`}
            />
          ) : null}

          <RecentAuthCard
            confirmedUntil={reauthUntil}
            onConfirmed={setReauthUntil}
            description="Saving recovery threshold changes, generating Shamir shares, or revoking an active share set requires confirming your account login password."
          />

          {/* Step 1: Threshold & Participant Selection */}
          <section className="estate-card rounded-2xl p-6 space-y-5">
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[var(--border-subtle)] pb-4">
              <div>
                <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
                  Step 1 · Quorum Policy &amp; Participants
                </p>
                <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                  Threshold &amp; Participant Configuration
                </h2>
                <p className="text-xs text-[var(--text-secondary)]">
                  Recommended presets (default 3-of-5). Minimum threshold is 2 shares; one share
                  alone never reveals your Vault Master Key.
                </p>
              </div>
            </div>

            <div className="flex flex-wrap gap-2">
              {PRESET_CONFIGURATIONS.map((preset) => (
                <button
                  key={preset.label}
                  type="button"
                  onClick={() => applyPreset(preset.total, preset.threshold)}
                  className={`inline-flex min-h-9 items-center rounded-lg border px-3 py-1.5 text-xs font-semibold transition-colors ${
                    Number(selectedTotal) === preset.total &&
                    Number(selectedThreshold) === preset.threshold
                      ? "border-emerald-400 bg-emerald-500/15 text-[var(--accent-emerald-bright)]"
                      : "border-[var(--border-control)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {preset.label}
                </button>
              ))}
            </div>

            <form onSubmit={handleSaveConfiguration} className="space-y-5" noValidate>
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label
                    htmlFor={thresholdId}
                    className="block text-sm font-medium text-[var(--text-primary)]"
                  >
                    Required Shares to Reconstruct (Threshold)
                  </label>
                  <input
                    id={thresholdId}
                    type="number"
                    min={2}
                    max={selectedTotal}
                    value={selectedThreshold}
                    onChange={(e) =>
                      setSelectedThreshold(
                        Math.max(2, Number.parseInt(e.target.value, 10) || 2)
                      )
                    }
                    className="estate-input"
                  />
                  <p className="text-xs text-[var(--text-muted)]">
                    Recommended for {selectedTotal} participants:{" "}
                    {getRecommendedThreshold(selectedTotal)} shares.
                  </p>
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor={totalId}
                    className="block text-sm font-medium text-[var(--text-primary)]"
                  >
                    Total Share Recipients
                  </label>
                  <input
                    id={totalId}
                    type="number"
                    min={2}
                    max={12}
                    value={selectedTotal}
                    onChange={(e) => {
                      const val = Math.max(
                        2,
                        Math.min(12, Number.parseInt(e.target.value, 10) || 2)
                      );
                      setSelectedTotal(val);
                      setSelectedThreshold((curr) => Math.min(curr, val));
                    }}
                    className="estate-input"
                  />
                  <p className="text-xs text-[var(--text-muted)]">
                    Currently selected verified participants:{" "}
                    {selectedParticipantIds.length}
                  </p>
                </div>
              </div>

              <fieldset className="space-y-3">
                <legend className="text-sm font-medium text-[var(--text-primary)]">
                  Verified Recovery Participants Eligible for Encrypted Shares
                </legend>
                {readyParticipants.length === 0 ? (
                  <p className="text-xs text-amber-200">
                    No key-verified Recovery Participants available yet. Invite contacts with
                    the Recovery Participant role and ensure they register their recipient key.
                  </p>
                ) : (
                  <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                    {readyParticipants.map((participant) => {
                      const checked = selectedParticipantIds.includes(
                        participant.id
                      );
                      return (
                        <label
                          key={participant.id}
                          className={`flex cursor-pointer flex-col gap-1 rounded-xl border-2 p-4 transition-colors ${
                            checked
                              ? "border-emerald-400 bg-emerald-500/10"
                              : "border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-emerald-400/50"
                          }`}
                        >
                          <span className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() =>
                                toggleParticipantSelection(participant.id)
                              }
                              className="size-4 accent-emerald-400"
                            />
                            <span>{participant.displayName}</span>
                          </span>
                          <span className="text-xs text-[var(--text-secondary)]">
                            {participant.contactEmail}
                          </span>
                          <span className="mt-1 font-mono text-[11px] text-emerald-300">
                            Key v{participant.recipientKey.keyVersion} ·{" "}
                            {formatKeyFingerprint(
                              participant.recipientKey.keyFingerprint
                            ).slice(0, 19)}
                            ...
                          </span>
                        </label>
                      );
                    })}
                  </div>
                )}
              </fieldset>

              {activeEmergencyShareSet ? (
                <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/35 bg-amber-500/10 p-3.5 text-xs text-amber-100">
                  <AlertTriangle
                    className="size-4 shrink-0 text-amber-300 mt-0.5"
                    aria-hidden="true"
                  />
                  <span>
                    Changing the participant list or threshold automatically invalidates your
                    active emergency ReleaseKEK share set and requires regenerating all encrypted
                    shares from your unlocked vault.
                  </span>
                </div>
              ) : null}

              <button
                type="submit"
                disabled={savingConfig}
                className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-5 py-2.5 text-sm font-semibold text-[var(--text-primary)] hover:border-emerald-400/70 disabled:opacity-60"
              >
                <span>
                  {savingConfig
                    ? "Saving Threshold Policy..."
                    : "Save Recovery Configuration"}
                </span>
              </button>
            </form>
          </section>

          {/* Step 2: Client-Side Shamir Splitting & Encryption */}
          <section className="estate-card rounded-2xl p-6 space-y-5">
            <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-4">
              <div className="space-y-1">
                <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
                  Step 2 · Client-Side Shamir Splitting &amp; ECIES Encryption
                </p>
                <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                  Generate Emergency ReleaseKEK Key Share Set
                </h2>
                <p className="max-w-2xl text-xs leading-relaxed text-[var(--text-secondary)]">
                  Splits your owner-isolated <strong>Emergency ReleaseKEK</strong> (never your
                  global owner Vault Master Key) client-side via GF(256) Shamir&apos;s Secret Sharing
                  into{" "}
                  <strong>
                    {selectedThreshold}-of-{selectedParticipantIds.length || selectedTotal}
                  </strong>{" "}
                  shares, encrypts each share solely to its assigned participant&apos;s ECDH P-256
                  public key, and binds share AAD to vault ID, key version, ReleaseKEK version,
                  share set, and participant.
                </p>
              </div>

              <div className="flex flex-wrap gap-2.5">
                <button
                  type="button"
                  disabled={
                    generatingShares ||
                    vaultMeta?.releaseKekRotationRequired ||
                    selectedParticipantIds.length < 2 ||
                    selectedThreshold > selectedParticipantIds.length
                  }
                  onClick={() => setConfirmGenerateOpen(true)}
                  className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  <KeyRound className="size-4" aria-hidden="true" />
                  <span>
                    {generatingShares
                      ? "Splitting & Encrypting..."
                      : activeEmergencyShareSet
                        ? "Regenerate Emergency Share Set"
                        : "Generate Emergency Share Set"}
                  </span>
                </button>

                {activeEmergencyShareSet ? (
                  <button
                    type="button"
                    disabled={revokingShares}
                    onClick={() => setConfirmRevokeOpen(true)}
                    className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-rose-500/45 bg-rose-500/10 px-4 py-2 text-sm font-semibold text-rose-200 hover:bg-rose-500/20 disabled:opacity-60"
                  >
                    <ShieldOff className="size-4" aria-hidden="true" />
                    <span>{revokingShares ? "Revoking..." : "Revoke Emergency Set"}</span>
                  </button>
                ) : null}

                {activeShareSet ? (
                  <button
                    type="button"
                    disabled={revokingShares}
                    onClick={() => handleConfirmedRevokeShareSet(activeShareSet)}
                    className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-amber-500/45 bg-amber-500/10 px-4 py-2 text-sm font-semibold text-amber-200 hover:bg-amber-500/20 disabled:opacity-60"
                  >
                    <ShieldOff className="size-4" aria-hidden="true" />
                    <span>Revoke Legacy VMK Set</span>
                  </button>
                ) : null}
              </div>
            </div>

            <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 text-xs text-[var(--text-secondary)] leading-relaxed">
              <strong className="text-[var(--text-primary)]">
                Revocation Security Limitation:
              </strong>{" "}
              Regenerating or revoking invalidates old share sets on the server so future recovery
              ceremonies reject prior sets, but cryptographic revocation cannot erase secret bytes
              a contact previously decrypted or copied locally. Never reveal plaintext shares in the UI.
            </div>

            {generationConfirmation ? (
              <div
                role="status"
                className="rounded-xl border border-emerald-500/45 bg-emerald-500/10 p-5 space-y-3"
              >
                <div className="flex items-center gap-2 text-emerald-300 font-semibold text-sm">
                  <CheckCircle2 className="size-4" aria-hidden="true" />
                  <span>
                    Share Generation Confirmation — Set{" "}
                    {generationConfirmation.shareSet?.id} (
                    {generationConfirmation.shareSet?.threshold}-of-
                    {generationConfirmation.shareSet?.totalShares})
                  </span>
                </div>
                <p className="text-xs text-emerald-100/90">
                  Plaintext shares were zeroed from browser memory immediately after ECDH encryption.
                  Each participant can only retrieve their own encrypted share record:
                </p>
                <ul className="grid gap-2 sm:grid-cols-2 text-xs">
                  {generationConfirmation.assignments.map((item) => (
                    <li
                      key={item.shareIndex}
                      className="rounded-lg border border-emerald-500/30 bg-[var(--bg-card)] px-3 py-2 text-[var(--text-primary)]"
                    >
                      <strong>Share #{item.shareIndex}:</strong> {item.displayName} (
                      {item.contactEmail}) · Key v{item.keyVersion}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </section>

          {/* Share Set History Table */}
          <section className="space-y-3" aria-labelledby={setsCapId}>
            <h2
              id={setsCapId}
              className="text-lg font-semibold text-[var(--text-primary)]"
            >
              Share Set Status &amp; History ({recentShareSets.length})
            </h2>

            {recentShareSets.length === 0 ? (
              <div className="estate-card rounded-2xl p-6 text-sm text-[var(--text-secondary)]">
                No Shamir key share sets have been generated yet.
              </div>
            ) : (
              <div
                tabIndex={0}
                role="region"
                aria-labelledby={setsCapId}
                className="table-wrapper"
              >
                <table className="security-table">
                  <thead>
                    <tr>
                      <th scope="col">Status</th>
                      <th scope="col">Threshold</th>
                      <th scope="col">Vault Key</th>
                      <th scope="col">Assigned Participants</th>
                      <th scope="col">Generated / Status Info</th>
                    </tr>
                  </thead>
                  <tbody>
                    {recentShareSets.map((setDoc) => (
                      <tr key={setDoc.id}>
                        <th scope="row" className="text-left">
                          <span
                            className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold capitalize ${
                              setDoc.status === "active"
                                ? "border-emerald-500/45 bg-emerald-500/10 text-emerald-300"
                                : setDoc.status === "superseded"
                                  ? "border-slate-500/45 bg-slate-500/10 text-slate-300"
                                  : "border-rose-500/45 bg-rose-500/10 text-rose-300"
                            }`}
                          >
                            {setDoc.status}
                          </span>
                        </th>
                        <td data-label="Threshold" className="font-semibold text-[var(--text-primary)]">
                          {setDoc.threshold}-of-{setDoc.totalShares}
                        </td>
                        <td data-label="Vault Key" className="text-[var(--text-secondary)]">
                          <div>
                            {setDoc.shareTargetType === "emergency_release_kek"
                              ? `ReleaseKEK v${setDoc.releaseKekVersion}`
                              : "Legacy Global VMK (Phase 5)"}
                          </div>
                          <div className="text-xs text-[var(--text-muted)]">
                            Envelope v{setDoc.vaultKeyVersion}
                          </div>
                        </td>
                        <td data-label="Participants" className="text-xs text-[var(--text-secondary)]">
                          {(setDoc.participantRefs || []).map((ref) => {
                            const contact = participantMap.get(
                              ref.trustedContactId
                            );
                            return (
                              <div key={`${setDoc.id}-${ref.shareIndex}`}>
                                #{ref.shareIndex}:{" "}
                                {contact?.displayName || ref.contactUserId} (Key v
                                {ref.recipientKeyVersion})
                              </div>
                            );
                          })}
                        </td>
                        <td data-label="Timestamps" className="text-xs text-[var(--text-muted)]">
                          <div>{formatDateTime(setDoc.createdAt)}</div>
                          {setDoc.revocationReason ? (
                            <div className="text-amber-200">
                              {setDoc.revocationReason}
                            </div>
                          ) : null}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Audit Logs Table */}
          <section className="space-y-3" aria-labelledby={auditCapId}>
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <History
                  className="size-4 text-[var(--accent-emerald-bright)]"
                  aria-hidden="true"
                />
                <h2
                  id={auditCapId}
                  className="text-lg font-semibold text-[var(--text-primary)]"
                >
                  Trusted Contact &amp; Share Audit Log ({auditLogs.length})
                </h2>
              </div>
              <button
                type="button"
                onClick={reloadAll}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-lg border border-[var(--border-control)] bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-semibold text-[var(--text-primary)] hover:border-emerald-400/70"
              >
                <RefreshCw className="size-3.5" aria-hidden="true" />
                <span>Refresh</span>
              </button>
            </div>

            {auditLogs.length === 0 ? (
              <div className="estate-card rounded-2xl p-6 text-sm text-[var(--text-secondary)]">
                No audit events recorded yet.
              </div>
            ) : (
              <div
                tabIndex={0}
                role="region"
                aria-labelledby={auditCapId}
                className="table-wrapper"
              >
                <table className="security-table">
                  <thead>
                    <tr>
                      <th scope="col">Event</th>
                      <th scope="col">Outcome</th>
                      <th scope="col">Actor</th>
                      <th scope="col">Summary</th>
                      <th scope="col">Timestamp</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditLogs.map((entry) => (
                      <tr key={entry.id}>
                        <th
                          scope="row"
                          className="text-left font-mono text-xs font-semibold text-[var(--text-primary)]"
                        >
                          {entry.eventType}
                        </th>
                        <td data-label="Outcome">
                          <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-300 capitalize">
                            <ShieldCheck className="size-3" aria-hidden="true" />
                            {entry.outcome}
                          </span>
                        </td>
                        <td data-label="Actor" className="text-xs text-[var(--text-secondary)] capitalize">
                          {entry.actorRole}
                        </td>
                        <td data-label="Summary" className="text-xs text-[var(--text-secondary)]">
                          {entry.details}
                        </td>
                        <td data-label="Timestamp" className="text-xs text-[var(--text-muted)]">
                          {formatDateTime(entry.createdAt)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}

      <ConfirmDialog
        open={confirmGenerateOpen}
        busy={generatingShares}
        title={
          activeEmergencyShareSet
            ? "Regenerate Emergency ReleaseKEK Share Set?"
            : "Generate Emergency ReleaseKEK Shares?"
        }
        description={
          activeEmergencyShareSet
            ? `This splits your owner-isolated Emergency ReleaseKEK into ${selectedThreshold}-of-${selectedParticipantIds.length} fresh Shamir shares encrypted for your selected participants and marks the prior emergency share set superseded.`
            : `This splits your Emergency ReleaseKEK in browser memory into ${selectedThreshold}-of-${selectedParticipantIds.length} shares and encrypts each share solely for its intended Recovery Participant. Your global owner VMK is never shared.`
        }
        confirmLabel={
          activeEmergencyShareSet
            ? "Regenerate Emergency Set"
            : "Generate Emergency Set"
        }
        onConfirm={handleConfirmedGenerateShares}
        onCancel={() => setConfirmGenerateOpen(false)}
      />

      <ConfirmDialog
        open={confirmRevokeOpen}
        busy={revokingShares}
        title="Revoke Active Emergency Share Set?"
        description="Revoking marks every share in the current emergency ReleaseKEK set invalid for emergency recovery until you generate a complete fresh share set. Existing ciphertext copies already held by recipients cannot be erased remotely."
        confirmLabel="Revoke Emergency Set"
        onConfirm={() => handleConfirmedRevokeShareSet(activeEmergencyShareSet)}
        onCancel={() => setConfirmRevokeOpen(false)}
      />
    </div>
  );
}
