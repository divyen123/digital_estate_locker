import { useCallback, useEffect, useId, useState } from "react";
import { Link } from "react-router-dom";
import {
  ArrowLeft,
  ArrowUpRight,
  CheckCircle2,
  EyeOff,
  KeyRound,
  Lock,
  RefreshCw,
  Save,
  ShieldAlert,
  ShieldCheck,
  Users,
} from "lucide-react";
import ConfirmDialog from "../components/ConfirmDialog";
import RecentAuthCard from "../components/RecentAuthCard";
import StatusAlert from "../components/StatusAlert";
import { useAuth } from "../hooks/useAuth";
import { useVault } from "../hooks/useVault";
import { extractApiError } from "../services/api";
import {
  fetchEmergencyPolicyOverview,
  rotateReleaseKekAndGrantsServer,
  syncEmergencyGrantsServer,
  updateEmergencyAccessPolicy,
} from "../services/emergencyAccessApiService";
import {
  generateEmergencyReleaseKek,
  unwrapAssetDekForOwner,
  wrapAssetDekForEmergencyGrant,
  wrapReleaseKekWithVmk,
} from "../services/vaultKeyService";
import { getUnlockedVmk } from "../services/vaultUnlockService";
import { formatDateTime } from "../utils/dateFormat";
import { ROLE_LABELS } from "../utils/trustedContactRoles";

async function loadPolicyWorkspace(signal) {
  try {
    const res = await fetchEmergencyPolicyOverview(signal);
    return { data: res, error: "" };
  } catch (err) {
    if (signal?.aborted || err.name === "CanceledError") {
      return { data: null, error: "" };
    }
    const parsed = extractApiError(
      err,
      "Unable to load Emergency Access Policy settings."
    );
    return { data: null, error: parsed.message };
  }
}

function toggleArrayValue(list, value) {
  return list.includes(value)
    ? list.filter((item) => item !== value)
    : [...list, value];
}

function isAssetPermittedByScope(asset, scope) {
  if (!asset || !scope) return false;
  const assetIdStr = String(asset.id);
  const excludedSet = new Set((scope.excludedAssetIds || []).map(String));
  if (excludedSet.has(assetIdStr)) return false;

  const mode = scope.mode || "selected_categories";
  const allowedCats = scope.allowedCategories || [];
  const allowedIds = new Set((scope.allowedAssetIds || []).map(String));

  if (mode === "selected_categories") return allowedCats.includes(asset.category);
  if (mode === "selected_assets") return allowedIds.has(assetIdStr);
  if (mode === "categories_plus_assets") {
    return allowedCats.includes(asset.category) || allowedIds.has(assetIdStr);
  }
  return false;
}

async function buildPermittedAssetGrants({
  assets,
  policy,
  releaseKek,
  releaseKekVersion,
  vmkKey,
  ownerUserId,
}) {
  const grants = [];
  const v2Permitted = (assets || []).filter(
    (asset) =>
      (asset.keyFormatVersion || 1) === 2 &&
      asset.migrationState !== "committed_unverified" &&
      isAssetPermittedByScope(asset, policy?.releaseScope)
  );

  for (const asset of v2Permitted) {
    const dekKey = await unwrapAssetDekForOwner({
      asset,
      vmkKey,
      userId: ownerUserId,
      extractable: true,
    });
    const grantPayload = await wrapAssetDekForEmergencyGrant({
      dekKey,
      releaseKek,
      ownerUserId,
      assetId: asset.id,
      releaseKekVersion,
      policyVersion: policy?.policyVersion || 1,
      dekVersion: asset.dekVersion || 1,
    });
    grants.push(grantPayload);
  }
  return grants;
}

/**
 * Owner Emergency Access Policy page configuring eligibility, emergency approval
 * threshold (separate from Shamir quorum), mandatory waiting period, email alerts,
 * permitted vault scope, cryptographic ReleaseKEK grants, and v1->v2 asset migration.
 */
export default function EmergencyAccessSettingsPage() {
  const { user } = useAuth();
  const {
    isVaultUnlocked,
    decryptedAssets,
    ensureReleaseKekInitialized,
    migrateLegacyAssetsToV2,
  } = useVault();

  const [overview, setOverview] = useState(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");

  const [enabled, setEnabled] = useState(false);
  const [eligibleContactIds, setEligibleContactIds] = useState([]);
  const [designatedVerifierContactIds, setDesignatedVerifierContactIds] =
    useState([]);
  const [approvalThreshold, setApprovalThreshold] = useState(2);
  const [waitingPeriodDays, setWaitingPeriodDays] = useState(7);
  const [allowDuplicateActiveRequests, setAllowDuplicateActiveRequests] =
    useState(false);
  const [notificationPrefs, setNotificationPrefs] = useState({
    emailOwnerOnRequest: true,
    emailContactsOnRequest: true,
    emailOnVerificationChange: true,
    emailOnWaitingStart: true,
    emailOnRecoveryAuthorized: true,
    emailOnCancelOrDispute: true,
  });
  const [releaseMode, setReleaseMode] = useState("selected_categories");
  const [allowedCategories, setAllowedCategories] = useState([]);
  const [allowedAssetIds, setAllowedAssetIds] = useState([]);
  const [excludedAssetIds, setExcludedAssetIds] = useState([]);
  const [recoveryInstructions, setRecoveryInstructions] = useState("");

  const [reauthUntil, setReauthUntil] = useState(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState("");
  const [saveNotice, setSaveNotice] = useState("");

  const [migrating, setMigrating] = useState(false);
  const [migrationProgress, setMigrationProgress] = useState(null);
  const [cryptoBusy, setCryptoBusy] = useState(false);
  const [cryptoError, setCryptoError] = useState("");
  const [cryptoNotice, setCryptoNotice] = useState("");
  const [confirmGrantAction, setConfirmGrantAction] = useState(null); // "sync" | "rotate" | null

  const thresholdId = useId();
  const waitingId = useId();
  const modeId = useId();
  const instructionsId = useId();

  const applyOverview = useCallback((res) => {
    setOverview(res);
    const p = res?.policy;
    if (!p) return;
    setEnabled(Boolean(p.enabled));
    setEligibleContactIds(p.eligibleContactIds || []);
    setDesignatedVerifierContactIds(p.designatedVerifierContactIds || []);
    setApprovalThreshold(p.approvalThreshold ?? 2);
    setWaitingPeriodDays(p.waitingPeriodDays ?? 7);
    setAllowDuplicateActiveRequests(Boolean(p.allowDuplicateActiveRequests));
    setNotificationPrefs({
      emailOwnerOnRequest: Boolean(
        p.notificationPreferences?.emailOwnerOnRequest ?? true
      ),
      emailContactsOnRequest: Boolean(
        p.notificationPreferences?.emailContactsOnRequest ?? true
      ),
      emailOnVerificationChange: Boolean(
        p.notificationPreferences?.emailOnVerificationChange ?? true
      ),
      emailOnWaitingStart: Boolean(
        p.notificationPreferences?.emailOnWaitingStart ?? true
      ),
      emailOnRecoveryAuthorized: Boolean(
        p.notificationPreferences?.emailOnRecoveryAuthorized ?? true
      ),
      emailOnCancelOrDispute: Boolean(
        p.notificationPreferences?.emailOnCancelOrDispute ?? true
      ),
    });
    setReleaseMode(p.releaseScope?.mode || "selected_categories");
    setAllowedCategories(p.releaseScope?.allowedCategories || []);
    setAllowedAssetIds(p.releaseScope?.allowedAssetIds || []);
    setExcludedAssetIds(p.releaseScope?.excludedAssetIds || []);
    setRecoveryInstructions(p.recoveryInstructions || "");
  }, []);

  useEffect(() => {
    document.title = "Emergency Access Policy | Digital Estate Planner";
    let active = true;
    const controller = new AbortController();

    loadPolicyWorkspace(controller.signal).then(({ data, error }) => {
      if (!active || controller.signal.aborted) return;
      if (data) applyOverview(data);
      setLoadError(error);
      setLoading(false);
    });

    return () => {
      active = false;
      controller.abort();
    };
  }, [applyOverview]);

  async function handleSavePolicy(event) {
    event.preventDefault();
    setSaveError("");
    setSaveNotice("");

    if (enabled && eligibleContactIds.length < approvalThreshold + 1) {
      setSaveError(
        `Enabling Emergency Access with an approval threshold of ${approvalThreshold} requires at least ${approvalThreshold + 1} eligible trusted contacts (since a requester cannot approve their own request).`
      );
      return;
    }

    setSaving(true);
    try {
      const res = await updateEmergencyAccessPolicy({
        enabled,
        eligibleContactIds,
        designatedVerifierContactIds,
        approvalThreshold: Number(approvalThreshold),
        waitingPeriodDays: Number(waitingPeriodDays),
        allowDuplicateActiveRequests,
        notificationPreferences: notificationPrefs,
        releaseScope: {
          mode: releaseMode,
          allowedCategories,
          allowedAssetIds,
          excludedAssetIds,
        },
        recoveryInstructions,
      });

      setSaveNotice(res?.message || "Emergency access policy saved.");
      const refreshed = await loadPolicyWorkspace();
      if (refreshed.data) {
        applyOverview(refreshed.data);
        if (refreshed.data.vaultEncryption?.releaseKekRotationRequired) {
          setCryptoNotice(
            "Exclusions or policy narrowing revoked prior grants and marked Emergency ReleaseKEK for rotation. Rotate ReleaseKEK & Rebuild Grants below, then regenerate Shamir shares."
          );
        } else if (refreshed.data.grantOverview?.grantsOutdated) {
          setCryptoNotice(
            "Policy scope changed. Confirm and synchronize cryptographic DEK grants below so newly permitted v2 assets receive active ReleaseKEK grants."
          );
        }
      }
    } catch (err) {
      const parsed = extractApiError(
        err,
        "Unable to save emergency access policy."
      );
      setSaveError(parsed.message);
    } finally {
      setSaving(false);
    }
  }

  async function handleRunLegacyMigration() {
    setCryptoError("");
    setCryptoNotice("");
    if (!isVaultUnlocked) {
      setCryptoError("Unlock your vault before migrating legacy v1 assets to v2 DEK encryption.");
      return;
    }

    setMigrating(true);
    setMigrationProgress({ total: vaultEncryption?.v1RemainingCount || 0, completed: 0 });
    try {
      const result = await migrateLegacyAssetsToV2({
        onProgress: (info) => setMigrationProgress(info),
      });
      const refreshed = await loadPolicyWorkspace();
      if (refreshed.data) applyOverview(refreshed.data);
      setCryptoNotice(
        `Completed v2 per-asset DEK migration for ${result.migratedNowCount} asset(s). Sync or rotate Emergency ReleaseKEK grants below to cover permitted assets.`
      );
    } catch (err) {
      const parsed = err?.response
        ? extractApiError(err, "Legacy asset migration failed cleanly with existing v1 data preserved.")
        : { message: err?.message || "Asset migration paused cleanly." };
      setCryptoError(parsed.message);
      const refreshed = await loadPolicyWorkspace();
      if (refreshed.data) applyOverview(refreshed.data);
    } finally {
      setMigrating(false);
      setMigrationProgress(null);
    }
  }

  async function handleConfirmedGrantOperation() {
    const mode = confirmGrantAction;
    setConfirmGrantAction(null);
    setCryptoError("");
    setCryptoNotice("");

    const vmkKey = getUnlockedVmk();
    if (!vmkKey || !user?.id) {
      setCryptoError("Unlock your Digital Asset Vault in RAM before managing ReleaseKEK grants.");
      return;
    }

    setCryptoBusy(true);
    try {
      const currentPolicy = overview?.policy;
      const assetsList = overview?.encryptedAssets || [];

      if (mode === "rotate") {
        const expectedVersion = overview?.vaultEncryption?.releaseKekVersion || 0;
        const nextReleaseVersion = expectedVersion + 1;
        const releaseKekVaultKeyVersion = overview?.vaultEncryption?.keyVersion || 1;
        const newReleaseKek = await generateEmergencyReleaseKek();
        const wrappedKek = await wrapReleaseKekWithVmk({
          releaseKek: newReleaseKek,
          vmkKey,
          userId: user.id,
          releaseKekVersion: nextReleaseVersion,
          releaseKekVaultKeyVersion,
        });

        const grants = await buildPermittedAssetGrants({
          assets: assetsList,
          policy: currentPolicy,
          releaseKek: newReleaseKek,
          releaseKekVersion: nextReleaseVersion,
          vmkKey,
          ownerUserId: user.id,
        });

        const res = await rotateReleaseKekAndGrantsServer({
          ...wrappedKek,
          expectedReleaseKekVersion: expectedVersion,
          policyVersion: currentPolicy?.policyVersion || 1,
          grants,
        });
        setCryptoNotice(
          `${res?.message || "ReleaseKEK rotated."} Next step: regenerate your Emergency ReleaseKEK Shamir share set under Key Sharing.`
        );
      } else if (mode === "sync") {
        const { envelope, releaseKek } = await ensureReleaseKekInitialized();
        const releaseKekVersion = envelope.releaseKekVersion || 1;
        const grants = await buildPermittedAssetGrants({
          assets: assetsList,
          policy: currentPolicy,
          releaseKek,
          releaseKekVersion,
          vmkKey,
          ownerUserId: user.id,
        });

        const res = await syncEmergencyGrantsServer({
          releaseKekVersion,
          policyVersion: currentPolicy?.policyVersion || 1,
          grants,
        });
        setCryptoNotice(res?.message || "Emergency DEK grants synchronized.");
      }

      const refreshed = await loadPolicyWorkspace();
      if (refreshed.data) applyOverview(refreshed.data);
    } catch (err) {
      const parsed = err?.response
        ? extractApiError(err, "Unable to update ReleaseKEK grants.")
        : { message: err?.message || "Cryptographic grant operation failed." };
      setCryptoError(parsed.message);
    } finally {
      setCryptoBusy(false);
    }
  }

  const contacts = overview?.contacts || [];
  const metadata = overview?.policyMetadata || {};
  const waitingOptions = metadata.waitingPeriodsDays || [1, 3, 7, 14, 30];
  const categories = metadata.categories || [];
  const releaseModes = metadata.releaseModes || [
    "selected_categories",
    "selected_assets",
    "categories_plus_assets",
  ];
  const shamir = overview?.shamirConfiguration || {};
  const vaultEncryption = overview?.vaultEncryption || null;
  const grantOverview = overview?.grantOverview || {};
  const auditLogs = overview?.auditLogs || [];

  const titleByAssetId = new Map(
    (decryptedAssets || []).map((a) => [a.id, a.decryptedTitle || a.id])
  );
  const encryptedAssets = overview?.encryptedAssets || [];
  const draftScope = {
    mode: releaseMode,
    allowedCategories,
    allowedAssetIds,
    excludedAssetIds,
  };
  const grantedSet = new Set(grantOverview.activeGrantedAssetIds || []);

  return (
    <div className="mx-auto max-w-6xl space-y-8 px-4 py-10 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <Link
            to="/emergency-access"
            className="inline-flex min-h-9 items-center gap-1.5 text-xs font-semibold text-[var(--accent-emerald-bright)] no-underline hover:underline"
          >
            <ArrowLeft className="size-3.5" aria-hidden="true" />
            <span>Back to Emergency Access Hub</span>
          </Link>
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Phase 7 · Owner Governance &amp; Selective Inheritance Policy
          </p>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">
            Emergency Access Policy Settings
          </h1>
          <p className="max-w-[68ch] text-sm text-[var(--text-secondary)]">
            Define which verified trusted contacts may initiate or approve an
            emergency access request, set independent verification and waiting-period
            safeguards, and specify strictly which vault categories or assets may
            be released after authorized Shamir reconstruction.
          </p>
        </div>

        <Link
          to="/recovery"
          className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] no-underline hover:border-emerald-400/70"
        >
          <KeyRound className="size-4" aria-hidden="true" />
          <span>Shamir Key Sharing ({shamir.requiredThreshold || 3}-of-{shamir.totalParticipants || 5})</span>
        </Link>
      </div>

      <StatusAlert
        variant="info"
        title="Strict Safeguard Separation"
        message="Emergency approval quorum is separate from Shamir's Secret Sharing quorum, and missed Dead-Man's Switch check-ins never count as verification proof or unlock your vault."
      />

      {loadError ? (
        <StatusAlert variant="error" title="Unavailable" message={loadError} />
      ) : null}

      {loading ? (
        <div className="estate-card rounded-2xl p-6 text-sm text-[var(--text-secondary)]">
          Loading emergency access policy configuration...
        </div>
      ) : (
        <div className="space-y-8">
          <RecentAuthCard
            title="Step-Up Confirmation Required Before Saving Policy or Grants"
            description="Saving emergency policy rules, migrating DEKs, syncing asset grants, or rotating Emergency ReleaseKEK requires confirming your login password within the last 5 minutes."
            confirmedUntil={reauthUntil}
            onConfirmed={setReauthUntil}
            compact
          />

          {/* Section 0: Cryptographic Per-Asset DEK & ReleaseKEK Isolation Posture */}
          {vaultEncryption ? (
            <section className="estate-card rounded-2xl p-6 space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-4">
                <div className="space-y-1">
                  <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
                    Cryptographic Asset Isolation · Per-Asset DEK &amp; ReleaseKEK
                  </p>
                  <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                    Vault Key Hierarchy &amp; Emergency Grant Posture
                  </h2>
                  <p className="max-w-3xl text-xs text-[var(--text-secondary)]">
                    Your owner Vault Master Key (VMK) always stays private to you and wraps every
                    asset&apos;s unique DEK. Only explicitly permitted v2 assets receive an encrypted
                    grant under the separate <strong>Emergency ReleaseKEK</strong>.
                  </p>
                </div>

                <Link
                  to="/recovery"
                  className="inline-flex min-h-10 items-center gap-1.5 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)] no-underline hover:border-emerald-400/70"
                >
                  <span>Manage Emergency Share Set</span>
                  <ArrowUpRight className="size-3.5" aria-hidden="true" />
                </Link>
              </div>

              <div className="grid gap-4 sm:grid-cols-3">
                <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                  <p className="text-xs text-[var(--text-muted)]">v2 Per-Asset DEK Migration</p>
                  <p className="mt-1.5 text-lg font-bold text-[var(--text-primary)]">
                    {vaultEncryption.v2VerifiedCount}/{vaultEncryption.totalAssets} assets v2
                  </p>
                  <p className="mt-1 text-xs text-[var(--text-secondary)]">
                    {vaultEncryption.v1RemainingCount > 0 ||
                    vaultEncryption.committedUnverifiedCount > 0
                      ? `${vaultEncryption.v1RemainingCount} v1 legacy · ${vaultEncryption.committedUnverifiedCount} awaiting verify`
                      : "All vault assets use isolated v2 DEKs."}
                  </p>
                </div>

                <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                  <p className="text-xs text-[var(--text-muted)]">Emergency ReleaseKEK</p>
                  <p className="mt-1.5 text-lg font-bold">
                    {vaultEncryption.releaseKekRotationRequired ? (
                      <span className="text-amber-300">
                        v{vaultEncryption.releaseKekVersion} · Rotation Needed
                      </span>
                    ) : vaultEncryption.hasReleaseKek ? (
                      <span className="text-emerald-300">
                        v{vaultEncryption.releaseKekVersion} Active
                      </span>
                    ) : (
                      <span className="text-slate-300">Not Yet Initialized</span>
                    )}
                  </p>
                  <p className="mt-1 text-xs text-[var(--text-secondary)]">
                    {shamir.shareSetVersionAligned
                      ? `ShareSet aligned with ReleaseKEK v${vaultEncryption.releaseKekVersion}`
                      : "Regenerate ShareSet after initializing or rotating ReleaseKEK."}
                  </p>
                </div>

                <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                  <p className="text-xs text-[var(--text-muted)]">Permitted Asset Grants</p>
                  <p className="mt-1.5 text-lg font-bold text-[var(--text-primary)]">
                    {grantOverview.activeAlignedGrantCount || 0} /{" "}
                    {grantOverview.totalPermittedAssets || 0} aligned
                  </p>
                  <p className="mt-1 text-xs text-[var(--text-secondary)]">
                    {grantOverview.grantsOutdated
                      ? `${grantOverview.assetsMissingGrantIds?.length || 0} missing · ${grantOverview.staleGrantAssetIds?.length || 0} stale`
                      : "Active ReleaseKEK grants match saved policy."}
                  </p>
                </div>
              </div>

              {(vaultEncryption.v1RemainingCount > 0 ||
                vaultEncryption.committedUnverifiedCount > 0) ? (
                <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-xs text-amber-100">
                  <div className="space-y-1 max-w-2xl">
                    <p className="font-semibold text-amber-200">
                      Legacy v1 Assets Cannot Enforce Cryptographic Per-Asset Exclusions
                    </p>
                    <p>
                      Existing v1 assets share the legacy envelope until migrated. Migration
                      re-encrypts each asset under a unique 256-bit DEK and preserves all existing v1
                      ciphertexts until v2 persistence and decryption succeed. Incomplete runs resume safely.
                    </p>
                    {migrationProgress ? (
                      <p className="font-mono text-emerald-300">
                        Migrating {migrationProgress.completed}/{migrationProgress.total}...
                      </p>
                    ) : null}
                  </div>
                  <button
                    type="button"
                    disabled={migrating || !isVaultUnlocked}
                    onClick={handleRunLegacyMigration}
                    className="inline-flex min-h-10 items-center gap-2 rounded-xl bg-amber-400 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-300 disabled:opacity-60"
                  >
                    <RefreshCw
                      className={`size-3.5 ${migrating ? "animate-spin" : ""}`}
                      aria-hidden="true"
                    />
                    <span>
                      {migrating ? "Migrating & Verifying..." : "Migrate Legacy Assets to v2 DEK"}
                    </span>
                  </button>
                </div>
              ) : null}

              {cryptoError ? (
                <StatusAlert variant="error" title="Key Operation Blocked" message={cryptoError} />
              ) : null}
              {cryptoNotice ? (
                <StatusAlert variant="success" title="Cryptographic Grants Status" message={cryptoNotice} />
              ) : null}

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <p className="text-xs text-[var(--text-muted)]">
                  Exclusions or permission narrowing require rotating Emergency ReleaseKEK; existing
                  recipients who previously copied disclosed keys or ciphertexts cannot be erased remotely.
                </p>
                <div className="flex flex-wrap gap-2.5">
                  {!vaultEncryption.releaseKekRotationRequired ? (
                    <button
                      type="button"
                      disabled={cryptoBusy || !isVaultUnlocked}
                      onClick={() => setConfirmGrantAction("sync")}
                      className="inline-flex min-h-10 items-center gap-2 rounded-xl border border-emerald-400/50 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-[var(--accent-emerald-bright)] hover:bg-emerald-500/25 disabled:opacity-60"
                    >
                      <CheckCircle2 className="size-3.5" aria-hidden="true" />
                      <span>
                        {cryptoBusy ? "Updating Grants..." : "Sync Emergency Grants"}
                      </span>
                    </button>
                  ) : null}

                  <button
                    type="button"
                    disabled={cryptoBusy || !isVaultUnlocked}
                    onClick={() => setConfirmGrantAction("rotate")}
                    className="inline-flex min-h-10 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-xs font-semibold text-[var(--text-primary)] hover:border-amber-400/70 disabled:opacity-60"
                  >
                    <KeyRound className="size-3.5" aria-hidden="true" />
                    <span>
                      {vaultEncryption.releaseKekRotationRequired
                        ? "Rotate ReleaseKEK & Rebuild Grants (Required)"
                        : "Rotate ReleaseKEK & Rebuild Grants"}
                    </span>
                  </button>
                </div>
              </div>
            </section>
          ) : null}

          <form onSubmit={handleSavePolicy} className="space-y-8">

          {/* Activation & Thresholds */}
          <section className="estate-card rounded-2xl p-6 space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[var(--border-subtle)] pb-4">
              <div>
                <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                  1. Activation, Approval Quorum &amp; Waiting Period
                </h2>
                <p className="text-xs text-[var(--text-secondary)]">
                  Shamir key sharing currently uses{" "}
                  <strong className="text-[var(--text-primary)]">
                    {shamir.hasActiveShareSet
                      ? `${shamir.activeShareSetThreshold}-of-${shamir.activeShareSetTotal} active shares`
                      : "no active share set yet"}
                  </strong>
                  . Configure independent emergency request governance below.
                </p>
              </div>

              <label className="inline-flex cursor-pointer items-center gap-3 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2.5 text-sm font-semibold text-[var(--text-primary)]">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                  className="size-4 accent-emerald-500"
                />
                <span>
                  {enabled ? "Emergency Access Enabled" : "Emergency Access Disabled"}
                </span>
              </label>
            </div>

            <div className="grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
              <div className="space-y-1.5">
                <label
                  htmlFor={thresholdId}
                  className="block text-sm font-medium text-[var(--text-primary)]"
                >
                  Emergency Request Approval Threshold
                </label>
                <input
                  id={thresholdId}
                  type="number"
                  min={metadata.approvalMin || 1}
                  max={metadata.approvalMax || 12}
                  value={approvalThreshold}
                  onChange={(e) => setApprovalThreshold(Number(e.target.value))}
                  className="w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-primary)]"
                />
                <p className="text-xs text-[var(--text-muted)]">
                  Distinct non-requester contacts who must approve before the waiting
                  period can begin. Separate from Shamir reconstruction threshold.
                </p>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor={waitingId}
                  className="block text-sm font-medium text-[var(--text-primary)]"
                >
                  Mandatory Waiting Period
                </label>
                <select
                  id={waitingId}
                  value={waitingPeriodDays}
                  onChange={(e) => setWaitingPeriodDays(Number(e.target.value))}
                  className="w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-primary)]"
                >
                  {waitingOptions.map((days) => (
                    <option key={days} value={days}>
                      {days} day{days === 1 ? "" : "s"} after approval &amp; verification
                    </option>
                  ))}
                </select>
                <p className="text-xs text-[var(--text-muted)]">
                  Owner can cancel or dispute anytime during the waiting window.
                </p>
              </div>

              <div className="space-y-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
                <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
                  <ShieldCheck className="size-4 shrink-0" aria-hidden="true" />
                  <span>Independent Verification Enforced</span>
                </div>
                <p className="text-xs text-[var(--text-secondary)]">
                  Manual non-requester verification is permanently required by backend
                  policy before waiting period start or Shamir recovery.
                </p>
                <label className="mt-2 inline-flex cursor-pointer items-center gap-2 text-xs text-[var(--text-primary)]">
                  <input
                    type="checkbox"
                    checked={allowDuplicateActiveRequests}
                    onChange={(e) =>
                      setAllowDuplicateActiveRequests(e.target.checked)
                    }
                    className="size-4 accent-emerald-500"
                  />
                  <span>Allow multiple active requests simultaneously</span>
                </label>
              </div>
            </div>
          </section>

          {/* Eligible Contacts & Verifiers */}
          <section className="estate-card rounded-2xl p-6 space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-4">
              <div>
                <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                  2. Eligible Contacts &amp; Designated Independent Verifiers
                </h2>
                <p className="text-xs text-[var(--text-secondary)]">
                  Select which active trusted contacts can submit/approve emergency requests.
                  At least <strong>{Number(approvalThreshold) + 1}</strong> contacts are
                  required to enable (requester + {approvalThreshold} independent approver(s)).
                </p>
              </div>
              <Link
                to="/contacts"
                className="inline-flex min-h-9 items-center gap-1.5 rounded-lg border border-[var(--border-control)] bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-semibold text-[var(--text-primary)] no-underline hover:border-emerald-400/70"
              >
                <Users className="size-3.5" aria-hidden="true" />
                <span>Manage Contacts</span>
              </Link>
            </div>

            {contacts.length === 0 ? (
              <StatusAlert
                variant="warning"
                title="No Accepted Trusted Contacts Found"
                message="Invite and verify trusted contacts before enabling Emergency Access."
              />
            ) : (
              <div className="grid gap-6 lg:grid-cols-2">
                <div className="space-y-3">
                  <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                    Eligible Request &amp; Approval Contacts ({eligibleContactIds.length} selected)
                  </h3>
                  <div className="space-y-2">
                    {contacts.map((contact) => {
                      const checked = eligibleContactIds.includes(contact.id);
                      return (
                        <label
                          key={contact.id}
                          className={`flex cursor-pointer items-start gap-3 rounded-xl border p-3 transition-colors ${
                            checked
                              ? "border-emerald-400/60 bg-emerald-500/10"
                              : "border-[var(--border-subtle)] bg-[var(--bg-surface)]"
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() =>
                              setEligibleContactIds((prev) =>
                                toggleArrayValue(prev, contact.id)
                              )
                            }
                            className="mt-0.5 size-4 accent-emerald-500"
                          />
                          <div className="min-w-0 flex-1 text-xs">
                            <div className="font-semibold text-[var(--text-primary)]">
                              {contact.displayName}{" "}
                              <span className="font-normal text-[var(--accent-emerald-bright)]">
                                · {ROLE_LABELS[contact.role] || contact.role}
                              </span>
                            </div>
                            <div className="truncate text-[var(--text-muted)]">
                              {contact.contactEmail}
                              {contact.relationship
                                ? ` · ${contact.relationship}`
                                : ""}
                            </div>
                          </div>
                        </label>
                      );
                    })}
                  </div>
                </div>

                <div className="space-y-3">
                  <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                    Designated Verifier Contacts ({designatedVerifierContactIds.length} selected — Optional)
                  </h3>
                  <p className="text-xs text-[var(--text-muted)]">
                    If none are selected specifically, any eligible contact other than
                    the requester may record manual independent verification.
                  </p>
                  <div className="space-y-2">
                    {contacts.map((contact) => {
                      const checked = designatedVerifierContactIds.includes(
                        contact.id
                      );
                      return (
                        <label
                          key={contact.id}
                          className={`flex cursor-pointer items-start gap-3 rounded-xl border p-3 transition-colors ${
                            checked
                              ? "border-amber-400/60 bg-amber-500/10"
                              : "border-[var(--border-subtle)] bg-[var(--bg-surface)]"
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() =>
                              setDesignatedVerifierContactIds((prev) =>
                                toggleArrayValue(prev, contact.id)
                              )
                            }
                            className="mt-0.5 size-4 accent-emerald-500"
                          />
                          <div className="min-w-0 flex-1 text-xs">
                            <div className="font-semibold text-[var(--text-primary)]">
                              {contact.displayName}
                            </div>
                            <div className="truncate text-[var(--text-muted)]">
                              {ROLE_LABELS[contact.role] || contact.role} ·{" "}
                              {contact.contactEmail}
                            </div>
                          </div>
                        </label>
                      );
                    })}
                  </div>
                </div>
              </div>
            )}
          </section>

          {/* Controlled Vault Scope & Private Asset Exclusions */}
          <section className="estate-card rounded-2xl p-6 space-y-6">
            <div className="border-b border-[var(--border-subtle)] pb-4 space-y-1">
              <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                3. Permitted Categories &amp; Private Asset Exclusions
              </h2>
              <p className="text-xs text-[var(--text-secondary)]">
                Emergency recovery never grants blanket access to your entire vault.
                Select explicit categories or individual assets, and explicitly lock
                any records that must always stay private.
              </p>
            </div>

            <div className="grid gap-5 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label
                  htmlFor={modeId}
                  className="block text-sm font-medium text-[var(--text-primary)]"
                >
                  Release Scope Mode
                </label>
                <select
                  id={modeId}
                  value={releaseMode}
                  onChange={(e) => setReleaseMode(e.target.value)}
                  className="w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-primary)]"
                >
                  {releaseModes.map((mode) => (
                    <option key={mode} value={mode}>
                      {mode === "selected_categories"
                        ? "Selected Categories Only"
                        : mode === "selected_assets"
                          ? "Specifically Selected Assets Only"
                          : "Selected Categories + Additional Selected Assets"}
                    </option>
                  ))}
                </select>
              </div>

              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 text-xs text-[var(--text-secondary)] space-y-1">
                <div className="flex items-center gap-2 font-semibold text-[var(--text-primary)]">
                  <Lock className="size-4 text-[var(--accent-emerald-bright)]" aria-hidden="true" />
                  <span>Vault Asset Titles Preview</span>
                </div>
                <p>
                  {isVaultUnlocked
                    ? `Your vault is unlocked in RAM (${decryptedAssets.length} decrypted titles shown below).`
                    : "Asset titles stay AES-256-GCM encrypted while your vault is locked. "}
                  {!isVaultUnlocked ? (
                    <Link
                      to="/vault"
                      className="font-semibold text-[var(--accent-emerald-bright)] underline"
                    >
                      Unlock Vault
                    </Link>
                  ) : null}
                </p>
              </div>
            </div>

            {releaseMode !== "selected_assets" ? (
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                  Permitted Digital Asset Categories ({allowedCategories.length} selected)
                </h3>
                <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                  {categories.map((cat) => {
                    const checked = allowedCategories.includes(cat);
                    return (
                      <label
                        key={cat}
                        className={`flex cursor-pointer items-center gap-2.5 rounded-xl border px-3 py-2.5 text-xs font-medium ${
                          checked
                            ? "border-emerald-400/60 bg-emerald-500/10 text-[var(--accent-emerald-bright)]"
                            : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)]"
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() =>
                            setAllowedCategories((prev) =>
                              toggleArrayValue(prev, cat)
                            )
                          }
                          className="size-4 accent-emerald-500"
                        />
                        <span>{cat}</span>
                      </label>
                    );
                  })}
                </div>
              </div>
            ) : null}

            {encryptedAssets.length > 0 ? (
              <div className="grid gap-6 lg:grid-cols-2">
                {releaseMode !== "selected_categories" ? (
                  <div className="space-y-2.5">
                    <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                      Explicitly Permitted Assets ({allowedAssetIds.length})
                    </h3>
                    <div className="max-h-60 space-y-2 overflow-y-auto pr-1">
                      {encryptedAssets.map((asset) => {
                        const checked = allowedAssetIds.includes(asset.id);
                        return (
                          <label
                            key={asset.id}
                            className={`flex cursor-pointer items-center gap-2.5 rounded-xl border p-3 text-xs ${
                              checked
                                ? "border-emerald-400/60 bg-emerald-500/10"
                                : "border-[var(--border-subtle)] bg-[var(--bg-surface)]"
                            }`}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() =>
                                setAllowedAssetIds((prev) =>
                                  toggleArrayValue(prev, asset.id)
                                )
                              }
                              className="size-4 accent-emerald-500"
                            />
                            <div className="min-w-0 flex-1">
                              <div className="truncate font-semibold text-[var(--text-primary)]">
                                {titleByAssetId.get(asset.id) ||
                                  `Encrypted Asset (${asset.id.slice(-6)})`}
                              </div>
                              <div className="text-[var(--text-muted)]">
                                {asset.category} · v{asset.assetVersion} ·{" "}
                                {(asset.keyFormatVersion || 1) === 2
                                  ? grantedSet.has(asset.id)
                                    ? "Cryptographic Grant Active"
                                    : isAssetPermittedByScope(asset, draftScope)
                                      ? "Grant Needed After Save"
                                      : "Excluded"
                                  : "Legacy v1 (Cannot Isolate)"}
                              </div>
                            </div>
                          </label>
                        );
                      })}
                    </div>
                  </div>
                ) : null}

                <div className="space-y-2.5">
                  <h3 className="flex items-center gap-2 text-sm font-semibold text-amber-200">
                    <EyeOff className="size-4" aria-hidden="true" />
                    <span>Always Keep Private ({excludedAssetIds.length} excluded)</span>
                  </h3>
                  <p className="text-xs text-[var(--text-muted)]">
                    Excluded assets receive zero emergency ReleaseKEK grants and remain
                    cryptographically undecryptable during emergency recovery even if
                    their category is enabled above.
                  </p>
                  <div className="max-h-60 space-y-2 overflow-y-auto pr-1">
                    {encryptedAssets.map((asset) => {
                      const checked = excludedAssetIds.includes(asset.id);
                      return (
                        <label
                          key={asset.id}
                          className={`flex cursor-pointer items-center gap-2.5 rounded-xl border p-3 text-xs ${
                            checked
                              ? "border-amber-400/60 bg-amber-500/10"
                              : "border-[var(--border-subtle)] bg-[var(--bg-surface)]"
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() =>
                              setExcludedAssetIds((prev) =>
                                toggleArrayValue(prev, asset.id)
                              )
                            }
                            className="size-4 accent-amber-500"
                          />
                          <div className="min-w-0 flex-1">
                            <div className="truncate font-semibold text-[var(--text-primary)]">
                              {titleByAssetId.get(asset.id) ||
                                `Encrypted Asset (${asset.id.slice(-6)})`}
                            </div>
                            <div className="text-[var(--text-muted)]">
                              {asset.category} ·{" "}
                              {(asset.keyFormatVersion || 1) !== 2
                                ? "Legacy v1"
                                : checked
                                  ? "Privately Excluded (No Grant)"
                                  : grantedSet.has(asset.id)
                                    ? "Grant Active"
                                    : "No Emergency Grant"}
                            </div>
                          </div>
                        </label>
                      );
                    })}
                  </div>
                </div>
              </div>
            ) : (
              <p className="text-xs text-[var(--text-muted)]">
                No encrypted vault assets stored yet. You can still configure category
                release policies now and add private exclusions after creating assets in{" "}
                <Link to="/vault" className="text-[var(--accent-emerald-bright)] underline">
                  Vault
                </Link>
                .
              </p>
            )}
          </section>

          {/* Notifications & Non-Sensitive Recovery Instructions */}
          <section className="estate-card rounded-2xl p-6 space-y-5">
            <h2 className="text-lg font-semibold text-[var(--text-primary)]">
              4. Notifications &amp; Post-Authorization Guidance
            </h2>

            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 text-xs">
              {[
                ["emailOwnerOnRequest", "Email owner when request submitted"],
                ["emailContactsOnRequest", "Email eligible contacts on request"],
                [
                  "emailOnVerificationChange",
                  "Email on independent verification outcome",
                ],
                ["emailOnWaitingStart", "Email when waiting period begins"],
                [
                  "emailOnRecoveryAuthorized",
                  "Email when recovery prerequisites complete",
                ],
                ["emailOnCancelOrDispute", "Email on cancellation or dispute"],
              ].map(([key, label]) => (
                <label
                  key={key}
                  className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3 text-[var(--text-primary)]"
                >
                  <input
                    type="checkbox"
                    checked={Boolean(notificationPrefs[key])}
                    onChange={(e) =>
                      setNotificationPrefs((prev) => ({
                        ...prev,
                        [key]: e.target.checked,
                      }))
                    }
                    className="size-4 accent-emerald-500"
                  />
                  <span>{label}</span>
                </label>
              ))}
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor={instructionsId}
                className="block text-sm font-medium text-[var(--text-primary)]"
              >
                Authorized Recovery Instructions (Visible Only After Authorization)
              </label>
              <textarea
                id={instructionsId}
                rows={3}
                maxLength={1000}
                value={recoveryInstructions}
                onChange={(e) => setRecoveryInstructions(e.target.value)}
                placeholder="e.g., Contact estate counsel Jane Doe for probate executor paperwork. Never store Vault Passphrases, PINs, or account passwords here."
                className="w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2.5 text-sm text-[var(--text-primary)]"
              />
            </div>

            {overview?.legalNotice ? (
              <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-3.5 text-xs text-amber-100 flex items-start gap-2.5">
                <ShieldAlert className="size-4 shrink-0 mt-0.5 text-amber-300" aria-hidden="true" />
                <span>{overview.legalNotice}</span>
              </div>
            ) : null}

            {saveError ? (
              <StatusAlert
                variant="error"
                title="Policy Save Blocked"
                message={saveError}
              />
            ) : null}
            {saveNotice ? (
              <StatusAlert
                variant="success"
                title="Policy Updated"
                message={saveNotice}
              />
            ) : null}

            <div className="flex flex-wrap items-center justify-end gap-3 pt-2">
              <button
                type="submit"
                disabled={saving}
                className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-[var(--accent-emerald)] px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-[#34d399] disabled:opacity-60"
              >
                <Save className="size-4" aria-hidden="true" />
                <span>
                  {saving ? "Saving Policy..." : "Save Emergency Access Policy"}
                </span>
              </button>
            </div>
          </section>

          {/* Policy & Request Audit History */}
          {auditLogs.length > 0 ? (
            <section className="estate-card rounded-2xl p-6 space-y-4">
              <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                Recent Emergency Access Audit History
              </h2>
              <div className="space-y-2">
                {auditLogs.map((log) => (
                  <div
                    key={log.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2.5 text-xs"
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
        </form>
        </div>
      )}
      <ConfirmDialog
        open={Boolean(confirmGrantAction)}
        busy={cryptoBusy}
        title={
          confirmGrantAction === "rotate"
            ? "Rotate Emergency ReleaseKEK & Rebuild Asset Grants?"
            : "Synchronize Emergency DEK Grants?"
        }
        description={
          confirmGrantAction === "rotate"
            ? "Generates a brand new 256-bit Emergency ReleaseKEK wrapped under your owner VMK, wraps ONLY currently saved policy-permitted v2 asset DEKs, and supersedes prior ReleaseKEK share sets. Excluded assets receive zero grants. Recipients cannot be remotely forced to delete copies already disclosed prior to rotation."
            : "Wraps your permitted v2 asset DEKs under the active Emergency ReleaseKEK so an authorized future recovery ceremony can decrypt those selected assets. Your global owner VMK stays private."
        }
        confirmLabel={
          confirmGrantAction === "rotate"
            ? "Rotate ReleaseKEK & Grants"
            : "Confirm & Sync Grants"
        }
        onConfirm={handleConfirmedGrantOperation}
        onCancel={() => setConfirmGrantAction(null)}
      />
    </div>
  );
}
