import { useCallback, useEffect, useState } from "react";
import { VaultContext } from "./vaultContextObject";
import { useAppLock } from "../hooks/useAppLock";
import { useAuth } from "../hooks/useAuth";
import { extractApiError } from "../services/api";
import {
  commitAssetMigrationServer,
  confirmAssetMigrationServer,
  createEncryptedAsset,
  deleteEncryptedAsset,
  deleteEncryptedAssetFile,
  downloadEncryptedAssetFile,
  fetchEncryptedAssetById,
  fetchEncryptedAssets,
  fetchVaultKeyEnvelope,
  fetchVaultMigrationStatus,
  fetchVaultStatus,
  lockVaultServer,
  prepareAssetAllocation,
  prepareAssetMigrationServer,
  prepareFileAllocation,
  rollbackAssetMigrationServer,
  setupVaultEnvelope,
  stageFileMigrationUpload,
  updateEncryptedAsset,
  updateVaultKeyEnvelope,
  uploadEncryptedAssetFile,
  upsertReleaseKekEnvelope,
} from "../services/vaultApiService";
import { fetchEmergencyPolicyOverview } from "../services/emergencyAccessApiService";
import {
  decryptAssetRecord,
  decryptDownloadedFile,
  encryptAssetRecord,
  encryptAssetRecordV2,
  encryptFileForUpload,
  inspectAndValidateLocalFile,
} from "../services/vaultCryptoService";
import {
  createVaultSetupPayload,
  generateAssetDek,
  generateEmergencyReleaseKek,
  rewrapExistingMasterKey,
  unwrapAssetDekForOwner,
  unwrapReleaseKekWithVmk,
  unwrapVaultMasterKey,
  wrapAssetDekForEmergencyGrant,
  wrapAssetDekForOwner,
  wrapReleaseKekWithVmk,
} from "../services/vaultKeyService";
import {
  clearUnlockedVmk,
  getUnlockedVmk,
  hasUnlockedVmk,
  revokeAllObjectUrls,
  setUnlockedVmk,
  trackObjectUrl,
} from "../services/vaultUnlockService";

/**
 * Manages client-side Vault Master Key (VMK) lifetime, decrypted asset state,
 * search inputs, and encrypted file handling. Strictly clears VMK, decrypted
 * payloads, and active Object URLs on vault lock, App Lock activation, session
 * expiry, user change, or logout.
 */
export function VaultProvider({ children }) {
  const { user, isAuthenticated } = useAuth();
  const {
    isAppLockEnabled,
    isAppLocked,
    statusLoading: appLockLoading,
  } = useAppLock();

  const [vaultStatus, setVaultStatus] = useState(null);
  const [loadedKey, setLoadedKey] = useState("");
  const [vmkReady, setVmkReady] = useState(false);
  const [vaultBusy, setVaultBusy] = useState(false);
  const [vaultError, setVaultError] = useState("");

  const [decryptedAssets, setDecryptedAssets] = useState([]);
  const [assetsLoading, setAssetsLoading] = useState(false);
  const [categoryCounts, setCategoryCounts] = useState({});
  const [totalAssets, setTotalAssets] = useState(0);
  const [pagination, setPagination] = useState({
    page: 1,
    limit: 20,
    total: 0,
    totalPages: 1,
  });

  const currentUserId = user?.id || null;
  const targetSyncKey =
    isAuthenticated && !appLockLoading && !isAppLocked && currentUserId
      ? `${currentUserId}:${isAppLockEnabled ? "enabled" : "disabled"}`
      : "";

  const statusLoading = Boolean(targetSyncKey && loadedKey !== targetSyncKey);
  const effectiveVaultUnlocked = Boolean(
    isAuthenticated &&
      !isAppLocked &&
      isAppLockEnabled &&
      vaultStatus?.initialized &&
      vmkReady &&
      hasUnlockedVmk()
  );

  // Immediately clear volatile key material, decrypted content, and Object URLs
  // whenever authentication drops, user changes, App Lock engages, or component unmounts.
  useEffect(() => {
    if (!isAuthenticated || !currentUserId || isAppLocked || !isAppLockEnabled) {
      clearUnlockedVmk();
      revokeAllObjectUrls();
      Promise.resolve().then(() => {
        setVmkReady(false);
        setDecryptedAssets([]);
        setCategoryCounts({});
        setTotalAssets(0);
      });
    }

    return () => {
      clearUnlockedVmk();
      revokeAllObjectUrls();
    };
  }, [isAuthenticated, currentUserId, isAppLocked, isAppLockEnabled]);

  useEffect(() => {
    if (!targetSyncKey) {
      return;
    }

    const controller = new AbortController();

    async function loadVaultMetadata() {
      try {
        const data = await fetchVaultStatus(controller.signal);
        if (controller.signal.aborted) {
          return;
        }
        setVaultStatus(data || null);
        setVaultError("");
        setLoadedKey(targetSyncKey);
      } catch (err) {
        if (controller.signal.aborted || err.name === "CanceledError") {
          return;
        }
        const parsed = extractApiError(err, "Unable to load vault status.");
        setVaultError(parsed.message);
        setLoadedKey(targetSyncKey);
      }
    }

    loadVaultMetadata();
    return () => controller.abort();
  }, [targetSyncKey]);

  const refreshVaultStatus = useCallback(async () => {
    if (!isAuthenticated || isAppLocked) {
      return null;
    }
    const data = await fetchVaultStatus();
    setVaultStatus(data || null);
    if (data?.vaultSummary) {
      setTotalAssets(data.vaultSummary.totalAssets || 0);
      setCategoryCounts(data.vaultSummary.categoryCounts || {});
    }
    return data;
  }, [isAuthenticated, isAppLocked]);

  const loadDecryptedAssets = useCallback(
    async ({ category = "all", page = 1, limit = 50 } = {}) => {
      const vmkKey = getUnlockedVmk();
      if (!vmkKey || !currentUserId) {
        return { assets: [], summary: null, pagination: null };
      }

      setAssetsLoading(true);
      setVaultError("");

      try {
        const data = await fetchEncryptedAssets({ category, page, limit });
        const encryptedList = Array.isArray(data?.assets) ? data.assets : [];

        const decryptedList = await Promise.all(
          encryptedList.map((item) =>
            decryptAssetRecord({
              vmkKey,
              asset: item,
              userId: currentUserId,
            })
          )
        );

        setDecryptedAssets(decryptedList);
        if (data?.summary) {
          setTotalAssets(data.summary.totalAssets || 0);
          setCategoryCounts(data.summary.categoryCounts || {});
        }
        if (data?.pagination) {
          setPagination(data.pagination);
        }
        return {
          assets: decryptedList,
          summary: data?.summary,
          pagination: data?.pagination,
        };
      } catch (err) {
        const parsed = extractApiError(
          err,
          "Unable to load encrypted vault records."
        );
        setVaultError(parsed.message);
        throw err;
      } finally {
        setAssetsLoading(false);
      }
    },
    [currentUserId]
  );

  const initializeVault = useCallback(
    async (passphrase) => {
      if (!currentUserId) {
        return { ok: false, error: { message: "Sign in first." } };
      }

      setVaultBusy(true);
      setVaultError("");
      try {
        const { vmkKey, envelopePayload } = await createVaultSetupPayload({
          passphrase,
          userId: currentUserId,
        });
        const res = await setupVaultEnvelope(envelopePayload);
        setUnlockedVmk(vmkKey, res?.envelope || null);
        setVmkReady(true);
        await refreshVaultStatus();
        setDecryptedAssets([]);
        return { ok: true, data: res };
      } catch (err) {
        clearUnlockedVmk();
        setVmkReady(false);
        const parsed = err?.response
          ? extractApiError(err, "Unable to initialize encrypted vault.")
          : {
              message:
                err?.message || "Client-side vault key setup failed.",
              code: "VAULT_SETUP_ERROR",
            };
        setVaultError(parsed.message);
        return { ok: false, error: parsed };
      } finally {
        setVaultBusy(false);
      }
    },
    [currentUserId, refreshVaultStatus]
  );

  const unlockVault = useCallback(
    async (passphrase) => {
      if (!currentUserId) {
        return { ok: false, error: { message: "Sign in required." } };
      }

      setVaultBusy(true);
      setVaultError("");
      try {
        const keyRes = await fetchVaultKeyEnvelope();
        const envelope = keyRes?.envelope;
        if (!envelope) {
          throw new Error("Vault key envelope was not returned by server.");
        }

        const vmkKey = await unwrapVaultMasterKey({ envelope, passphrase });
        setUnlockedVmk(vmkKey, envelope);
        setVmkReady(true);
        await loadDecryptedAssets({ page: 1, limit: 50 });
        return { ok: true, envelope };
      } catch (err) {
        clearUnlockedVmk();
        setVmkReady(false);
        const parsed = err?.response
          ? extractApiError(err, "Unable to unlock encrypted vault.")
          : {
              message: err?.message || "Incorrect vault passphrase.",
              code: "VAULT_UNLOCK_ERROR",
            };
        setVaultError(parsed.message);
        return { ok: false, error: parsed };
      } finally {
        setVaultBusy(false);
      }
    },
    [currentUserId, loadDecryptedAssets]
  );

  const lockVault = useCallback(async () => {
    clearUnlockedVmk();
    revokeAllObjectUrls();
    setVmkReady(false);
    setDecryptedAssets([]);
    setVaultError("");

    try {
      await lockVaultServer();
    } catch {
      // Fail closed locally regardless of network state
    }
  }, []);

  const changeVaultPassphrase = useCallback(
    async (newPassphrase) => {
      const vmkKey = getUnlockedVmk();
      if (!vmkKey || !currentUserId) {
        return {
          ok: false,
          error: {
            message:
              "Unlock your vault with the current passphrase before changing it.",
          },
        };
      }

      setVaultBusy(true);
      setVaultError("");
      try {
        const currentEnvRes = await fetchVaultKeyEnvelope();
        const currentEnv = currentEnvRes?.envelope;
        const rewrappedPayload = await rewrapExistingMasterKey({
          vmkKey,
          newPassphrase,
          userId: currentUserId,
          currentKeyVersion: currentEnv.keyVersion,
          encryptionVersion: currentEnv.encryptionVersion || 1,
        });

        const updatedRes = await updateVaultKeyEnvelope(rewrappedPayload);
        setUnlockedVmk(vmkKey, updatedRes?.envelope || currentEnv);
        await refreshVaultStatus();
        return { ok: true, envelope: updatedRes?.envelope };
      } catch (err) {
        const parsed = err?.response
          ? extractApiError(err, "Unable to change vault passphrase.")
          : {
              message: err?.message || "Unable to rewrap Vault Master Key.",
              code: "REWRAP_ERROR",
            };
        setVaultError(parsed.message);
        return { ok: false, error: parsed };
      } finally {
        setVaultBusy(false);
      }
    },
    [currentUserId, refreshVaultStatus]
  );

  const createAsset = useCallback(
    async ({ title, category, fields }) => {
      const vmkKey = getUnlockedVmk();
      if (!vmkKey || !currentUserId) {
        throw new Error("Vault is locked.");
      }

      const prep = await prepareAssetAllocation();
      const alloc = prep?.allocation;
      if (!alloc?.assetId || !alloc?.allocationToken) {
        throw new Error("Server asset allocation failed.");
      }

      const envMeta =
        vaultStatus?.vaultSummary || (await fetchVaultKeyEnvelope())?.envelope;
      const ownerDekVaultKeyVersion = envMeta?.keyVersion || 1;

      const { payload: cipherPayload } = await encryptAssetRecordV2({
        vmkKey,
        title,
        category,
        fields,
        userId: alloc.userId || currentUserId,
        assetId: alloc.assetId,
        assetVersion: alloc.assetVersion || 1,
        dekVersion: 1,
        ownerDekVaultKeyVersion,
      });

      const createdRes = await createEncryptedAsset({
        assetId: alloc.assetId,
        allocationToken: alloc.allocationToken,
        ...cipherPayload,
      });

      const decrypted = await decryptAssetRecord({
        vmkKey,
        asset: createdRes.asset,
        userId: currentUserId,
      });
      await loadDecryptedAssets({ page: pagination.page, limit: pagination.limit });
      return decrypted;
    },
    [
      currentUserId,
      loadDecryptedAssets,
      pagination.limit,
      pagination.page,
      vaultStatus?.vaultSummary,
    ]
  );

  const fetchAndDecryptAsset = useCallback(
    async (assetId, signal) => {
      const vmkKey = getUnlockedVmk();
      if (!vmkKey || !currentUserId) {
        throw new Error("Vault is locked.");
      }
      const res = await fetchEncryptedAssetById(assetId, signal);
      return decryptAssetRecord({
        vmkKey,
        asset: res.asset,
        userId: currentUserId,
      });
    },
    [currentUserId]
  );

  const updateAsset = useCallback(
    async ({ assetId, title, category, fields, expectedAssetVersion }) => {
      const vmkKey = getUnlockedVmk();
      if (!vmkKey || !currentUserId) {
        throw new Error("Vault is locked.");
      }

      const nextVersion = Number(expectedAssetVersion) + 1;
      const currentRes = await fetchEncryptedAssetById(assetId);
      const currentAsset = currentRes?.asset;
      if (!currentAsset) {
        throw new Error("Asset record could not be loaded for update.");
      }

      let cipherPayload;
      if ((currentAsset.keyFormatVersion || 1) === 2) {
        const dekKey = await unwrapAssetDekForOwner({
          asset: currentAsset,
          vmkKey,
          userId: currentUserId,
          extractable: false,
        });
        const encRes = await encryptAssetRecordV2({
          vmkKey,
          existingDekKey: dekKey,
          title,
          category,
          fields,
          userId: currentUserId,
          assetId,
          assetVersion: nextVersion,
          dekVersion: currentAsset.dekVersion || 1,
          ownerDekVaultKeyVersion:
            currentAsset.ownerDekVaultKeyVersion || 1,
        });
        cipherPayload = encRes.payload;
      } else {
        cipherPayload = await encryptAssetRecord({
          vmkKey,
          title,
          category,
          fields,
          userId: currentUserId,
          assetId,
          assetVersion: nextVersion,
          encryptionVersion: 1,
        });
      }

      const res = await updateEncryptedAsset(assetId, {
        ...cipherPayload,
        expectedAssetVersion: Number(expectedAssetVersion),
      });

      const decrypted = await decryptAssetRecord({
        vmkKey,
        asset: res.asset,
        userId: currentUserId,
      });
      await loadDecryptedAssets({ page: pagination.page, limit: pagination.limit });
      return decrypted;
    },
    [currentUserId, loadDecryptedAssets, pagination.limit, pagination.page]
  );

  const deleteAsset = useCallback(
    async (assetId) => {
      await deleteEncryptedAsset(assetId);
      await loadDecryptedAssets({ page: 1, limit: pagination.limit });
    },
    [loadDecryptedAssets, pagination.limit]
  );

  const uploadFileToAsset = useCallback(
    async ({ assetId, file, onProgress }) => {
      const vmkKey = getUnlockedVmk();
      if (!vmkKey || !currentUserId) {
        throw new Error("Vault is locked.");
      }

      const prepRes = await prepareFileAllocation(assetId);
      const alloc = prepRes?.allocation;
      if (!alloc?.fileId || !alloc?.allocationToken) {
        throw new Error("Server file allocation failed.");
      }

      const inspected = await inspectAndValidateLocalFile(
        file,
        alloc.maxPlaintextFileBytes,
        alloc.allowedMimeTypes
      );

      let uploadKey = vmkKey;
      const targetFormatVersion = alloc.keyFormatVersion || 1;
      if (targetFormatVersion === 2) {
        const assetRes = await fetchEncryptedAssetById(assetId);
        uploadKey = await unwrapAssetDekForOwner({
          asset: assetRes.asset,
          vmkKey,
          userId: currentUserId,
          extractable: false,
        });
      }

      const encryptedFile = await encryptFileForUpload({
        vmkKey: uploadKey,
        file,
        sanitizedName: inspected.sanitizedName,
        verifiedMimeType: inspected.verifiedMimeType,
        userId: alloc.userId || currentUserId,
        assetId,
        fileId: alloc.fileId,
        encryptionVersion: targetFormatVersion === 2 ? 2 : 1,
      });

      const formData = new FormData();
      formData.append("fileId", alloc.fileId);
      formData.append("allocationToken", alloc.allocationToken);
      formData.append("encryptedFileName", encryptedFile.encryptedFileName);
      formData.append("fileNameIV", encryptedFile.fileNameIV);
      formData.append("encryptionIV", encryptedFile.encryptionIV);
      formData.append("mimeType", encryptedFile.mimeType);
      formData.append(
        "encryptionVersion",
        String(encryptedFile.encryptionVersion)
      );
      formData.append("keyFormatVersion", String(targetFormatVersion));
      formData.append("encryptedFile", encryptedFile.encryptedBlob, "blob.enc");

      const uploadRes = await uploadEncryptedAssetFile(
        assetId,
        formData,
        onProgress
      );
      return uploadRes?.file;
    },
    [currentUserId]
  );

  const decryptAndOpenFile = useCallback(
    async ({ assetId, fileMeta, asset = null }) => {
      const vmkKey = getUnlockedVmk();
      if (!vmkKey || !currentUserId) {
        throw new Error("Vault is locked.");
      }

      let resolvedAsset =
        asset ||
        decryptedAssets.find((a) => a.id === assetId) ||
        null;
      if (
        (fileMeta.keyFormatVersion === 2 || resolvedAsset?.keyFormatVersion === 2) &&
        !resolvedAsset?.ownerWrappedDek
      ) {
        const res = await fetchEncryptedAssetById(assetId);
        resolvedAsset = res?.asset || null;
      }

      const encryptedArrayBuffer = await downloadEncryptedAssetFile(
        assetId,
        fileMeta.id
      );

      const { decryptedBlob, decryptedFileName, mimeType } =
        await decryptDownloadedFile({
          vmkKey,
          asset: resolvedAsset,
          encryptedArrayBuffer,
          fileMeta,
          userId: currentUserId,
          assetId,
        });

      const blobUrl = trackObjectUrl(URL.createObjectURL(decryptedBlob));
      return {
        blobUrl,
        decryptedFileName,
        mimeType,
        decryptedBlob,
      };
    },
    [currentUserId, decryptedAssets]
  );

  const ensureReleaseKekInitialized = useCallback(async () => {
    const vmkKey = getUnlockedVmk();
    if (!vmkKey || !currentUserId) {
      throw new Error("Unlock your vault before initializing ReleaseKEK.");
    }

    const envRes = await fetchVaultKeyEnvelope();
    let envelope = envRes?.envelope;
    if (!envelope) {
      throw new Error("Vault key envelope not found.");
    }

    if (envelope.wrappedEmergencyReleaseKek && envelope.releaseKekVersion >= 1) {
      const releaseKek = await unwrapReleaseKekWithVmk({
        envelope,
        vmkKey,
        userId: currentUserId,
        extractable: true,
      });
      return { envelope, releaseKek };
    }

    const releaseKek = await generateEmergencyReleaseKek();
    const wrappedPayload = await wrapReleaseKekWithVmk({
      releaseKek,
      vmkKey,
      userId: currentUserId,
      releaseKekVersion: 1,
      releaseKekVaultKeyVersion: envelope.keyVersion || 1,
    });
    const saved = await upsertReleaseKekEnvelope({
      ...wrappedPayload,
      expectedReleaseKekVersion: envelope.releaseKekVersion || 0,
    });
    envelope = saved?.envelope || envelope;
    await refreshVaultStatus();
    return { envelope, releaseKek };
  }, [currentUserId, refreshVaultStatus]);

  const migrateLegacyAssetsToV2 = useCallback(
    async ({ onProgress } = {}) => {
      const vmkKey = getUnlockedVmk();
      if (!vmkKey || !currentUserId) {
        throw new Error(
          "Unlock your Digital Asset Vault before migrating assets to v2 DEK encryption."
        );
      }

      const { envelope, releaseKek } = await ensureReleaseKekInitialized();
      const policyOverview = await fetchEmergencyPolicyOverview().catch(
        () => null
      );
      const policy = policyOverview?.policy || null;
      const migrationRes = await fetchVaultMigrationStatus();
      const targets = (migrationRes?.assets || []).filter(
        (a) =>
          (a.keyFormatVersion || 1) !== 2 ||
          a.migrationState === "committed_unverified"
      );

      let completed = 0;
      const results = [];

      for (const item of targets) {
        onProgress?.({
          total: targets.length,
          completed,
          currentAssetId: item.id,
          category: item.category,
        });

        const prep = await prepareAssetMigrationServer(item.id, {
          expectedAssetVersion: item.assetVersion,
        });

        if (prep.alreadyMigrated) {
          completed += 1;
          results.push({ id: item.id, status: "already_migrated" });
          continue;
        }

        if (prep.alreadyCommittedNeedsVerify && prep.asset) {
          const verified = await decryptAssetRecord({
            vmkKey,
            asset: prep.asset,
            userId: currentUserId,
          });
          if (!verified.decryptedOk) {
            await rollbackAssetMigrationServer(item.id, {
              migrationToken: prep.confirmToken,
            }).catch(() => {});
            throw new Error(
              `Verification failed for committed asset ${item.id}; original v1 asset restored safely.`
            );
          }
          await confirmAssetMigrationServer(item.id, {
            migrationToken: prep.confirmToken,
          });
          completed += 1;
          results.push({ id: item.id, status: "verified_resumed" });
          continue;
        }

        const v1Asset = prep.asset;
        const decryptedV1 = await decryptAssetRecord({
          vmkKey,
          asset: v1Asset,
          userId: currentUserId,
        });
        if (!decryptedV1.decryptedOk) {
          throw new Error(
            `Unable to decrypt v1 asset ${item.id} with current VMK; original record untouched.`
          );
        }

        const dekKey = await generateAssetDek();
        const ownerDekVaultKeyVersion = envelope.keyVersion || 1;
        const nextAssetVersion = prep.nextAssetVersion || v1Asset.assetVersion + 1;
        const nextDekVersion = prep.nextDekVersion || 1;

        // Re-encrypt attachments and stage cleanly before altering persisted v1 state
        const fileRefs = Array.isArray(v1Asset.fileReferences)
          ? v1Asset.fileReferences
          : [];
        for (const fRef of fileRefs) {
          const encBuf = await downloadEncryptedAssetFile(v1Asset.id, fRef.id);
          const { decryptedBlob, decryptedFileName, mimeType } =
            await decryptDownloadedFile({
              vmkKey,
              asset: v1Asset,
              encryptedArrayBuffer: encBuf,
              fileMeta: fRef,
              userId: currentUserId,
              assetId: v1Asset.id,
            });
          const encFileV2 = await encryptFileForUpload({
            vmkKey: dekKey,
            file: decryptedBlob,
            sanitizedName: decryptedFileName,
            verifiedMimeType: mimeType || fRef.mimeType,
            userId: currentUserId,
            assetId: v1Asset.id,
            fileId: fRef.id,
            encryptionVersion: 2,
          });

          const formData = new FormData();
          formData.append("migrationToken", prep.migrationToken);
          formData.append("encryptedFileName", encFileV2.encryptedFileName);
          formData.append("fileNameIV", encFileV2.fileNameIV);
          formData.append("encryptionIV", encFileV2.encryptionIV);
          formData.append("mimeType", encFileV2.mimeType);
          formData.append(
            "encryptedFile",
            encFileV2.encryptedBlob,
            "v2-blob.enc"
          );
          await stageFileMigrationUpload(v1Asset.id, fRef.id, formData);
        }

        const [encV2, dekOwnerWrap] = await Promise.all([
          encryptAssetRecordV2({
            vmkKey,
            existingDekKey: dekKey,
            title: decryptedV1.decryptedTitle,
            category: v1Asset.category,
            fields: decryptedV1.decryptedFields,
            userId: currentUserId,
            assetId: v1Asset.id,
            assetVersion: nextAssetVersion,
            dekVersion: nextDekVersion,
            ownerDekVaultKeyVersion,
          }),
          wrapAssetDekForOwner({
            dekKey,
            vmkKey,
            userId: currentUserId,
            assetId: v1Asset.id,
            dekVersion: nextDekVersion,
            ownerDekVaultKeyVersion,
          }),
        ]);

        // Determine if current policy permits an emergency grant for this asset
        let emergencyGrant = null;
        if (policy && releaseKek) {
          const scope = policy.releaseScope || {};
          const excludedSet = new Set(
            (scope.excludedAssetIds || []).map((id) => String(id))
          );
          const allowedCats = new Set(scope.allowedCategories || []);
          const allowedAssets = new Set(
            (scope.allowedAssetIds || []).map((id) => String(id))
          );
          const mode = scope.mode || "selected_categories";
          const permitted =
            !excludedSet.has(String(v1Asset.id)) &&
            ((mode === "selected_categories" &&
              allowedCats.has(v1Asset.category)) ||
              (mode === "selected_assets" &&
                allowedAssets.has(String(v1Asset.id))) ||
              (mode === "categories_plus_assets" &&
                (allowedCats.has(v1Asset.category) ||
                  allowedAssets.has(String(v1Asset.id)))));

          if (permitted) {
            emergencyGrant = await wrapAssetDekForEmergencyGrant({
              dekKey,
              releaseKek,
              ownerUserId: currentUserId,
              assetId: v1Asset.id,
              releaseKekVersion: envelope.releaseKekVersion || 1,
              policyVersion: policy.policyVersion || 1,
              dekVersion: nextDekVersion,
            });
          }
        }

        const commitRes = await commitAssetMigrationServer(v1Asset.id, {
          migrationToken: prep.migrationToken,
          expectedAssetVersion: v1Asset.assetVersion,
          ...encV2.payload,
          ...dekOwnerWrap,
          ...(emergencyGrant ? { emergencyGrant } : {}),
        });

        // Verify persisted v2 asset decrypts cleanly before deleting legacy v1 storage blobs
        const verifyV2 = await decryptAssetRecord({
          vmkKey,
          asset: commitRes.asset,
          userId: currentUserId,
        });
        if (
          !verifyV2.decryptedOk ||
          verifyV2.decryptedTitle !== decryptedV1.decryptedTitle
        ) {
          await rollbackAssetMigrationServer(v1Asset.id, {
            migrationToken: commitRes.confirmToken,
          }).catch(() => {});
          throw new Error(
            `Post-commit v2 decryption check failed for asset ${v1Asset.id}; original v1 asset restored cleanly.`
          );
        }

        await confirmAssetMigrationServer(v1Asset.id, {
          migrationToken: commitRes.confirmToken,
        });

        completed += 1;
        results.push({ id: v1Asset.id, status: "migrated" });
      }

      onProgress?.({
        total: targets.length,
        completed,
        currentAssetId: null,
        category: null,
      });

      const finalStatus = await fetchVaultMigrationStatus();
      await Promise.all([
        refreshVaultStatus(),
        loadDecryptedAssets({ page: pagination.page, limit: pagination.limit }),
      ]);

      return {
        migratedNowCount: completed,
        migrationStatus: finalStatus,
        results,
      };
    },
    [
      currentUserId,
      ensureReleaseKekInitialized,
      loadDecryptedAssets,
      pagination.limit,
      pagination.page,
      refreshVaultStatus,
    ]
  );

  const removeFileFromAsset = useCallback(async ({ assetId, fileId }) => {
    await deleteEncryptedAssetFile(assetId, fileId);
  }, []);

  const value = {
    vaultStatus,
    statusLoading,
    isVaultInitialized: Boolean(vaultStatus?.initialized),
    isAppLockReadyForVault: Boolean(isAppLockEnabled),
    isVaultUnlocked: effectiveVaultUnlocked,
    vaultBusy,
    vaultError,
    setVaultError,
    decryptedAssets,
    assetsLoading,
    categoryCounts,
    totalAssets,
    pagination,
    refreshVaultStatus,
    loadDecryptedAssets,
    initializeVault,
    unlockVault,
    lockVault,
    changeVaultPassphrase,
    createAsset,
    fetchAndDecryptAsset,
    updateAsset,
    deleteAsset,
    uploadFileToAsset,
    decryptAndOpenFile,
    removeFileFromAsset,
    ensureReleaseKekInitialized,
    migrateLegacyAssetsToV2,
  };

  return (
    <VaultContext.Provider value={value}>{children}</VaultContext.Provider>
  );
}
