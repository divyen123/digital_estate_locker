import { useCallback, useEffect, useState } from "react";
import { VaultContext } from "./vaultContextObject";
import { useAppLock } from "../hooks/useAppLock";
import { useAuth } from "../hooks/useAuth";
import { extractApiError } from "../services/api";
import {
  createEncryptedAsset,
  deleteEncryptedAsset,
  deleteEncryptedAssetFile,
  downloadEncryptedAssetFile,
  fetchEncryptedAssetById,
  fetchEncryptedAssets,
  fetchVaultKeyEnvelope,
  fetchVaultStatus,
  lockVaultServer,
  prepareAssetAllocation,
  prepareFileAllocation,
  setupVaultEnvelope,
  updateEncryptedAsset,
  updateVaultKeyEnvelope,
  uploadEncryptedAssetFile,
} from "../services/vaultApiService";
import {
  decryptAssetRecord,
  decryptDownloadedFile,
  encryptAssetRecord,
  encryptFileForUpload,
  inspectAndValidateLocalFile,
} from "../services/vaultCryptoService";
import {
  createVaultSetupPayload,
  rewrapExistingMasterKey,
  unwrapVaultMasterKey,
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

      const cipherPayload = await encryptAssetRecord({
        vmkKey,
        title,
        category,
        fields,
        userId: alloc.userId || currentUserId,
        assetId: alloc.assetId,
        assetVersion: alloc.assetVersion || 1,
        encryptionVersion: alloc.encryptionVersion || 1,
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
    [currentUserId, loadDecryptedAssets, pagination.limit, pagination.page]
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
      const cipherPayload = await encryptAssetRecord({
        vmkKey,
        title,
        category,
        fields,
        userId: currentUserId,
        assetId,
        assetVersion: nextVersion,
        encryptionVersion: 1,
      });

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

      const encryptedFile = await encryptFileForUpload({
        vmkKey,
        file,
        sanitizedName: inspected.sanitizedName,
        verifiedMimeType: inspected.verifiedMimeType,
        userId: alloc.userId || currentUserId,
        assetId,
        fileId: alloc.fileId,
        encryptionVersion: alloc.encryptionVersion || 1,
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
    async ({ assetId, fileMeta }) => {
      const vmkKey = getUnlockedVmk();
      if (!vmkKey || !currentUserId) {
        throw new Error("Vault is locked.");
      }

      const encryptedArrayBuffer = await downloadEncryptedAssetFile(
        assetId,
        fileMeta.id
      );

      const { decryptedBlob, decryptedFileName, mimeType } =
        await decryptDownloadedFile({
          vmkKey,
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
    [currentUserId]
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
  };

  return (
    <VaultContext.Provider value={value}>{children}</VaultContext.Provider>
  );
}
