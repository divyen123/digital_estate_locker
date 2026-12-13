import { useCallback, useEffect, useId, useRef, useState } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router-dom";
import {
  Download,
  Edit3,
  Eye,
  FileText,
  Lock,
  Trash2,
  UploadCloud,
  X,
} from "lucide-react";
import ConfirmDialog from "../components/ConfirmDialog";
import StatusAlert from "../components/StatusAlert";
import { useVault } from "../hooks/useVault";
import { extractApiError } from "../services/api";
import { revokeSingleObjectUrl } from "../services/vaultUnlockService";
import { formatDateTime } from "../utils/dateFormat";
import { getFieldsForCategory } from "../utils/vaultCategories";

function formatByteSize(bytes) {
  if (!Number.isFinite(bytes)) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

async function loadDecryptedAsset(fetchAndDecryptAsset, assetId, signal) {
  try {
    const data = await fetchAndDecryptAsset(assetId, signal);
    return { data, message: "" };
  } catch (err) {
    if (signal?.aborted || err.name === "CanceledError") {
      return { data: null, message: "" };
    }
    const parsed = extractApiError(err, "Unable to decrypt asset record.");
    return { data: null, message: parsed.message };
  }
}

/**
 * Decrypted asset inspection page with dynamic continuity fields,
 * client-encrypted document upload (<progress>), in-memory preview modal,
 * decrypted download, and safe deletion dialogs.
 */
export default function AssetDetailPage() {
  const { assetId } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const {
    fetchAndDecryptAsset,
    deleteAsset,
    uploadFileToAsset,
    decryptAndOpenFile,
    removeFileFromAsset,
    lockVault,
  } = useVault();

  const [asset, setAsset] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState(location.state?.notice || "");

  const [selectedFile, setSelectedFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [fileActionBusyId, setFileActionBusyId] = useState(null);

  const [confirmState, setConfirmState] = useState({
    open: false,
    type: null, // "asset" | "file"
    targetFile: null,
  });
  const [deleteBusy, setDeleteBusy] = useState(false);

  const [previewState, setPreviewState] = useState({
    open: false,
    blobUrl: null,
    fileName: "",
    mimeType: "",
    textContent: "",
  });

  const fileInputRef = useRef(null);
  const previewDialogRef = useRef(null);
  const fileInputId = useId();
  const previewTitleId = useId();

  const reloadAsset = useCallback(
    async (signal) => {
      const { data, message } = await loadDecryptedAsset(
        fetchAndDecryptAsset,
        assetId,
        signal
      );
      if (signal?.aborted) return;
      if (data) {
        setAsset(data);
        setError("");
      } else if (message) {
        setError(message);
      }
      setLoading(false);
    },
    [assetId, fetchAndDecryptAsset]
  );

  useEffect(() => {
    document.title = "Asset Details | Digital Estate Planner";
    let active = true;
    const controller = new AbortController();
    loadDecryptedAsset(fetchAndDecryptAsset, assetId, controller.signal).then(
      ({ data, message }) => {
        if (!active || controller.signal.aborted) return;
        if (data) {
          setAsset(data);
          setError("");
        } else if (message) {
          setError(message);
        }
        setLoading(false);
      }
    );
    return () => {
      active = false;
      controller.abort();
    };
  }, [assetId, fetchAndDecryptAsset]);

  useEffect(() => {
    const dialog = previewDialogRef.current;
    if (!dialog) return;
    if (previewState.open && !dialog.open) {
      dialog.showModal();
    } else if (!previewState.open && dialog.open) {
      dialog.close();
    }
  }, [previewState.open]);

  function closePreviewModal() {
    if (previewState.blobUrl) {
      revokeSingleObjectUrl(previewState.blobUrl);
    }
    setPreviewState({
      open: false,
      blobUrl: null,
      fileName: "",
      mimeType: "",
      textContent: "",
    });
  }

  async function handleFileUploadSubmit(event) {
    event.preventDefault();
    setError("");
    setNotice("");

    if (!selectedFile) {
      setError("Choose a document file to encrypt and attach.");
      return;
    }

    setUploading(true);
    setUploadProgress(5);
    try {
      await uploadFileToAsset({
        assetId,
        file: selectedFile,
        onProgress: (pct) => setUploadProgress(Math.max(10, pct)),
      });
      setSelectedFile(null);
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
      setUploadProgress(100);
      await reloadAsset();
      setNotice("Document encrypted with AES-256-GCM and uploaded privately.");
    } catch (err) {
      const parsed = err?.response
        ? extractApiError(err, "Encrypted file upload failed.")
        : { message: err?.message || "Unable to encrypt selected document." };
      setError(parsed.message);
      setUploadProgress(0);
    } finally {
      setUploading(false);
    }
  }

  async function handlePreviewOrDownload(fileMeta, action) {
    setError("");
    setNotice("");
    setFileActionBusyId(fileMeta.id);

    try {
      const { blobUrl, decryptedFileName, mimeType, decryptedBlob } =
        await decryptAndOpenFile({
          assetId,
          asset,
          fileMeta,
        });

      if (action === "download") {
        const anchor = document.createElement("a");
        anchor.href = blobUrl;
        anchor.download = decryptedFileName;
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        setTimeout(() => revokeSingleObjectUrl(blobUrl), 5000);
        setNotice(`Decrypted "${decryptedFileName}" in memory for download.`);
        return;
      }

      let textContent = "";
      if (
        mimeType.startsWith("text/") ||
        mimeType === "application/json"
      ) {
        textContent = await decryptedBlob.text();
        revokeSingleObjectUrl(blobUrl);
      }

      setPreviewState({
        open: true,
        blobUrl: textContent ? null : blobUrl,
        fileName: decryptedFileName,
        mimeType,
        textContent,
      });
    } catch (err) {
      const parsed = err?.response
        ? extractApiError(err, "Unable to retrieve encrypted document.")
        : {
            message:
              err?.message || "AES-256-GCM decryption failed for attachment.",
          };
      setError(parsed.message);
    } finally {
      setFileActionBusyId(null);
    }
  }

  async function handleConfirmDelete() {
    setDeleteBusy(true);
    setError("");
    try {
      if (confirmState.type === "asset") {
        await deleteAsset(assetId);
        navigate("/vault", { replace: true });
      } else if (confirmState.type === "file" && confirmState.targetFile) {
        await removeFileFromAsset({
          assetId,
          fileId: confirmState.targetFile.id,
        });
        setConfirmState({ open: false, type: null, targetFile: null });
        await reloadAsset();
        setNotice("Encrypted attachment permanently removed.");
      }
    } catch (err) {
      setConfirmState({ open: false, type: null, targetFile: null });
      const parsed = extractApiError(err, "Deletion could not complete.");
      setError(parsed.message);
    } finally {
      setDeleteBusy(false);
    }
  }

  if (loading) {
    return (
      <div className="mx-auto max-w-4xl px-4 py-16 text-center text-sm text-[var(--text-secondary)]">
        Decrypting asset details locally...
      </div>
    );
  }

  const schemaFields = asset ? getFieldsForCategory(asset.category) : [];
  const attachments = asset?.decryptedFiles || [];

  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-6 px-4 py-12 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
              {asset?.category || "Digital Asset"}
            </span>
            <span
              className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                (asset?.keyFormatVersion || 1) === 2
                  ? "border-sky-500/35 bg-sky-500/10 text-sky-300"
                  : "border-amber-500/35 bg-amber-500/10 text-amber-300"
              }`}
            >
              {(asset?.keyFormatVersion || 1) === 2
                ? "v2 Per-Asset DEK"
                : "v1 Legacy Format"}
            </span>
            <span className="text-xs text-[var(--text-muted)]">
              Version {asset?.assetVersion || 1} · Updated{" "}
              {formatDateTime(asset?.updatedAt)}
            </span>
          </div>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">
            {asset?.decryptedTitle || "Encrypted Asset"}
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {asset ? (
            <>
              <Link
                to={`/vault/assets/${asset.id}/edit`}
                className="inline-flex min-h-10 items-center gap-1.5 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)] no-underline hover:border-emerald-400"
              >
                <Edit3 className="size-3.5" aria-hidden="true" />
                <span>Edit</span>
              </Link>
              <button
                type="button"
                onClick={() =>
                  setConfirmState({
                    open: true,
                    type: "asset",
                    targetFile: null,
                  })
                }
                className="inline-flex min-h-10 items-center gap-1.5 rounded-xl border border-rose-500/45 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-500/20"
              >
                <Trash2 className="size-3.5" aria-hidden="true" />
                <span>Delete Asset</span>
              </button>
            </>
          ) : null}
          <button
            type="button"
            onClick={lockVault}
            className="inline-flex min-h-10 items-center gap-1.5 rounded-xl border border-amber-400/50 bg-amber-500/15 px-3.5 py-2 text-xs font-semibold text-amber-200 hover:bg-amber-500/25"
          >
            <Lock className="size-3.5" aria-hidden="true" />
            <span>Lock Vault</span>
          </button>
        </div>
      </div>

      {notice ? (
        <StatusAlert variant="success" title="Confirmed" message={notice} />
      ) : null}
      {error ? (
        <StatusAlert variant="error" title="Error" message={error} />
      ) : null}

      {asset ? (
        <>
          {/* Decrypted Fields */}
          <section
            aria-labelledby="asset-fields-heading"
            className="estate-card rounded-2xl p-6 space-y-4"
          >
            <h2
              id="asset-fields-heading"
              className="text-base font-semibold text-[var(--text-primary)]"
            >
              Decrypted Asset Information
            </h2>

            {!asset.decryptedOk ? (
              <StatusAlert
                variant="error"
                message="AES-256-GCM authentication failed when decrypting this asset."
              />
            ) : (
              <dl className="grid gap-4 sm:grid-cols-2">
                {schemaFields.map((def) => {
                  const val = asset.decryptedFields?.[def.key];
                  return (
                    <div
                      key={def.key}
                      className={`rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 ${
                        def.type === "textarea" ? "sm:col-span-2" : ""
                      }`}
                    >
                      <dt className="text-xs font-medium text-[var(--text-muted)]">
                        {def.label}
                      </dt>
                      <dd className="mt-1 whitespace-pre-wrap break-words text-sm text-[var(--text-primary)]">
                        {val || "—"}
                      </dd>
                    </div>
                  );
                })}
              </dl>
            )}
          </section>

          {/* Encrypted Document Upload & Attachments */}
          <section
            aria-labelledby="attachments-heading"
            className="estate-card rounded-2xl p-6 space-y-5"
          >
            <div className="space-y-1 border-b border-[var(--border-subtle)] pb-4">
              <h2
                id="attachments-heading"
                className="text-base font-semibold text-[var(--text-primary)]"
              >
                Encrypted Document Attachments ({attachments.length})
              </h2>
              <p className="text-xs text-[var(--text-secondary)]">
                Files are inspected for safe signatures (PDF, PNG, JPEG, WEBP,
                DOCX, TXT, CSV, JSON up to 10 MB) and encrypted locally with
                AES-256-GCM before upload. Filenames and bytes stay encrypted on
                the server.
              </p>
            </div>

            <form
              onSubmit={handleFileUploadSubmit}
              noValidate
              className="space-y-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/80 p-4"
            >
              <label
                htmlFor={fileInputId}
                className="block text-xs font-medium text-[var(--text-primary)]"
              >
                Attach Encrypted Document
              </label>
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
                <input
                  ref={fileInputRef}
                  id={fileInputId}
                  type="file"
                  accept=".pdf,.png,.jpg,.jpeg,.webp,.docx,.txt,.csv,.json"
                  onChange={(e) => {
                    setSelectedFile(e.target.files?.[0] || null);
                    setUploadProgress(0);
                  }}
                  className="block w-full text-xs text-[var(--text-secondary)] file:mr-3 file:rounded-lg file:border file:border-[var(--border-control)] file:bg-[var(--bg-card)] file:px-3 file:py-2 file:text-xs file:font-semibold file:text-[var(--text-primary)]"
                />
                <button
                  type="submit"
                  disabled={uploading || !selectedFile}
                  className="inline-flex min-h-10 shrink-0 items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-[var(--accent-emerald-ink)] hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <UploadCloud className="size-4" aria-hidden="true" />
                  <span>
                    {uploading ? "Encrypting & Uploading..." : "Encrypt & Upload"}
                  </span>
                </button>
              </div>

              {uploading ? (
                <div className="space-y-1">
                  <progress
                    value={uploadProgress}
                    max={100}
                    aria-label="Encrypted document upload progress"
                    className="h-2 w-full accent-emerald-500"
                  />
                  <p
                    role="status"
                    aria-live="polite"
                    className="text-xs text-[var(--text-muted)]"
                  >
                    Encrypting and uploading ciphertext ({uploadProgress}%)
                  </p>
                </div>
              ) : null}
            </form>

            {attachments.length === 0 ? (
              <p className="rounded-xl border border-dashed border-[var(--border-subtle)] p-5 text-center text-xs text-[var(--text-secondary)]">
                No encrypted documents attached yet.
              </p>
            ) : (
              <ul className="space-y-3">
                {attachments.map((fileMeta) => {
                  const busy = fileActionBusyId === fileMeta.id;
                  return (
                    <li
                      key={fileMeta.id}
                      className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/80 p-4"
                    >
                      <div className="flex items-start gap-3">
                        <FileText
                          className="mt-0.5 size-5 shrink-0 text-emerald-400"
                          aria-hidden="true"
                        />
                        <div className="space-y-0.5">
                          <p className="text-sm font-semibold text-[var(--text-primary)]">
                            {fileMeta.decryptedName || "Encrypted Attachment"}
                          </p>
                          <p className="text-xs text-[var(--text-muted)]">
                            {fileMeta.mimeType} ·{" "}
                            {formatByteSize(fileMeta.encryptedSize)} encrypted ·{" "}
                            {formatDateTime(fileMeta.createdAt)}
                          </p>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {fileMeta.mimeType !==
                        "application/vnd.openxmlformats-officedocument.wordprocessingml.document" ? (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() =>
                              handlePreviewOrDownload(fileMeta, "preview")
                            }
                            className="inline-flex min-h-9 items-center gap-1.5 rounded-lg border border-[var(--border-control)] bg-[var(--bg-card)] px-3 text-xs font-medium text-[var(--text-primary)] hover:border-emerald-400 disabled:opacity-50"
                          >
                            <Eye className="size-3.5" aria-hidden="true" />
                            <span>{busy ? "Decrypting..." : "Preview"}</span>
                          </button>
                        ) : null}
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() =>
                            handlePreviewOrDownload(fileMeta, "download")
                          }
                          className="inline-flex min-h-9 items-center gap-1.5 rounded-lg bg-emerald-500 px-3 text-xs font-semibold text-[var(--accent-emerald-ink)] hover:bg-emerald-400 disabled:opacity-50"
                        >
                          <Download className="size-3.5" aria-hidden="true" />
                          <span>Download</span>
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() =>
                            setConfirmState({
                              open: true,
                              type: "file",
                              targetFile: fileMeta,
                            })
                          }
                          aria-label={`Delete ${fileMeta.decryptedName || "attachment"}`}
                          className="inline-flex size-9 items-center justify-center rounded-lg border border-rose-500/35 text-rose-300 hover:bg-rose-500/15 disabled:opacity-50"
                        >
                          <Trash2 className="size-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        </>
      ) : null}

      <div className="pt-2">
        <Link
          to="/vault"
          className="text-sm font-medium text-[var(--accent-emerald-bright)] hover:underline"
        >
          &larr; Back to Digital Asset Vault
        </Link>
      </div>

      {/* In-memory decrypted document preview modal */}
      <dialog
        ref={previewDialogRef}
        aria-labelledby={previewTitleId}
        onClose={closePreviewModal}
        className="estate-dialog w-full max-w-4xl"
      >
        <div className="space-y-4">
          <div className="flex items-center justify-between gap-4 border-b border-[var(--border-subtle)] pb-3">
            <h2
              id={previewTitleId}
              className="truncate text-base font-semibold text-[var(--text-primary)]"
            >
              Decrypted Preview: {previewState.fileName}
            </h2>
            <button
              type="button"
              onClick={closePreviewModal}
              aria-label="Close preview"
              className="inline-flex size-9 items-center justify-center rounded-lg border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            >
              <X className="size-4" aria-hidden="true" />
            </button>
          </div>

          {previewState.textContent ? (
            <pre className="max-h-[65dvh] overflow-auto rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4 text-xs text-[var(--text-primary)]">
              {previewState.textContent}
            </pre>
          ) : previewState.blobUrl &&
            previewState.mimeType.startsWith("image/") ? (
            <div className="flex max-h-[70dvh] justify-center overflow-auto rounded-xl bg-[var(--bg-canvas)] p-3">
              <img
                src={previewState.blobUrl}
                alt={previewState.fileName}
                className="max-h-[64dvh] max-w-full rounded-lg object-contain"
              />
            </div>
          ) : previewState.blobUrl &&
            previewState.mimeType === "application/pdf" ? (
            <iframe
              title={`Decrypted PDF Preview: ${previewState.fileName}`}
              src={previewState.blobUrl}
              className="h-[68dvh] w-full rounded-xl border border-[var(--border-subtle)] bg-white"
            />
          ) : null}
        </div>
      </dialog>

      <ConfirmDialog
        open={confirmState.open}
        busy={deleteBusy}
        title={
          confirmState.type === "asset"
            ? "Delete Encrypted Asset?"
            : "Delete Encrypted Attachment?"
        }
        description={
          confirmState.type === "asset"
            ? `Permanently delete "${asset?.decryptedTitle}" and all attached encrypted documents? This cannot be undone.`
            : `Permanently remove "${confirmState.targetFile?.decryptedName}" from storage?`
        }
        confirmLabel={
          confirmState.type === "asset" ? "Delete Asset" : "Delete Attachment"
        }
        onCancel={() =>
          setConfirmState({ open: false, type: null, targetFile: null })
        }
        onConfirm={handleConfirmDelete}
      />
    </div>
  );
}
