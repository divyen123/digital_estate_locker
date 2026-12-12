import { useEffect, useId, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { Lock, Save, ShieldAlert } from "lucide-react";
import StatusAlert from "../components/StatusAlert";
import { useVault } from "../hooks/useVault";
import { extractApiError } from "../services/api";
import {
  DIGITAL_ASSET_CATEGORIES,
  getFieldsForCategory,
  VAULT_PROVIDER_SECURITY_WARNING,
} from "../utils/vaultCategories";

/**
 * Dynamic Add / Edit asset form encrypting title and category-specific
 * payload strictly inside browser memory before submission.
 */
export default function AssetFormPage({ mode = "create" }) {
  const isEdit = mode === "edit";
  const { assetId } = useParams();
  const navigate = useNavigate();
  const { createAsset, fetchAndDecryptAsset, updateAsset, lockVault } =
    useVault();

  const [category, setCategory] = useState("Online Accounts");
  const [title, setTitle] = useState("");
  const [fields, setFields] = useState({});
  const [expectedAssetVersion, setExpectedAssetVersion] = useState(1);

  const [loadingExisting, setLoadingExisting] = useState(isEdit);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  const titleId = useId();
  const categoryId = useId();

  useEffect(() => {
    document.title = `${isEdit ? "Edit Asset" : "Add Asset"} | Digital Estate Planner`;
  }, [isEdit]);

  useEffect(() => {
    if (!isEdit || !assetId) {
      return;
    }

    const controller = new AbortController();

    async function loadExisting() {
      try {
        const asset = await fetchAndDecryptAsset(assetId, controller.signal);
        if (controller.signal.aborted) {
          return;
        }
        setCategory(asset.category || "Other");
        setTitle(asset.decryptedOk ? asset.decryptedTitle : "");
        setFields(asset.decryptedFields || {});
        setExpectedAssetVersion(asset.assetVersion || 1);
        if (!asset.decryptedOk) {
          setError("Asset integrity check failed. Re-check key or record.");
        }
      } catch (err) {
        if (controller.signal.aborted || err.name === "CanceledError") {
          return;
        }
        const parsed = extractApiError(err, "Unable to load asset for editing.");
        setError(parsed.message);
      } finally {
        if (!controller.signal.aborted) {
          setLoadingExisting(false);
        }
      }
    }

    loadExisting();
    return () => controller.abort();
  }, [isEdit, assetId, fetchAndDecryptAsset]);

  const categoryFields = getFieldsForCategory(category);

  function handleFieldChange(key, value) {
    setFields((prev) => ({
      ...prev,
      [key]: value,
    }));
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");

    const trimmedTitle = title.trim();
    if (trimmedTitle.length < 1 || trimmedTitle.length > 140) {
      setError("Asset title must be between 1 and 140 characters.");
      return;
    }

    const activeKeys = new Set(categoryFields.map((def) => def.key));
    const filteredFields = Object.fromEntries(
      Object.entries(fields).filter(([k, v]) => activeKeys.has(k) && String(v || "").trim().length > 0)
    );

    setSaving(true);
    try {
      if (isEdit) {
        const updated = await updateAsset({
          assetId,
          title: trimmedTitle,
          category,
          fields: filteredFields,
          expectedAssetVersion,
        });
        navigate(`/vault/assets/${updated.id}`, {
          replace: true,
          state: { notice: "Encrypted asset updated cleanly." },
        });
      } else {
        const created = await createAsset({
          title: trimmedTitle,
          category,
          fields: filteredFields,
        });
        navigate(`/vault/assets/${created.id}`, {
          replace: true,
          state: { notice: "Asset encrypted locally and stored in vault." },
        });
      }
    } catch (err) {
      const parsed = err?.response
        ? extractApiError(err, "Unable to save encrypted asset.")
        : { message: err?.message || "Client-side encryption failed." };
      setError(parsed.message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="mx-auto flex max-w-3xl flex-col gap-6 px-4 py-12 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1.5">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Client-Side AES-256-GCM Record
          </p>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">
            {isEdit ? "Edit Digital Asset" : "Add Digital Asset"}
          </h1>
        </div>

        <button
          type="button"
          onClick={lockVault}
          className="inline-flex min-h-10 items-center gap-2 rounded-xl border border-amber-400/50 bg-amber-500/15 px-3.5 py-2 text-xs font-semibold text-amber-200 hover:bg-amber-500/25"
        >
          <Lock className="size-3.5" aria-hidden="true" />
          <span>Lock Vault</span>
        </button>
      </div>

      <div className="flex items-start gap-2.5 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/75 p-4 text-xs text-[var(--text-secondary)]">
        <ShieldAlert
          className="mt-0.5 size-4 shrink-0 text-amber-300"
          aria-hidden="true"
        />
        <span>{VAULT_PROVIDER_SECURITY_WARNING}</span>
      </div>

      {error ? (
        <StatusAlert variant="error" title="Save Error" message={error} />
      ) : null}

      {loadingExisting ? (
        <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/90 p-8 text-center text-sm text-[var(--text-secondary)]">
          Decrypting record into browser memory...
        </div>
      ) : (
        <form
          onSubmit={handleSubmit}
          noValidate
          className="space-y-5 rounded-3xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/95 p-6 shadow-xl sm:p-8"
        >
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label
                htmlFor={categoryId}
                className="block text-xs font-medium text-[var(--text-primary)]"
              >
                Category *
              </label>
              <select
                id={categoryId}
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 text-sm text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
              >
                {DIGITAL_ASSET_CATEGORIES.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor={titleId}
                className="block text-xs font-medium text-[var(--text-primary)]"
              >
                Encrypted Asset Title *
              </label>
              <input
                id={titleId}
                type="text"
                maxLength={140}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g., Primary Cloud Drive or Family Life Policy"
                required
                className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 text-sm text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
              />
            </div>
          </div>

          <div className="space-y-4 border-t border-[var(--border-subtle)] pt-5">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              {category} Continuity Fields (Encrypted Prior to Upload)
            </h2>

            {categoryFields.map((fieldDef) => {
              const inputId = `field-${fieldDef.key}`;
              const val = fields[fieldDef.key] || "";
              return (
                <div key={fieldDef.key} className="space-y-1.5">
                  <label
                    htmlFor={inputId}
                    className="block text-xs font-medium text-[var(--text-primary)]"
                  >
                    {fieldDef.label}
                  </label>
                  {fieldDef.type === "textarea" ? (
                    <textarea
                      id={inputId}
                      rows={3}
                      maxLength={4000}
                      value={val}
                      onChange={(e) =>
                        handleFieldChange(fieldDef.key, e.target.value)
                      }
                      placeholder={fieldDef.placeholder}
                      className="w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] p-3 text-sm text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
                    />
                  ) : (
                    <input
                      id={inputId}
                      type={fieldDef.type || "text"}
                      maxLength={500}
                      value={val}
                      onChange={(e) =>
                        handleFieldChange(fieldDef.key, e.target.value)
                      }
                      placeholder={fieldDef.placeholder}
                      className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 text-sm text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
                    />
                  )}
                </div>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-subtle)] pt-5">
            <Link
              to={isEdit ? `/vault/assets/${assetId}` : "/vault"}
              className="text-sm font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            >
              Cancel
            </Link>

            <button
              type="submit"
              disabled={saving}
              className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
            >
              <Save className="size-4" aria-hidden="true" />
              <span>
                {saving
                  ? "Encrypting & Saving..."
                  : isEdit
                    ? "Encrypt & Update Asset"
                    : "Encrypt & Save Asset"}
              </span>
            </button>
          </div>
        </form>
      )}
    </div>
  );
}
