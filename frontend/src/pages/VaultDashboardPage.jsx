import { useEffect, useId, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  FileKey2,
  FolderLock,
  Lock,
  Paperclip,
  Plus,
  RefreshCw,
  Search,
  Settings,
  ShieldAlert,
  Users,
} from "lucide-react";
import StatusAlert from "../components/StatusAlert";
import { useVault } from "../hooks/useVault";
import { extractApiError } from "../services/api";
import { formatDateTime } from "../utils/dateFormat";
import {
  DIGITAL_ASSET_CATEGORIES,
  VAULT_PROVIDER_SECURITY_WARNING,
} from "../utils/vaultCategories";

/**
 * Unlocked Digital Asset Vault dashboard showing summary metrics, category distribution,
 * recently updated entries, category filter, and client-side search over decrypted records.
 */
export default function VaultDashboardPage() {
  const {
    vaultStatus,
    decryptedAssets,
    assetsLoading,
    categoryCounts,
    totalAssets,
    pagination,
    vaultError,
    loadDecryptedAssets,
    lockVault,
    migrateLegacyAssetsToV2,
  } = useVault();

  const [selectedCategory, setSelectedCategory] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [currentPage, setCurrentPage] = useState(1);
  const [migratingV2, setMigratingV2] = useState(false);
  const [migrationBannerMsg, setMigrationBannerMsg] = useState("");
  const [migrationBannerErr, setMigrationBannerErr] = useState("");

  const searchInputId = useId();
  const categorySelectId = useId();

  useEffect(() => {
    document.title = "Digital Asset Vault | Digital Estate Planner";
  }, []);

  useEffect(() => {
    loadDecryptedAssets({
      category: selectedCategory,
      page: currentPage,
      limit: 20,
    }).catch(() => {});
  }, [selectedCategory, currentPage, loadDecryptedAssets]);

  // Client-side search runs solely in browser RAM over decrypted fields (never sent to backend)
  const filteredAssets = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    if (!query) {
      return decryptedAssets;
    }

    return decryptedAssets.filter((asset) => {
      if (String(asset.decryptedTitle || "").toLowerCase().includes(query)) {
        return true;
      }
      if (String(asset.category || "").toLowerCase().includes(query)) {
        return true;
      }
      const fieldValues = Object.values(asset.decryptedFields || {});
      return fieldValues.some((val) =>
        String(val || "")
          .toLowerCase()
          .includes(query)
      );
    });
  }, [decryptedAssets, searchQuery]);

  const recentAssets = useMemo(
    () => decryptedAssets.slice(0, 4),
    [decryptedAssets]
  );

  const v1RemainingCount = vaultStatus?.vaultSummary?.v1RemainingCount || 0;

  async function handleQuickMigrateToV2() {
    setMigrationBannerErr("");
    setMigrationBannerMsg("");
    setMigratingV2(true);
    try {
      const res = await migrateLegacyAssetsToV2();
      setMigrationBannerMsg(
        `Migrated ${res.migratedNowCount} legacy asset(s) to isolated v2 per-asset DEKs.`
      );
    } catch (err) {
      const parsed = err?.response
        ? extractApiError(err, "Migration paused safely; existing v1 records preserved.")
        : { message: err?.message || "Migration paused cleanly." };
      setMigrationBannerErr(parsed.message);
    } finally {
      setMigratingV2(false);
    }
  }

  const activeCategoryEntries = useMemo(
    () =>
      Object.entries(categoryCounts || {}).filter(([, count]) => count > 0),
    [categoryCounts]
  );

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 py-12 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--accent-emerald-bright)]">
            Phase 4 · AES-256-GCM Client-Side Encryption
          </p>
          <h1 className="text-3xl font-bold text-[var(--text-primary)]">
            Digital Asset Vault
          </h1>
          <p className="max-w-[64ch] text-sm text-[var(--text-secondary)]">
            All titles, structured instructions, and attached documents are
            encrypted in your browser using your Vault Master Key before upload.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <Link
            to="/vault/assets/new"
            className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-sm font-semibold text-[var(--accent-emerald-ink)] no-underline transition-colors hover:bg-emerald-400"
          >
            <Plus className="size-4" aria-hidden="true" />
            <span>Add Asset</span>
          </Link>
          <Link
            to="/recovery"
            className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-medium text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70"
          >
            <Users className="size-4" aria-hidden="true" />
            <span>Key Sharing</span>
          </Link>
          <Link
            to="/vault/settings"
            className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 py-2 text-sm font-medium text-[var(--text-primary)] no-underline transition-colors hover:border-emerald-400/70"
          >
            <Settings className="size-4" aria-hidden="true" />
            <span>Vault Settings</span>
          </Link>
          <button
            type="button"
            onClick={lockVault}
            className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-amber-400/50 bg-amber-500/15 px-4 py-2 text-sm font-semibold text-amber-200 transition-colors hover:bg-amber-500/25"
          >
            <Lock className="size-4" aria-hidden="true" />
            <span>Lock Vault</span>
          </button>
        </div>
      </div>

      <div className="flex items-start gap-2.5 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/75 p-4 text-xs text-[var(--text-secondary)]">
        <ShieldAlert
          className="mt-0.5 size-4 shrink-0 text-amber-300"
          aria-hidden="true"
        />
        <span>{VAULT_PROVIDER_SECURITY_WARNING}</span>
      </div>

      {vaultError ? (
        <StatusAlert variant="error" title="Vault Notice" message={vaultError} />
      ) : null}
      {migrationBannerErr ? (
        <StatusAlert variant="error" title="Migration Notice" message={migrationBannerErr} />
      ) : null}
      {migrationBannerMsg ? (
        <StatusAlert variant="success" title="Per-Asset DEK Upgrade" message={migrationBannerMsg} />
      ) : null}

      {v1RemainingCount > 0 ? (
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-amber-500/40 bg-amber-500/10 p-4 text-xs text-amber-100">
          <div className="space-y-1 max-w-2xl">
            <p className="font-semibold text-amber-200">
              {v1RemainingCount} Legacy v1 Asset(s) Pending v2 Per-Asset DEK Upgrade
            </p>
            <p>
              Owner reads and edits stay fully functional for both v1 and v2 assets, while
              selective Emergency ReleaseKEK exclusion isolation requires migrating remaining v1
              records to per-asset DEKs.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={migratingV2}
              onClick={handleQuickMigrateToV2}
              className="inline-flex min-h-9 items-center gap-1.5 rounded-xl bg-amber-400 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-300 disabled:opacity-60"
            >
              <RefreshCw
                className={`size-3.5 ${migratingV2 ? "motion-safe:animate-spin" : ""}`}
                aria-hidden="true"
              />
              <span>{migratingV2 ? "Migrating..." : "Upgrade Legacy v1 Assets"}</span>
            </button>
            <Link
              to="/emergency-access/settings"
              className="inline-flex min-h-9 items-center rounded-xl border border-amber-400/50 px-3 py-2 text-xs font-semibold text-amber-200 no-underline hover:bg-amber-500/20"
            >
              Emergency Policy &amp; Grants
            </Link>
          </div>
        </div>
      ) : null}

      {/* Summary Cards */}
      <section
        aria-label="Vault Overview Metrics"
        className="grid gap-4 lg:grid-cols-3"
      >
        <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/90 p-5">
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs font-medium text-[var(--text-muted)]">
              Total Encrypted Assets
            </p>
            <FolderLock className="size-4 text-emerald-400" aria-hidden="true" />
          </div>
          <p className="mt-2 text-3xl font-bold text-[var(--text-primary)]">
            {totalAssets}
          </p>
          <p className="mt-1 text-xs text-[var(--text-secondary)]">
            Active across {activeCategoryEntries.length} categories
          </p>
        </div>

        <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/90 p-5">
          <p className="text-xs font-medium text-[var(--text-muted)]">
            Assets by Category
          </p>
          {activeCategoryEntries.length === 0 ? (
            <p className="mt-3 text-xs text-[var(--text-secondary)]">
              No categorized entries yet.
            </p>
          ) : (
            <div className="mt-3 flex flex-wrap gap-2">
              {activeCategoryEntries.map(([cat, count]) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => {
                    setSelectedCategory(cat);
                    setCurrentPage(1);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-200 transition-colors hover:bg-emerald-500/20"
                >
                  <span>{cat}</span>
                  <span className="font-bold text-emerald-300">{count}</span>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/90 p-5">
          <p className="text-xs font-medium text-[var(--text-muted)]">
            Recently Updated
          </p>
          {recentAssets.length === 0 ? (
            <p className="mt-3 text-xs text-[var(--text-secondary)]">
              Create your first encrypted record to see recent activity here.
            </p>
          ) : (
            <ul className="mt-2.5 space-y-1.5">
              {recentAssets.map((item) => (
                <li
                  key={item.id}
                  className="flex items-center justify-between gap-2 text-xs"
                >
                  <Link
                    to={`/vault/assets/${item.id}`}
                    className="truncate font-medium text-[var(--text-primary)] hover:text-emerald-300"
                  >
                    {item.decryptedTitle}
                  </Link>
                  <span className="shrink-0 text-[var(--text-muted)]">
                    {item.category}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>

      {/* Client-side Search & Category Filter */}
      <search className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/90 p-5">
        <div className="grid gap-4 md:grid-cols-12 md:items-end">
          <div className="space-y-1.5 md:col-span-6">
            <label
              htmlFor={searchInputId}
              className="block text-xs font-medium text-[var(--text-primary)]"
            >
              Search Decrypted Assets (Browser-Side Only)
            </label>
            <div className="relative flex items-center">
              <Search
                className="pointer-events-none absolute left-3.5 size-4 text-[var(--text-muted)]"
                aria-hidden="true"
              />
              <input
                id={searchInputId}
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter decrypted titles, services, policies, or notes..."
                className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] pl-10 pr-4 text-sm text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
              />
            </div>
          </div>

          <div className="space-y-1.5 md:col-span-4">
            <label
              htmlFor={categorySelectId}
              className="block text-xs font-medium text-[var(--text-primary)]"
            >
              Filter by Category
            </label>
            <select
              id={categorySelectId}
              value={selectedCategory}
              onChange={(e) => {
                setSelectedCategory(e.target.value);
                setCurrentPage(1);
              }}
              className="min-h-11 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 text-sm text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
            >
              <option value="all">All Categories</option>
              {DIGITAL_ASSET_CATEGORIES.map((category) => (
                <option key={category} value={category}>
                  {category}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-2">
            <button
              type="button"
              disabled={assetsLoading}
              onClick={() =>
                loadDecryptedAssets({
                  category: selectedCategory,
                  page: currentPage,
                  limit: 20,
                }).catch(() => {})
              }
              className="inline-flex min-h-11 w-full items-center justify-center gap-2 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2 text-sm font-medium text-[var(--text-primary)] transition-colors hover:border-emerald-400/70 disabled:opacity-60"
            >
              <RefreshCw
                className={`size-4 ${assetsLoading ? "motion-safe:animate-spin" : ""}`}
                aria-hidden="true"
              />
              <span>Refresh</span>
            </button>
          </div>
        </div>
      </search>

      {/* Decrypted Asset Cards List */}
      <section aria-labelledby="asset-list-heading" className="space-y-4">
        <div className="flex items-center justify-between gap-2">
          <h2
            id="asset-list-heading"
            className="text-lg font-semibold text-[var(--text-primary)]"
          >
            Encrypted Records ({filteredAssets.length})
          </h2>
          {searchQuery ? (
            <button
              type="button"
              onClick={() => setSearchQuery("")}
              className="text-xs font-medium text-emerald-300 hover:underline"
            >
              Clear search
            </button>
          ) : null}
        </div>

        {assetsLoading && decryptedAssets.length === 0 ? (
          <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/90 p-10 text-center text-sm text-[var(--text-secondary)]">
            Decrypting vault items locally...
          </div>
        ) : filteredAssets.length === 0 ? (
          <div className="rounded-2xl border border-dashed border-[var(--border-subtle)] bg-[var(--bg-card)]/70 p-10 text-center space-y-3">
            <FileKey2
              className="mx-auto size-8 text-emerald-400"
              aria-hidden="true"
            />
            <p className="text-sm font-medium text-[var(--text-primary)]">
              {totalAssets === 0
                ? "Your Digital Asset Vault is empty."
                : "No assets match the current filter or search term."}
            </p>
            <p className="text-xs text-[var(--text-secondary)]">
              Add digital accounts, insurance policies, financial records, or
              encrypted documents to organize your continuity plan.
            </p>
            <Link
              to="/vault/assets/new"
              className="inline-flex min-h-10 items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-[var(--accent-emerald-ink)] no-underline hover:bg-emerald-400"
            >
              <Plus className="size-4" aria-hidden="true" />
              <span>Add First Digital Asset</span>
            </Link>
          </div>
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {filteredAssets.map((asset) => {
              const fileCount = Array.isArray(asset.fileReferences)
                ? asset.fileReferences.length
                : 0;
              return (
                <article
                  key={asset.id}
                  className="estate-card flex flex-col justify-between gap-4 rounded-2xl p-5"
                >
                  <div className="space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
                          {asset.category}
                        </span>
                        <span
                          className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                            (asset.keyFormatVersion || 1) === 2
                              ? "border-sky-500/35 bg-sky-500/10 text-sky-300"
                              : "border-amber-500/35 bg-amber-500/10 text-amber-300"
                          }`}
                        >
                          {(asset.keyFormatVersion || 1) === 2
                            ? "v2 DEK"
                            : "v1 Legacy"}
                        </span>
                      </div>
                      <span className="text-xs text-[var(--text-muted)]">
                        v{asset.assetVersion} · {formatDateTime(asset.updatedAt)}
                      </span>
                    </div>

                    <h3 className="text-lg font-semibold text-[var(--text-primary)]">
                      {asset.decryptedTitle}
                    </h3>

                    {!asset.decryptedOk ? (
                      <p className="text-xs text-rose-300">
                        Client GCM verification failed for this record.
                      </p>
                    ) : null}
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-subtle)] pt-3">
                    <span className="inline-flex items-center gap-1.5 text-xs text-[var(--text-secondary)]">
                      <Paperclip className="size-3.5" aria-hidden="true" />
                      <span>
                        {fileCount} encrypted{" "}
                        {fileCount === 1 ? "file" : "files"}
                      </span>
                    </span>

                    <div className="flex items-center gap-2">
                      <Link
                        to={`/vault/assets/${asset.id}/edit`}
                        className="inline-flex min-h-9 items-center rounded-lg border border-[var(--border-control)] bg-[var(--bg-surface)] px-3 text-xs font-medium text-[var(--text-primary)] no-underline hover:border-emerald-400"
                      >
                        Edit
                      </Link>
                      <Link
                        to={`/vault/assets/${asset.id}`}
                        className="inline-flex min-h-9 items-center rounded-lg bg-emerald-500 px-3 text-xs font-semibold text-[var(--accent-emerald-ink)] no-underline hover:bg-emerald-400"
                      >
                        Open Details
                      </Link>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}

        {pagination && pagination.totalPages > 1 ? (
          <div className="flex items-center justify-between gap-3 pt-2">
            <button
              type="button"
              disabled={currentPage <= 1 || assetsLoading}
              onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
              className="min-h-10 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 text-xs font-medium text-[var(--text-primary)] disabled:opacity-50"
            >
              Previous Page
            </button>
            <span className="text-xs text-[var(--text-secondary)]">
              Page {pagination.page} of {pagination.totalPages}
            </span>
            <button
              type="button"
              disabled={
                currentPage >= pagination.totalPages || assetsLoading
              }
              onClick={() => setCurrentPage((p) => p + 1)}
              className="min-h-10 rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 text-xs font-medium text-[var(--text-primary)] disabled:opacity-50"
            >
              Next Page
            </button>
          </div>
        ) : null}
      </section>
    </div>
  );
}
