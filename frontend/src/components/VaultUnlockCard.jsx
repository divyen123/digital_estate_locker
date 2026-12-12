import { useId, useState } from "react";
import { Eye, EyeOff, KeyRound, Lock, ShieldCheck } from "lucide-react";
import StatusAlert from "./StatusAlert";
import { useAuth } from "../hooks/useAuth";
import { useVault } from "../hooks/useVault";

/**
 * Prompts for the user's separate Vault Passphrase to derive the wrapping key
 * locally via Argon2id and unwrap the AES-256-GCM Vault Master Key into RAM.
 */
export default function VaultUnlockCard() {
  const { user } = useAuth();
  const { vaultStatus, vaultBusy, vaultError, setVaultError, unlockVault } =
    useVault();

  const [passphrase, setPassphrase] = useState("");
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [localError, setLocalError] = useState("");
  const inputId = useId();

  async function handleSubmit(event) {
    event.preventDefault();
    setLocalError("");
    setVaultError("");

    if (!passphrase) {
      setLocalError("Enter your Vault Passphrase to decrypt vault records.");
      return;
    }

    const res = await unlockVault(passphrase);
    if (res.ok) {
      setPassphrase("");
    }
  }

  const totalAssets = vaultStatus?.vaultSummary?.totalAssets || 0;

  return (
    <section
      aria-labelledby="vault-unlock-heading"
      className="mx-auto max-w-xl rounded-3xl border border-[var(--border-subtle)] bg-[var(--bg-card)]/95 p-6 shadow-2xl sm:p-8 space-y-6"
    >
      <div className="flex items-start justify-between gap-4 border-b border-[var(--border-subtle)] pb-5">
        <div className="space-y-1.5">
          <p className="text-xs font-semibold uppercase tracking-[0.16em] text-emerald-300">
            Zero-Knowledge Vault Gate
          </p>
          <h1
            id="vault-unlock-heading"
            className="text-2xl font-bold text-[var(--text-primary)]"
          >
            Unlock Your Digital Asset Vault
          </h1>
          <p className="text-sm text-[var(--text-secondary)]">
            Signed in as{" "}
            <strong className="text-[var(--text-primary)]">
              {user?.name || "Estate Owner"}
            </strong>{" "}
            · App Lock Verified · {totalAssets} encrypted{" "}
            {totalAssets === 1 ? "asset" : "assets"} stored
          </p>
        </div>

        <span className="inline-flex size-11 shrink-0 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/15 text-emerald-300">
          <Lock className="size-5" aria-hidden="true" />
        </span>
      </div>

      {vaultError ? (
        <StatusAlert
          variant="error"
          title="Vault Unlock Failed"
          message={vaultError}
        />
      ) : null}
      {localError ? <StatusAlert variant="error" message={localError} /> : null}

      <form onSubmit={handleSubmit} noValidate className="space-y-4">
        <div className="space-y-1.5">
          <label
            htmlFor={inputId}
            className="block text-sm font-medium text-[var(--text-primary)]"
          >
            Vault Passphrase
          </label>
          <div className="relative flex items-center">
            <input
              id={inputId}
              type={showPassphrase ? "text" : "password"}
              autoComplete="off"
              value={passphrase}
              onChange={(e) => {
                setPassphrase(e.target.value);
                if (localError) setLocalError("");
              }}
              placeholder="Enter your separate Vault Passphrase"
              className="min-h-12 w-full rounded-xl border border-[var(--border-control)] bg-[var(--bg-surface)] px-4 pr-12 text-sm text-[var(--text-primary)] focus:border-emerald-400 focus:outline-none"
            />
            <button
              type="button"
              aria-label={showPassphrase ? "Hide passphrase" : "Show passphrase"}
              aria-pressed={showPassphrase}
              onClick={() => setShowPassphrase((v) => !v)}
              className="absolute right-2 inline-flex size-9 items-center justify-center rounded-lg text-[var(--text-secondary)]"
            >
              {showPassphrase ? (
                <EyeOff className="size-4" aria-hidden="true" />
              ) : (
                <Eye className="size-4" aria-hidden="true" />
              )}
            </button>
          </div>
          <p className="text-xs text-[var(--text-muted)]">
            Argon2id (64 MiB) runs locally in your browser to unwrap your
            AES-256-GCM master key in memory only.
          </p>
        </div>

        <button
          type="submit"
          disabled={vaultBusy}
          className="inline-flex min-h-11 w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-[var(--accent-emerald-ink)] transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
        >
          <KeyRound className="size-4" aria-hidden="true" />
          <span>
            {vaultBusy
              ? "Deriving Key & Decrypting Vault..."
              : "Unlock Digital Asset Vault"}
          </span>
        </button>
      </form>

      <div className="flex items-start gap-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/70 p-3.5 text-xs text-[var(--text-secondary)]">
        <ShieldCheck
          className="mt-0.5 size-4 shrink-0 text-emerald-400"
          aria-hidden="true"
        />
        <span>
          Closing or refreshing this tab, locking the Vault, or engaging App
          Lock clears the unwrapped key from JavaScript memory cleanly.
        </span>
      </div>
    </section>
  );
}
