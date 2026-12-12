import VaultSetupCard from "./VaultSetupCard";
import VaultUnlockCard from "./VaultUnlockCard";
import { useVault } from "../hooks/useVault";

/**
 * Ensures protected Vault UI only renders once App Lock is active, Vault is initialized,
 * and the Vault Master Key has been unwrapped into browser JS RAM.
 */
export default function VaultAccessGate({ children }) {
  const {
    statusLoading,
    isAppLockReadyForVault,
    isVaultInitialized,
    isVaultUnlocked,
  } = useVault();

  if (statusLoading) {
    return (
      <div
        role="status"
        aria-live="polite"
        className="mx-auto flex min-h-[60dvh] max-w-md flex-col items-center justify-center gap-3 px-4 text-center"
      >
        <div className="size-8 animate-spin rounded-full border-2 border-emerald-400 border-t-transparent" />
        <p className="text-sm text-[var(--text-secondary)]">
          Checking encrypted vault status...
        </p>
      </div>
    );
  }

  if (!isAppLockReadyForVault || !isVaultInitialized) {
    return (
      <div className="mx-auto max-w-6xl px-4 py-12 sm:px-6 lg:px-8">
        <VaultSetupCard />
      </div>
    );
  }

  if (!isVaultUnlocked) {
    return (
      <div className="mx-auto max-w-6xl px-4 py-12 sm:px-6 lg:px-8">
        <VaultUnlockCard />
      </div>
    );
  }

  return children;
}
