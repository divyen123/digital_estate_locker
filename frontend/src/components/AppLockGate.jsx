import AppLockScreen from "./AppLockScreen";
import { useAppLock } from "../hooks/useAppLock";

/**
 * Prevents rendering sensitive protected route content until App Lock status is
 * verified and, when App Lock is active and locked, renders the App Lock screen instead.
 */
export default function AppLockGate({ children }) {
  const { statusLoading, isAppLockEnabled, isAppLocked } = useAppLock();

  if (statusLoading) {
    return (
      <div
        role="status"
        aria-live="polite"
        className="mx-auto flex min-h-[60dvh] max-w-md flex-col items-center justify-center gap-3 px-4 text-center"
      >
        <div className="size-8 animate-spin rounded-full border-2 border-emerald-400 border-t-transparent" />
        <p className="text-sm text-[var(--text-secondary)]">
          Verifying App Lock security state...
        </p>
      </div>
    );
  }

  if (isAppLockEnabled && isAppLocked) {
    return <AppLockScreen />;
  }

  return children;
}
