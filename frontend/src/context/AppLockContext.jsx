import { useCallback, useEffect, useRef, useState } from "react";
import { AppLockContext } from "./appLockContextObject";
import { useAuth } from "../hooks/useAuth";
import {
  clearAppUnlockToken,
  extractApiError,
  hasAppUnlockToken,
  registerApiSecurityHandlers,
  setAppUnlockToken,
} from "../services/api";
import {
  disableAppLockServer,
  fetchAppLockStatus,
  formatWebAuthnClientError,
  lockApplicationServer,
  sendAppLockActivityHeartbeat,
  unlockWithPasskeyCeremony,
  verifyAppLockPin,
} from "../services/appLockService";

const ACTIVITY_THROTTLE_SYNC_MS = 30_000;
const INACTIVITY_CHECK_INTERVAL_MS = 5_000;
const BROADCAST_CHANNEL_NAME = "dep_app_lock";

/**
 * Manages Phase 3 in-application locking independently of the Phase 2 login session.
 * The unlock token exists strictly in JavaScript RAM (inside api.js) so fresh loads,
 * browser refreshes, new tabs, and manual lock always begin in the locked state.
 */
export function AppLockProvider({ children }) {
  const { user, isAuthenticated, clearAuth } = useAuth();

  const [appLockStatus, setAppLockStatus] = useState(null);
  const [loadedUserId, setLoadedUserId] = useState(null);
  const [statusError, setStatusError] = useState("");
  const [isAppLocked, setIsAppLocked] = useState(true);
  const [isUnlocking, setIsUnlocking] = useState(false);
  const [unlockMethod, setUnlockMethod] = useState(null);
  const [unlockError, setUnlockError] = useState("");
  const [lastActivityAt, setLastActivityAt] = useState(null);

  const lastActivityRef = useRef(0);
  const lastSyncRef = useRef(0);

  const currentUserId = user?.id || null;
  const statusLoading = Boolean(
    isAuthenticated && currentUserId && loadedUserId !== currentUserId
  );
  const isAppLockEnabled = Boolean(
    isAuthenticated && appLockStatus?.enabled === true
  );
  const effectiveLocked = Boolean(
    isAuthenticated && isAppLockEnabled && isAppLocked
  );

  // Sync fresh App Lock status whenever an authenticated user loads or switches
  useEffect(() => {
    if (!isAuthenticated || !currentUserId) {
      clearAppUnlockToken();
      return;
    }

    const controller = new AbortController();

    async function loadInitialStatus() {
      try {
        const data = await fetchAppLockStatus(controller.signal);
        if (controller.signal.aborted) {
          return;
        }
        const status = data?.status || null;
        setAppLockStatus(status);
        setStatusError("");
        // Fresh load / refresh ALWAYS begins locked if App Lock is enabled
        // because no unlock token is persisted across page reloads.
        const tokenPresent = hasAppUnlockToken();
        const serverUnlocked = Boolean(data?.unlockStatus?.unlocked);
        if (status?.enabled) {
          if (tokenPresent && serverUnlocked) {
            setIsAppLocked(false);
            setUnlockMethod(data?.unlockStatus?.unlockMethod || null);
          } else {
            clearAppUnlockToken();
            setIsAppLocked(true);
            setUnlockMethod(null);
          }
        } else {
          setIsAppLocked(false);
        }
        setLoadedUserId(currentUserId);
      } catch (err) {
        if (controller.signal.aborted || err.name === "CanceledError") {
          return;
        }
        const parsed = extractApiError(
          err,
          "Unable to verify App Lock security posture."
        );
        clearAppUnlockToken();
        setStatusError(parsed.message);
        setIsAppLocked(true);
        setLoadedUserId(currentUserId);
      }
    }

    loadInitialStatus();
    return () => controller.abort();
  }, [isAuthenticated, currentUserId]);

  const applyAuthenticatedUnlock = useCallback((data) => {
    if (data?.status) {
      setAppLockStatus(data.status);
    }
    if (data?.unlockToken) {
      setAppUnlockToken(data.unlockToken);
    }
    const now = Date.now();
    lastActivityRef.current = now;
    lastSyncRef.current = now;
    setLastActivityAt(now);
    setUnlockMethod(data?.grant?.unlockMethod || "setup");
    setUnlockError("");
    setIsAppLocked(false);
  }, []);

  const clearLocalUnlock = useCallback(() => {
    clearAppUnlockToken();
    setUnlockMethod(null);
    setIsAppLocked(true);
  }, []);

  const lockNow = useCallback(async (scope = "session") => {
    clearAppUnlockToken();
    setUnlockMethod(null);
    setUnlockError("");
    setIsAppLocked(true);

    if (typeof BroadcastChannel !== "undefined") {
      try {
        const channel = new BroadcastChannel(BROADCAST_CHANNEL_NAME);
        channel.postMessage({ type: "APP_LOCKED" });
        channel.close();
      } catch {
        // Safe fallback: backend still revokes shared session grants below
      }
    }

    try {
      await lockApplicationServer(scope);
    } catch {
      // Fail closed locally even if server lock request cannot reach backend
    }
  }, []);

  // Register Axios security callbacks separating APP_LOCK_REQUIRED from login expiry
  useEffect(() => {
    registerApiSecurityHandlers({
      onAppLockRequired: (payload) => {
        clearAppUnlockToken();
        setUnlockMethod(null);
        setIsAppLocked(true);
        if (payload?.message) {
          setUnlockError(payload.message);
        }
      },
      onSessionExpired: () => {
        clearAppUnlockToken();
        setAppLockStatus(null);
        setLoadedUserId(null);
        setUnlockMethod(null);
        setIsAppLocked(true);
        clearAuth();
      },
    });

    return () => {
      registerApiSecurityHandlers({
        onAppLockRequired: null,
        onSessionExpired: null,
      });
    };
  }, [clearAuth]);

  // Cross-tab lock synchronization via zero-secret BroadcastChannel signal
  useEffect(() => {
    if (typeof BroadcastChannel === "undefined") {
      return undefined;
    }

    let channel = null;
    try {
      channel = new BroadcastChannel(BROADCAST_CHANNEL_NAME);
      channel.onmessage = (event) => {
        if (event?.data?.type === "APP_LOCKED") {
          clearAppUnlockToken();
          setUnlockMethod(null);
          setIsAppLocked(true);
        }
      };
    } catch {
      return undefined;
    }

    return () => {
      try {
        channel?.close();
      } catch {
        // Ignore close errors
      }
    };
  }, []);

  // Foreground user-activity monitoring, tab-visibility handling, and 5-min inactivity lock
  useEffect(() => {
    if (
      !isAuthenticated ||
      statusLoading ||
      !isAppLockEnabled ||
      effectiveLocked ||
      !appLockStatus?.lockOnInactivity
    ) {
      return undefined;
    }

    const inactivityMs =
      (appLockStatus?.inactivityTimeoutSeconds || 300) * 1000;
    const initialNow = Date.now();
    if (!lastActivityRef.current) {
      lastActivityRef.current = initialNow;
    }
    if (!lastSyncRef.current) {
      lastSyncRef.current = initialNow;
    }

    let syncing = false;

    const triggerHeartbeatIfNeeded = (now) => {
      if (
        syncing ||
        document.visibilityState === "hidden" ||
        now - lastSyncRef.current < ACTIVITY_THROTTLE_SYNC_MS
      ) {
        return;
      }
      syncing = true;
      lastSyncRef.current = now;
      sendAppLockActivityHeartbeat()
        .catch(() => {
          // If backend returned 401 APP_LOCK_REQUIRED, Axios interceptor locks UI
        })
        .finally(() => {
          syncing = false;
        });
    };

    const handleUserActivity = () => {
      const now = Date.now();
      if (now - lastActivityRef.current >= inactivityMs) {
        lockNow("session");
        return;
      }
      if (now - lastActivityRef.current >= 1000) {
        lastActivityRef.current = now;
        setLastActivityAt(now);
      }
      triggerHeartbeatIfNeeded(now);
    };

    const checkElapsedTimeout = () => {
      const now = Date.now();
      if (now - lastActivityRef.current >= inactivityMs) {
        lockNow("session");
      }
    };

    const handleVisibilityOrFocus = () => {
      if (document.visibilityState === "visible") {
        checkElapsedTimeout();
      }
    };

    const activityEvents = [
      "mousemove",
      "mousedown",
      "keydown",
      "touchstart",
      "scroll",
      "pointerdown",
    ];

    for (const evt of activityEvents) {
      window.addEventListener(evt, handleUserActivity, { passive: true });
    }
    document.addEventListener("visibilitychange", handleVisibilityOrFocus);
    window.addEventListener("focus", checkElapsedTimeout);

    const intervalId = setInterval(checkElapsedTimeout, INACTIVITY_CHECK_INTERVAL_MS);

    return () => {
      for (const evt of activityEvents) {
        window.removeEventListener(evt, handleUserActivity);
      }
      document.removeEventListener("visibilitychange", handleVisibilityOrFocus);
      window.removeEventListener("focus", checkElapsedTimeout);
      clearInterval(intervalId);
    };
  }, [
    isAuthenticated,
    statusLoading,
    isAppLockEnabled,
    effectiveLocked,
    appLockStatus?.lockOnInactivity,
    appLockStatus?.inactivityTimeoutSeconds,
    lockNow,
  ]);

  const refreshStatus = useCallback(async () => {
    if (!isAuthenticated) {
      return null;
    }
    const data = await fetchAppLockStatus();
    if (data?.status) {
      setAppLockStatus(data.status);
      if (!data.status.enabled) {
        clearAppUnlockToken();
        setIsAppLocked(false);
        setUnlockMethod(null);
      }
    }
    return data?.status || null;
  }, [isAuthenticated]);

  const applySettingsStatus = useCallback((nextStatus) => {
    if (!nextStatus) {
      return;
    }
    setAppLockStatus(nextStatus);
    if (!nextStatus.enabled) {
      clearAppUnlockToken();
      setIsAppLocked(false);
      setUnlockMethod(null);
    }
  }, []);

  const unlockWithPin = useCallback(
    async (pin) => {
      setIsUnlocking(true);
      setUnlockError("");
      try {
        const data = await verifyAppLockPin(pin);
        applyAuthenticatedUnlock(data);
        return { ok: true, data };
      } catch (err) {
        const parsed = extractApiError(
          err,
          "PIN verification failed. Please try again."
        );
        setUnlockError(parsed.message);
        if (err?.response?.data?.status) {
          setAppLockStatus(err.response.data.status);
        }
        return { ok: false, error: parsed };
      } finally {
        setIsUnlocking(false);
      }
    },
    [applyAuthenticatedUnlock]
  );

  const unlockWithPasskey = useCallback(async () => {
    setIsUnlocking(true);
    setUnlockError("");
    try {
      const data = await unlockWithPasskeyCeremony();
      applyAuthenticatedUnlock(data);
      return { ok: true, data };
    } catch (err) {
      const parsed = extractApiError(
        err,
        formatWebAuthnClientError(
          err,
          "Passkey unlock did not succeed. Try again or use your 6-digit PIN."
        )
      );
      const clientMessage = err?.response
        ? parsed.message
        : formatWebAuthnClientError(err, parsed.message);
      setUnlockError(clientMessage);
      return { ok: false, error: { ...parsed, message: clientMessage } };
    } finally {
      setIsUnlocking(false);
    }
  }, [applyAuthenticatedUnlock]);

  const recoverDisableWithPassword = useCallback(async (password) => {
    setIsUnlocking(true);
    setUnlockError("");
    try {
      const data = await disableAppLockServer(password);
      clearAppUnlockToken();
      setAppLockStatus(data?.status || null);
      setIsAppLocked(false);
      setUnlockMethod(null);
      return { ok: true, data };
    } catch (err) {
      const parsed = extractApiError(
        err,
        "Account password verification failed."
      );
      setUnlockError(parsed.message);
      return { ok: false, error: parsed };
    } finally {
      setIsUnlocking(false);
    }
  }, []);

  const value = {
    appLockStatus,
    statusLoading,
    statusError,
    isAppLockEnabled,
    isAppLocked: effectiveLocked,
    isUnlocking,
    unlockMethod,
    unlockError,
    lastActivityAt,
    setUnlockError,
    refreshStatus,
    applySettingsStatus,
    applyAuthenticatedUnlock,
    unlockWithPin,
    unlockWithPasskey,
    recoverDisableWithPassword,
    lockNow,
    clearLocalUnlock,
  };

  return (
    <AppLockContext.Provider value={value}>{children}</AppLockContext.Provider>
  );
}
