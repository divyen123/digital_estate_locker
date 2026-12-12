import { useCallback, useEffect, useState } from "react";
import { AuthContext } from "./authContextObject";
import { clearAppUnlockToken, ensureCsrfToken } from "../services/api";
import { fetchCurrentUser, logoutUser } from "../services/authService";
import {
  clearUnlockedVmk,
  revokeAllObjectUrls,
} from "../services/vaultUnlockService";

/**
 * Authoritative session state provider synchronized with GET /api/auth/me.
 * Never persists sensitive credentials or session IDs in browser storage.
 */
export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const controller = new AbortController();

    async function initializeSession() {
      try {
        const [meResult] = await Promise.allSettled([
          fetchCurrentUser(controller.signal),
          ensureCsrfToken(),
        ]);

        if (controller.signal.aborted) {
          return;
        }

        if (meResult.status === "fulfilled" && meResult.value?.user) {
          setUser(meResult.value.user);
        } else {
          setUser(null);
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    }

    initializeSession();

    return () => controller.abort();
  }, []);

  const refreshUser = useCallback(async () => {
    try {
      const data = await fetchCurrentUser();
      setUser(data?.user || null);
      return data?.user || null;
    } catch {
      setUser(null);
      return null;
    }
  }, []);

  const setAuthenticatedUser = useCallback((nextUser) => {
    setUser(nextUser || null);
  }, []);

  const clearAuth = useCallback(() => {
    clearUnlockedVmk();
    revokeAllObjectUrls();
    clearAppUnlockToken();
    setUser(null);
  }, []);

  const logout = useCallback(async () => {
    try {
      await logoutUser();
    } finally {
      clearUnlockedVmk();
      revokeAllObjectUrls();
      clearAppUnlockToken();
      setUser(null);
      if (typeof BroadcastChannel !== "undefined") {
        try {
          const channel = new BroadcastChannel("dep_app_lock");
          channel.postMessage({ type: "APP_LOCKED" });
          channel.close();
        } catch {
          // Ignore BroadcastChannel restriction
        }
      }
      await ensureCsrfToken(true).catch(() => {});
    }
  }, []);

  const value = {
    user,
    loading,
    isAuthenticated: Boolean(user),
    refreshUser,
    setAuthenticatedUser,
    clearAuth,
    logout,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
