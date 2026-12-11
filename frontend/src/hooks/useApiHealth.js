import { useCallback, useEffect, useRef, useState } from "react";
import { apiBaseUrl } from "../services/api";
import { fetchApiHealth, fetchDatabaseHealth } from "../services/healthService";

/**
 * Queries both Phase 1 health endpoints and computes the normalized status state.
 *
 * @param {AbortSignal} [signal]
 */
async function querySystemHealth(signal) {
  try {
    const [apiResult, dbResult] = await Promise.all([
      fetchApiHealth(signal),
      fetchDatabaseHealth(signal),
    ]);

    return {
      loading: false,
      apiConnected: Boolean(apiResult?.success),
      apiMessage: apiResult?.message || "API responded",
      dbConnected: Boolean(
        dbResult?.success && dbResult?.database === "connected"
      ),
      dbStatusLabel: dbResult?.database || "unknown",
      dbMessage: dbResult?.message || "",
      error: null,
      lastCheckedAt: new Date().toLocaleTimeString(),
    };
  } catch (error) {
    if (error.name === "CanceledError" || error.code === "ERR_CANCELED") {
      return null;
    }

    return {
      loading: false,
      apiConnected: false,
      apiMessage: "",
      dbConnected: false,
      dbStatusLabel: "unavailable",
      dbMessage: "",
      error: `Unable to reach backend API at ${apiBaseUrl}. Verify the backend server is running.`,
      lastCheckedAt: new Date().toLocaleTimeString(),
    };
  }
}

/**
 * Queries Phase 1 backend and database health endpoints and exposes
 * real-time connection state plus a manual refresh action.
 */
export function useApiHealth() {
  const [state, setState] = useState({
    loading: true,
    apiConnected: false,
    apiMessage: "",
    dbConnected: false,
    dbStatusLabel: "checking",
    dbMessage: "",
    error: null,
    lastCheckedAt: null,
  });

  const activeControllerRef = useRef(null);

  useEffect(() => {
    const controller = new AbortController();
    activeControllerRef.current = controller;

    querySystemHealth(controller.signal).then((nextState) => {
      if (nextState && !controller.signal.aborted) {
        setState(nextState);
      }
    });

    return () => {
      controller.abort();
    };
  }, []);

  const refresh = useCallback(async () => {
    activeControllerRef.current?.abort();
    const controller = new AbortController();
    activeControllerRef.current = controller;

    setState((prev) => ({
      ...prev,
      loading: true,
      error: null,
    }));

    const nextState = await querySystemHealth(controller.signal);
    if (nextState && !controller.signal.aborted) {
      setState(nextState);
    }
  }, []);

  return {
    ...state,
    apiBaseUrl,
    refresh,
  };
}
