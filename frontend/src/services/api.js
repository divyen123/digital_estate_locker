import axios from "axios";

const apiBaseUrl = (
  import.meta.env.VITE_API_URL || "http://localhost:5000"
).replace(/\/$/, "");

const MUTATING_METHODS = new Set(["post", "put", "patch", "delete"]);

// In-memory CSRF & App Lock unlock tokens (never persisted to browser storage)
let inMemoryCsrfToken = null;
let inMemoryUnlockToken = null;
let pendingCsrfRequest = null;

const apiSecurityHandlers = {
  onAppLockRequired: null,
  onSessionExpired: null,
};

/**
 * Shared Axios instance configured with credentials for server-side session
 * cookies and CSRF protection.
 */
const apiClient = axios.create({
  baseURL: apiBaseUrl,
  timeout: 30000,
  withCredentials: true,
  headers: {
    "Content-Type": "application/json",
  },
});

export function setCsrfToken(token) {
  if (typeof token === "string" && token.length > 0) {
    inMemoryCsrfToken = token;
  }
}

export function clearCsrfToken() {
  inMemoryCsrfToken = null;
}

export function setAppUnlockToken(token) {
  inMemoryUnlockToken =
    typeof token === "string" && token.length > 0 ? token : null;
}

export function clearAppUnlockToken() {
  inMemoryUnlockToken = null;
}

export function hasAppUnlockToken() {
  return Boolean(inMemoryUnlockToken);
}

export function registerApiSecurityHandlers({
  onAppLockRequired,
  onSessionExpired,
}) {
  apiSecurityHandlers.onAppLockRequired = onAppLockRequired || null;
  apiSecurityHandlers.onSessionExpired = onSessionExpired || null;
}

/**
 * Retrieves and caches a fresh CSRF token from GET /api/auth/csrf-token.
 */
export async function ensureCsrfToken(forceRefresh = false) {
  if (inMemoryCsrfToken && !forceRefresh) {
    return inMemoryCsrfToken;
  }

  if (!pendingCsrfRequest || forceRefresh) {
    pendingCsrfRequest = apiClient
      .get("/api/auth/csrf-token")
      .then((response) => {
        const token = response.data?.csrfToken || null;
        if (token) {
          inMemoryCsrfToken = token;
        }
        return inMemoryCsrfToken;
      })
      .finally(() => {
        pendingCsrfRequest = null;
      });
  }

  return pendingCsrfRequest;
}

apiClient.interceptors.request.use(async (config) => {
  config.headers = config.headers || {};

  if (inMemoryUnlockToken) {
    config.headers["X-App-Unlock-Token"] = inMemoryUnlockToken;
  }

  const method = String(config.method || "get").toLowerCase();
  if (MUTATING_METHODS.has(method)) {
    const token = await ensureCsrfToken();
    if (token) {
      config.headers["X-CSRF-Token"] = token;
    }
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => {
    if (response.data?.csrfToken) {
      setCsrfToken(response.data.csrfToken);
    }
    return response;
  },
  async (error) => {
    const originalConfig = error.config;
    const responseStatus = error.response?.status;
    const responseCode = error.response?.data?.code;

    if (responseStatus === 401 && responseCode === "APP_LOCK_REQUIRED") {
      clearAppUnlockToken();
      apiSecurityHandlers.onAppLockRequired?.(error.response.data);
      return Promise.reject(error);
    }

    if (
      responseStatus === 401 &&
      (responseCode === "UNAUTHENTICATED" ||
        responseCode === "SESSION_INVALIDATED") &&
      !String(originalConfig?.url || "").includes("/api/auth/me")
    ) {
      clearAppUnlockToken();
      apiSecurityHandlers.onSessionExpired?.(error.response.data);
      return Promise.reject(error);
    }

    const isCsrfError =
      responseStatus === 403 && responseCode === "EBADCSRFTOKEN";

    if (isCsrfError && originalConfig && !originalConfig._csrfRetried) {
      originalConfig._csrfRetried = true;
      const freshToken = await ensureCsrfToken(true);
      if (freshToken) {
        originalConfig.headers = originalConfig.headers || {};
        originalConfig.headers["X-CSRF-Token"] = freshToken;
        return apiClient.request(originalConfig);
      }
    }

    return Promise.reject(error);
  }
);

/**
 * Extracts a safe, user-facing error structure from an Axios error without
 * leaking raw stack traces or internal infrastructure errors.
 */
export function extractApiError(
  error,
  fallbackMessage = "Something went wrong. Please try again."
) {
  if (!error.response) {
    const isTimeout = error.code === "ECONNABORTED";
    return {
      message: isTimeout
        ? "The request timed out waiting for the server (email delivery may be slow). Please try again."
        : `Unable to reach the authentication server at ${apiBaseUrl}. Verify the backend is running.`,
      code: isTimeout ? "REQUEST_TIMEOUT" : "NETWORK_ERROR",
      status: 0,
      fieldErrors: {},
    };
  }

  const { status, data } = error.response;
  return {
    message: data?.message || fallbackMessage,
    code: data?.code || "API_ERROR",
    status,
    fieldErrors:
      data?.errors && typeof data.errors === "object" ? data.errors : {},
  };
}

export { apiBaseUrl };
export default apiClient;
