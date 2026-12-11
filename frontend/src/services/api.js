import axios from "axios";

const apiBaseUrl = (
  import.meta.env.VITE_API_URL || "http://localhost:5000"
).replace(/\/$/, "");

const MUTATING_METHODS = new Set(["post", "put", "patch", "delete"]);

// In-memory CSRF token store (never persisted to localStorage or sessionStorage)
let inMemoryCsrfToken = null;
let pendingCsrfRequest = null;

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
  const method = String(config.method || "get").toLowerCase();
  if (MUTATING_METHODS.has(method)) {
    const token = await ensureCsrfToken();
    if (token) {
      config.headers = config.headers || {};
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
    const isCsrfError =
      error.response?.status === 403 &&
      error.response?.data?.code === "EBADCSRFTOKEN";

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
