import apiClient from "./api";

/**
 * Verifies Express API availability via GET /api/health.
 *
 * @param {AbortSignal} [signal]
 * @returns {Promise<{ success: boolean, message: string }>}
 */
export async function fetchApiHealth(signal) {
  const response = await apiClient.get("/api/health", { signal });
  return response.data;
}

/**
 * Checks MongoDB connectivity via GET /api/health/database.
 * Captures expected 503 responses so the UI renders actual disconnected status.
 *
 * @param {AbortSignal} [signal]
 * @returns {Promise<{ httpStatus: number, success: boolean, database: string, message?: string }>}
 */
export async function fetchDatabaseHealth(signal) {
  try {
    const response = await apiClient.get("/api/health/database", { signal });
    return {
      httpStatus: response.status,
      ...response.data,
    };
  } catch (error) {
    if (error.response?.data) {
      return {
        httpStatus: error.response.status,
        ...error.response.data,
      };
    }
    throw error;
  }
}
