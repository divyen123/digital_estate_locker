import axios from "axios";

const apiBaseUrl = (
  import.meta.env.VITE_API_URL || "http://localhost:5000"
).replace(/\/$/, "");

/**
 * Shared Axios instance configured for the Digital Estate Planner backend.
 * Reads only the public VITE_API_URL environment variable.
 */
const apiClient = axios.create({
  baseURL: apiBaseUrl,
  timeout: 6000,
  headers: {
    "Content-Type": "application/json",
  },
});

export { apiBaseUrl };
export default apiClient;
