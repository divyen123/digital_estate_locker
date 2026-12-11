import { getDatabaseStatus } from "../config/db.js";

/**
 * GET /api/health
 * Confirms that the Express API process is up and reachable.
 */
export function getApiHealth(_req, res) {
  res.status(200).json({
    success: true,
    message: "Digital Estate Planner API is running",
  });
}

/**
 * GET /api/health/database
 * Reports live MongoDB connection status using Mongoose readyState.
 */
export function getDatabaseHealth(_req, res) {
  const { connected } = getDatabaseStatus();

  if (!connected) {
    return res.status(503).json({
      success: false,
      database: "disconnected",
      message: "MongoDB is not connected",
    });
  }

  return res.status(200).json({
    success: true,
    database: "connected",
  });
}
