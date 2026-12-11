import { getDatabaseStatus } from "../config/db.js";
import { AppError } from "../utils/AppError.js";

/**
 * Ensures MongoDB is connected before running database-dependent
 * authentication or session operations (never falls back to MemoryStore).
 */
export function requireDatabase(_req, _res, next) {
  const { connected } = getDatabaseStatus();
  if (!connected) {
    return next(
      new AppError(
        "Database connection is unavailable. Please verify MongoDB is running.",
        503,
        { code: "DATABASE_UNAVAILABLE" }
      )
    );
  }
  return next();
}
