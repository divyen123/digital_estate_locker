/**
 * Structured operational error carrying HTTP status code and optional
 * client-safe validation details without exposing internal stack traces.
 */
export class AppError extends Error {
  /**
   * @param {string} message
   * @param {number} [statusCode=500]
   * @param {{ code?: string, errors?: Record<string, string> }} [options]
   */
  constructor(message, statusCode = 500, options = {}) {
    super(message);
    this.name = "AppError";
    this.statusCode = statusCode;
    if (options.code) {
      this.code = options.code;
    }
    if (options.errors) {
      this.errors = options.errors;
    }
    Error.captureStackTrace?.(this, AppError);
  }
}
