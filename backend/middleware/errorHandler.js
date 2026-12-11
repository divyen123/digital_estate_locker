/**
 * Centralized Express error-handling middleware.
 * Masks internal stack traces in production to prevent information leakage.
 */
export function errorHandler(err, _req, res, _next) {
  const statusCode =
    err.statusCode && Number.isInteger(err.statusCode)
      ? err.statusCode
      : res.statusCode >= 400
        ? res.statusCode
        : 500;

  const responseBody = {
    success: false,
    message: err.message || "Internal server error",
  };

  if (process.env.NODE_ENV === "development" && err.stack) {
    responseBody.stack = err.stack;
  }

  res.status(statusCode).json(responseBody);
}
