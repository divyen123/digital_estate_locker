/**
 * Handles requests to undefined API routes by forwarding a structured 404 error
 * into the centralized Express error pipeline.
 */
export function notFound(req, _res, next) {
  const error = new Error(`Route not found: ${req.method} ${req.originalUrl}`);
  error.statusCode = 404;
  next(error);
}
