import { AppError } from "../utils/AppError.js";

/**
 * Runs a synchronous body validator function and forwards field-level errors
 * into the centralized Express error handler.
 *
 * @param {(body: Record<string, unknown>) => Record<string, string>} validator
 */
export function validateBody(validator) {
  return function validateRequestMiddleware(req, _res, next) {
    const body =
      req.body && typeof req.body === "object" && !Array.isArray(req.body)
        ? req.body
        : {};

    const errors = validator(body);
    if (errors && Object.keys(errors).length > 0) {
      const firstMessage = Object.values(errors)[0];
      return next(
        new AppError(firstMessage, 400, {
          code: "VALIDATION_ERROR",
          errors,
        })
      );
    }

    return next();
  };
}
