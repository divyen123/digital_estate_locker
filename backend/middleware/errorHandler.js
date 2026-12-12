/**
 * Centralized Express error-handling middleware.
 * Normalizes operational errors, CSRF failures, and Mongoose errors while
 * masking stack traces and internal database details in production.
 */
export function errorHandler(err, _req, res, _next) {
  let statusCode =
    err.statusCode && Number.isInteger(err.statusCode)
      ? err.statusCode
      : err.status && Number.isInteger(err.status)
        ? err.status
        : res.statusCode >= 400
          ? res.statusCode
          : 500;

  let message = err.message || "Internal server error";
  let code = err.code;
  let errors = err.errors;

  if (err.type === "entity.parse.failed") {
    statusCode = 400;
    code = "INVALID_JSON";
    message = "Malformed JSON request payload.";
  } else if (err.name === "ValidationError" && err.errors) {
    statusCode = 400;
    code = "VALIDATION_ERROR";
    errors = Object.fromEntries(
      Object.entries(err.errors).map(([field, detail]) => [
        field,
        detail?.message || "Invalid value",
      ])
    );
    message = Object.values(errors)[0] || "Validation failed.";
  } else if (err.name === "CastError") {
    statusCode = 400;
    code = "INVALID_IDENTIFIER";
    message = "Invalid identifier format.";
  } else if (err.code === "EBADCSRFTOKEN") {
    statusCode = 403;
    code = "EBADCSRFTOKEN";
    message = "Invalid or missing CSRF token. Refresh and try again.";
  } else if (err.name === "MulterError") {
    if (err.code === "LIMIT_FILE_SIZE") {
      statusCode = 413;
      code = "FILE_TOO_LARGE";
      message = "Uploaded encrypted file exceeds the maximum allowed size limit.";
    } else {
      statusCode = 400;
      code = "FILE_UPLOAD_ERROR";
      message = "Invalid encrypted file upload payload.";
    }
  }

  if (process.env.NODE_ENV === "production" && statusCode >= 500) {
    message = "Internal server error";
  }

  const responseBody = {
    success: false,
    message,
  };

  if (code) {
    responseBody.code = code;
  }

  if (errors && typeof errors === "object" && Object.keys(errors).length > 0) {
    responseBody.errors = errors;
  }

  if (process.env.NODE_ENV === "development" && err.stack && statusCode >= 500) {
    responseBody.stack = err.stack;
  }

  res.status(statusCode).json(responseBody);
}
