import cookieParser from "cookie-parser";
import cors from "cors";
import express from "express";
import session from "express-session";
import helmet from "helmet";
import morgan from "morgan";
import { getAllowedOrigins, getSecurityConfig } from "./config/security.js";
import { createAppLockController } from "./controllers/appLockController.js";
import { createAuthController } from "./controllers/authController.js";
import { createSecurityController } from "./controllers/securityController.js";
import {
  createCsrfProtection,
  validateOrigin,
} from "./middleware/csrfMiddleware.js";
import { errorHandler } from "./middleware/errorHandler.js";
import { notFound } from "./middleware/notFound.js";
import { createRateLimiters } from "./middleware/rateLimiters.js";
import { requireAppUnlock } from "./middleware/requireAppUnlock.js";
import { createRequireAuth } from "./middleware/requireAuth.js";
import { createAppLockRoutes } from "./routes/appLockRoutes.js";
import { createAuthRoutes } from "./routes/authRoutes.js";
import healthRoutes from "./routes/healthRoutes.js";
import { createSecurityRoutes } from "./routes/securityRoutes.js";
import { AppError } from "./utils/AppError.js";

/**
 * Constructs and configures the Express application with security headers,
 * origin-restricted credentialed CORS, MongoDB-backed sessions, CSRF protection,
 * rate limiters, and Phase 1–2 API routes.
 *
 * @param {{ sessionStore?: session.Store | null, rateLimitOverrides?: Record<string, number> }} [options]
 */
export function createApp({ sessionStore = null, rateLimitOverrides = {} } = {}) {
  const app = express();
  const securityConfig = getSecurityConfig();

  if (securityConfig.isProduction) {
    app.set("trust proxy", 1);
  }

  // Security headers
  app.use(
    helmet({
      crossOriginResourcePolicy: { policy: "same-site" },
    })
  );

  // Origin-restricted credentialed CORS (never wildcard with credentials)
  app.use(
    cors({
      origin(origin, callback) {
        if (!origin) {
          return callback(null, true);
        }

        const normalizedOrigin = origin.replace(/\/$/, "");
        if (getAllowedOrigins().includes(normalizedOrigin)) {
          return callback(null, true);
        }

        return callback(
          new AppError(`Origin ${origin} is not allowed by CORS`, 403, {
            code: "CORS_NOT_ALLOWED",
          })
        );
      },
      credentials: true,
      methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
      allowedHeaders: ["Content-Type", "X-CSRF-Token", "X-App-Unlock-Token"],
    })
  );

  // Development request logging (never logs bodies, passwords, OTPs, or cookies)
  if (process.env.NODE_ENV === "development") {
    app.use(morgan("dev"));
  }

  app.use(express.json({ limit: "1mb" }));
  app.use(cookieParser());
  app.use(validateOrigin);

  // Mount MongoDB-backed session middleware when sessionStore is provided
  if (sessionStore) {
    app.use(
      session({
        name: securityConfig.cookieNames.session,
        secret: securityConfig.sessionSecret,
        store: sessionStore,
        resave: false,
        saveUninitialized: false,
        rolling: false,
        cookie: {
          ...securityConfig.baseCookieOptions,
          maxAge: securityConfig.sessionMaxAge,
        },
      })
    );
  }

  const { doubleCsrfProtection, issueCsrfToken } =
    createCsrfProtection(securityConfig);
  const rateLimiters = createRateLimiters(rateLimitOverrides);
  const requireAuth = createRequireAuth(securityConfig);

  const authController = createAuthController({
    securityConfig,
    issueCsrfToken,
  });
  const securityController = createSecurityController({
    securityConfig,
    issueCsrfToken,
  });
  const appLockController = createAppLockController({
    securityConfig,
  });

  // Phase 1 health routes
  app.use("/api/health", healthRoutes);

  // Phase 2 authentication & account security routes
  app.use(
    "/api/auth",
    createAuthRoutes({
      controller: authController,
      requireAuth,
      csrfProtection: doubleCsrfProtection,
      rateLimiters,
    })
  );

  app.use(
    "/api/security",
    createSecurityRoutes({
      controller: securityController,
      requireAuth,
      requireAppUnlock,
      csrfProtection: doubleCsrfProtection,
      rateLimiters,
    })
  );

  // Phase 3 App Lock, passkeys, and PIN protection routes
  app.use(
    "/api/app-lock",
    createAppLockRoutes({
      controller: appLockController,
      requireAuth,
      requireAppUnlock,
      csrfProtection: doubleCsrfProtection,
      rateLimiters,
    })
  );

  // 404 fallback and centralized error handler
  app.use(notFound);
  app.use(errorHandler);

  return app;
}

export default createApp;
