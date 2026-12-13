import cookieParser from "cookie-parser";
import cors from "cors";
import express from "express";
import session from "express-session";
import helmet from "helmet";
import morgan from "morgan";
import { getAllowedOrigins, getSecurityConfig } from "./config/security.js";
import { createAppLockController } from "./controllers/appLockController.js";
import { createAssetController } from "./controllers/assetController.js";
import { createAuthController } from "./controllers/authController.js";
import { createDeadMansSwitchController } from "./controllers/deadMansSwitchController.js";
import { createEmergencyAccessController } from "./controllers/emergencyAccessController.js";
import { createEmergencyReviewController } from "./controllers/emergencyReviewController.js";
import { createRecipientKeyController } from "./controllers/recipientKeyController.js";
import { createRecoveryController } from "./controllers/recoveryController.js";
import { createSecurityController } from "./controllers/securityController.js";
import { createTrustedContactController } from "./controllers/trustedContactController.js";
import { createVaultController } from "./controllers/vaultController.js";
import { createVaultMigrationController } from "./controllers/vaultMigrationController.js";
import {
  createCsrfProtection,
  validateOrigin,
} from "./middleware/csrfMiddleware.js";
import { errorHandler } from "./middleware/errorHandler.js";
import { notFound } from "./middleware/notFound.js";
import { createRateLimiters } from "./middleware/rateLimiters.js";
import {
  requireAppUnlock,
  requireVaultUnlock,
} from "./middleware/requireAppUnlock.js";
import { createRequireAuth } from "./middleware/requireAuth.js";
import { createAppLockRoutes } from "./routes/appLockRoutes.js";
import { createAssetRoutes } from "./routes/assetRoutes.js";
import { createAuthRoutes } from "./routes/authRoutes.js";
import { createDeadMansSwitchRoutes } from "./routes/deadMansSwitchRoutes.js";
import { createEmergencyAccessRoutes } from "./routes/emergencyAccessRoutes.js";
import { createEmergencyReviewRoutes } from "./routes/emergencyReviewRoutes.js";
import healthRoutes from "./routes/healthRoutes.js";
import { createRecipientKeyRoutes } from "./routes/recipientKeyRoutes.js";
import { createRecoveryRoutes } from "./routes/recoveryRoutes.js";
import { createSecurityRoutes } from "./routes/securityRoutes.js";
import { createTrustedContactRoutes } from "./routes/trustedContactRoutes.js";
import { createVaultMigrationRoutes } from "./routes/vaultMigrationRoutes.js";
import { createVaultRoutes } from "./routes/vaultRoutes.js";
import { createLocalVaultStorage } from "./services/vaultStorageService.js";
import { AppError } from "./utils/AppError.js";

/**
 * Constructs and configures the Express application with security headers,
 * origin-restricted credentialed CORS, MongoDB-backed sessions, CSRF protection,
 * rate limiters, and Phase 1–4 API routes.
 *
 * @param {{ sessionStore?: session.Store | null, rateLimitOverrides?: Record<string, number>, vaultStorage?: ReturnType<typeof createLocalVaultStorage> }} [options]
 */
export function createApp({
  sessionStore = null,
  rateLimitOverrides = {},
  vaultStorage = null,
} = {}) {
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
      exposedHeaders: [
        "X-File-Encryption-IV",
        "X-File-Name-IV",
        "X-Encrypted-File-Name",
        "X-File-Mime-Type",
        "X-Encryption-Version",
      ],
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
  const activeVaultStorage =
    vaultStorage || createLocalVaultStorage(securityConfig.vault.storageDir);
  const vaultController = createVaultController();
  const vaultMigrationController = createVaultMigrationController({
    securityConfig,
    vaultStorage: activeVaultStorage,
  });
  const assetController = createAssetController({
    securityConfig,
    vaultStorage: activeVaultStorage,
  });
  const trustedContactController = createTrustedContactController({
    securityConfig,
  });
  const recipientKeyController = createRecipientKeyController();
  const recoveryController = createRecoveryController({
    securityConfig,
  });
  const deadMansSwitchController = createDeadMansSwitchController();
  const emergencyReviewController = createEmergencyReviewController();
  const emergencyAccessController = createEmergencyAccessController({
    vaultStorage: activeVaultStorage,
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

  // Phase 4 & 7 encrypted Digital Asset Vault & migration routes
  app.use(
    "/api/vault/migration",
    createVaultMigrationRoutes({
      controller: vaultMigrationController,
      securityConfig,
      requireAuth,
      requireVaultUnlock,
      csrfProtection: doubleCsrfProtection,
      rateLimiters,
    })
  );

  app.use(
    "/api/vault",
    createVaultRoutes({
      controller: vaultController,
      requireAuth,
      requireAppUnlock,
      requireVaultUnlock,
      csrfProtection: doubleCsrfProtection,
      rateLimiters,
    })
  );

  app.use(
    "/api/assets",
    createAssetRoutes({
      controller: assetController,
      securityConfig,
      requireAuth,
      requireVaultUnlock,
      csrfProtection: doubleCsrfProtection,
      rateLimiters,
    })
  );

  // Phase 5 Trusted Contacts, Recipient Public Keys, and Shamir Recovery Share Sets
  app.use(
    "/api/trusted-contacts",
    createTrustedContactRoutes({
      controller: trustedContactController,
      requireAuth,
      requireAppUnlock,
      requireVaultUnlock,
      csrfProtection: doubleCsrfProtection,
      rateLimiters,
    })
  );

  app.use(
    "/api/keys",
    createRecipientKeyRoutes({
      controller: recipientKeyController,
      requireAuth,
      requireAppUnlock,
      requireVaultUnlock,
      csrfProtection: doubleCsrfProtection,
      rateLimiters,
    })
  );

  app.use(
    "/api/recovery",
    createRecoveryRoutes({
      controller: recoveryController,
      requireAuth,
      requireAppUnlock,
      requireVaultUnlock,
      csrfProtection: doubleCsrfProtection,
      rateLimiters,
    })
  );

  // Phase 6 Dead-Man's Switch, Check-ins, and Controlled Emergency Reviews
  app.use(
    "/api/dead-mans-switch",
    createDeadMansSwitchRoutes({
      controller: deadMansSwitchController,
      requireAuth,
      requireAppUnlock,
      csrfProtection: doubleCsrfProtection,
      rateLimiters,
    })
  );

  app.use(
    "/api/emergency-reviews",
    createEmergencyReviewRoutes({
      controller: emergencyReviewController,
      requireAuth,
      requireAppUnlock,
      csrfProtection: doubleCsrfProtection,
      rateLimiters,
    })
  );

  // Phase 7 Emergency Access Policy, Verification, Multi-Party Approval, and Controlled Recovery
  app.use(
    "/api/emergency-access",
    createEmergencyAccessRoutes({
      controller: emergencyAccessController,
      requireAuth,
      requireAppUnlock,
      requireVaultUnlock,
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
