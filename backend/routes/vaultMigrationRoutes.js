import { Router } from "express";
import multer from "multer";
import { validateBody } from "../middleware/validateRequest.js";
import {
  validateMigrationCommitBody,
  validateMigrationConfirmBody,
  validateMigrationPrepareBody,
} from "../utils/vaultValidators.js";

export function createVaultMigrationRoutes({
  controller,
  securityConfig,
  requireAuth,
  requireVaultUnlock,
  csrfProtection,
  rateLimiters,
}) {
  const router = Router();

  const encryptedUpload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: securityConfig.vault.maxEncryptedFileBytes,
      files: 1,
      fields: 12,
      fieldSize: 16 * 1024,
    },
  });

  router.use(requireAuth);
  router.use(requireVaultUnlock);

  router.get(
    "/status",
    rateLimiters.vaultLimiter,
    controller.getMigrationStatus
  );

  router.post(
    "/assets/:assetId/prepare",
    rateLimiters.vaultLimiter,
    csrfProtection,
    validateBody(validateMigrationPrepareBody),
    controller.prepareAssetMigration
  );

  router.post(
    "/assets/:assetId/stage-file/:fileId",
    rateLimiters.vaultUploadLimiter,
    csrfProtection,
    encryptedUpload.single("encryptedFile"),
    controller.stageFileMigration
  );

  router.post(
    "/assets/:assetId/commit",
    rateLimiters.vaultLimiter,
    csrfProtection,
    validateBody(validateMigrationCommitBody),
    controller.commitAssetMigration
  );

  router.post(
    "/assets/:assetId/confirm",
    rateLimiters.vaultLimiter,
    csrfProtection,
    validateBody(validateMigrationConfirmBody),
    controller.confirmAssetMigration
  );

  router.post(
    "/assets/:assetId/rollback",
    rateLimiters.vaultLimiter,
    csrfProtection,
    validateBody(validateMigrationConfirmBody),
    controller.rollbackAssetMigration
  );

  return router;
}
