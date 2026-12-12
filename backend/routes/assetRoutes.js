import { Router } from "express";
import multer from "multer";
import { validateBody } from "../middleware/validateRequest.js";
import {
  validateCreateAssetBody,
  validateUpdateAssetBody,
} from "../utils/vaultValidators.js";

export function createAssetRoutes({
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

  // Strict Phase 2 auth + Phase 3 App Lock (must be configured & unlocked) on every asset route
  router.use(requireAuth);
  router.use(requireVaultUnlock);

  router.post(
    "/prepare",
    rateLimiters.vaultLimiter,
    csrfProtection,
    controller.prepareAsset
  );

  router.post(
    "/",
    rateLimiters.vaultLimiter,
    csrfProtection,
    validateBody(validateCreateAssetBody),
    controller.createAsset
  );

  router.get("/", rateLimiters.vaultLimiter, controller.listAssets);
  router.get("/:assetId", rateLimiters.vaultLimiter, controller.getAsset);

  router.put(
    "/:assetId",
    rateLimiters.vaultLimiter,
    csrfProtection,
    validateBody(validateUpdateAssetBody),
    controller.updateAsset
  );

  router.delete(
    "/:assetId",
    rateLimiters.vaultLimiter,
    csrfProtection,
    controller.deleteAsset
  );

  router.post(
    "/:assetId/files/prepare",
    rateLimiters.vaultLimiter,
    csrfProtection,
    controller.prepareFileUpload
  );

  router.post(
    "/:assetId/files",
    rateLimiters.vaultUploadLimiter,
    csrfProtection,
    encryptedUpload.single("encryptedFile"),
    controller.uploadEncryptedFile
  );

  router.get(
    "/:assetId/files/:fileId",
    rateLimiters.vaultLimiter,
    controller.downloadEncryptedFile
  );

  router.delete(
    "/:assetId/files/:fileId",
    rateLimiters.vaultLimiter,
    csrfProtection,
    controller.deleteEncryptedFile
  );

  return router;
}
