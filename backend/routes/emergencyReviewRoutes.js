import { Router } from "express";
import { requireRecentAuth } from "../middleware/requireRecentAuth.js";
import { validateBody } from "../middleware/validateRequest.js";
import {
  validateCancelReviewBody,
  validateRespondReviewBody,
} from "../utils/phase6Validators.js";

export function createEmergencyReviewRoutes({
  controller,
  requireAuth,
  requireAppUnlock,
  csrfProtection,
  rateLimiters,
}) {
  const router = Router();

  router.use(requireAuth);

  router.get(
    "/",
    rateLimiters.emergencyReviewLimiter,
    requireAppUnlock,
    controller.listReviews
  );

  router.get(
    "/:reviewId",
    rateLimiters.emergencyReviewLimiter,
    requireAppUnlock,
    controller.getReviewDetails
  );

  router.post(
    "/:reviewId/cancel",
    rateLimiters.emergencyReviewLimiter,
    csrfProtection,
    requireAppUnlock,
    requireRecentAuth,
    validateBody(validateCancelReviewBody),
    controller.cancelReview
  );

  router.post(
    "/:reviewId/respond",
    rateLimiters.emergencyReviewLimiter,
    csrfProtection,
    requireAppUnlock,
    validateBody(validateRespondReviewBody),
    controller.respondToReview
  );

  return router;
}
