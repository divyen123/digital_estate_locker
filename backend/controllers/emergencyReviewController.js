import EmergencyReview from "../models/EmergencyReview.js";
import EmergencyReviewResponse from "../models/EmergencyReviewResponse.js";
import NotificationDeliveryRecord from "../models/NotificationDeliveryRecord.js";
import TrustedContact from "../models/TrustedContact.js";
import User from "../models/User.js";
import { recordPhase5AuditEvent } from "../services/auditLogService.js";
import {
  cancelActiveEmergencyReview,
  isContactEligibleForEmergencyNotifications,
} from "../services/deadMansSwitchService.js";
import { AppError } from "../utils/AppError.js";
import { isValidObjectId } from "../utils/validators.js";

/**
 * Factory creating controlled Emergency Review inspection, owner cancellation,
 * and eligible trusted-contact acknowledgement handlers.
 * Strictly prohibits returning vault assets, encrypted files, or Shamir shares.
 */
export function createEmergencyReviewController() {
  async function listReviews(req, res, next) {
    try {
      const [ownerReviewDocs, snapshotReviewDocs, activeContactLinks] =
        await Promise.all([
          EmergencyReview.find({ ownerUserId: req.user._id })
            .sort({ initiatedAt: -1 })
            .limit(25),
          EmergencyReview.find({
            "eligibleContactsSnapshot.contactUserId": req.user._id,
          })
            .sort({ initiatedAt: -1 })
            .limit(25),
          TrustedContact.find({
            contactUserId: req.user._id,
            status: "active",
          }),
        ]);

      const activeContactById = new Map(
        activeContactLinks.map((c) => [String(c._id), c])
      );

      const authorizedContactDocs = snapshotReviewDocs.filter((review) => {
        if (String(review.ownerUserId) === String(req.user._id)) {
          return false;
        }
        const entry = (review.eligibleContactsSnapshot || []).find(
          (item) => String(item.contactUserId) === String(req.user._id)
        );
        if (!entry) return false;
        const link = activeContactById.get(String(entry.trustedContactId));
        return Boolean(link && isContactEligibleForEmergencyNotifications(link));
      });

      const ownerIds = authorizedContactDocs.map((r) => r.ownerUserId);
      const reviewIds = authorizedContactDocs.map((r) => r._id);

      const [owners, responses] = await Promise.all([
        ownerIds.length > 0
          ? User.find({ _id: { $in: ownerIds } }).select("name")
          : [],
        reviewIds.length > 0
          ? EmergencyReviewResponse.find({
              emergencyReviewId: { $in: reviewIds },
              responderUserId: req.user._id,
            })
          : [],
      ]);

      const ownerNameById = new Map(owners.map((u) => [String(u._id), u.name]));
      const myResponseByReviewId = new Map(
        responses.map((r) => [String(r.emergencyReviewId), r.toSafeObject()])
      );

      return res.status(200).json({
        success: true,
        ownerReviews: ownerReviewDocs.map((r) => r.toOwnerObject()),
        contactReviews: authorizedContactDocs.map((r) => {
          const contactEntry = r.eligibleContactsSnapshot.find(
            (item) => String(item.contactUserId) === String(req.user._id)
          );
          return r.toContactObject({
            ownerName: ownerNameById.get(String(r.ownerUserId)) || "Estate Owner",
            contactEntry,
            myResponse: myResponseByReviewId.get(String(r._id)) || null,
          });
        }),
        vaultAccessGranted: false,
        sharesReleased: false,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function getReviewDetails(req, res, next) {
    try {
      const { reviewId } = req.params;
      if (!isValidObjectId(reviewId)) {
        return next(
          new AppError("Invalid emergency review identifier.", 400, {
            code: "INVALID_REVIEW_ID",
          })
        );
      }

      const review = await EmergencyReview.findById(reviewId);
      if (!review) {
        return next(
          new AppError("Emergency review not found.", 404, {
            code: "REVIEW_NOT_FOUND",
          })
        );
      }

      if (String(review.ownerUserId) === String(req.user._id)) {
        const [notifications, responseDocs] = await Promise.all([
          NotificationDeliveryRecord.find({
            ownerUserId: req.user._id,
            relatedReviewId: review._id,
          }).sort({ createdAt: -1 }),
          EmergencyReviewResponse.find({
            emergencyReviewId: review._id,
            ownerUserId: req.user._id,
          }).sort({ respondedAt: -1 }),
        ]);

        const contactSnapshotById = new Map(
          (review.eligibleContactsSnapshot || []).map((c) => [
            String(c.trustedContactId),
            c,
          ])
        );

        return res.status(200).json({
          success: true,
          review: review.toOwnerObject(),
          notifications: notifications.map((n) => n.toSafeObject()),
          responses: responseDocs.map((resp) => {
            const snap = contactSnapshotById.get(String(resp.trustedContactId));
            return {
              ...resp.toSafeObject(),
              contactDisplayName: snap?.displayName || "Trusted Contact",
              contactRole: snap?.role || "emergency_contact",
            };
          }),
          vaultAccessGranted: false,
          sharesReleased: false,
        });
      }

      const contactEntry = (review.eligibleContactsSnapshot || []).find(
        (item) => String(item.contactUserId) === String(req.user._id)
      );
      if (!contactEntry) {
        return next(
          new AppError("Emergency review not found.", 404, {
            code: "REVIEW_NOT_FOUND",
          })
        );
      }

      const contactLink = await TrustedContact.findOne({
        _id: contactEntry.trustedContactId,
        ownerUserId: review.ownerUserId,
        contactUserId: req.user._id,
        status: "active",
      });

      if (
        !contactLink ||
        !isContactEligibleForEmergencyNotifications(contactLink)
      ) {
        return next(
          new AppError("Emergency review not found.", 404, {
            code: "REVIEW_NOT_FOUND",
          })
        );
      }

      const [ownerUser, myResponse] = await Promise.all([
        User.findById(review.ownerUserId).select("name"),
        EmergencyReviewResponse.findOne({
          emergencyReviewId: review._id,
          responderUserId: req.user._id,
        }),
      ]);

      return res.status(200).json({
        success: true,
        review: review.toContactObject({
          ownerName: ownerUser?.name || "Estate Owner",
          contactEntry,
          myResponse: myResponse ? myResponse.toSafeObject() : null,
        }),
        vaultAccessGranted: false,
        sharesReleased: false,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function cancelReview(req, res, next) {
    try {
      const { reviewId } = req.params;
      if (!isValidObjectId(reviewId)) {
        return next(
          new AppError("Invalid emergency review identifier.", 400, {
            code: "INVALID_REVIEW_ID",
          })
        );
      }

      const reviewCheck = await EmergencyReview.findById(reviewId);
      if (!reviewCheck) {
        return next(
          new AppError("Emergency review not found.", 404, {
            code: "REVIEW_NOT_FOUND",
          })
        );
      }

      if (String(reviewCheck.ownerUserId) !== String(req.user._id)) {
        const isListedContact = (
          reviewCheck.eligibleContactsSnapshot || []
        ).some((item) => String(item.contactUserId) === String(req.user._id));
        if (isListedContact) {
          return next(
            new AppError(
              "Only the estate owner can cancel an active emergency review.",
              403,
              { code: "OWNER_ONLY_ACTION" }
            )
          );
        }
        return next(
          new AppError("Emergency review not found.", 404, {
            code: "REVIEW_NOT_FOUND",
          })
        );
      }

      const result = await cancelActiveEmergencyReview({
        reviewId,
        ownerUserId: req.user._id,
        reason:
          req.body?.reason?.trim() ||
          "Cancelled directly by verified account owner.",
        now: new Date(),
      });

      return res.status(200).json({
        success: true,
        message:
          "Emergency review cancelled. Informed contacts have been notified and your schedule has reset.",
        review: result.review.toOwnerObject(),
        configuration: result.config.toSafeObject(),
        cancellationNoticesSent: result.cancellationNoticesSent,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function respondToReview(req, res, next) {
    try {
      const { reviewId } = req.params;
      if (!isValidObjectId(reviewId)) {
        return next(
          new AppError("Invalid emergency review identifier.", 400, {
            code: "INVALID_REVIEW_ID",
          })
        );
      }

      const review = await EmergencyReview.findById(reviewId);
      if (!review) {
        return next(
          new AppError("Emergency review not found.", 404, {
            code: "REVIEW_NOT_FOUND",
          })
        );
      }

      if (String(review.ownerUserId) === String(req.user._id)) {
        return next(
          new AppError(
            "Account owners must use check-in or cancel controls rather than contact acknowledgement.",
            403,
            { code: "CONTACT_ONLY_ACTION" }
          )
        );
      }

      const contactEntry = (review.eligibleContactsSnapshot || []).find(
        (item) => String(item.contactUserId) === String(req.user._id)
      );
      if (!contactEntry) {
        return next(
          new AppError("Emergency review not found.", 404, {
            code: "REVIEW_NOT_FOUND",
          })
        );
      }

      const contactLink = await TrustedContact.findOne({
        _id: contactEntry.trustedContactId,
        ownerUserId: review.ownerUserId,
        contactUserId: req.user._id,
        status: "active",
      });

      if (
        !contactLink ||
        !isContactEligibleForEmergencyNotifications(contactLink)
      ) {
        return next(
          new AppError(
            "You are not an active authorized emergency-notification contact for this review.",
            403,
            { code: "CONTACT_NOT_ELIGIBLE" }
          )
        );
      }

      if (review.status !== "pending_emergency_review") {
        return next(
          new AppError(
            `This emergency review is ${review.status} and no longer accepts contact responses.`,
            409,
            { code: "REVIEW_NOT_ACTIVE" }
          )
        );
      }

      const now = new Date();
      const responseDoc = await EmergencyReviewResponse.findOneAndUpdate(
        {
          emergencyReviewId: review._id,
          responderUserId: req.user._id,
        },
        {
          $set: {
            ownerUserId: review.ownerUserId,
            trustedContactId: contactLink._id,
            responseType: req.body.responseType,
            note: (req.body.note || "").trim(),
            respondedAt: now,
          },
        },
        {
          upsert: true,
          returnDocument: "after",
          setDefaultsOnInsert: true,
        }
      );

      await recordPhase5AuditEvent({
        ownerUserId: review.ownerUserId,
        actorUserId: req.user._id,
        actorRole: "contact",
        eventType: "EMERGENCY_CONTACT_ACKNOWLEDGED",
        targetContactId: contactLink._id,
        targetReviewId: review._id,
        outcome: "success",
        details: `${contactLink.displayName} submitted emergency review response (${req.body.responseType}).`,
      });

      return res.status(200).json({
        success: true,
        message:
          "Emergency review acknowledgement recorded. Vault assets and Shamir shares remain sealed.",
        response: responseDoc.toSafeObject(),
        vaultAccessGranted: false,
        sharesReleased: false,
      });
    } catch (error) {
      return next(error);
    }
  }

  return {
    listReviews,
    getReviewDetails,
    cancelReview,
    respondToReview,
  };
}
