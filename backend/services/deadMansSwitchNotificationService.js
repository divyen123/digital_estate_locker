import DeadMansSwitchConfiguration from "../models/DeadMansSwitchConfiguration.js";
import EmergencyReview from "../models/EmergencyReview.js";
import MissedCheckInEvent from "../models/MissedCheckInEvent.js";
import NotificationDeliveryRecord from "../models/NotificationDeliveryRecord.js";
import TrustedContact from "../models/TrustedContact.js";
import User from "../models/User.js";
import { recordPhase5AuditEvent } from "./auditLogService.js";
import {
  sendContactEmergencyReviewNoticeEmail,
  sendContactReviewCancelledNoticeEmail,
  sendGracePeriodReminderEmail,
  sendMissedCheckInNoticeEmail,
  sendOwnerEmergencyReviewNoticeEmail,
  sendUpcomingCheckInReminderEmail,
} from "./emailService.js";

const RETRY_BASE_DELAY_MS = 60 * 1000;

function extractSafeErrorCode(error) {
  if (error?.code && typeof error.code === "string") {
    return error.code.slice(0, 80);
  }
  return "EMAIL_DELIVERY_FAILED";
}

/**
 * Idempotently creates or checks a NotificationDeliveryRecord by unique `dedupKey`
 * and executes a single delivery attempt while recording safe audit metadata.
 */
export async function deliverTrackedEmail({
  ownerUserId,
  configurationId = null,
  recipientUserId,
  recipientEmail,
  recipientRole,
  trustedContactId = null,
  notificationType,
  dedupKey,
  relatedMissedEventId = null,
  relatedReviewId = null,
  relatedEmergencyRequestId = null,
  targetAuditEventType = null,
  sendFn,
  now = new Date(),
}) {
  let record;
  try {
    record = await NotificationDeliveryRecord.findOneAndUpdate(
      { dedupKey },
      {
        $setOnInsert: {
          ownerUserId,
          configurationId,
          recipientUserId,
          recipientEmail: String(recipientEmail || "").toLowerCase(),
          recipientRole,
          trustedContactId,
          channel: "email",
          notificationType,
          dedupKey,
          relatedMissedEventId,
          relatedReviewId,
          relatedEmergencyRequestId,
          status: "pending",
          attempts: 0,
          maxAttempts: 3,
          nextAttemptAt: now,
        },
      },
      {
        upsert: true,
        returnDocument: "after",
        setDefaultsOnInsert: true,
      }
    );
  } catch (err) {
    if (err?.code === 11000) {
      return { delivered: false, skipped: true, reason: "duplicate" };
    }
    throw err;
  }

  if (!record || record.status !== "pending") {
    return {
      delivered: false,
      skipped: true,
      reason: record?.status || "already_processed",
      record,
    };
  }

  const claimed = await NotificationDeliveryRecord.findOneAndUpdate(
    { _id: record._id, status: "pending", attempts: 0 },
    { $set: { attempts: 1 } },
    { returnDocument: "after" }
  );

  if (!claimed) {
    return { delivered: false, skipped: true, reason: "already_claimed" };
  }

  await recordPhase5AuditEvent({
    ownerUserId,
    actorUserId: ownerUserId,
    actorRole: "system",
    eventType: "REMINDER_SCHEDULED",
    targetContactId: trustedContactId,
    targetMissedCheckInId: relatedMissedEventId,
    targetReviewId: relatedReviewId,
    targetEmergencyRequestId: relatedEmergencyRequestId,
    outcome: "success",
    details: `Scheduled ${notificationType} (${recipientRole}).`,
  }).catch(() => {});

  try {
    await sendFn();

    claimed.status = "sent";
    claimed.sentAt = now;
    claimed.nextAttemptAt = null;
    claimed.lastErrorCode = "";
    await claimed.save();

    const auditType =
      targetAuditEventType ||
      (notificationType === "contact_emergency_review_notice"
        ? "EMERGENCY_CONTACT_NOTIFIED"
        : "REMINDER_DELIVERED");

    await recordPhase5AuditEvent({
      ownerUserId,
      actorUserId: ownerUserId,
      actorRole: "system",
      eventType: auditType,
      targetContactId: trustedContactId,
      targetMissedCheckInId: relatedMissedEventId,
      targetReviewId: relatedReviewId,
      targetEmergencyRequestId: relatedEmergencyRequestId,
      outcome: "success",
      details: `Delivered ${notificationType} to ${claimed.recipientEmail}.`,
    }).catch(() => {});

    return { delivered: true, skipped: false, record: claimed };
  } catch (err) {
    const safeCode = extractSafeErrorCode(err);
    const exhausted = claimed.attempts >= claimed.maxAttempts;
    claimed.status = exhausted ? "exhausted" : "failed";
    claimed.lastErrorCode = safeCode;
    claimed.nextAttemptAt = exhausted
      ? null
      : new Date(now.getTime() + RETRY_BASE_DELAY_MS * claimed.attempts);
    await claimed.save();

    await recordPhase5AuditEvent({
      ownerUserId,
      actorUserId: ownerUserId,
      actorRole: "system",
      eventType: "REMINDER_FAILED",
      targetContactId: trustedContactId,
      targetMissedCheckInId: relatedMissedEventId,
      targetReviewId: relatedReviewId,
      targetEmergencyRequestId: relatedEmergencyRequestId,
      outcome: "rejected",
      details: `Failed ${notificationType} (${safeCode}); attempt ${claimed.attempts}/${claimed.maxAttempts}.`,
    }).catch(() => {});

    return { delivered: false, skipped: false, errorCode: safeCode, record: claimed };
  }
}

export async function suppressPendingNotifications({
  ownerUserId,
  relatedMissedEventId = null,
  relatedReviewId = null,
}) {
  const filter = {
    ownerUserId,
    status: { $in: ["pending", "failed"] },
    notificationType: { $ne: "contact_review_cancelled_notice" },
  };

  if (relatedReviewId) {
    filter.relatedReviewId = relatedReviewId;
  } else if (relatedMissedEventId) {
    filter.relatedMissedEventId = relatedMissedEventId;
  }

  await NotificationDeliveryRecord.updateMany(filter, {
    $set: {
      status: "suppressed_cancelled",
      nextAttemptAt: null,
    },
  });
}

async function isRetryStillValid(record) {
  const config = await DeadMansSwitchConfiguration.findById(
    record.configurationId
  );
  const owner = await User.findById(record.ownerUserId).select(
    "name email emailVerified accountStatus"
  );
  if (!owner || owner.accountStatus !== "active" || !owner.emailVerified) {
    return { valid: false, reason: "owner_inactive" };
  }
  if (!config || !config.notificationPreferences?.email) {
    return { valid: false, reason: "email_disabled" };
  }

  if (record.notificationType === "upcoming_checkin_reminder") {
    if (!config.enabled || config.status !== "active") {
      return { valid: false, reason: "switch_not_active" };
    }
    return { valid: true, config, owner };
  }

  if (
    record.notificationType === "missed_checkin_notice" ||
    record.notificationType === "grace_period_reminder"
  ) {
    if (!config.enabled || config.status !== "grace_period") {
      return { valid: false, reason: "not_in_grace_period" };
    }
    const missed = record.relatedMissedEventId
      ? await MissedCheckInEvent.findById(record.relatedMissedEventId)
      : null;
    if (!missed || missed.status !== "grace_active") {
      return { valid: false, reason: "missed_resolved" };
    }
    return { valid: true, config, owner, missed };
  }

  if (
    record.notificationType === "owner_emergency_review_notice" ||
    record.notificationType === "contact_emergency_review_notice"
  ) {
    const review = record.relatedReviewId
      ? await EmergencyReview.findById(record.relatedReviewId)
      : null;
    if (!review || review.status !== "pending_emergency_review") {
      return { valid: false, reason: "review_cancelled_or_closed" };
    }

    if (record.notificationType === "contact_emergency_review_notice") {
      const contact = record.trustedContactId
        ? await TrustedContact.findById(record.trustedContactId)
        : null;
      const recipient = await User.findById(record.recipientUserId).select(
        "name email emailVerified accountStatus"
      );
      if (
        !contact ||
        contact.status !== "active" ||
        !recipient ||
        recipient.accountStatus !== "active"
      ) {
        return { valid: false, reason: "contact_inactive" };
      }
      return { valid: true, config, owner, review, contact, recipient };
    }
    return { valid: true, config, owner, review };
  }

  if (record.notificationType === "contact_review_cancelled_notice") {
    const review = record.relatedReviewId
      ? await EmergencyReview.findById(record.relatedReviewId)
      : null;
    if (!review || review.status !== "cancelled") {
      return { valid: false, reason: "review_not_cancelled" };
    }
    const recipient = await User.findById(record.recipientUserId).select(
      "name email accountStatus"
    );
    if (!recipient || recipient.accountStatus !== "active") {
      return { valid: false, reason: "recipient_inactive" };
    }
    return { valid: true, config, owner, review, recipient };
  }

  return { valid: false, reason: "unsupported_type" };
}

async function dispatchRetryRecord(record, context, now) {
  const { config, owner, missed, review, contact, recipient } = context;

  switch (record.notificationType) {
    case "upcoming_checkin_reminder": {
      const daysMatch = record.dedupKey.match(/:(\d+)d$/);
      const daysBefore = daysMatch ? Number(daysMatch[1]) : 1;
      await sendUpcomingCheckInReminderEmail({
        to: owner.email,
        ownerName: owner.name,
        dueAt: config.nextCheckInDueAt || now,
        daysBefore,
      });
      break;
    }
    case "missed_checkin_notice":
      await sendMissedCheckInNoticeEmail({
        to: owner.email,
        ownerName: owner.name,
        missedAt: missed.scheduledDeadlineAt,
        graceEndsAt: missed.gracePeriodEndsAt,
        gracePeriodDays: missed.gracePeriodDays,
      });
      break;
    case "grace_period_reminder":
      await sendGracePeriodReminderEmail({
        to: owner.email,
        ownerName: owner.name,
        graceEndsAt: missed.gracePeriodEndsAt,
      });
      break;
    case "owner_emergency_review_notice":
      await sendOwnerEmergencyReviewNoticeEmail({
        to: owner.email,
        ownerName: owner.name,
        initiatedAt: review.initiatedAt,
        notifiedCount: review.notificationsSentCount || 0,
        reviewId: review._id,
      });
      break;
    case "contact_emergency_review_notice":
      await sendContactEmergencyReviewNoticeEmail({
        to: recipient.email,
        contactName: contact.displayName || recipient.name,
        ownerName: owner.name,
        initiatedAt: review.initiatedAt,
        reviewId: review._id,
      });
      break;
    case "contact_review_cancelled_notice":
      await sendContactReviewCancelledNoticeEmail({
        to: recipient.email,
        contactName: recipient.name,
        ownerName: owner.name,
        cancelledAt: review.cancelledAt || now,
        reviewId: review._id,
      });
      break;
    default:
      throw new Error("Unsupported notification retry type");
  }
}

/**
 * Processes bounded pending notification retries safely, suppressing stale alerts
 * whenever a review or missed check-in has since been resolved or cancelled.
 */
export async function processNotificationRetries({
  now = new Date(),
  batchLimit = 50,
} = {}) {
  const dueRetries = await NotificationDeliveryRecord.find({
    status: "failed",
    relatedEmergencyRequestId: null,
    nextAttemptAt: { $lte: now },
  })
    .sort({ nextAttemptAt: 1 })
    .limit(batchLimit);

  let retriedCount = 0;
  let sentCount = 0;
  let suppressedCount = 0;

  for (const row of dueRetries) {
    if (row.attempts >= row.maxAttempts) {
      await NotificationDeliveryRecord.updateOne(
        { _id: row._id, status: "failed" },
        { $set: { status: "exhausted", nextAttemptAt: null } }
      );
      continue;
    }

    const claimed = await NotificationDeliveryRecord.findOneAndUpdate(
      { _id: row._id, status: "failed", nextAttemptAt: { $lte: now } },
      { $set: { status: "pending" }, $inc: { attempts: 1 } },
      { returnDocument: "after" }
    );
    if (!claimed) continue;

    const validity = await isRetryStillValid(claimed);
    if (!validity.valid) {
      claimed.status = "suppressed_cancelled";
      claimed.nextAttemptAt = null;
      await claimed.save();
      suppressedCount += 1;
      continue;
    }

    retriedCount += 1;
    try {
      await dispatchRetryRecord(claimed, validity, now);
      claimed.status = "sent";
      claimed.sentAt = now;
      claimed.nextAttemptAt = null;
      claimed.lastErrorCode = "";
      await claimed.save();
      sentCount += 1;

      await recordPhase5AuditEvent({
        ownerUserId: claimed.ownerUserId,
        actorUserId: claimed.ownerUserId,
        actorRole: "system",
        eventType:
          claimed.notificationType === "contact_emergency_review_notice"
            ? "EMERGENCY_CONTACT_NOTIFIED"
            : "REMINDER_DELIVERED",
        targetContactId: claimed.trustedContactId,
        targetMissedCheckInId: claimed.relatedMissedEventId,
        targetReviewId: claimed.relatedReviewId,
        outcome: "success",
        details: `Retry succeeded for ${claimed.notificationType} (${claimed.recipientEmail}).`,
      }).catch(() => {});
    } catch (err) {
      const safeCode = extractSafeErrorCode(err);
      const exhausted = claimed.attempts >= claimed.maxAttempts;
      claimed.status = exhausted ? "exhausted" : "failed";
      claimed.lastErrorCode = safeCode;
      claimed.nextAttemptAt = exhausted
        ? null
        : new Date(now.getTime() + RETRY_BASE_DELAY_MS * claimed.attempts);
      await claimed.save();

      await recordPhase5AuditEvent({
        ownerUserId: claimed.ownerUserId,
        actorUserId: claimed.ownerUserId,
        actorRole: "system",
        eventType: "REMINDER_FAILED",
        targetContactId: claimed.trustedContactId,
        targetMissedCheckInId: claimed.relatedMissedEventId,
        targetReviewId: claimed.relatedReviewId,
        outcome: "rejected",
        details: `Retry failed for ${claimed.notificationType} (${safeCode}); attempt ${claimed.attempts}/${claimed.maxAttempts}.`,
      }).catch(() => {});
    }
  }

  return { retriedCount, sentCount, suppressedCount };
}
