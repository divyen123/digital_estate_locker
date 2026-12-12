import {
  DEAD_MANS_SWITCH_DEFAULT_GRACE_DAYS,
  DEAD_MANS_SWITCH_DEFAULT_INTERVAL_DAYS,
  DEAD_MANS_SWITCH_DEFAULT_REMINDERS_DAYS,
} from "../config/security.js";
import CheckInEvent from "../models/CheckInEvent.js";
import DeadMansSwitchConfiguration from "../models/DeadMansSwitchConfiguration.js";
import EmergencyReview from "../models/EmergencyReview.js";
import MissedCheckInEvent from "../models/MissedCheckInEvent.js";
import NotificationDeliveryRecord from "../models/NotificationDeliveryRecord.js";
import TrustedContact from "../models/TrustedContact.js";
import User from "../models/User.js";
import { AppError } from "../utils/AppError.js";
import { recordPhase5AuditEvent } from "./auditLogService.js";
import {
  deliverTrackedEmail,
  suppressPendingNotifications,
} from "./deadMansSwitchNotificationService.js";
import { sendContactReviewCancelledNoticeEmail } from "./emailService.js";

export const MS_PER_DAY = 24 * 60 * 60 * 1000;

export function computeNextDeadlineUtc(baseDate, intervalDays) {
  const baseMs = new Date(baseDate).getTime();
  return new Date(baseMs + Number(intervalDays) * MS_PER_DAY);
}

/**
 * Returns true strictly for contacts authorized to receive Dead-Man's Switch
 * emergency review alerts. Never silently promotes recovery participants or general contacts.
 */
export function isContactEligibleForEmergencyNotifications(contact) {
  if (!contact || contact.status !== "active") {
    return false;
  }
  if (
    contact.receiveEmergencyNotifications === null ||
    contact.receiveEmergencyNotifications === undefined
  ) {
    return contact.role === "emergency_contact";
  }
  return Boolean(contact.receiveEmergencyNotifications);
}

export async function getEligibleEmergencyContactsForOwner(ownerUserId) {
  const candidates = await TrustedContact.find({
    ownerUserId,
    status: "active",
    $or: [
      { receiveEmergencyNotifications: true },
      { role: "emergency_contact", receiveEmergencyNotifications: null },
    ],
  }).sort({ displayName: 1 });

  if (candidates.length === 0) {
    return [];
  }

  const userIds = candidates.map((c) => c.contactUserId);
  const users = await User.find({
    _id: { $in: userIds },
    accountStatus: "active",
    emailVerified: true,
  }).select("name email");
  const userById = new Map(users.map((u) => [String(u._id), u]));

  return candidates
    .filter((c) => userById.has(String(c.contactUserId)))
    .map((c) => ({
      contact: c,
      recipientUser: userById.get(String(c.contactUserId)),
    }));
}

export async function getOrCreateDeadMansSwitchConfig(ownerUserId) {
  return DeadMansSwitchConfiguration.findOneAndUpdate(
    { ownerUserId },
    {
      $setOnInsert: {
        ownerUserId,
        enabled: false,
        status: "disabled",
        checkInIntervalDays: DEAD_MANS_SWITCH_DEFAULT_INTERVAL_DAYS,
        gracePeriodDays: DEAD_MANS_SWITCH_DEFAULT_GRACE_DAYS,
        reminderDaysBefore: [...DEAD_MANS_SWITCH_DEFAULT_REMINDERS_DAYS],
        notificationPreferences: {
          email: true,
          graceReminderCadenceDays: 3,
        },
        emergencyInstructions: "",
      },
    },
    {
      upsert: true,
      returnDocument: "after",
      setDefaultsOnInsert: true,
    }
  );
}

export async function notifyPreviouslyInformedContactsOfCancellation({
  review,
  ownerUser,
  configId,
  cancelledAt,
}) {
  if (!review) return 0;

  const sentAlerts = await NotificationDeliveryRecord.find({
    relatedReviewId: review._id,
    notificationType: "contact_emergency_review_notice",
    status: "sent",
  });

  if (sentAlerts.length === 0) {
    return 0;
  }

  let sentCount = 0;
  const seenRecipients = new Set();

  for (const alert of sentAlerts) {
    const recipientKey = String(alert.recipientUserId);
    if (seenRecipients.has(recipientKey)) continue;
    seenRecipients.add(recipientKey);

    const recipient = await User.findById(alert.recipientUserId).select(
      "name email accountStatus"
    );
    if (!recipient || recipient.accountStatus !== "active") {
      continue;
    }

    const result = await deliverTrackedEmail({
      ownerUserId: review.ownerUserId,
      configurationId: configId,
      recipientUserId: recipient._id,
      recipientEmail: recipient.email,
      recipientRole: alert.recipientRole,
      trustedContactId: alert.trustedContactId,
      notificationType: "contact_review_cancelled_notice",
      dedupKey: `cancel:${String(review._id)}:${recipientKey}`,
      relatedReviewId: review._id,
      now: cancelledAt,
      sendFn: () =>
        sendContactReviewCancelledNoticeEmail({
          to: recipient.email,
          contactName: recipient.name,
          ownerName: ownerUser?.name || "Estate Owner",
          cancelledAt,
          reviewId: review._id,
        }),
    });

    if (result.delivered) {
      sentCount += 1;
    }
  }

  return sentCount;
}

/**
 * Records an authenticated owner check-in, recalculates the next UTC deadline,
 * resolves any active missed check-in / grace period, cancels any active emergency
 * review, notifies previously alerted contacts, and prevents replay submissions.
 */
export async function performOwnerCheckIn({
  ownerUserId,
  now = new Date(),
  idempotencyKey = null,
  deviceLabel = "",
}) {
  const config = await getOrCreateDeadMansSwitchConfig(ownerUserId);

  if (!config.enabled) {
    throw new AppError(
      "Enable Dead-Man's Switch before recording safety check-ins.",
      400,
      { code: "DEAD_MANS_SWITCH_DISABLED" }
    );
  }

  const normalizedKey =
    typeof idempotencyKey === "string" && idempotencyKey.trim()
      ? idempotencyKey.trim()
      : null;

  if (normalizedKey) {
    const duplicate = await CheckInEvent.exists({
      ownerUserId,
      idempotencyKey: normalizedKey,
    });
    if (duplicate) {
      throw new AppError(
        "Duplicate or replayed check-in submission rejected.",
        409,
        { code: "DUPLICATE_CHECK_IN" }
      );
    }
  }

  const previousDueAt = config.nextCheckInDueAt;
  const newDueAt = computeNextDeadlineUtc(now, config.checkInIntervalDays);

  let checkInType = "manual";
  let clearedMissedEventId = null;
  let cancelledReviewId = null;

  if (config.activeMissedEventId) {
    const missed = await MissedCheckInEvent.findOne({
      _id: config.activeMissedEventId,
      ownerUserId,
    });
    if (missed && ["grace_active", "escalated_to_review"].includes(missed.status)) {
      missed.status = "resolved_by_owner";
      missed.resolvedAt = now;
      missed.processingNotes = "Owner completed verified safety check-in.";
      await missed.save();
      clearedMissedEventId = missed._id;
      checkInType = "grace_recovery";
    }
  }

  let cancelledReview = null;
  if (config.activeReviewId) {
    cancelledReview = await EmergencyReview.findOneAndUpdate(
      {
        _id: config.activeReviewId,
        ownerUserId,
        status: "pending_emergency_review",
      },
      {
        $set: {
          status: "cancelled",
          cancelledAt: now,
          cancellationReason:
            "Automatically cancelled when owner confirmed safety via check-in.",
          cancelledByUserId: ownerUserId,
        },
      },
      { returnDocument: "after" }
    );

    if (cancelledReview) {
      cancelledReviewId = cancelledReview._id;
      checkInType = "review_cancellation";
    }
  }

  let checkInEvent;
  try {
    checkInEvent = await CheckInEvent.create({
      ownerUserId,
      configurationId: config._id,
      checkInType,
      idempotencyKey: normalizedKey,
      checkedInAt: now,
      previousDueAt,
      newDueAt,
      clearedMissedEventId,
      cancelledReviewId,
      deviceLabel: String(deviceLabel || "").slice(0, 120),
    });
  } catch (err) {
    if (err?.code === 11000) {
      throw new AppError(
        "Duplicate or replayed check-in submission rejected.",
        409,
        { code: "DUPLICATE_CHECK_IN" }
      );
    }
    throw err;
  }

  config.status = "active";
  config.lastCheckInAt = now;
  config.nextCheckInDueAt = newDueAt;
  config.missedCheckInAt = null;
  config.gracePeriodEndsAt = null;
  config.activeMissedEventId = null;
  config.activeReviewId = null;
  config.processingLockUntil = null;
  await config.save();

  await suppressPendingNotifications({
    ownerUserId,
    relatedMissedEventId: clearedMissedEventId,
    relatedReviewId: cancelledReviewId,
  });

  if (!clearedMissedEventId && !cancelledReviewId) {
    await suppressPendingNotifications({ ownerUserId });
  }

  await recordPhase5AuditEvent({
    ownerUserId,
    actorUserId: ownerUserId,
    actorRole: "owner",
    eventType: "CHECK_IN_COMPLETED",
    targetMissedCheckInId: clearedMissedEventId,
    targetReviewId: cancelledReviewId,
    outcome: "success",
    details: `Owner checked in (${checkInType}); next deadline set to ${newDueAt.toISOString()}.`,
  });

  let cancellationNoticesSent = 0;
  if (cancelledReview) {
    await recordPhase5AuditEvent({
      ownerUserId,
      actorUserId: ownerUserId,
      actorRole: "owner",
      eventType: "EMERGENCY_REVIEW_CANCELLED",
      targetReviewId: cancelledReview._id,
      targetMissedCheckInId: clearedMissedEventId,
      outcome: "success",
      details: "Emergency review automatically cancelled upon owner check-in.",
    });

    const ownerUser = await User.findById(ownerUserId).select("name email");
    cancellationNoticesSent =
      await notifyPreviouslyInformedContactsOfCancellation({
        review: cancelledReview,
        ownerUser,
        configId: config._id,
        cancelledAt: now,
      });
  }

  return {
    config,
    checkInEvent,
    cancelledReview,
    cancellationNoticesSent,
  };
}

/**
 * Allows the authenticated owner to explicitly cancel an active EmergencyReview,
 * halt pending notifications, preserve history, and notify alerted contacts.
 */
export async function cancelActiveEmergencyReview({
  reviewId,
  ownerUserId,
  reason = "Cancelled by verified account owner.",
  now = new Date(),
}) {
  const review = await EmergencyReview.findOneAndUpdate(
    {
      _id: reviewId,
      ownerUserId,
      status: "pending_emergency_review",
    },
    {
      $set: {
        status: "cancelled",
        cancelledAt: now,
        cancellationReason: String(
          reason || "Cancelled by verified account owner."
        )
          .trim()
          .slice(0, 300),
        cancelledByUserId: ownerUserId,
      },
    },
    { returnDocument: "after" }
  );

  if (!review) {
    const existing = await EmergencyReview.findOne({
      _id: reviewId,
      ownerUserId,
    });
    if (!existing) {
      throw new AppError("Emergency review not found.", 404, {
        code: "REVIEW_NOT_FOUND",
      });
    }
    throw new AppError(
      `Emergency review is already ${existing.status}.`,
      409,
      { code: "REVIEW_ALREADY_FINALISED" }
    );
  }

  await MissedCheckInEvent.updateOne(
    { _id: review.missedCheckInEventId, ownerUserId },
    {
      $set: {
        status: "cancelled_by_owner",
        resolvedAt: now,
        processingNotes: "Emergency review cancelled by owner.",
      },
    }
  );

  const config = await getOrCreateDeadMansSwitchConfig(ownerUserId);
  if (config.enabled) {
    config.status = "active";
    config.lastCheckInAt = now;
    config.nextCheckInDueAt = computeNextDeadlineUtc(
      now,
      config.checkInIntervalDays
    );
  } else {
    config.status = "disabled";
  }
  config.missedCheckInAt = null;
  config.gracePeriodEndsAt = null;
  config.activeMissedEventId = null;
  config.activeReviewId = null;
  config.processingLockUntil = null;
  await config.save();

  await suppressPendingNotifications({
    ownerUserId,
    relatedMissedEventId: review.missedCheckInEventId,
    relatedReviewId: review._id,
  });

  await recordPhase5AuditEvent({
    ownerUserId,
    actorUserId: ownerUserId,
    actorRole: "owner",
    eventType: "EMERGENCY_REVIEW_CANCELLED",
    targetReviewId: review._id,
    targetMissedCheckInId: review.missedCheckInEventId,
    outcome: "success",
    details: `Owner cancelled emergency review (${review.cancellationReason}).`,
  });

  const ownerUser = await User.findById(ownerUserId).select("name email");
  const cancellationNoticesSent =
    await notifyPreviouslyInformedContactsOfCancellation({
      review,
      ownerUser,
      configId: config._id,
      cancelledAt: now,
    });

  return {
    review,
    config,
    cancellationNoticesSent,
  };
}
