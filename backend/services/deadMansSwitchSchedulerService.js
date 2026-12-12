import DeadMansSwitchConfiguration from "../models/DeadMansSwitchConfiguration.js";
import EmergencyReview from "../models/EmergencyReview.js";
import MissedCheckInEvent from "../models/MissedCheckInEvent.js";
import User from "../models/User.js";
import { recordPhase5AuditEvent } from "./auditLogService.js";
import {
  deliverTrackedEmail,
  processNotificationRetries,
  suppressPendingNotifications,
} from "./deadMansSwitchNotificationService.js";
import {
  MS_PER_DAY,
  getEligibleEmergencyContactsForOwner,
} from "./deadMansSwitchService.js";
import {
  sendContactEmergencyReviewNoticeEmail,
  sendGracePeriodReminderEmail,
  sendMissedCheckInNoticeEmail,
  sendOwnerEmergencyReviewNoticeEmail,
  sendUpcomingCheckInReminderEmail,
} from "./emailService.js";

const CLAIM_LEASE_MS = 60 * 1000;
const DEFAULT_BATCH_LIMIT = 50;

/**
 * Stage 1: Sends upcoming check-in reminders configured on active configurations
 * using bounded queries and per-deadline+offset deduplication keys.
 */
async function processUpcomingReminders(now, batchLimit) {
  const maxReminderHorizon = new Date(now.getTime() + 7 * MS_PER_DAY);
  const dueSoonConfigs = await DeadMansSwitchConfiguration.find({
    enabled: true,
    status: "active",
    nextCheckInDueAt: { $gt: now, $lte: maxReminderHorizon },
    "notificationPreferences.email": true,
  })
    .sort({ nextCheckInDueAt: 1 })
    .limit(batchLimit);

  let upcomingRemindersSent = 0;

  for (const config of dueSoonConfigs) {
    const offsets = Array.isArray(config.reminderDaysBefore)
      ? config.reminderDaysBefore
      : [];
    if (offsets.length === 0 || !config.nextCheckInDueAt) continue;

    const owner = await User.findById(config.ownerUserId).select(
      "name email emailVerified accountStatus"
    );
    if (!owner || owner.accountStatus !== "active" || !owner.emailVerified) {
      continue;
    }

    const msUntilDue = config.nextCheckInDueAt.getTime() - now.getTime();
    const dueIso = config.nextCheckInDueAt.toISOString();

    // Sort descending so larger offsets trigger first, excluding offsets >= interval length
    const sortedOffsets = [...offsets].sort((a, b) => b - a);
    for (const daysBefore of sortedOffsets) {
      if (daysBefore >= config.checkInIntervalDays) continue;

      // Exact window: e.g., 3-day reminder triggers in (2d, 3d],
      // 1-day triggers in (0d, 1d], due-date (0d) triggers in (0, 24h]
      const inWindow =
        daysBefore === 0
          ? msUntilDue <= MS_PER_DAY && msUntilDue > 0
          : msUntilDue <= daysBefore * MS_PER_DAY &&
            msUntilDue > Math.max(0, (daysBefore - 1) * MS_PER_DAY);

      if (!inWindow) continue;

      const res = await deliverTrackedEmail({
        ownerUserId: config.ownerUserId,
        configurationId: config._id,
        recipientUserId: owner._id,
        recipientEmail: owner.email,
        recipientRole: "owner",
        notificationType: "upcoming_checkin_reminder",
        dedupKey: `upcoming:${String(config._id)}:${dueIso}:${daysBefore}d`,
        now,
        sendFn: () =>
          sendUpcomingCheckInReminderEmail({
            to: owner.email,
            ownerName: owner.name,
            dueAt: config.nextCheckInDueAt,
            daysBefore,
          }),
      });

      if (res.delivered) upcomingRemindersSent += 1;
    }
  }

  return upcomingRemindersSent;
}

/**
 * Stage 2: Detects expired active deadlines, claims them atomically against concurrent workers,
 * creates an idempotent MissedCheckInEvent, starts the configured grace period, and alerts the owner.
 */
async function processMissedCheckIns(now, batchLimit) {
  let missedDetectedCount = 0;

  for (let i = 0; i < batchLimit; i += 1) {
    const claimed = await DeadMansSwitchConfiguration.findOneAndUpdate(
      {
        enabled: true,
        status: "active",
        nextCheckInDueAt: { $lte: now },
        $or: [
          { processingLockUntil: null },
          { processingLockUntil: { $lt: now } },
        ],
      },
      {
        $set: {
          processingLockUntil: new Date(now.getTime() + CLAIM_LEASE_MS),
        },
      },
      {
        sort: { nextCheckInDueAt: 1 },
        returnDocument: "after",
      }
    );

    if (!claimed) break;

    try {
      const scheduledDeadlineAt = claimed.nextCheckInDueAt;
      const idempotencyKey = `${String(claimed.ownerUserId)}:${scheduledDeadlineAt.toISOString()}`;
      const gracePeriodEndsAt = new Date(
        scheduledDeadlineAt.getTime() + claimed.gracePeriodDays * MS_PER_DAY
      );

      let missedEvent = await MissedCheckInEvent.findOne({ idempotencyKey });
      let createdNew = false;

      if (!missedEvent) {
        try {
          missedEvent = await MissedCheckInEvent.create({
            ownerUserId: claimed.ownerUserId,
            configurationId: claimed._id,
            scheduledDeadlineAt,
            idempotencyKey,
            detectedAt: now,
            gracePeriodDays: claimed.gracePeriodDays,
            gracePeriodEndsAt,
            status: "grace_active",
            processingNotes:
              "Missed deadline detected by scheduler; grace period started.",
          });
          createdNew = true;
        } catch (err) {
          if (err?.code === 11000) {
            missedEvent = await MissedCheckInEvent.findOne({ idempotencyKey });
          } else {
            throw err;
          }
        }
      }

      if (!missedEvent || missedEvent.status !== "grace_active") {
        claimed.processingLockUntil = null;
        claimed.lastEvaluatedAt = now;
        await claimed.save();
        continue;
      }

      claimed.status = "grace_period";
      claimed.missedCheckInAt = scheduledDeadlineAt;
      claimed.gracePeriodEndsAt = missedEvent.gracePeriodEndsAt;
      claimed.activeMissedEventId = missedEvent._id;
      claimed.lastEvaluatedAt = now;
      claimed.processingLockUntil = null;
      await claimed.save();

      if (createdNew) {
        missedDetectedCount += 1;
        await recordPhase5AuditEvent({
          ownerUserId: claimed.ownerUserId,
          actorUserId: claimed.ownerUserId,
          actorRole: "system",
          eventType: "CHECK_IN_MISSED",
          targetMissedCheckInId: missedEvent._id,
          outcome: "success",
          details: `Scheduled check-in deadline (${scheduledDeadlineAt.toISOString()}) passed without confirmation.`,
        });
        await recordPhase5AuditEvent({
          ownerUserId: claimed.ownerUserId,
          actorUserId: claimed.ownerUserId,
          actorRole: "system",
          eventType: "GRACE_PERIOD_STARTED",
          targetMissedCheckInId: missedEvent._id,
          outcome: "success",
          details: `Started ${claimed.gracePeriodDays}-day grace period ending ${gracePeriodEndsAt.toISOString()}.`,
        });
      }

      if (claimed.notificationPreferences?.email !== false) {
        const owner = await User.findById(claimed.ownerUserId).select(
          "name email emailVerified accountStatus"
        );
        if (owner && owner.accountStatus === "active" && owner.emailVerified) {
          await deliverTrackedEmail({
            ownerUserId: claimed.ownerUserId,
            configurationId: claimed._id,
            recipientUserId: owner._id,
            recipientEmail: owner.email,
            recipientRole: "owner",
            notificationType: "missed_checkin_notice",
            dedupKey: `missed:${String(missedEvent._id)}:owner`,
            relatedMissedEventId: missedEvent._id,
            now,
            sendFn: () =>
              sendMissedCheckInNoticeEmail({
                to: owner.email,
                ownerName: owner.name,
                missedAt: scheduledDeadlineAt,
                graceEndsAt: missedEvent.gracePeriodEndsAt,
                gracePeriodDays: claimed.gracePeriodDays,
              }),
          });
        }
      }
    } catch (error) {
      await DeadMansSwitchConfiguration.updateOne(
        { _id: claimed._id },
        { $set: { processingLockUntil: null } }
      ).catch(() => {});
      throw error;
    }
  }

  return missedDetectedCount;
}

/**
 * Stage 3: Sends bounded owner follow-up reminders inside an active grace period.
 */
async function processGracePeriodReminders(now, batchLimit) {
  const activeGraceConfigs = await DeadMansSwitchConfiguration.find({
    enabled: true,
    status: "grace_period",
    gracePeriodEndsAt: { $gt: now },
    "notificationPreferences.email": true,
  })
    .sort({ gracePeriodEndsAt: 1 })
    .limit(batchLimit);

  let graceRemindersSent = 0;

  for (const config of activeGraceConfigs) {
    if (!config.activeMissedEventId || !config.missedCheckInAt) continue;

    const missed = await MissedCheckInEvent.findById(
      config.activeMissedEventId
    );
    if (!missed || missed.status !== "grace_active") continue;

    const cadenceDays =
      config.notificationPreferences?.graceReminderCadenceDays ?? 3;
    if (cadenceDays <= 0) continue;

    const owner = await User.findById(config.ownerUserId).select(
      "name email emailVerified accountStatus"
    );
    if (!owner || owner.accountStatus !== "active" || !owner.emailVerified) {
      continue;
    }

    const elapsedDays = Math.floor(
      (now.getTime() - config.missedCheckInAt.getTime()) / MS_PER_DAY
    );
    const bucket = Math.floor(elapsedDays / cadenceDays);

    if (bucket >= 1) {
      const res = await deliverTrackedEmail({
        ownerUserId: config.ownerUserId,
        configurationId: config._id,
        recipientUserId: owner._id,
        recipientEmail: owner.email,
        recipientRole: "owner",
        notificationType: "grace_period_reminder",
        dedupKey: `grace:${String(missed._id)}:bucket:${bucket}`,
        relatedMissedEventId: missed._id,
        now,
        sendFn: () =>
          sendGracePeriodReminderEmail({
            to: owner.email,
            ownerName: owner.name,
            graceEndsAt: missed.gracePeriodEndsAt,
          }),
      });
      if (res.delivered) graceRemindersSent += 1;
    }

    // Also ensure a final 24-hour warning before escalation
    const remainingMs = missed.gracePeriodEndsAt.getTime() - now.getTime();
    if (remainingMs > 0 && remainingMs <= MS_PER_DAY) {
      const res = await deliverTrackedEmail({
        ownerUserId: config.ownerUserId,
        configurationId: config._id,
        recipientUserId: owner._id,
        recipientEmail: owner.email,
        recipientRole: "owner",
        notificationType: "grace_period_reminder",
        dedupKey: `grace:${String(missed._id)}:final24h`,
        relatedMissedEventId: missed._id,
        now,
        sendFn: () =>
          sendGracePeriodReminderEmail({
            to: owner.email,
            ownerName: owner.name,
            graceEndsAt: missed.gracePeriodEndsAt,
          }),
      });
      if (res.delivered) graceRemindersSent += 1;
    }
  }

  return graceRemindersSent;
}

/**
 * Stage 4: Escalates expired grace periods into a controlled `pending_emergency_review`
 * record, snapshots & notifies ONLY eligible trusted contacts, and NEVER touches keys/shares.
 */
async function processGracePeriodExpirations(now, batchLimit) {
  let reviewsCreatedCount = 0;

  for (let i = 0; i < batchLimit; i += 1) {
    const claimed = await DeadMansSwitchConfiguration.findOneAndUpdate(
      {
        enabled: true,
        status: "grace_period",
        gracePeriodEndsAt: { $lte: now },
        $or: [
          { processingLockUntil: null },
          { processingLockUntil: { $lt: now } },
        ],
      },
      {
        $set: {
          processingLockUntil: new Date(now.getTime() + CLAIM_LEASE_MS),
        },
      },
      {
        sort: { gracePeriodEndsAt: 1 },
        returnDocument: "after",
      }
    );

    if (!claimed) break;

    try {
      const missedEvent = claimed.activeMissedEventId
        ? await MissedCheckInEvent.findById(claimed.activeMissedEventId)
        : null;

      if (!missedEvent || missedEvent.status !== "grace_active") {
        claimed.processingLockUntil = null;
        claimed.lastEvaluatedAt = now;
        await claimed.save();
        continue;
      }

      // Check existing review first so cancelled/existing reviews are NEVER reactivated
      let review = await EmergencyReview.findOne({
        missedCheckInEventId: missedEvent._id,
      });

      if (review && review.status !== "pending_emergency_review") {
        claimed.status = claimed.enabled ? "active" : "disabled";
        claimed.activeMissedEventId = null;
        claimed.activeReviewId = null;
        claimed.processingLockUntil = null;
        claimed.lastEvaluatedAt = now;
        await claimed.save();
        continue;
      }

      const eligibleContacts = await getEligibleEmergencyContactsForOwner(
        claimed.ownerUserId
      );
      const snapshot = eligibleContacts.map(({ contact }) => ({
        trustedContactId: contact._id,
        contactUserId: contact.contactUserId,
        displayName: contact.displayName,
        role: contact.role,
        relationship: contact.relationship || "",
      }));

      let createdNewReview = false;
      if (!review) {
        try {
          review = await EmergencyReview.create({
            ownerUserId: claimed.ownerUserId,
            configurationId: claimed._id,
            missedCheckInEventId: missedEvent._id,
            idempotencyKey: `review:${String(missedEvent._id)}`,
            status: "pending_emergency_review",
            reason:
              "Scheduled Dead-Man's Switch check-in missed and grace period expired without owner confirmation.",
            missedCheckInAt: missedEvent.scheduledDeadlineAt,
            gracePeriodStartedAt: missedEvent.detectedAt,
            gracePeriodExpiredAt: missedEvent.gracePeriodEndsAt,
            initiatedAt: now,
            ownerInstructionsSnapshot: claimed.emergencyInstructions || "",
            eligibleContactsSnapshot: snapshot,
            notificationsSentCount: 0,
          });
          createdNewReview = true;
        } catch (err) {
          if (err?.code === 11000) {
            review = await EmergencyReview.findOne({
              missedCheckInEventId: missedEvent._id,
            });
          } else {
            throw err;
          }
        }
      }

      if (!review || review.status !== "pending_emergency_review") {
        claimed.processingLockUntil = null;
        await claimed.save();
        continue;
      }

      missedEvent.status = "escalated_to_review";
      missedEvent.emergencyReviewId = review._id;
      missedEvent.processingNotes =
        "Grace period expired; controlled emergency review initiated without key release.";
      await missedEvent.save();

      claimed.status = "pending_emergency_review";
      claimed.activeReviewId = review._id;
      claimed.lastEvaluatedAt = now;
      claimed.processingLockUntil = null;
      await claimed.save();

      await suppressPendingNotifications({
        ownerUserId: claimed.ownerUserId,
        relatedMissedEventId: missedEvent._id,
      });

      if (createdNewReview) {
        reviewsCreatedCount += 1;
        await recordPhase5AuditEvent({
          ownerUserId: claimed.ownerUserId,
          actorUserId: claimed.ownerUserId,
          actorRole: "system",
          eventType: "EMERGENCY_REVIEW_CREATED",
          targetMissedCheckInId: missedEvent._id,
          targetReviewId: review._id,
          outcome: "success",
          details: `Initiated pending_emergency_review across ${eligibleContacts.length} eligible trusted contact(s) with zero key/asset release.`,
        });
      }

      const owner = await User.findById(claimed.ownerUserId).select(
        "name email emailVerified accountStatus"
      );

      let sentToContacts = 0;
      if (claimed.notificationPreferences?.email !== false && owner) {
        for (const { contact, recipientUser } of eligibleContacts) {
          const contactNotifyRes = await deliverTrackedEmail({
            ownerUserId: claimed.ownerUserId,
            configurationId: claimed._id,
            recipientUserId: recipientUser._id,
            recipientEmail: recipientUser.email,
            recipientRole: contact.role,
            trustedContactId: contact._id,
            notificationType: "contact_emergency_review_notice",
            dedupKey: `review:${String(review._id)}:contact:${String(contact._id)}`,
            relatedMissedEventId: missedEvent._id,
            relatedReviewId: review._id,
            now,
            sendFn: () =>
              sendContactEmergencyReviewNoticeEmail({
                to: recipientUser.email,
                contactName: contact.displayName || recipientUser.name,
                ownerName: owner.name,
                initiatedAt: review.initiatedAt,
                reviewId: review._id,
              }),
          });
          if (contactNotifyRes.delivered) {
            sentToContacts += 1;
          }
        }

        if (sentToContacts > 0) {
          await EmergencyReview.updateOne(
            { _id: review._id },
            { $inc: { notificationsSentCount: sentToContacts } }
          );
        }

        if (owner.accountStatus === "active" && owner.emailVerified) {
          await deliverTrackedEmail({
            ownerUserId: claimed.ownerUserId,
            configurationId: claimed._id,
            recipientUserId: owner._id,
            recipientEmail: owner.email,
            recipientRole: "owner",
            notificationType: "owner_emergency_review_notice",
            dedupKey: `review:${String(review._id)}:owner`,
            relatedMissedEventId: missedEvent._id,
            relatedReviewId: review._id,
            now,
            sendFn: () =>
              sendOwnerEmergencyReviewNoticeEmail({
                to: owner.email,
                ownerName: owner.name,
                initiatedAt: review.initiatedAt,
                notifiedCount: sentToContacts,
                reviewId: review._id,
              }),
          });
        }
      }
    } catch (error) {
      await DeadMansSwitchConfiguration.updateOne(
        { _id: claimed._id },
        { $set: { processingLockUntil: null } }
      ).catch(() => {});
      throw error;
    }
  }

  return reviewsCreatedCount;
}

/**
 * Executes one bounded, idempotent Dead-Man's Switch evaluation cycle using UTC `now`.
 */
export async function runDeadMansSwitchTick({
  now = new Date(),
  batchLimit = DEFAULT_BATCH_LIMIT,
} = {}) {
  const effectiveNow = now instanceof Date ? now : new Date(now);

  const upcomingRemindersSent = await processUpcomingReminders(
    effectiveNow,
    batchLimit
  );
  const missedDetectedCount = await processMissedCheckIns(
    effectiveNow,
    batchLimit
  );
  const graceRemindersSent = await processGracePeriodReminders(
    effectiveNow,
    batchLimit
  );
  const reviewsCreatedCount = await processGracePeriodExpirations(
    effectiveNow,
    batchLimit
  );
  const retries = await processNotificationRetries({
    now: effectiveNow,
    batchLimit,
  });

  return {
    evaluatedAt: effectiveNow.toISOString(),
    upcomingRemindersSent,
    missedDetectedCount,
    graceRemindersSent,
    reviewsCreatedCount,
    retries,
  };
}
