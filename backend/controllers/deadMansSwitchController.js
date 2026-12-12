import {
  DEAD_MANS_SWITCH_GRACE_CADENCE_OPTIONS_DAYS,
  DEAD_MANS_SWITCH_GRACE_PERIODS_DAYS,
  DEAD_MANS_SWITCH_INTERVALS_DAYS,
  DEAD_MANS_SWITCH_REMINDER_OPTIONS_DAYS,
} from "../config/security.js";
import CheckInEvent from "../models/CheckInEvent.js";
import EmergencyReview from "../models/EmergencyReview.js";
import MissedCheckInEvent from "../models/MissedCheckInEvent.js";
import NotificationDeliveryRecord from "../models/NotificationDeliveryRecord.js";
import TrustedContact from "../models/TrustedContact.js";
import TrustedContactAuditLog from "../models/TrustedContactAuditLog.js";
import { recordPhase5AuditEvent } from "../services/auditLogService.js";
import { suppressPendingNotifications } from "../services/deadMansSwitchNotificationService.js";
import {
  MS_PER_DAY,
  cancelActiveEmergencyReview,
  computeNextDeadlineUtc,
  getEligibleEmergencyContactsForOwner,
  getOrCreateDeadMansSwitchConfig,
  isContactEligibleForEmergencyNotifications,
  performOwnerCheckIn,
} from "../services/deadMansSwitchService.js";
import { AppError } from "../utils/AppError.js";
import { parseDeviceMetadata } from "../utils/deviceParser.js";

const PHASE6_POLICY = {
  supportedIntervalsDays: DEAD_MANS_SWITCH_INTERVALS_DAYS,
  supportedGracePeriodsDays: DEAD_MANS_SWITCH_GRACE_PERIODS_DAYS,
  supportedReminderDaysBefore: DEAD_MANS_SWITCH_REMINDER_OPTIONS_DAYS,
  supportedGraceCadenceDays: DEAD_MANS_SWITCH_GRACE_CADENCE_OPTIONS_DAYS,
};

/**
 * Factory creating Dead-Man's Switch configuration, check-in, and history endpoints.
 * Strictly isolated to the authenticated account owner; never unlocks vault keys or shares.
 */
export function createDeadMansSwitchController() {
  async function getOverview(req, res, next) {
    try {
      const config = await getOrCreateDeadMansSwitchConfig(req.user._id);

      const [
        activeMissedEvent,
        activeReview,
        eligiblePairs,
        allActiveContacts,
        recentCheckIns,
        recentNotifications,
        auditLogs,
      ] = await Promise.all([
        config.activeMissedEventId
          ? MissedCheckInEvent.findOne({
              _id: config.activeMissedEventId,
              ownerUserId: req.user._id,
            })
          : null,
        config.activeReviewId
          ? EmergencyReview.findOne({
              _id: config.activeReviewId,
              ownerUserId: req.user._id,
            })
          : null,
        getEligibleEmergencyContactsForOwner(req.user._id),
        TrustedContact.find({
          ownerUserId: req.user._id,
          status: "active",
        }).sort({ displayName: 1 }),
        CheckInEvent.find({ ownerUserId: req.user._id })
          .sort({ checkedInAt: -1 })
          .limit(10),
        NotificationDeliveryRecord.find({ ownerUserId: req.user._id })
          .sort({ createdAt: -1 })
          .limit(15),
        TrustedContactAuditLog.find({ ownerUserId: req.user._id })
          .sort({ createdAt: -1 })
          .limit(25),
      ]);

      const eligibleContacts = eligiblePairs.map(({ contact }) =>
        contact.toSafeObject()
      );
      const otherContacts = allActiveContacts
        .filter((c) => !isContactEligibleForEmergencyNotifications(c))
        .map((c) => c.toSafeObject());

      return res.status(200).json({
        success: true,
        configuration: config.toSafeObject(),
        activeMissedEvent: activeMissedEvent
          ? activeMissedEvent.toSafeObject()
          : null,
        activeReview: activeReview ? activeReview.toOwnerObject() : null,
        eligibleContacts,
        otherContactsCount: otherContacts.length,
        recentCheckIns: recentCheckIns.map((e) => e.toSafeObject()),
        recentNotifications: recentNotifications.map((n) => n.toSafeObject()),
        auditLogs: auditLogs.map((a) => a.toSafeObject()),
        policy: PHASE6_POLICY,
        vaultAccessGranted: false,
        sharesReleased: false,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function getStatusSummary(req, res, next) {
    try {
      const config = await getOrCreateDeadMansSwitchConfig(req.user._id);
      const [activeMissedEvent, activeReview, eligiblePairs] =
        await Promise.all([
          config.activeMissedEventId
            ? MissedCheckInEvent.findOne({
                _id: config.activeMissedEventId,
                ownerUserId: req.user._id,
              })
            : null,
          config.activeReviewId
            ? EmergencyReview.findOne({
                _id: config.activeReviewId,
                ownerUserId: req.user._id,
              })
            : null,
          getEligibleEmergencyContactsForOwner(req.user._id),
        ]);

      return res.status(200).json({
        success: true,
        configuration: config.toSafeObject(),
        activeMissedEvent: activeMissedEvent
          ? activeMissedEvent.toSafeObject()
          : null,
        activeReview: activeReview ? activeReview.toOwnerObject() : null,
        eligibleEmergencyContactCount: eligiblePairs.length,
        vaultAccessGranted: false,
        sharesReleased: false,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function getCheckInHistory(req, res, next) {
    try {
      const rawLimit = Number.parseInt(req.query?.limit, 10) || 20;
      const limit = Math.min(50, Math.max(1, rawLimit));

      const [checkIns, missedEvents] = await Promise.all([
        CheckInEvent.find({ ownerUserId: req.user._id })
          .sort({ checkedInAt: -1 })
          .limit(limit),
        MissedCheckInEvent.find({ ownerUserId: req.user._id })
          .sort({ detectedAt: -1 })
          .limit(limit),
      ]);

      return res.status(200).json({
        success: true,
        checkIns: checkIns.map((e) => e.toSafeObject()),
        missedEvents: missedEvents.map((m) => m.toSafeObject()),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function enableSwitch(req, res, next) {
    try {
      const config = await getOrCreateDeadMansSwitchConfig(req.user._id);
      const now = new Date();

      if (config.enabled) {
        return res.status(200).json({
          success: true,
          message: "Dead-Man's Switch is already enabled.",
          configuration: config.toSafeObject(),
        });
      }

      const nextDue = computeNextDeadlineUtc(now, config.checkInIntervalDays);
      const { deviceName } = parseDeviceMetadata(req.get("user-agent"));

      config.enabled = true;
      config.status = "active";
      config.enabledAt = now;
      config.lastCheckInAt = now;
      config.nextCheckInDueAt = nextDue;
      config.missedCheckInAt = null;
      config.gracePeriodEndsAt = null;
      config.activeMissedEventId = null;
      config.activeReviewId = null;
      config.processingLockUntil = null;
      await config.save();

      const checkInEvent = await CheckInEvent.create({
        ownerUserId: req.user._id,
        configurationId: config._id,
        checkInType: "initial_enable",
        checkedInAt: now,
        previousDueAt: null,
        newDueAt: nextDue,
        deviceLabel: deviceName,
      });

      await recordPhase5AuditEvent({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        eventType: "DEAD_MANS_SWITCH_ENABLED",
        outcome: "success",
        details: `Enabled Dead-Man's Switch (${config.checkInIntervalDays}-day check-in, ${config.gracePeriodDays}-day grace).`,
      });

      return res.status(200).json({
        success: true,
        message:
          "Dead-Man's Switch enabled. Enabling check-ins never grants vault access or releases key shares.",
        configuration: config.toSafeObject(),
        checkInEvent: checkInEvent.toSafeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function disableSwitch(req, res, next) {
    try {
      const config = await getOrCreateDeadMansSwitchConfig(req.user._id);
      const now = new Date();

      if (
        !config.enabled &&
        config.status === "disabled" &&
        !config.activeReviewId
      ) {
        return res.status(200).json({
          success: true,
          message: "Dead-Man's Switch is already disabled.",
          configuration: config.toSafeObject(),
          cancellationNoticesSent: 0,
        });
      }

      let cancellationNoticesSent = 0;
      if (config.activeReviewId) {
        const activeReview = await EmergencyReview.findOne({
          _id: config.activeReviewId,
          ownerUserId: req.user._id,
          status: "pending_emergency_review",
        });
        if (activeReview) {
          const cancelResult = await cancelActiveEmergencyReview({
            reviewId: activeReview._id,
            ownerUserId: req.user._id,
            reason: "Dead-Man's Switch disabled by verified account owner.",
            now,
          });
          cancellationNoticesSent = cancelResult.cancellationNoticesSent;
        }
      }

      if (config.activeMissedEventId) {
        await MissedCheckInEvent.updateOne(
          {
            _id: config.activeMissedEventId,
            ownerUserId: req.user._id,
            status: "grace_active",
          },
          {
            $set: {
              status: "cancelled_by_owner",
              resolvedAt: now,
              processingNotes:
                "Grace period stopped when owner disabled Dead-Man's Switch.",
            },
          }
        );
      }

      config.enabled = false;
      config.status = "disabled";
      config.disabledAt = now;
      config.nextCheckInDueAt = null;
      config.missedCheckInAt = null;
      config.gracePeriodEndsAt = null;
      config.activeMissedEventId = null;
      config.activeReviewId = null;
      config.processingLockUntil = null;
      await config.save();

      await suppressPendingNotifications({ ownerUserId: req.user._id });

      await recordPhase5AuditEvent({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        eventType: "DEAD_MANS_SWITCH_DISABLED",
        outcome: "success",
        details:
          "Disabled Dead-Man's Switch and halted scheduled check-in/grace processing.",
      });

      return res.status(200).json({
        success: true,
        message: "Dead-Man's Switch disabled safely.",
        configuration: config.toSafeObject(),
        cancellationNoticesSent,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function updateSettings(req, res, next) {
    try {
      const config = await getOrCreateDeadMansSwitchConfig(req.user._id);
      const now = new Date();

      const {
        checkInIntervalDays,
        gracePeriodDays,
        reminderDaysBefore,
        notificationPreferences,
        emergencyInstructions,
      } = req.body;

      const intervalChanged =
        checkInIntervalDays !== undefined &&
        checkInIntervalDays !== config.checkInIntervalDays;
      const graceChanged =
        gracePeriodDays !== undefined &&
        gracePeriodDays !== config.gracePeriodDays;

      if (checkInIntervalDays !== undefined) {
        config.checkInIntervalDays = checkInIntervalDays;
      }
      if (gracePeriodDays !== undefined) {
        config.gracePeriodDays = gracePeriodDays;
      }
      if (reminderDaysBefore !== undefined) {
        config.reminderDaysBefore = [...reminderDaysBefore].sort(
          (a, b) => b - a
        );
      }
      if (notificationPreferences !== undefined) {
        config.notificationPreferences = {
          email:
            notificationPreferences.email !== undefined
              ? notificationPreferences.email
              : Boolean(config.notificationPreferences?.email ?? true),
          graceReminderCadenceDays:
            notificationPreferences.graceReminderCadenceDays !== undefined
              ? notificationPreferences.graceReminderCadenceDays
              : (config.notificationPreferences?.graceReminderCadenceDays ?? 3),
        };
      }
      if (emergencyInstructions !== undefined) {
        config.emergencyInstructions = emergencyInstructions.trim();
      }

      if (config.enabled && config.status === "active" && intervalChanged) {
        const baseTime = config.lastCheckInAt || now;
        let recomputedDue = computeNextDeadlineUtc(
          baseTime,
          config.checkInIntervalDays
        );
        if (recomputedDue.getTime() <= now.getTime()) {
          recomputedDue = computeNextDeadlineUtc(
            now,
            config.checkInIntervalDays
          );
        }
        config.nextCheckInDueAt = recomputedDue;
      }

      if (
        config.enabled &&
        config.status === "grace_period" &&
        graceChanged &&
        config.missedCheckInAt
      ) {
        const newGraceEnd = new Date(
          config.missedCheckInAt.getTime() + config.gracePeriodDays * MS_PER_DAY
        );
        config.gracePeriodEndsAt = newGraceEnd;
        if (config.activeMissedEventId) {
          await MissedCheckInEvent.updateOne(
            {
              _id: config.activeMissedEventId,
              ownerUserId: req.user._id,
              status: "grace_active",
            },
            {
              $set: {
                gracePeriodDays: config.gracePeriodDays,
                gracePeriodEndsAt: newGraceEnd,
              },
            }
          );
        }
      }

      await config.save();

      await recordPhase5AuditEvent({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        eventType: "DEAD_MANS_SWITCH_SETTINGS_UPDATED",
        outcome: "success",
        details: `Updated Dead-Man's Switch policy (${config.checkInIntervalDays}d interval, ${config.gracePeriodDays}d grace).`,
      });

      return res.status(200).json({
        success: true,
        message: "Dead-Man's Switch settings updated.",
        configuration: config.toSafeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function checkIn(req, res, next) {
    try {
      const { deviceName } = parseDeviceMetadata(req.get("user-agent"));
      const now = new Date();
      const result = await performOwnerCheckIn({
        ownerUserId: req.user._id,
        now,
        idempotencyKey: req.body?.idempotencyKey || null,
        deviceLabel: deviceName,
      });

      return res.status(200).json({
        success: true,
        message: result.cancelledReview
          ? "Safety check-in confirmed. Active emergency review cancelled and next deadline scheduled."
          : "Safety check-in confirmed. Next check-in deadline scheduled.",
        configuration: result.config.toSafeObject(),
        checkInEvent: result.checkInEvent.toSafeObject(),
        cancelledReview: result.cancelledReview
          ? result.cancelledReview.toOwnerObject()
          : null,
        cancellationNoticesSent: result.cancellationNoticesSent,
      });
    } catch (error) {
      if (error instanceof AppError) {
        return next(error);
      }
      return next(error);
    }
  }

  return {
    getOverview,
    getStatusSummary,
    getCheckInHistory,
    enableSwitch,
    disableSwitch,
    updateSettings,
    checkIn,
  };
}
