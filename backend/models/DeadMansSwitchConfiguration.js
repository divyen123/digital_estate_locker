import mongoose from "mongoose";
import {
  DEAD_MANS_SWITCH_DEFAULT_GRACE_DAYS,
  DEAD_MANS_SWITCH_DEFAULT_INTERVAL_DAYS,
  DEAD_MANS_SWITCH_DEFAULT_REMINDERS_DAYS,
  DEAD_MANS_SWITCH_GRACE_CADENCE_OPTIONS_DAYS,
  DEAD_MANS_SWITCH_GRACE_PERIODS_DAYS,
  DEAD_MANS_SWITCH_INTERVALS_DAYS,
  DEAD_MANS_SWITCH_REMINDER_OPTIONS_DAYS,
} from "../config/security.js";

export const SWITCH_STATUSES = [
  "disabled",
  "active",
  "grace_period",
  "pending_emergency_review",
];

const deadMansSwitchConfigurationSchema = new mongoose.Schema(
  {
    ownerUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      unique: true,
    },
    enabled: {
      type: Boolean,
      required: true,
      default: false,
    },
    status: {
      type: String,
      enum: SWITCH_STATUSES,
      required: true,
      default: "disabled",
    },
    checkInIntervalDays: {
      type: Number,
      enum: DEAD_MANS_SWITCH_INTERVALS_DAYS,
      required: true,
      default: DEAD_MANS_SWITCH_DEFAULT_INTERVAL_DAYS,
    },
    gracePeriodDays: {
      type: Number,
      enum: DEAD_MANS_SWITCH_GRACE_PERIODS_DAYS,
      required: true,
      default: DEAD_MANS_SWITCH_DEFAULT_GRACE_DAYS,
    },
    reminderDaysBefore: {
      type: [Number],
      default: () => [...DEAD_MANS_SWITCH_DEFAULT_REMINDERS_DAYS],
      validate: {
        validator(arr) {
          if (!Array.isArray(arr)) return false;
          const unique = new Set(arr);
          if (unique.size !== arr.length) return false;
          return arr.every((d) =>
            DEAD_MANS_SWITCH_REMINDER_OPTIONS_DAYS.includes(d)
          );
        },
        message: "Reminder days contain an unsupported schedule value.",
      },
    },
    notificationPreferences: {
      email: {
        type: Boolean,
        default: true,
      },
      graceReminderCadenceDays: {
        type: Number,
        enum: DEAD_MANS_SWITCH_GRACE_CADENCE_OPTIONS_DAYS,
        default: 3,
      },
    },
    emergencyInstructions: {
      type: String,
      default: "",
      trim: true,
      maxlength: 1000,
    },
    lastCheckInAt: {
      type: Date,
      default: null,
    },
    nextCheckInDueAt: {
      type: Date,
      default: null,
    },
    missedCheckInAt: {
      type: Date,
      default: null,
    },
    gracePeriodEndsAt: {
      type: Date,
      default: null,
    },
    activeMissedEventId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "MissedCheckInEvent",
      default: null,
    },
    activeReviewId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "EmergencyReview",
      default: null,
    },
    enabledAt: {
      type: Date,
      default: null,
    },
    disabledAt: {
      type: Date,
      default: null,
    },
    lastEvaluatedAt: {
      type: Date,
      default: null,
    },
    processingLockUntil: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
  }
);

deadMansSwitchConfigurationSchema.index({
  enabled: 1,
  status: 1,
  nextCheckInDueAt: 1,
});
deadMansSwitchConfigurationSchema.index({
  enabled: 1,
  status: 1,
  gracePeriodEndsAt: 1,
});
deadMansSwitchConfigurationSchema.index({ processingLockUntil: 1 });

deadMansSwitchConfigurationSchema.methods.toSafeObject =
  function toSafeObject() {
    return {
      id: String(this._id),
      ownerUserId: String(this.ownerUserId),
      enabled: Boolean(this.enabled),
      status: this.status,
      checkInIntervalDays: this.checkInIntervalDays,
      gracePeriodDays: this.gracePeriodDays,
      reminderDaysBefore: Array.isArray(this.reminderDaysBefore)
        ? [...this.reminderDaysBefore].sort((a, b) => b - a)
        : [],
      notificationPreferences: {
        email: Boolean(this.notificationPreferences?.email ?? true),
        graceReminderCadenceDays:
          this.notificationPreferences?.graceReminderCadenceDays ?? 3,
      },
      emergencyInstructions: this.emergencyInstructions || "",
      lastCheckInAt: this.lastCheckInAt,
      nextCheckInDueAt: this.nextCheckInDueAt,
      missedCheckInAt: this.missedCheckInAt,
      gracePeriodEndsAt: this.gracePeriodEndsAt,
      activeMissedEventId: this.activeMissedEventId
        ? String(this.activeMissedEventId)
        : null,
      activeReviewId: this.activeReviewId ? String(this.activeReviewId) : null,
      enabledAt: this.enabledAt,
      disabledAt: this.disabledAt,
      lastEvaluatedAt: this.lastEvaluatedAt,
      createdAt: this.createdAt,
      updatedAt: this.updatedAt,
    };
  };

const DeadMansSwitchConfiguration = mongoose.model(
  "DeadMansSwitchConfiguration",
  deadMansSwitchConfigurationSchema
);

export default DeadMansSwitchConfiguration;
