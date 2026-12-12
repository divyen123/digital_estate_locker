import {
  DEAD_MANS_SWITCH_GRACE_CADENCE_OPTIONS_DAYS,
  DEAD_MANS_SWITCH_GRACE_PERIODS_DAYS,
  DEAD_MANS_SWITCH_INTERVALS_DAYS,
  DEAD_MANS_SWITCH_REMINDER_OPTIONS_DAYS,
} from "../config/security.js";
import { REVIEW_RESPONSE_TYPES } from "../models/EmergencyReviewResponse.js";

const IDEMPOTENCY_KEY_REGEX = /^[a-zA-Z0-9._:-]{12,128}$/;

export function validateDeadMansSwitchSettingsBody(body) {
  const errors = {};

  if (
    body.checkInIntervalDays !== undefined &&
    !DEAD_MANS_SWITCH_INTERVALS_DAYS.includes(body.checkInIntervalDays)
  ) {
    errors.checkInIntervalDays = `Check-in frequency must be one of ${DEAD_MANS_SWITCH_INTERVALS_DAYS.join(", ")} days.`;
  }

  if (
    body.gracePeriodDays !== undefined &&
    !DEAD_MANS_SWITCH_GRACE_PERIODS_DAYS.includes(body.gracePeriodDays)
  ) {
    errors.gracePeriodDays = `Grace period must be one of ${DEAD_MANS_SWITCH_GRACE_PERIODS_DAYS.join(", ")} days.`;
  }

  if (body.reminderDaysBefore !== undefined) {
    if (!Array.isArray(body.reminderDaysBefore)) {
      errors.reminderDaysBefore =
        "Reminder schedule must be an array of supported day offsets.";
    } else {
      const seen = new Set();
      let badValue = false;
      for (const value of body.reminderDaysBefore) {
        if (
          !Number.isInteger(value) ||
          !DEAD_MANS_SWITCH_REMINDER_OPTIONS_DAYS.includes(value) ||
          seen.has(value)
        ) {
          badValue = true;
          break;
        }
        seen.add(value);
      }
      if (badValue) {
        errors.reminderDaysBefore = `Reminder schedule offsets must be unique values from [${DEAD_MANS_SWITCH_REMINDER_OPTIONS_DAYS.join(", ")}].`;
      }
    }
  }

  if (body.notificationPreferences !== undefined) {
    if (
      !body.notificationPreferences ||
      typeof body.notificationPreferences !== "object" ||
      Array.isArray(body.notificationPreferences)
    ) {
      errors.notificationPreferences =
        "notificationPreferences must be a configuration object.";
    } else {
      const { email, graceReminderCadenceDays } = body.notificationPreferences;
      if (email !== undefined && typeof email !== "boolean") {
        errors.notificationPreferences =
          "Email notification preference must be a boolean.";
      } else if (
        graceReminderCadenceDays !== undefined &&
        !DEAD_MANS_SWITCH_GRACE_CADENCE_OPTIONS_DAYS.includes(
          graceReminderCadenceDays
        )
      ) {
        errors.notificationPreferences = `Grace reminder cadence must be one of ${DEAD_MANS_SWITCH_GRACE_CADENCE_OPTIONS_DAYS.join(", ")} days.`;
      }
    }
  }

  if (body.emergencyInstructions !== undefined) {
    if (typeof body.emergencyInstructions !== "string") {
      errors.emergencyInstructions = "Emergency instructions must be text.";
    } else if (body.emergencyInstructions.trim().length > 1000) {
      errors.emergencyInstructions =
        "Emergency instructions cannot exceed 1000 characters.";
    }
  }

  if (
    body.checkInIntervalDays === undefined &&
    body.gracePeriodDays === undefined &&
    body.reminderDaysBefore === undefined &&
    body.notificationPreferences === undefined &&
    body.emergencyInstructions === undefined
  ) {
    errors.checkInIntervalDays = "Provide at least one setting field to update.";
  }

  return errors;
}

export function validateCheckInBody(body) {
  const errors = {};
  if (body.idempotencyKey !== undefined && body.idempotencyKey !== null) {
    if (
      typeof body.idempotencyKey !== "string" ||
      !IDEMPOTENCY_KEY_REGEX.test(body.idempotencyKey.trim())
    ) {
      errors.idempotencyKey =
        "idempotencyKey must be a 12-128 character alphanumeric token.";
    }
  }
  return errors;
}

export function validateCancelReviewBody(body) {
  const errors = {};
  if (body.reason !== undefined) {
    if (typeof body.reason !== "string" || body.reason.trim().length > 300) {
      errors.reason =
        "Cancellation reason must be a text string up to 300 characters.";
    }
  }
  return errors;
}

export function validateRespondReviewBody(body) {
  const errors = {};
  if (!REVIEW_RESPONSE_TYPES.includes(body.responseType)) {
    errors.responseType = `Select a valid response type (${REVIEW_RESPONSE_TYPES.join(", ")}).`;
  }
  if (body.note !== undefined) {
    if (typeof body.note !== "string" || body.note.trim().length > 500) {
      errors.note = "Response note cannot exceed 500 characters.";
    }
  }
  return errors;
}
