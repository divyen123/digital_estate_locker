# Phase 6 — Dead-Man's Switch & Periodic Check-Ins

> **Strict Phase Boundary:** Phase 6 implements **Dead-Man's Switch configuration**, recurring **safety check-ins**, **UTC background missed-check-in detection**, configurable **grace periods**, deduplicated **email reminders with bounded retries**, **controlled emergency reviews**, owner **recovery & cancellation**, and **role-isolated contact acknowledgement**. **Phase 6 NEVER distributes Shamir shares, NEVER reconstructs the Vault Master Key (`VMK`), NEVER decrypts vault records/documents, and NEVER transfers accounts or inheritance.**

---

## 1. Workflow & State Transitions

```mermaid
stateDiagram-v2
    [*] --> disabled: Default State
    disabled --> active: Owner enables switch (RECENT_AUTH)
    active --> active: Owner checks in ("I'm Safe")
    active --> grace_period: Scheduler detects now >= nextCheckInDueAt
    grace_period --> active: Owner checks in (grace_recovery)
    grace_period --> disabled: Owner disables switch
    grace_period --> pending_emergency_review: Grace expires without check-in
    pending_emergency_review --> active: Owner checks in or cancels review
    pending_emergency_review --> disabled: Owner disables switch (cancels active review)
    pending_emergency_review --> cancelled: Review record finalized as cancelled
```

### Stage Summary
1. **Upcoming Check-In (`active`):** Owner sees last check-in and exact UTC next deadline (plus live remaining time on Dashboard & `/dead-mans-switch`). Deduplicated reminders send per configured offset (`[3, 1, 0]` days default before deadline).
2. **Missed Check-In (`active` -> `grace_period`):** When `now >= nextCheckInDueAt`, an atomic claim lock records one `MissedCheckInEvent`, sets `gracePeriodEndsAt = scheduledDeadline + gracePeriodDays`, and sends `missed_checkin_notice` to the owner.
3. **Grace Period (`grace_period`):** Owner receives periodic follow-ups per `graceReminderCadenceDays` (`1`, `3`, `7`, or `0` = final-24h only). Any check-in or cancellation halts escalation immediately.
4. **Grace Expiry (`grace_period` -> `pending_emergency_review`):** Creates one immutable-history `EmergencyReview` record (`idempotencyKey = review:<missedEventId>`), snapshots active eligible emergency contacts, suppresses pending grace alerts, and dispatches review emails strictly without vault metadata or key material.

---

## 2. Check-In Configuration & Grace Policies

- **Check-In Frequencies:** `7`, `14`, `30` (default), `60`, `90` days (`DEAD_MANS_SWITCH_INTERVALS_DAYS`).
- **Grace Periods:** `7`, `14` (default), `30` days (`DEAD_MANS_SWITCH_GRACE_PERIODS_DAYS`). Grace countdown begins strictly *after* a missed deadline.
- **Reminder Offsets:** Subset of `[7, 3, 1, 0]` days before deadline (default `[3, 1, 0]`); offsets `>= checkInIntervalDays` are skipped cleanly at dispatch time so a fresh 7-day cycle does not emit an immediate 7-day alert at activation.
- **Notification Preferences:** Email toggle (`default: true`) + grace reminder cadence (`1`, `3`, `7`, or `0` days).
- **Non-Sensitive Stage Instructions:** Up to 1,000 characters displayed *only* inside authenticated emergency reviews (`ownerInstructionsSnapshot`), accompanied by clear warnings never to include passwords, passphrases, or key shares.

---

## 3. Scheduler Architecture & Concurrency Safety

- **Scheduler Module (`backend/jobs/deadMansSwitchScheduler.js`):** Runs inside the Express process (`server.js`) using non-overlapping chained `setTimeout` (`DEAD_MANS_SWITCH_POLL_INTERVAL_MS`, default `60000` ms) with `.unref()` and graceful shutdown cancellation (`shutdown()`), requiring no external Redis/BullMQ infrastructure.
- **Evaluator Service (`backend/services/deadMansSwitchSchedulerService.js`):** Runs `runDeadMansSwitchTick({ now, batchLimit = 50 })`:
  - Uses bounded `limit(50)` indexed queries on `{ enabled, status, nextCheckInDueAt }` and `{ enabled, status, gracePeriodEndsAt }` (never unbounded table scans).
  - Claims due records atomically with `findOneAndUpdate` setting a 60-second `processingLockUntil` lease so concurrent workers cannot double-process the same deadline.
  - Creates `MissedCheckInEvent`, `EmergencyReview`, and `NotificationDeliveryRecord` with unique `idempotencyKey` / `dedupKey` constraints.
  - Failed emails enter exponential backoff (`1m`, `2m`, capped at `maxAttempts = 3`). Before every retry, `isRetryStillValid()` re-verifies that the switch is still enabled and the review was **not** cancelled; stale retries become `suppressed_cancelled` and cancelled reviews can **never** be reactivated by delayed jobs.

---

## 4. Trusted-Contact Notification Eligibility & Security Gap Addressed

In Phase 5, `TrustedContact.role` separates `"trusted_contact"`, `"recovery_participant"`, and `"emergency_contact"`. Because a vault owner might later want specific trusted contacts alerted without promoting them to `recovery_participant` (or want an `emergency_contact` temporarily muted without deleting them), silently broadening `"trusted_contact"` or `"recovery_participant"` would violate least privilege.

**Implemented Design:**
- Added explicit `TrustedContact.receiveEmergencyNotifications` (`Boolean`, default `null`):
  - Contacts invited as `"emergency_contact"` initialize `receiveEmergencyNotifications = true`.
  - Contacts invited as `"trusted_contact"` or `"recovery_participant"` initialize `receiveEmergencyNotifications = false`—they **never** automatically receive emergency notifications unless explicitly opted in by the verified owner under `requireVaultUnlock` + `requireRecentAuth`.
  - Changing a contact's role to or from `"emergency_contact"` defaults `receiveEmergencyNotifications` consistently unless overridden explicitly in the same update.
- **No Share Escalation:** Enabling `receiveEmergencyNotifications` on a `"trusted_contact"` keeps their `role` intact and never unlocks `GET /api/recovery/shares/my` (`shares: []`).

---

## 5. API Endpoints

All routes enforce `requireAuth`, strict `ownerUserId` / active contact checks, CSRF protection (`csrfProtection`), and route-specific rate limiters (`rateLimiters.js`).

### Dead-Man's Switch (`/api/dead-mans-switch`)
- `GET /api/dead-mans-switch` (`requireAppUnlock`): Full owner dashboard, configuration, active missed/review state, eligible contact preview, recent check-ins, delivery records, and audit logs.
- `GET /api/dead-mans-switch/status` (`requireAppUnlock`): Compact status summary for Dashboard widget.
- `GET /api/dead-mans-switch/check-ins` (`requireAppUnlock`): Bounded check-in and missed-deadline history (`limit` 1..50).
- `POST /api/dead-mans-switch/enable` (`requireAppUnlock`, `requireRecentAuth`): Enables switch, records `initial_enable` check-in, computes UTC `nextCheckInDueAt`.
- `POST /api/dead-mans-switch/disable` (`requireAppUnlock`, `requireRecentAuth`): Disables switch, halts active grace period, suppresses pending alerts, cancels any active `pending_emergency_review`, and notifies informed contacts.
- `PUT /api/dead-mans-switch/settings` (`requireAppUnlock`, `requireRecentAuth`): Updates interval, grace period, reminder schedule, email cadence, and non-sensitive stage instructions.
- `POST /api/dead-mans-switch/check-in` (`requireAppUnlock`, `checkInLimiter`): Records `"I'm Safe"` check-in, enforces unique `idempotencyKey` replay protection (`409 DUPLICATE_CHECK_IN`), resolves active missed/grace state, cancels any active review, and notifies previously alerted contacts.

### Emergency Reviews (`/api/emergency-reviews`)
- `GET /api/emergency-reviews` (`requireAppUnlock`): Returns `ownerReviews` and active-relationship-scoped `contactReviews`.
- `GET /api/emergency-reviews/:reviewId` (`requireAppUnlock`): Role-adaptive detail view (owner sees notification deliveries & contact acknowledgements; authorized active contact sees only status, initiation details, non-sensitive owner instructions, and their own response form). Unrelated or removed users receive `404 REVIEW_NOT_FOUND`.
- `POST /api/emergency-reviews/:reviewId/cancel` (`requireAppUnlock`, `requireRecentAuth`): Owner-only cancellation (`403 OWNER_ONLY_ACTION` if invoked by a contact); preserves history, halts retries, resets schedule, and informs alerted contacts.
- `POST /api/emergency-reviews/:reviewId/respond` (`requireAppUnlock`): Authorized active contact acknowledgement (`acknowledged`, `status_note`, `needs_assistance`) allowed strictly while `status === "pending_emergency_review"` (`409 REVIEW_NOT_ACTIVE` after cancellation). Owners are rejected (`403 CONTACT_ONLY_ACTION`).

---

## 6. Database Models & Audit Logging

1. **`DeadMansSwitchConfiguration` (`deadmansswitchconfigurations`):** Unique `ownerUserId`, `enabled`, `status`, schedule parameters, UTC timestamps, `activeMissedEventId`, `activeReviewId`, `processingLockUntil`.
2. **`CheckInEvent` (`checkinevents`):** Append-only owner check-in log with partial unique `{ ownerUserId, idempotencyKey }` index.
3. **`MissedCheckInEvent` (`missedcheckinevents`):** Tracks missed deadline detection, `grace_active` / `resolved_by_owner` / `cancelled_by_owner` / `escalated_to_review`, unique `idempotencyKey`.
4. **`EmergencyReview` (`emergencyreviews`):** Unique `missedCheckInEventId` & `idempotencyKey`; stores `eligibleContactsSnapshot` and `ownerInstructionsSnapshot` with zero asset/key/share fields.
5. **`EmergencyReviewResponse` (`emergencyreviewresponses`):** Unique `{ emergencyReviewId, responderUserId }` acknowledgement record.
6. **`NotificationDeliveryRecord` (`notificationdeliveryrecords`):** Unique `dedupKey`, bounded retry counter (`maxAttempts: 3`), exponential `nextAttemptAt`, `suppressed_cancelled` safety status.
7. **`TrustedContactAuditLog` Extensions:** Added `DEAD_MANS_SWITCH_ENABLED`, `DEAD_MANS_SWITCH_DISABLED`, `DEAD_MANS_SWITCH_SETTINGS_UPDATED`, `CHECK_IN_COMPLETED`, `CHECK_IN_MISSED`, `REMINDER_SCHEDULED`, `REMINDER_DELIVERED`, `REMINDER_FAILED`, `GRACE_PERIOD_STARTED`, `EMERGENCY_REVIEW_CREATED`, `EMERGENCY_CONTACT_NOTIFIED`, `EMERGENCY_CONTACT_ACKNOWLEDGED`, `EMERGENCY_REVIEW_CANCELLED`, and `EMERGENCY_REVIEW_CLOSED`.

---

## 7. Security Boundaries, Known Limitations & Production Requirements

- **Strict Non-Release Guarantee:** Neither `DeadMansSwitchScheduler` nor `EmergencyReview` has read access to decryption keys, Shamir shares, or browser RAM secrets (`VaultContext` remains unlocked strictly by the user's passphrase inside browser RAM).
- **Single-Node Scheduler:** The built-in non-overlapping `setTimeout` polling loop is designed for single-process or small cluster deployments using MongoDB `processingLockUntil` lease locks. High-throughput multi-region production clusters should offload ticks to a dedicated singleton worker process or distributed queue worker calling `runDeadMansSwitchTick()` to isolate web HTTP latency.
- **Clock Integrity & Email Deliverability:** All server deadline comparisons depend on synchronized host UTC (`NTP`) and authenticated SMTP credentials (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `EMAIL_FROM`). Missed check-in emails can still be delayed or filtered by recipient mail providers outside the application's control.
- **Check-In Auth Prerequisite:** Owners with Phase 3 App Lock enabled must unlock App Lock (`PIN` or `WebAuthn`) before recording a check-in. Account suspension or forgotten passwords use Phase 2 recovery flows before checking in.
