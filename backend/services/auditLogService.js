import TrustedContactAuditLog from "../models/TrustedContactAuditLog.js";

/**
 * Appends an immutable, zero-secret security audit record for Phase 5 & Phase 6
 * trusted-contact, recipient-key, threshold, key-share, Dead-Man's Switch,
 * check-in, and emergency-review events.
 */
export async function recordPhase5AuditEvent({
  ownerUserId,
  actorUserId,
  actorRole = "owner",
  eventType,
  targetContactId = null,
  targetInvitationId = null,
  targetShareSetId = null,
  targetMissedCheckInId = null,
  targetReviewId = null,
  outcome = "success",
  details = "",
}) {
  return TrustedContactAuditLog.create({
    ownerUserId,
    actorUserId,
    actorRole,
    eventType,
    targetContactId,
    targetInvitationId,
    targetShareSetId,
    targetMissedCheckInId,
    targetReviewId,
    outcome,
    details: String(details || "").slice(0, 300),
  });
}
