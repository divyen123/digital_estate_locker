import TrustedContactAuditLog from "../models/TrustedContactAuditLog.js";

/**
 * Appends an immutable, zero-secret security audit record for Phase 5
 * trusted-contact, recipient-key, threshold, and key-share events.
 */
export async function recordPhase5AuditEvent({
  ownerUserId,
  actorUserId,
  actorRole = "owner",
  eventType,
  targetContactId = null,
  targetInvitationId = null,
  targetShareSetId = null,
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
    outcome,
    details: String(details || "").slice(0, 300),
  });
}
