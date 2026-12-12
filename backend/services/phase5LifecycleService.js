import EncryptedKeyShare from "../models/EncryptedKeyShare.js";
import KeyShareSet from "../models/KeyShareSet.js";
import RecoveryConfiguration from "../models/RecoveryConfiguration.js";
import { recordPhase5AuditEvent } from "./auditLogService.js";

/**
 * Invalidates an owner's active share set and all associated active encrypted shares
 * when threshold settings, eligible participants, contact roles, or recipient keys change.
 */
export async function invalidateActiveShareSet({
  ownerUserId,
  actorUserId,
  actorRole = "owner",
  reason,
  targetContactId = null,
  statusToSet = "revoked",
  pullContactId = null,
  onlyIfParticipantContactId = null,
}) {
  const now = new Date();

  if (pullContactId) {
    await RecoveryConfiguration.updateOne(
      { ownerUserId },
      { $pull: { participantContactIds: pullContactId } }
    );
  }

  const filter = { ownerUserId, status: "active" };
  if (onlyIfParticipantContactId) {
    filter["participantRefs.trustedContactId"] = onlyIfParticipantContactId;
  }

  const activeSet = await KeyShareSet.findOne(filter);
  if (!activeSet) {
    return null;
  }

  activeSet.status = statusToSet;
  activeSet.revocationReason = reason;
  activeSet.revokedAt = now;
  await activeSet.save();

  await Promise.all([
    EncryptedKeyShare.updateMany(
      { shareSetId: activeSet._id, status: "active" },
      { $set: { status: statusToSet, revokedAt: now } }
    ),
    RecoveryConfiguration.updateOne(
      { ownerUserId },
      {
        $set: {
          activeShareSetId: null,
          needsRegeneration: true,
        },
      }
    ),
    recordPhase5AuditEvent({
      ownerUserId,
      actorUserId,
      actorRole,
      eventType: "SHARE_SET_REVOKED",
      targetContactId,
      targetShareSetId: activeSet._id,
      outcome: "success",
      details: reason,
    }),
  ]);

  return activeSet;
}
