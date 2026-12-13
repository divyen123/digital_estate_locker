import EmergencyShareContribution from "../models/EmergencyShareContribution.js";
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
  shareTargetType = null,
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
  if (shareTargetType) {
    filter.shareTargetType = shareTargetType;
  }

  const activeSets = await KeyShareSet.find(filter);
  if (activeSets.length === 0) {
    return null;
  }

  const revokedSetIds = [];
  const configSetUpdate = {};

  for (const activeSet of activeSets) {
    activeSet.status = statusToSet;
    activeSet.revocationReason = reason;
    activeSet.revokedAt = now;
    await activeSet.save();
    revokedSetIds.push(activeSet._id);

    const target = activeSet.shareTargetType || "vault_master_key";
    if (target === "emergency_release_kek") {
      configSetUpdate.activeEmergencyShareSetId = null;
      configSetUpdate.emergencyNeedsRegeneration = true;
    } else {
      configSetUpdate.activeShareSetId = null;
      configSetUpdate.needsRegeneration = true;
    }
  }

  await Promise.all([
    EncryptedKeyShare.updateMany(
      { shareSetId: { $in: revokedSetIds }, status: "active" },
      { $set: { status: statusToSet, revokedAt: now } }
    ),
    EmergencyShareContribution.deleteMany({
      ownerUserId,
      shareSetId: { $in: revokedSetIds },
    }),
    RecoveryConfiguration.updateOne(
      { ownerUserId },
      { $set: configSetUpdate }
    ),
    ...revokedSetIds.map((setId) =>
      recordPhase5AuditEvent({
        ownerUserId,
        actorUserId,
        actorRole,
        eventType: "SHARE_SET_REVOKED",
        targetContactId,
        targetShareSetId: setId,
        outcome: "success",
        details: reason,
      })
    ),
  ]);

  return activeSets[0];
}
