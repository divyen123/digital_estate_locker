import EmergencyAccessPolicy from "../models/EmergencyAccessPolicy.js";
import EmergencyAccessRequest from "../models/EmergencyAccessRequest.js";
import NotificationDeliveryRecord from "../models/NotificationDeliveryRecord.js";
import TrustedContact from "../models/TrustedContact.js";
import User from "../models/User.js";
import { recordPhase5AuditEvent } from "./auditLogService.js";
import { deliverTrackedEmail } from "./deadMansSwitchNotificationService.js";
import {
  sendEmergencyAccessRequestedContactEmail,
  sendEmergencyAccessRequestedOwnerEmail,
  sendEmergencyRecoveryAuthorizedEmail,
  sendEmergencyRequestTerminalEmail,
  sendEmergencyVerificationUpdatedEmail,
  sendEmergencyWaitingStartedEmail,
} from "./emailService.js";

const RETRY_BASE_DELAY_MS = 60 * 1000;

async function getEligibleNotificationTargets({ policy, request, excludeUserIds = [] }) {
  const excluded = new Set(excludeUserIds.map((id) => String(id)));
  const contactIds = new Set([
    ...(policy?.eligibleContactIds || []).map((id) => String(id)),
    ...(policy?.designatedVerifierContactIds || []).map((id) => String(id)),
    ...(request?.eligibleContactIdsSnapshot || []).map((id) => String(id)),
  ]);

  if (contactIds.size === 0) {
    return [];
  }

  const contacts = await TrustedContact.find({
    _id: { $in: [...contactIds] },
    ownerUserId: request.ownerUserId,
    status: "active",
  });

  if (contacts.length === 0) {
    return [];
  }

  const users = await User.find({
    _id: { $in: contacts.map((c) => c.contactUserId) },
    accountStatus: "active",
    emailVerified: true,
  }).select("name email");

  const userById = new Map(users.map((u) => [String(u._id), u]));

  return contacts
    .filter((c) => {
      const uid = String(c.contactUserId);
      return !excluded.has(uid) && userById.has(uid);
    })
    .map((c) => ({
      contact: c,
      user: userById.get(String(c.contactUserId)),
    }));
}

export async function suppressPendingEmergencyAccessNotifications({
  ownerUserId,
  requestId,
}) {
  await NotificationDeliveryRecord.updateMany(
    {
      ownerUserId,
      relatedEmergencyRequestId: requestId,
      status: { $in: ["pending", "failed"] },
      notificationType: {
        $nin: ["emergency_access_cancelled", "emergency_access_disputed"],
      },
    },
    {
      $set: {
        status: "suppressed_cancelled",
        nextAttemptAt: null,
      },
    }
  );
}

export async function notifyEmergencyRequestCreated({
  ownerUser,
  requesterContact,
  policy,
  request,
  now = new Date(),
}) {
  const prefs = policy?.notificationPreferences || {};

  if (prefs.emailOwnerOnRequest !== false && ownerUser?.email) {
    await deliverTrackedEmail({
      ownerUserId: ownerUser._id,
      recipientUserId: ownerUser._id,
      recipientEmail: ownerUser.email,
      recipientRole: "owner",
      notificationType: "emergency_access_requested_owner",
      dedupKey: `ea:req-owner:${String(request._id)}`,
      relatedEmergencyRequestId: request._id,
      now,
      sendFn: () =>
        sendEmergencyAccessRequestedOwnerEmail({
          to: ownerUser.email,
          ownerName: ownerUser.name,
          requesterName: requesterContact.displayName,
          claimedEmergencyType: request.claimedEmergencyType,
          requestId: request._id,
        }),
    }).catch(() => {});
  }

  if (prefs.emailContactsOnRequest !== false) {
    const targets = await getEligibleNotificationTargets({
      policy,
      request,
      excludeUserIds: [ownerUser._id, request.requesterUserId],
    });

    for (const { contact, user } of targets) {
      await deliverTrackedEmail({
        ownerUserId: ownerUser._id,
        recipientUserId: user._id,
        recipientEmail: user.email,
        recipientRole: contact.role,
        trustedContactId: contact._id,
        notificationType: "emergency_access_requested_contact",
        dedupKey: `ea:req-contact:${String(request._id)}:${String(user._id)}`,
        relatedEmergencyRequestId: request._id,
        targetAuditEventType: "EMERGENCY_CONTACT_NOTIFIED",
        now,
        sendFn: () =>
          sendEmergencyAccessRequestedContactEmail({
            to: user.email,
            contactName: contact.displayName || user.name,
            ownerName: ownerUser.name,
            requesterName: requesterContact.displayName,
            claimedEmergencyType: request.claimedEmergencyType,
            requestId: request._id,
          }),
      }).catch(() => {});
    }
  }
}

export async function notifyVerificationUpdated({
  ownerUser,
  policy,
  request,
  outcome,
  now = new Date(),
}) {
  if (policy?.notificationPreferences?.emailOnVerificationChange === false) {
    return;
  }

  if (ownerUser?.email) {
    await deliverTrackedEmail({
      ownerUserId: ownerUser._id,
      recipientUserId: ownerUser._id,
      recipientEmail: ownerUser.email,
      recipientRole: "owner",
      notificationType: "emergency_access_verification_updated",
      dedupKey: `ea:verify:${String(request._id)}:${String(ownerUser._id)}:${outcome}`,
      relatedEmergencyRequestId: request._id,
      now,
      sendFn: () =>
        sendEmergencyVerificationUpdatedEmail({
          to: ownerUser.email,
          recipientName: ownerUser.name,
          ownerName: ownerUser.name,
          outcome,
          requestId: request._id,
        }),
    }).catch(() => {});
  }

  const targets = await getEligibleNotificationTargets({
    policy,
    request,
    excludeUserIds: [ownerUser._id],
  });

  for (const { contact, user } of targets) {
    await deliverTrackedEmail({
      ownerUserId: ownerUser._id,
      recipientUserId: user._id,
      recipientEmail: user.email,
      recipientRole: contact.role,
      trustedContactId: contact._id,
      notificationType: "emergency_access_verification_updated",
      dedupKey: `ea:verify:${String(request._id)}:${String(user._id)}:${outcome}`,
      relatedEmergencyRequestId: request._id,
      now,
      sendFn: () =>
        sendEmergencyVerificationUpdatedEmail({
          to: user.email,
          recipientName: contact.displayName || user.name,
          ownerName: ownerUser.name,
          outcome,
          requestId: request._id,
        }),
    }).catch(() => {});
  }
}

export async function notifyWaitingPeriodStarted({
  ownerUser,
  policy,
  request,
  now = new Date(),
}) {
  if (policy?.notificationPreferences?.emailOnWaitingStart === false) {
    return;
  }

  if (ownerUser?.email) {
    await deliverTrackedEmail({
      ownerUserId: ownerUser._id,
      recipientUserId: ownerUser._id,
      recipientEmail: ownerUser.email,
      recipientRole: "owner",
      notificationType: "emergency_access_waiting_started_owner",
      dedupKey: `ea:wait-owner:${String(request._id)}`,
      relatedEmergencyRequestId: request._id,
      now,
      sendFn: () =>
        sendEmergencyWaitingStartedEmail({
          to: ownerUser.email,
          recipientName: ownerUser.name,
          ownerName: ownerUser.name,
          isOwner: true,
          waitingEndsAt: request.waitingPeriodEndsAt,
          requestId: request._id,
        }),
    }).catch(() => {});
  }

  const targets = await getEligibleNotificationTargets({
    policy,
    request,
    excludeUserIds: [ownerUser._id],
  });

  for (const { contact, user } of targets) {
    await deliverTrackedEmail({
      ownerUserId: ownerUser._id,
      recipientUserId: user._id,
      recipientEmail: user.email,
      recipientRole: contact.role,
      trustedContactId: contact._id,
      notificationType: "emergency_access_waiting_started_contact",
      dedupKey: `ea:wait-contact:${String(request._id)}:${String(user._id)}`,
      relatedEmergencyRequestId: request._id,
      now,
      sendFn: () =>
        sendEmergencyWaitingStartedEmail({
          to: user.email,
          recipientName: contact.displayName || user.name,
          ownerName: ownerUser.name,
          isOwner: false,
          waitingEndsAt: request.waitingPeriodEndsAt,
          requestId: request._id,
        }),
    }).catch(() => {});
  }
}

export async function notifyRecoveryAuthorized({
  ownerUser,
  policy,
  request,
  now = new Date(),
}) {
  if (policy?.notificationPreferences?.emailOnRecoveryAuthorized === false) {
    return;
  }

  if (ownerUser?.email) {
    await deliverTrackedEmail({
      ownerUserId: ownerUser._id,
      recipientUserId: ownerUser._id,
      recipientEmail: ownerUser.email,
      recipientRole: "owner",
      notificationType: "emergency_access_authorized",
      dedupKey: `ea:auth:${String(request._id)}:${String(ownerUser._id)}`,
      relatedEmergencyRequestId: request._id,
      now,
      sendFn: () =>
        sendEmergencyRecoveryAuthorizedEmail({
          to: ownerUser.email,
          recipientName: ownerUser.name,
          ownerName: ownerUser.name,
          isOwner: true,
          requestId: request._id,
        }),
    }).catch(() => {});
  }

  const targets = await getEligibleNotificationTargets({
    policy,
    request,
    excludeUserIds: [ownerUser._id],
  });

  for (const { contact, user } of targets) {
    await deliverTrackedEmail({
      ownerUserId: ownerUser._id,
      recipientUserId: user._id,
      recipientEmail: user.email,
      recipientRole: contact.role,
      trustedContactId: contact._id,
      notificationType: "emergency_access_authorized",
      dedupKey: `ea:auth:${String(request._id)}:${String(user._id)}`,
      relatedEmergencyRequestId: request._id,
      now,
      sendFn: () =>
        sendEmergencyRecoveryAuthorizedEmail({
          to: user.email,
          recipientName: contact.displayName || user.name,
          ownerName: ownerUser.name,
          isOwner: false,
          requestId: request._id,
        }),
    }).catch(() => {});
  }
}

export async function notifyEmergencyRequestTerminal({
  ownerUser,
  policy,
  request,
  actionType,
  now = new Date(),
}) {
  if (policy?.notificationPreferences?.emailOnCancelOrDispute === false) {
    return;
  }

  const notificationType =
    actionType === "disputed"
      ? "emergency_access_disputed"
      : "emergency_access_cancelled";

  if (ownerUser?.email) {
    await deliverTrackedEmail({
      ownerUserId: ownerUser._id,
      recipientUserId: ownerUser._id,
      recipientEmail: ownerUser.email,
      recipientRole: "owner",
      notificationType,
      dedupKey: `ea:term:${actionType}:${String(request._id)}:${String(ownerUser._id)}`,
      relatedEmergencyRequestId: request._id,
      now,
      sendFn: () =>
        sendEmergencyRequestTerminalEmail({
          to: ownerUser.email,
          recipientName: ownerUser.name,
          ownerName: ownerUser.name,
          actionType,
          actedAt: now,
          requestId: request._id,
        }),
    }).catch(() => {});
  }

  const targets = await getEligibleNotificationTargets({
    policy,
    request,
    excludeUserIds: [ownerUser._id],
  });

  for (const { contact, user } of targets) {
    await deliverTrackedEmail({
      ownerUserId: ownerUser._id,
      recipientUserId: user._id,
      recipientEmail: user.email,
      recipientRole: contact.role,
      trustedContactId: contact._id,
      notificationType,
      dedupKey: `ea:term:${actionType}:${String(request._id)}:${String(user._id)}`,
      relatedEmergencyRequestId: request._id,
      now,
      sendFn: () =>
        sendEmergencyRequestTerminalEmail({
          to: user.email,
          recipientName: contact.displayName || user.name,
          ownerName: ownerUser.name,
          actionType,
          actedAt: now,
          requestId: request._id,
        }),
    }).catch(() => {});
  }
}

export async function processEmergencyAccessNotificationRetries({
  now = new Date(),
  batchLimit = 50,
} = {}) {
  const due = await NotificationDeliveryRecord.find({
    status: "failed",
    relatedEmergencyRequestId: { $ne: null },
    nextAttemptAt: { $lte: now },
  })
    .sort({ nextAttemptAt: 1 })
    .limit(batchLimit);

  let retriedCount = 0;
  let sentCount = 0;
  let suppressedCount = 0;

  for (const row of due) {
    if (row.attempts >= row.maxAttempts) {
      await NotificationDeliveryRecord.updateOne(
        { _id: row._id, status: "failed" },
        { $set: { status: "exhausted", nextAttemptAt: null } }
      );
      continue;
    }

    const claimed = await NotificationDeliveryRecord.findOneAndUpdate(
      { _id: row._id, status: "failed", nextAttemptAt: { $lte: now } },
      { $set: { status: "pending" }, $inc: { attempts: 1 } },
      { returnDocument: "after" }
    );
    if (!claimed) continue;

    const [request, policy, ownerUser, recipientUser] = await Promise.all([
      EmergencyAccessRequest.findById(claimed.relatedEmergencyRequestId),
      EmergencyAccessPolicy.findOne({ ownerUserId: claimed.ownerUserId }),
      User.findById(claimed.ownerUserId).select("name email accountStatus emailVerified"),
      User.findById(claimed.recipientUserId).select("name email accountStatus emailVerified"),
    ]);

    const invalidTerminalAlert =
      !request ||
      !ownerUser ||
      ownerUser.accountStatus !== "active" ||
      !recipientUser ||
      recipientUser.accountStatus !== "active";

    const isCancellationAlert =
      claimed.notificationType === "emergency_access_cancelled" ||
      claimed.notificationType === "emergency_access_disputed";

    const staleActiveRequest =
      !isCancellationAlert &&
      request &&
      ["cancelled", "disputed", "rejected"].includes(request.status);

    if (invalidTerminalAlert || staleActiveRequest || (!isCancellationAlert && !policy?.enabled)) {
      claimed.status = "suppressed_cancelled";
      claimed.nextAttemptAt = null;
      await claimed.save();
      suppressedCount += 1;
      continue;
    }

    retriedCount += 1;
    try {
      const requesterContact = await TrustedContact.findById(
        request.requesterContactId
      );
      switch (claimed.notificationType) {
        case "emergency_access_requested_owner":
          await sendEmergencyAccessRequestedOwnerEmail({
            to: ownerUser.email,
            ownerName: ownerUser.name,
            requesterName: requesterContact?.displayName || "Trusted Contact",
            claimedEmergencyType: request.claimedEmergencyType,
            requestId: request._id,
          });
          break;
        case "emergency_access_requested_contact":
          await sendEmergencyAccessRequestedContactEmail({
            to: recipientUser.email,
            contactName: recipientUser.name,
            ownerName: ownerUser.name,
            requesterName: requesterContact?.displayName || "Trusted Contact",
            claimedEmergencyType: request.claimedEmergencyType,
            requestId: request._id,
          });
          break;
        case "emergency_access_verification_updated":
          await sendEmergencyVerificationUpdatedEmail({
            to: recipientUser.email,
            recipientName: recipientUser.name,
            ownerName: ownerUser.name,
            outcome: request.verification?.outcome || "updated",
            requestId: request._id,
          });
          break;
        case "emergency_access_waiting_started_owner":
          await sendEmergencyWaitingStartedEmail({
            to: ownerUser.email,
            recipientName: ownerUser.name,
            ownerName: ownerUser.name,
            isOwner: true,
            waitingEndsAt: request.waitingPeriodEndsAt || now,
            requestId: request._id,
          });
          break;
        case "emergency_access_waiting_started_contact":
          await sendEmergencyWaitingStartedEmail({
            to: recipientUser.email,
            recipientName: recipientUser.name,
            ownerName: ownerUser.name,
            isOwner: false,
            waitingEndsAt: request.waitingPeriodEndsAt || now,
            requestId: request._id,
          });
          break;
        case "emergency_access_authorized":
          await sendEmergencyRecoveryAuthorizedEmail({
            to: recipientUser.email,
            recipientName: recipientUser.name,
            ownerName: ownerUser.name,
            isOwner: String(recipientUser._id) === String(ownerUser._id),
            requestId: request._id,
          });
          break;
        case "emergency_access_cancelled":
        case "emergency_access_disputed":
          await sendEmergencyRequestTerminalEmail({
            to: recipientUser.email,
            recipientName: recipientUser.name,
            ownerName: ownerUser.name,
            actionType:
              claimed.notificationType === "emergency_access_disputed"
                ? "disputed"
                : "cancelled",
            actedAt: request.cancelledAt || request.disputedAt || now,
            requestId: request._id,
          });
          break;
        default:
          throw new Error("Unsupported Phase 7 notification type");
      }

      claimed.status = "sent";
      claimed.sentAt = now;
      claimed.nextAttemptAt = null;
      claimed.lastErrorCode = "";
      await claimed.save();
      sentCount += 1;
    } catch (err) {
      const code =
        typeof err?.code === "string"
          ? err.code.slice(0, 80)
          : "EMAIL_DELIVERY_FAILED";
      const exhausted = claimed.attempts >= claimed.maxAttempts;
      claimed.status = exhausted ? "exhausted" : "failed";
      claimed.lastErrorCode = code;
      claimed.nextAttemptAt = exhausted
        ? null
        : new Date(now.getTime() + RETRY_BASE_DELAY_MS * claimed.attempts);
      await claimed.save();

      await recordPhase5AuditEvent({
        ownerUserId: claimed.ownerUserId,
        actorUserId: claimed.ownerUserId,
        actorRole: "system",
        eventType: "REMINDER_FAILED",
        targetContactId: claimed.trustedContactId,
        targetEmergencyRequestId: claimed.relatedEmergencyRequestId,
        outcome: "rejected",
        details: `Emergency access notification retry failed (${code}); attempt ${claimed.attempts}/${claimed.maxAttempts}.`,
      }).catch(() => {});
    }
  }

  return { retriedCount, sentCount, suppressedCount };
}
