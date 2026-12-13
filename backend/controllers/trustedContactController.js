import ContactInvitation from "../models/ContactInvitation.js";
import EmergencyAccessPolicy from "../models/EmergencyAccessPolicy.js";
import EncryptedKeyShare from "../models/EncryptedKeyShare.js";
import KeyShareSet from "../models/KeyShareSet.js";
import RecipientPublicKey from "../models/RecipientPublicKey.js";
import TrustedContact from "../models/TrustedContact.js";
import TrustedContactAuditLog from "../models/TrustedContactAuditLog.js";
import User from "../models/User.js";
import { recordPhase5AuditEvent } from "../services/auditLogService.js";
import {
  sendInvitationDecisionNotification,
  sendTrustedContactInvitationEmail,
} from "../services/emailService.js";
import { reevaluateActiveRequestsForOwner } from "../services/emergencyAccessService.js";
import { invalidateActiveShareSet } from "../services/phase5LifecycleService.js";
import { AppError } from "../utils/AppError.js";
import { generateSecureToken, hashToken } from "../utils/crypto.js";
import { isValidObjectId, normalizeEmail } from "../utils/validators.js";

/**
 * Factory creating Trusted Contact invitation, acceptance, role permission,
 * contact removal, incoming relationship, and audit-log endpoints.
 *
 * @param {{ securityConfig: ReturnType<import("../config/security.js").getSecurityConfig> }} deps
 */
export function createTrustedContactController({ securityConfig }) {
  async function expireOverdueInvitationsForOwner(ownerUserId) {
    const now = new Date();
    const overdue = await ContactInvitation.find({
      ownerUserId,
      status: "pending",
      expiresAt: { $lte: now },
    });

    for (const invite of overdue) {
      invite.status = "expired";
      invite.tokenHash = null;
      await invite.save();
      await recordPhase5AuditEvent({
        ownerUserId,
        actorUserId: ownerUserId,
        actorRole: "system",
        eventType: "INVITATION_EXPIRED",
        targetInvitationId: invite._id,
        outcome: "success",
        details: `Invitation to ${invite.invitedEmail} expired cleanly.`,
      });
    }
  }

  async function createInvitation(req, res, next) {
    let createdInvitation = null;

    try {
      const invitedEmail = normalizeEmail(req.body.email);
      const contactName = req.body.name.trim();
      const relationship = String(req.body.relationship || "").trim();
      const personalNote = String(req.body.personalNote || "").trim();
      const assignedRole = req.body.assignedRole;

      if (invitedEmail === req.user.email) {
        return next(
          new AppError(
            "You cannot invite your own account email as a trusted contact.",
            400,
            { code: "CANNOT_INVITE_SELF" }
          )
        );
      }

      await expireOverdueInvitationsForOwner(req.user._id);

      const inviteeUser = await User.findOne({ email: invitedEmail });
      if (
        !inviteeUser ||
        !inviteeUser.emailVerified ||
        inviteeUser.accountStatus !== "active"
      ) {
        return next(
          new AppError(
            "Unable to invite this email address. Confirm the recipient has an active, verified Digital Estate Planner account.",
            400,
            { code: "INVITATION_TARGET_INELIGIBLE" }
          )
        );
      }

      const existingContact = await TrustedContact.findOne({
        ownerUserId: req.user._id,
        contactUserId: inviteeUser._id,
        status: "active",
      });
      if (existingContact) {
        return next(
          new AppError(
            "This user is already an active trusted contact in your estate circle.",
            409,
            { code: "CONTACT_ALREADY_EXISTS" }
          )
        );
      }

      const now = new Date();
      const existingPending = await ContactInvitation.findOne({
        ownerUserId: req.user._id,
        invitedEmail,
        status: "pending",
        expiresAt: { $gt: now },
      });
      if (existingPending) {
        return next(
          new AppError(
            "A pending invitation already exists for this email address.",
            409,
            { code: "INVITATION_ALREADY_EXISTS" }
          )
        );
      }

      const rawToken = generateSecureToken(32);
      const tokenHash = hashToken(rawToken);
      const expiresAt = new Date(
        Date.now() + securityConfig.contactInvitationTtlMs
      );

      createdInvitation = await ContactInvitation.create({
        ownerUserId: req.user._id,
        invitedEmail,
        contactName,
        relationship,
        personalNote,
        assignedRole,
        status: "pending",
        tokenHash,
        expiresAt,
        lastSentAt: now,
      });

      await sendTrustedContactInvitationEmail({
        to: invitedEmail,
        contactName,
        ownerName: req.user.name,
        role: assignedRole,
        relationship,
        personalNote,
        token: rawToken,
      });

      await recordPhase5AuditEvent({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        eventType: "INVITATION_CREATED",
        targetInvitationId: createdInvitation._id,
        outcome: "success",
        details: `Invited ${invitedEmail} as ${assignedRole}.`,
      });

      return res.status(201).json({
        success: true,
        message: `Invitation dispatched to ${invitedEmail}.`,
        invitation: createdInvitation.toSafeObject(),
      });
    } catch (error) {
      if (createdInvitation?._id) {
        await ContactInvitation.deleteOne({ _id: createdInvitation._id }).catch(
          () => {}
        );
      }
      if (error?.code === 11000) {
        return next(
          new AppError(
            "A pending invitation already exists for this email address.",
            409,
            { code: "INVITATION_ALREADY_EXISTS" }
          )
        );
      }
      return next(error);
    }
  }

  async function listInvitations(req, res, next) {
    try {
      await expireOverdueInvitationsForOwner(req.user._id);

      const invitations = await ContactInvitation.find({
        ownerUserId: req.user._id,
      }).sort({ createdAt: -1 });

      return res.status(200).json({
        success: true,
        invitations: invitations.map((inv) => inv.toSafeObject()),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function resendInvitation(req, res, next) {
    try {
      const { invitationId } = req.params;
      if (!isValidObjectId(invitationId)) {
        return next(
          new AppError("Invalid invitation identifier.", 400, {
            code: "INVALID_INVITATION_ID",
          })
        );
      }

      const invitation = await ContactInvitation.findOne({
        _id: invitationId,
        ownerUserId: req.user._id,
      });

      if (!invitation) {
        return next(
          new AppError("Invitation not found.", 404, {
            code: "INVITATION_NOT_FOUND",
          })
        );
      }

      if (!["pending", "expired"].includes(invitation.status)) {
        return next(
          new AppError(
            `Cannot resend an invitation that is already ${invitation.status}.`,
            400,
            { code: "INVITATION_NOT_RESENDABLE" }
          )
        );
      }

      const rawToken = generateSecureToken(32);
      const now = new Date();
      invitation.status = "pending";
      invitation.tokenHash = hashToken(rawToken);
      invitation.expiresAt = new Date(
        now.getTime() + securityConfig.contactInvitationTtlMs
      );
      invitation.resendCount += 1;
      invitation.lastSentAt = now;
      await invitation.save();

      await sendTrustedContactInvitationEmail({
        to: invitation.invitedEmail,
        contactName: invitation.contactName,
        ownerName: req.user.name,
        role: invitation.assignedRole,
        relationship: invitation.relationship,
        personalNote: invitation.personalNote,
        token: rawToken,
      });

      await recordPhase5AuditEvent({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        eventType: "INVITATION_RESENT",
        targetInvitationId: invitation._id,
        outcome: "success",
        details: `Resent invitation (#${invitation.resendCount}) to ${invitation.invitedEmail}.`,
      });

      return res.status(200).json({
        success: true,
        message: "Fresh invitation link sent.",
        invitation: invitation.toSafeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function revokeInvitation(req, res, next) {
    try {
      const { invitationId } = req.params;
      if (!isValidObjectId(invitationId)) {
        return next(
          new AppError("Invalid invitation identifier.", 400, {
            code: "INVALID_INVITATION_ID",
          })
        );
      }

      const invitation = await ContactInvitation.findOne({
        _id: invitationId,
        ownerUserId: req.user._id,
      });

      if (!invitation) {
        return next(
          new AppError("Invitation not found.", 404, {
            code: "INVITATION_NOT_FOUND",
          })
        );
      }

      if (!["pending", "expired"].includes(invitation.status)) {
        return next(
          new AppError(
            `Invitation is already ${invitation.status} and cannot be revoked.`,
            400,
            { code: "INVITATION_NOT_REVOKABLE" }
          )
        );
      }

      invitation.status = "revoked";
      invitation.tokenHash = null;
      invitation.revokedAt = new Date();
      await invitation.save();

      await recordPhase5AuditEvent({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        eventType: "INVITATION_REVOKED",
        targetInvitationId: invitation._id,
        outcome: "success",
        details: `Revoked pending invitation to ${invitation.invitedEmail}.`,
      });

      return res.status(200).json({
        success: true,
        message: "Invitation revoked.",
        invitation: invitation.toSafeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function loadAndAuthorizeInvitationToken(token, actorUser) {
    const tokenHash = hashToken(token);
    const invitation = await ContactInvitation.findOne({ tokenHash }).select(
      "+tokenHash"
    );

    if (!invitation) {
      throw new AppError(
        "Invitation link is invalid, expired, or has already been used.",
        404,
        { code: "INVITATION_INVALID_OR_EXPIRED" }
      );
    }

    const now = new Date();
    if (invitation.status === "pending" && invitation.expiresAt <= now) {
      invitation.status = "expired";
      invitation.tokenHash = null;
      await invitation.save();
      await recordPhase5AuditEvent({
        ownerUserId: invitation.ownerUserId,
        actorUserId: actorUser._id,
        actorRole: "system",
        eventType: "INVITATION_EXPIRED",
        targetInvitationId: invitation._id,
        outcome: "success",
        details: "Token presented after expiration.",
      });
      throw new AppError(
        "Invitation link is invalid, expired, or has already been used.",
        404,
        { code: "INVITATION_INVALID_OR_EXPIRED" }
      );
    }

    if (invitation.status !== "pending") {
      throw new AppError(
        "Invitation link is invalid, expired, or has already been used.",
        404,
        { code: "INVITATION_INVALID_OR_EXPIRED" }
      );
    }

    if (actorUser.email !== invitation.invitedEmail) {
      throw new AppError(
        "This invitation is addressed to a different email account. Sign in with the invited email address to respond.",
        403,
        { code: "INVITATION_EMAIL_MISMATCH" }
      );
    }

    return { invitation, tokenHash };
  }

  async function inspectInvitation(req, res, next) {
    try {
      const { invitation } = await loadAndAuthorizeInvitationToken(
        req.body.token,
        req.user
      );

      const [owner, hasActiveKey] = await Promise.all([
        User.findById(invitation.ownerUserId).select("name"),
        RecipientPublicKey.exists({ userId: req.user._id, status: "active" }),
      ]);

      return res.status(200).json({
        success: true,
        invitation: {
          id: String(invitation._id),
          ownerName: owner?.name || "Vault Owner",
          contactName: invitation.contactName,
          invitedEmail: invitation.invitedEmail,
          relationship: invitation.relationship || "",
          personalNote: invitation.personalNote || "",
          assignedRole: invitation.assignedRole,
          expiresAt: invitation.expiresAt,
          status: invitation.status,
        },
        recipientStatus: {
          hasActiveRecipientKey: Boolean(hasActiveKey),
        },
      });
    } catch (error) {
      return next(error);
    }
  }

  async function acceptInvitation(req, res, next) {
    try {
      const { invitation, tokenHash } = await loadAndAuthorizeInvitationToken(
        req.body.token,
        req.user
      );

      const now = new Date();
      const consumed = await ContactInvitation.findOneAndUpdate(
        {
          _id: invitation._id,
          tokenHash,
          status: "pending",
          expiresAt: { $gt: now },
        },
        {
          $set: {
            status: "accepted",
            tokenHash: null,
            acceptedByUserId: req.user._id,
            respondedAt: now,
          },
        },
        { returnDocument: "after" }
      );

      if (!consumed) {
        return next(
          new AppError(
            "Invitation link is invalid, expired, or has already been used.",
            404,
            { code: "INVITATION_INVALID_OR_EXPIRED" }
          )
        );
      }

      const existingActiveContact = await TrustedContact.findOne({
        ownerUserId: consumed.ownerUserId,
        contactUserId: req.user._id,
        status: "active",
      });

      const contact =
        existingActiveContact ||
        (await TrustedContact.create({
          ownerUserId: consumed.ownerUserId,
          contactUserId: req.user._id,
          invitationId: consumed._id,
          displayName: consumed.contactName,
          contactEmail: req.user.email,
          relationship: consumed.relationship || "",
          personalNote: consumed.personalNote || "",
          role: consumed.assignedRole,
          receiveEmergencyNotifications:
            consumed.assignedRole === "emergency_contact",
          status: "active",
          verifiedAt: now,
        }));

      const owner = await User.findById(consumed.ownerUserId).select(
        "name email"
      );

      if (owner?.email) {
        await sendInvitationDecisionNotification({
          to: owner.email,
          ownerName: owner.name,
          contactName: consumed.contactName,
          decision: "accepted",
          role: consumed.assignedRole,
        }).catch(() => {});
      }

      await recordPhase5AuditEvent({
        ownerUserId: consumed.ownerUserId,
        actorUserId: req.user._id,
        actorRole: "contact",
        eventType: "INVITATION_ACCEPTED",
        targetContactId: contact._id,
        targetInvitationId: consumed._id,
        outcome: "success",
        details: `${req.user.email} accepted trusted contact invitation (${consumed.assignedRole}).`,
      });

      const hasActiveKey = Boolean(
        await RecipientPublicKey.exists({
          userId: req.user._id,
          status: "active",
        })
      );

      return res.status(200).json({
        success: true,
        message: "Invitation accepted. You are now a verified trusted contact.",
        invitation: consumed.toSafeObject(),
        recipientStatus: {
          hasActiveRecipientKey: hasActiveKey,
        },
      });
    } catch (error) {
      return next(error);
    }
  }

  async function declineInvitation(req, res, next) {
    try {
      const { invitation, tokenHash } = await loadAndAuthorizeInvitationToken(
        req.body.token,
        req.user
      );

      const now = new Date();
      const consumed = await ContactInvitation.findOneAndUpdate(
        {
          _id: invitation._id,
          tokenHash,
          status: "pending",
          expiresAt: { $gt: now },
        },
        {
          $set: {
            status: "declined",
            tokenHash: null,
            respondedAt: now,
          },
        },
        { returnDocument: "after" }
      );

      if (!consumed) {
        return next(
          new AppError(
            "Invitation link is invalid, expired, or has already been used.",
            404,
            { code: "INVITATION_INVALID_OR_EXPIRED" }
          )
        );
      }

      const owner = await User.findById(consumed.ownerUserId).select(
        "name email"
      );
      if (owner?.email) {
        await sendInvitationDecisionNotification({
          to: owner.email,
          ownerName: owner.name,
          contactName: consumed.contactName,
          decision: "declined",
          role: consumed.assignedRole,
        }).catch(() => {});
      }

      await recordPhase5AuditEvent({
        ownerUserId: consumed.ownerUserId,
        actorUserId: req.user._id,
        actorRole: "contact",
        eventType: "INVITATION_DECLINED",
        targetInvitationId: consumed._id,
        outcome: "success",
        details: `${req.user.email} declined trusted contact invitation.`,
      });

      return res.status(200).json({
        success: true,
        message: "Invitation declined.",
        invitation: consumed.toSafeObject(),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function enrichContactsWithKeyStatus(contacts, ownerUserId) {
    const contactUserIds = contacts.map((c) => c.contactUserId);
    const [activeKeys, activeShareSet] = await Promise.all([
      RecipientPublicKey.find({
        userId: { $in: contactUserIds },
        status: "active",
      }),
      KeyShareSet.findOne({ ownerUserId, status: "active" }),
    ]);

    const keyByUserId = new Map(
      activeKeys.map((k) => [String(k.userId), k.toPublicDirectoryObject()])
    );
    const activeShareRefs = new Map(
      (activeShareSet?.participantRefs || []).map((ref) => [
        String(ref.trustedContactId),
        ref,
      ])
    );

    return contacts.map((contact) => {
      const safe = contact.toSafeObject();
      const pubKey = keyByUserId.get(safe.contactUserId) || null;
      const shareRef = activeShareRefs.get(safe.id) || null;

      return {
        ...safe,
        recipientKey: pubKey
          ? {
              hasActiveKey: true,
              keyFingerprint: pubKey.keyFingerprint,
              keyVersion: pubKey.keyVersion,
              keyAlgorithm: pubKey.keyAlgorithm,
              possessionVerifiedAt: pubKey.possessionVerifiedAt,
            }
          : {
              hasActiveKey: false,
              keyFingerprint: null,
              keyVersion: null,
              keyAlgorithm: null,
              possessionVerifiedAt: null,
            },
        activeShareAssignment: shareRef
          ? {
              shareSetId: String(activeShareSet._id),
              shareIndex: shareRef.shareIndex,
              recipientKeyVersion: shareRef.recipientKeyVersion,
            }
          : null,
      };
    });
  }

  async function listContacts(req, res, next) {
    try {
      const contacts = await TrustedContact.find({
        ownerUserId: req.user._id,
        status: "active",
      }).sort({ createdAt: -1 });

      const enriched = await enrichContactsWithKeyStatus(contacts, req.user._id);

      return res.status(200).json({
        success: true,
        contacts: enriched,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function getContactDetails(req, res, next) {
    try {
      const { contactId } = req.params;
      if (!isValidObjectId(contactId)) {
        return next(
          new AppError("Invalid contact identifier.", 400, {
            code: "INVALID_CONTACT_ID",
          })
        );
      }

      const contact = await TrustedContact.findOne({
        _id: contactId,
        ownerUserId: req.user._id,
        status: "active",
      });

      if (!contact) {
        return next(
          new AppError("Trusted contact not found.", 404, {
            code: "CONTACT_NOT_FOUND",
          })
        );
      }

      const [enriched] = await enrichContactsWithKeyStatus(
        [contact],
        req.user._id
      );

      return res.status(200).json({
        success: true,
        contact: enriched,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function updateContact(req, res, next) {
    try {
      const { contactId } = req.params;
      if (!isValidObjectId(contactId)) {
        return next(
          new AppError("Invalid contact identifier.", 400, {
            code: "INVALID_CONTACT_ID",
          })
        );
      }

      const contact = await TrustedContact.findOne({
        _id: contactId,
        ownerUserId: req.user._id,
        status: "active",
      });

      if (!contact) {
        return next(
          new AppError("Trusted contact not found.", 404, {
            code: "CONTACT_NOT_FOUND",
          })
        );
      }

      const previousRole = contact.role;
      const roleChanged =
        req.body.role !== undefined && req.body.role !== previousRole;
      const emergencyPrefChanged =
        req.body.receiveEmergencyNotifications !== undefined;

      if (req.body.displayName !== undefined) {
        contact.displayName = req.body.displayName.trim();
      }
      if (req.body.relationship !== undefined) {
        contact.relationship = req.body.relationship.trim();
      }
      if (req.body.personalNote !== undefined) {
        contact.personalNote = req.body.personalNote.trim();
      }
      if (roleChanged) {
        contact.role = req.body.role;
        contact.roleUpdatedAt = new Date();
        if (!emergencyPrefChanged) {
          contact.receiveEmergencyNotifications =
            req.body.role === "emergency_contact";
        }
      }
      if (emergencyPrefChanged) {
        contact.receiveEmergencyNotifications =
          req.body.receiveEmergencyNotifications;
      }

      await contact.save();

      let shareSetInvalidated = false;
      if (roleChanged && previousRole === "recovery_participant") {
        const invalidated = await invalidateActiveShareSet({
          ownerUserId: req.user._id,
          actorUserId: req.user._id,
          actorRole: "owner",
          targetContactId: contact._id,
          pullContactId: contact._id,
          onlyIfParticipantContactId: contact._id,
          reason: `Participant role for ${contact.displayName} changed from recovery_participant to ${contact.role}; regenerate shares.`,
        });
        shareSetInvalidated = Boolean(invalidated);
      }

      if (roleChanged) {
        await reevaluateActiveRequestsForOwner(req.user._id, {
          actorUserId: req.user._id,
          reason: `Trusted contact ${contact.displayName} role updated.`,
        });
      }

      await recordPhase5AuditEvent({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        eventType: "PERMISSION_CHANGED",
        targetContactId: contact._id,
        outcome: "success",
        details: roleChanged
          ? `Changed role for ${contact.contactEmail} from ${previousRole} to ${contact.role}.`
          : `Updated metadata for ${contact.contactEmail}.`,
      });

      const [enriched] = await enrichContactsWithKeyStatus(
        [contact],
        req.user._id
      );

      return res.status(200).json({
        success: true,
        message: shareSetInvalidated
          ? "Contact permissions updated. Existing share set invalidated and requires regeneration."
          : "Trusted contact updated.",
        contact: enriched,
        shareSetInvalidated,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function removeContact(req, res, next) {
    try {
      const { contactId } = req.params;
      if (!isValidObjectId(contactId)) {
        return next(
          new AppError("Invalid contact identifier.", 400, {
            code: "INVALID_CONTACT_ID",
          })
        );
      }

      const contact = await TrustedContact.findOne({
        _id: contactId,
        ownerUserId: req.user._id,
        status: "active",
      });

      if (!contact) {
        return next(
          new AppError("Trusted contact not found.", 404, {
            code: "CONTACT_NOT_FOUND",
          })
        );
      }

      contact.status = "removed";
      contact.removedAt = new Date();
      await contact.save();

      const invalidated = await invalidateActiveShareSet({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        targetContactId: contact._id,
        pullContactId: contact._id,
        onlyIfParticipantContactId: contact._id,
        reason: `Trusted contact ${contact.displayName} was removed; active share set invalidated.`,
      });

      await EmergencyAccessPolicy.updateOne(
        { ownerUserId: req.user._id },
        {
          $pull: {
            eligibleContactIds: contact._id,
            designatedVerifierContactIds: contact._id,
          },
        }
      );

      await reevaluateActiveRequestsForOwner(req.user._id, {
        actorUserId: req.user._id,
        reason: `Trusted contact ${contact.displayName} was removed.`,
      });

      await recordPhase5AuditEvent({
        ownerUserId: req.user._id,
        actorUserId: req.user._id,
        actorRole: "owner",
        eventType: "CONTACT_REMOVED",
        targetContactId: contact._id,
        outcome: "success",
        details: `Removed trusted contact ${contact.contactEmail}.`,
      });

      return res.status(200).json({
        success: true,
        message: invalidated
          ? "Trusted contact removed and dependent share set invalidated. Regenerate fresh Shamir shares."
          : "Trusted contact removed.",
        shareSetInvalidated: Boolean(invalidated),
      });
    } catch (error) {
      return next(error);
    }
  }

  async function listIncomingRelationships(req, res, next) {
    try {
      const now = new Date();
      const [links, pendingCount, activeShares] = await Promise.all([
        TrustedContact.find({
          contactUserId: req.user._id,
          status: "active",
        }).sort({ verifiedAt: -1 }),
        ContactInvitation.countDocuments({
          invitedEmail: req.user.email,
          status: "pending",
          expiresAt: { $gt: now },
        }),
        EncryptedKeyShare.find({
          recipientUserId: req.user._id,
          status: "active",
        }),
      ]);

      const ownerIds = links.map((l) => l.ownerUserId);
      const owners = await User.find({ _id: { $in: ownerIds } }).select(
        "name email"
      );
      const ownerMap = new Map(
        owners.map((u) => [String(u._id), { name: u.name, email: u.email }])
      );

      const shareByContactId = new Map(
        activeShares.map((s) => [String(s.trustedContactId), s])
      );

      const relationships = links.map((link) => {
        const owner = ownerMap.get(String(link.ownerUserId)) || {};
        const share = shareByContactId.get(String(link._id));
        const hasEligibleShare =
          link.role === "recovery_participant" && Boolean(share);

        return {
          id: String(link._id),
          ownerName: owner.name || "Estate Owner",
          ownerEmail: owner.email || "",
          role: link.role,
          receiveEmergencyNotifications: Boolean(
            link.receiveEmergencyNotifications === null ||
              link.receiveEmergencyNotifications === undefined
              ? link.role === "emergency_contact"
              : link.receiveEmergencyNotifications
          ),
          relationship: link.relationship,
          verifiedAt: link.verifiedAt,
          shareAssignment: hasEligibleShare
            ? {
                shareId: String(share._id),
                shareSetId: String(share.shareSetId),
                shareIndex: share.shareIndex,
                vaultKeyVersion: share.vaultKeyVersion,
                recipientKeyVersion: share.recipientKeyVersion,
                status: share.status,
              }
            : null,
        };
      });

      return res.status(200).json({
        success: true,
        pendingInvitationCount: pendingCount,
        relationships,
      });
    } catch (error) {
      return next(error);
    }
  }

  async function listAuditLogs(req, res, next) {
    try {
      const rawLimit = Number.parseInt(req.query?.limit, 10) || 25;
      const limit = Math.min(50, Math.max(1, rawLimit));

      const logs = await TrustedContactAuditLog.find({
        ownerUserId: req.user._id,
      })
        .sort({ createdAt: -1 })
        .limit(limit);

      return res.status(200).json({
        success: true,
        auditLogs: logs.map((entry) => entry.toSafeObject()),
      });
    } catch (error) {
      return next(error);
    }
  }

  return {
    createInvitation,
    listInvitations,
    resendInvitation,
    revokeInvitation,
    inspectInvitation,
    acceptInvitation,
    declineInvitation,
    listContacts,
    getContactDetails,
    updateContact,
    removeContact,
    listIncomingRelationships,
    listAuditLogs,
  };
}
