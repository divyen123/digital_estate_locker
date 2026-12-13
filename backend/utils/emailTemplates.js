function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function wrapEmailLayout(title, bodyHtml) {
  return `
    <div style="font-family: 'Segoe UI', Arial, sans-serif; background:#070b14; color:#f1f5f9; padding:32px 16px;">
      <div style="max-width:560px; margin:0 auto; background:#111a2b; border:1px solid #25344d; border-radius:14px; padding:28px;">
        <p style="margin:0 0 12px; font-size:12px; font-weight:700; letter-spacing:0.08em; text-transform:uppercase; color:#34d399;">
          Digital Estate Planner
        </p>
        <h1 style="margin:0 0 16px; font-size:20px; color:#f1f5f9;">${escapeHtml(title)}</h1>
        ${bodyHtml}
        <hr style="border:none; border-top:1px solid #25344d; margin:24px 0;" />
        <p style="margin:0; font-size:12px; color:#8b9db8;">
          If you did not request this action, secure your account immediately. Never share verification links or one-time codes with anyone.
        </p>
      </div>
    </div>
  `;
}

export function buildVerificationEmail({ name, verifyUrl }) {
  const safeName = escapeHtml(name);
  const safeUrl = escapeHtml(verifyUrl);

  return {
    subject: "Verify your Digital Estate Planner email address",
    text: `Hello ${name},\n\nConfirm your email address by visiting the link below (valid for 24 hours):\n${verifyUrl}\n\nIf you did not create an account, you can ignore this message.`,
    html: wrapEmailLayout(
      "Verify Your Email Address",
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeName}, please confirm your email address to activate your Digital Estate Planner account. This verification link expires in 24 hours.
        </p>
        <p style="margin:20px 0;">
          <a href="${safeUrl}" style="display:inline-block; background:#10b981; color:#04150f; text-decoration:none; font-weight:700; padding:12px 20px; border-radius:10px; font-size:14px;">
            Verify Email Address
          </a>
        </p>
        <p style="margin:0; font-size:12px; color:#8b9db8; word-break:break-all;">
          Or copy this link into your browser: ${safeUrl}
        </p>
      `
    ),
  };
}

export function buildDeviceOtpEmail({ name, otp, deviceName, ipAddress }) {
  const safeName = escapeHtml(name);
  const safeOtp = escapeHtml(otp);
  const safeDevice = escapeHtml(deviceName);
  const safeIp = escapeHtml(ipAddress);

  return {
    subject: "New device sign-in verification code — Digital Estate Planner",
    text: `Hello ${name},\n\nA sign-in attempt was detected from an unrecognized device (${deviceName}, IP: ${ipAddress}).\n\nYour 6-digit verification code is: ${otp}\n\nThis code expires in 5 minutes. If this was not you, reset your password immediately.`,
    html: wrapEmailLayout(
      "Confirm Unrecognized Device Sign-In",
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeName}, we detected a sign-in attempt from an unrecognized browser or device:
        </p>
        <div style="background:#0d1422; border:1px solid #25344d; border-radius:10px; padding:12px 14px; margin-bottom:16px; font-size:13px; color:#a8b8cf;">
          <div><strong>Device:</strong> ${safeDevice}</div>
          <div><strong>IP Address:</strong> ${safeIp}</div>
        </div>
        <p style="margin:0 0 10px; font-size:14px; color:#a8b8cf;">Enter this 6-digit code to verify your sign-in (expires in 5 minutes):</p>
        <div style="background:#0d1422; border:1px solid #34d399; border-radius:10px; padding:14px; text-align:center; font-family:monospace; font-size:28px; font-weight:700; letter-spacing:0.28em; color:#34d399;">
          ${safeOtp}
        </div>
      `
    ),
  };
}

export function buildPasswordResetEmail({ name, resetUrl }) {
  const safeName = escapeHtml(name);
  const safeUrl = escapeHtml(resetUrl);

  return {
    subject: "Reset your Digital Estate Planner password",
    text: `Hello ${name},\n\nReset your password using the link below (valid for 30 minutes):\n${resetUrl}\n\nIf you did not request a password reset, you can safely ignore this email.`,
    html: wrapEmailLayout(
      "Password Reset Request",
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeName}, we received a request to reset your Digital Estate Planner password. This single-use link expires in 30 minutes.
        </p>
        <p style="margin:20px 0;">
          <a href="${safeUrl}" style="display:inline-block; background:#10b981; color:#04150f; text-decoration:none; font-weight:700; padding:12px 20px; border-radius:10px; font-size:14px;">
            Reset Password
          </a>
        </p>
        <p style="margin:0; font-size:12px; color:#8b9db8; word-break:break-all;">
          Or copy this link into your browser: ${safeUrl}
        </p>
      `
    ),
  };
}

export function buildPasswordChangedEmail({ name, deviceName, ipAddress }) {
  const safeName = escapeHtml(name);
  const safeDevice = escapeHtml(deviceName);
  const safeIp = escapeHtml(ipAddress);

  return {
    subject: "Security Notice: Your Digital Estate Planner password was changed",
    text: `Hello ${name},\n\nYour password was recently changed from ${deviceName} (IP: ${ipAddress}). All active sessions and trusted devices have been revoked.\n\nIf you did not authorize this change, initiate account recovery immediately.`,
    html: wrapEmailLayout(
      "Your Password Was Changed",
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeName}, your Digital Estate Planner password was successfully updated. As a security safeguard, all previous sessions and trusted-device credentials have been revoked.
        </p>
        <div style="background:#0d1422; border:1px solid #25344d; border-radius:10px; padding:12px 14px; font-size:13px; color:#a8b8cf;">
          <div><strong>Client:</strong> ${safeDevice}</div>
          <div><strong>IP Address:</strong> ${safeIp}</div>
        </div>
      `
    ),
  };
}

const ROLE_DISPLAY_LABELS = {
  trusted_contact: "Trusted Contact",
  recovery_participant: "Recovery Participant",
  emergency_contact: "Emergency Contact",
};

export function buildTrustedContactInvitationEmail({
  contactName,
  ownerName,
  role,
  relationship,
  personalNote,
  inviteUrl,
}) {
  const safeContactName = escapeHtml(contactName);
  const safeOwnerName = escapeHtml(ownerName);
  const safeRole = escapeHtml(ROLE_DISPLAY_LABELS[role] || "Trusted Contact");
  const safeRelationship = relationship ? escapeHtml(relationship) : "";
  const safeNote = personalNote ? escapeHtml(personalNote) : "";
  const safeUrl = escapeHtml(inviteUrl);

  return {
    subject: `${ownerName} invited you as a ${ROLE_DISPLAY_LABELS[role] || "Trusted Contact"} — Digital Estate Planner`,
    text: `Hello ${contactName},\n\n${ownerName} has invited you to be designated as a ${ROLE_DISPLAY_LABELS[role] || "Trusted Contact"} on Digital Estate Planner.\n\nTo review and respond, sign in with your invited email account and open:\n${inviteUrl}\n\nThis single-use invitation link expires in 7 days. Accepting does not grant immediate access to vault assets.`,
    html: wrapEmailLayout(
      "Trusted Contact Invitation",
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeContactName}, <strong>${safeOwnerName}</strong> has invited you to serve as a designated contact on Digital Estate Planner.
        </p>
        <div style="background:#0d1422; border:1px solid #25344d; border-radius:10px; padding:12px 14px; margin-bottom:16px; font-size:13px; color:#a8b8cf;">
          <div><strong>Assigned Role:</strong> ${safeRole}</div>
          ${safeRelationship ? `<div><strong>Relationship:</strong> ${safeRelationship}</div>` : ""}
          ${safeNote ? `<div style="margin-top:6px;"><strong>Note:</strong> ${safeNote}</div>` : ""}
        </div>
        <p style="margin:20px 0;">
          <a href="${safeUrl}" style="display:inline-block; background:#10b981; color:#04150f; text-decoration:none; font-weight:700; padding:12px 20px; border-radius:10px; font-size:14px;">
            Review &amp; Respond to Invitation
          </a>
        </p>
        <p style="margin:0; font-size:12px; color:#8b9db8; word-break:break-all;">
          Sign in with your invited email address before accepting. Direct link: ${safeUrl}
        </p>
      `
    ),
  };
}

export function buildInvitationDecisionEmail({
  ownerName,
  contactName,
  decision,
  role,
}) {
  const safeOwnerName = escapeHtml(ownerName);
  const safeContactName = escapeHtml(contactName);
  const verb = decision === "accepted" ? "accepted" : "declined";
  const safeRole = escapeHtml(ROLE_DISPLAY_LABELS[role] || "Trusted Contact");

  return {
    subject: `Trusted contact invitation ${verb}: ${contactName} — Digital Estate Planner`,
    text: `Hello ${ownerName},\n\n${contactName} has ${verb} your Digital Estate Planner trusted contact invitation (${ROLE_DISPLAY_LABELS[role] || "Trusted Contact"}).\n\nSign in to your Trusted Contacts dashboard to review your configuration.`,
    html: wrapEmailLayout(
      `Invitation ${decision === "accepted" ? "Accepted" : "Declined"}`,
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeOwnerName}, <strong>${safeContactName}</strong> has <strong>${verb}</strong> your invitation to serve as a <strong>${safeRole}</strong>.
        </p>
        <p style="margin:0; font-size:13px; color:#8b9db8;">
          Open your Trusted Contacts dashboard to review verified contacts and recovery threshold readiness.
        </p>
      `
    ),
  };
}

export function buildUpcomingCheckInEmail({
  ownerName,
  dueAtIso,
  daysBefore,
  checkInUrl,
}) {
  const safeName = escapeHtml(ownerName);
  const safeDue = escapeHtml(dueAtIso);
  const safeUrl = escapeHtml(checkInUrl);
  const timingCopy =
    daysBefore === 0
      ? "today"
      : daysBefore === 1
        ? "in 1 day"
        : `in ${daysBefore} days`;

  return {
    subject: `Dead-Man's Switch check-in due ${timingCopy} — Digital Estate Planner`,
    text: `Hello ${ownerName},\n\nYour scheduled Digital Estate Planner safety check-in is due ${timingCopy} (${dueAtIso} UTC).\n\nConfirm your status here:\n${checkInUrl}\n\nNo vault data or key shares are included in this reminder.`,
    html: wrapEmailLayout(
      "Scheduled Safety Check-In Reminder",
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeName}, your scheduled Digital Estate Planner Dead-Man&apos;s Switch check-in is due <strong>${escapeHtml(timingCopy)}</strong> (<strong>${safeDue} UTC</strong>).
        </p>
        <p style="margin:20px 0;">
          <a href="${safeUrl}" style="display:inline-block; background:#10b981; color:#04150f; text-decoration:none; font-weight:700; padding:12px 20px; border-radius:10px; font-size:14px;">
            I&apos;m Safe &ndash; Check In Now
          </a>
        </p>
        <p style="margin:0; font-size:12px; color:#8b9db8;">
          If a scheduled check-in passes without response, your configured grace period starts before any emergency review notifications are sent.
        </p>
      `
    ),
  };
}

export function buildMissedCheckInEmail({
  ownerName,
  missedAtIso,
  graceEndsAtIso,
  gracePeriodDays,
  checkInUrl,
}) {
  const safeName = escapeHtml(ownerName);
  const safeUrl = escapeHtml(checkInUrl);

  return {
    subject:
      "Action needed: Missed safety check-in (Grace period active) — Digital Estate Planner",
    text: `Hello ${ownerName},\n\nYour scheduled Dead-Man's Switch check-in (${missedAtIso} UTC) was missed. Your ${gracePeriodDays}-day grace period is now active until ${graceEndsAtIso} UTC.\n\nConfirm your status or cancel anytime:\n${checkInUrl}`,
    html: wrapEmailLayout(
      "Missed Check-In — Grace Period Active",
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeName}, your scheduled safety check-in at <strong>${escapeHtml(missedAtIso)} UTC</strong> was not completed. Your <strong>${gracePeriodDays}-day</strong> grace period is active until <strong>${escapeHtml(graceEndsAtIso)} UTC</strong>.
        </p>
        <p style="margin:20px 0;">
          <a href="${safeUrl}" style="display:inline-block; background:#10b981; color:#04150f; text-decoration:none; font-weight:700; padding:12px 20px; border-radius:10px; font-size:14px;">
            Confirm I&apos;m Safe &amp; Reset Schedule
          </a>
        </p>
        <p style="margin:0; font-size:12px; color:#8b9db8;">
          No vault secrets or Shamir shares are released during a missed check-in or grace period.
        </p>
      `
    ),
  };
}

export function buildGracePeriodReminderEmail({
  ownerName,
  graceEndsAtIso,
  checkInUrl,
}) {
  const safeName = escapeHtml(ownerName);
  const safeUrl = escapeHtml(checkInUrl);

  return {
    subject:
      "Grace period reminder: Confirm your Digital Estate status — Digital Estate Planner",
    text: `Hello ${ownerName},\n\nYour Dead-Man's Switch grace period remains active and expires at ${graceEndsAtIso} UTC. Sign in to check in or cancel before emergency-review notifications are sent:\n${checkInUrl}`,
    html: wrapEmailLayout(
      "Grace Period Check-In Reminder",
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeName}, your grace period expires at <strong>${escapeHtml(graceEndsAtIso)} UTC</strong>. Check in now or cancel to keep emergency review inactive.
        </p>
        <p style="margin:20px 0;">
          <a href="${safeUrl}" style="display:inline-block; background:#10b981; color:#04150f; text-decoration:none; font-weight:700; padding:12px 20px; border-radius:10px; font-size:14px;">
            Check In Now
          </a>
        </p>
      `
    ),
  };
}

export function buildOwnerEmergencyReviewEmail({
  ownerName,
  initiatedAtIso,
  notifiedCount,
  reviewUrl,
}) {
  const safeName = escapeHtml(ownerName);
  const safeUrl = escapeHtml(reviewUrl);

  return {
    subject:
      "Emergency review initiated — Digital Estate Planner (Cancel anytime)",
    text: `Hello ${ownerName},\n\nYour Dead-Man's Switch grace period expired at ${initiatedAtIso} UTC and an emergency review has been initiated (${notifiedCount} eligible trusted contact(s) notified).\n\nYour vault remains sealed and no keys or shares were released. Sign in to cancel immediately:\n${reviewUrl}`,
    html: wrapEmailLayout(
      "Emergency Review Initiated",
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeName}, your grace period expired without a check-in at <strong>${escapeHtml(initiatedAtIso)} UTC</strong>. An emergency review case is now active (${notifiedCount} eligible contact(s) notified).
        </p>
        <p style="margin:0 0 14px; font-size:13px; color:#8b9db8;">
          Your encrypted vault, Vault Master Key, and Shamir shares remain sealed and unreleased. Sign in to confirm your status and cancel this review immediately.
        </p>
        <p style="margin:20px 0;">
          <a href="${safeUrl}" style="display:inline-block; background:#10b981; color:#04150f; text-decoration:none; font-weight:700; padding:12px 20px; border-radius:10px; font-size:14px;">
            Review &amp; Cancel Emergency Process
          </a>
        </p>
      `
    ),
  };
}

export function buildContactEmergencyReviewEmail({
  contactName,
  ownerName,
  initiatedAtIso,
  reviewUrl,
}) {
  const safeContact = escapeHtml(contactName);
  const safeOwner = escapeHtml(ownerName);
  const safeUrl = escapeHtml(reviewUrl);

  return {
    subject: `Emergency review notification for ${ownerName} — Digital Estate Planner`,
    text: `Hello ${contactName},\n\n${ownerName}'s scheduled Digital Estate Planner Dead-Man's Switch check-in and grace period expired without response (${initiatedAtIso} UTC), initiating an emergency review.\n\nImportant: This notification does NOT grant access to vault assets, credentials, documents, or Shamir key shares.\n\nSign in with your verified account to view instructions and acknowledge:\n${reviewUrl}`,
    html: wrapEmailLayout(
      "Trusted Contact Emergency Review Notice",
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeContact}, <strong>${safeOwner}</strong> missed a scheduled Digital Estate Planner check-in and did not confirm during the grace period (${escapeHtml(initiatedAtIso)} UTC). You are designated to receive this emergency review alert.
        </p>
        <div style="background:#0d1422; border:1px solid #25344d; border-radius:10px; padding:12px 14px; margin-bottom:16px; font-size:13px; color:#a8b8cf;">
          This notice grants <strong>no access</strong> to encrypted vault assets, passwords, documents, or Shamir key shares.
        </div>
        <p style="margin:20px 0;">
          <a href="${safeUrl}" style="display:inline-block; background:#10b981; color:#04150f; text-decoration:none; font-weight:700; padding:12px 20px; border-radius:10px; font-size:14px;">
            Sign In to Acknowledge Emergency Review
          </a>
        </p>
      `
    ),
  };
}

export function buildContactReviewCancelledEmail({
  contactName,
  ownerName,
  cancelledAtIso,
  reviewUrl,
}) {
  const safeContact = escapeHtml(contactName);
  const safeOwner = escapeHtml(ownerName);
  const safeUrl = escapeHtml(reviewUrl);

  return {
    subject: `Emergency review cancelled by ${ownerName} — Digital Estate Planner`,
    text: `Hello ${contactName},\n\n${ownerName} has confirmed their status and cancelled the active Digital Estate Planner emergency review (${cancelledAtIso} UTC). No further action is required.\n\nStatus link:\n${reviewUrl}`,
    html: wrapEmailLayout(
      "Emergency Review Cancelled by Owner",
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeContact}, <strong>${safeOwner}</strong> confirmed their safety status and cancelled the emergency review on <strong>${escapeHtml(cancelledAtIso)} UTC</strong>. No further action is required.
        </p>
        <p style="margin:0; font-size:12px; color:#8b9db8;">
          View status history: <a href="${safeUrl}" style="color:#34d399;">${safeUrl}</a>
        </p>
      `
    ),
  };
}

export function buildEmergencyAccessRequestedOwnerEmail({
  ownerName,
  requesterName,
  claimedEmergencyType,
  requestUrl,
}) {
  const safeOwner = escapeHtml(ownerName);
  const safeRequester = escapeHtml(requesterName);
  const safeType = escapeHtml(claimedEmergencyType);
  const safeUrl = escapeHtml(requestUrl);

  return {
    subject:
      "Urgent: Emergency access request submitted — Digital Estate Planner",
    text: `Hello ${ownerName},\n\n${requesterName} submitted a "${claimedEmergencyType}" emergency access request for your Digital Estate Planner account.\n\nNo vault keys, Shamir shares, or assets have been released. Independent verification, quorum approvals, and your waiting period are required before any access.\n\nIf you are safe or do not authorize this request, sign in immediately to cancel or dispute it:\n${requestUrl}`,
    html: wrapEmailLayout(
      "Emergency Access Request Initiated",
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeOwner}, <strong>${safeRequester}</strong> submitted an emergency access request citing <strong>${safeType}</strong>.
        </p>
        <div style="background:#0d1422; border:1px solid #25344d; border-radius:10px; padding:12px 14px; margin-bottom:16px; font-size:13px; color:#a8b8cf;">
          No vault contents, encryption keys, or Shamir shares have been released. Independent verification, multi-party approvals, and your configured waiting period remain enforced.
        </div>
        <p style="margin:20px 0;">
          <a href="${safeUrl}" style="display:inline-block; background:#10b981; color:#04150f; text-decoration:none; font-weight:700; padding:12px 20px; border-radius:10px; font-size:14px;">
            Review, Dispute, or Cancel Request
          </a>
        </p>
      `
    ),
  };
}

export function buildEmergencyAccessRequestedContactEmail({
  contactName,
  ownerName,
  requesterName,
  claimedEmergencyType,
  requestUrl,
}) {
  const safeContact = escapeHtml(contactName);
  const safeOwner = escapeHtml(ownerName);
  const safeRequester = escapeHtml(requesterName);
  const safeType = escapeHtml(claimedEmergencyType);
  const safeUrl = escapeHtml(requestUrl);

  return {
    subject: `Emergency access review requested for ${ownerName} — Digital Estate Planner`,
    text: `Hello ${contactName},\n\n${requesterName} initiated a "${claimedEmergencyType}" emergency access request for ${ownerName}'s estate.\n\nSign in with your verified account to review verification details, submit an independent decision, or flag suspicious activity:\n${requestUrl}`,
    html: wrapEmailLayout(
      "Emergency Access Request Requires Review",
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeContact}, <strong>${safeRequester}</strong> submitted an emergency access request (<strong>${safeType}</strong>) for <strong>${safeOwner}</strong>.
        </p>
        <p style="margin:20px 0;">
          <a href="${safeUrl}" style="display:inline-block; background:#10b981; color:#04150f; text-decoration:none; font-weight:700; padding:12px 20px; border-radius:10px; font-size:14px;">
            Inspect &amp; Respond in Digital Estate Planner
          </a>
        </p>
      `
    ),
  };
}

export function buildEmergencyVerificationUpdatedEmail({
  recipientName,
  ownerName,
  outcome,
  requestUrl,
}) {
  const safeRecipient = escapeHtml(recipientName);
  const safeOwner = escapeHtml(ownerName);
  const safeOutcome = escapeHtml(outcome);
  const safeUrl = escapeHtml(requestUrl);

  return {
    subject: `Emergency access verification ${outcome} for ${ownerName} — Digital Estate Planner`,
    text: `Hello ${recipientName},\n\nIndependent verification for ${ownerName}'s emergency access request was recorded with outcome: ${outcome}.\n\nView request status:\n${requestUrl}`,
    html: wrapEmailLayout(
      "Independent Verification Recorded",
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeRecipient}, independent manual verification for <strong>${safeOwner}</strong>&apos;s emergency access request has outcome: <strong>${safeOutcome}</strong>.
        </p>
        <p style="margin:20px 0;">
          <a href="${safeUrl}" style="display:inline-block; background:#10b981; color:#04150f; text-decoration:none; font-weight:700; padding:12px 20px; border-radius:10px; font-size:14px;">
            View Request Status
          </a>
        </p>
      `
    ),
  };
}

export function buildEmergencyWaitingStartedEmail({
  recipientName,
  ownerName,
  isOwner,
  waitingEndsAtIso,
  requestUrl,
}) {
  const safeRecipient = escapeHtml(recipientName);
  const safeOwner = escapeHtml(ownerName);
  const safeEnds = escapeHtml(waitingEndsAtIso);
  const safeUrl = escapeHtml(requestUrl);

  return {
    subject: isOwner
      ? "Action required: Emergency access waiting period active — Digital Estate Planner"
      : `Emergency access waiting period started for ${ownerName} — Digital Estate Planner`,
    text: isOwner
      ? `Hello ${recipientName},\n\nAn emergency access request for your account completed independent verification and multi-party approval. A waiting period is now active until ${waitingEndsAtIso} UTC.\n\nNo vault keys or shares are released during the waiting period. Sign in immediately to cancel or dispute if unauthorized:\n${requestUrl}`
      : `Hello ${recipientName},\n\nThe emergency access request for ${ownerName} has entered its mandatory waiting period ending ${waitingEndsAtIso} UTC. If you suspect suspicious activity, sign in to flag/dispute:\n${requestUrl}`,
    html: wrapEmailLayout(
      "Emergency Waiting Period Started",
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeRecipient}, ${
            isOwner
              ? "an emergency access request on your estate passed verification and multi-party quorum and entered the waiting period."
              : `the emergency access request for <strong>${safeOwner}</strong> passed verification and quorum and entered the waiting period.`
          } Waiting period ends at <strong>${safeEnds} UTC</strong>.
        </p>
        <p style="margin:20px 0;">
          <a href="${safeUrl}" style="display:inline-block; background:#10b981; color:#04150f; text-decoration:none; font-weight:700; padding:12px 20px; border-radius:10px; font-size:14px;">
            ${isOwner ? "Cancel or Dispute Request" : "Inspect Waiting Period"}
          </a>
        </p>
      `
    ),
  };
}

export function buildEmergencyRecoveryAuthorizedEmail({
  recipientName,
  ownerName,
  isOwner,
  requestUrl,
}) {
  const safeRecipient = escapeHtml(recipientName);
  const safeOwner = escapeHtml(ownerName);
  const safeUrl = escapeHtml(requestUrl);

  return {
    subject: isOwner
      ? "Notice: Emergency access waiting period completed — Digital Estate Planner"
      : `Emergency recovery authorized for ${ownerName} — Digital Estate Planner`,
    text: `Hello ${recipientName},\n\nAll prerequisites and waiting period elapsed for ${ownerName}'s emergency access request. No Shamir shares or secrets are included in this email.\n\nOpen the application cleanly to proceed or dispute:\n${requestUrl}`,
    html: wrapEmailLayout(
      "Emergency Recovery Prerequisites Completed",
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeRecipient}, verification, approval quorum, and waiting period have completed for <strong>${safeOwner}</strong>&apos;s emergency access request. No key shares or vault contents are transmitted via email.
        </p>
        <p style="margin:20px 0;">
          <a href="${safeUrl}" style="display:inline-block; background:#10b981; color:#04150f; text-decoration:none; font-weight:700; padding:12px 20px; border-radius:10px; font-size:14px;">
            Open Emergency Access Case
          </a>
        </p>
      `
    ),
  };
}

export function buildEmergencyRequestTerminalEmail({
  recipientName,
  ownerName,
  actionType,
  actedAtIso,
  requestUrl,
}) {
  const safeRecipient = escapeHtml(recipientName);
  const safeOwner = escapeHtml(ownerName);
  const label = actionType === "disputed" ? "Disputed / Flagged" : "Cancelled";
  const safeUrl = escapeHtml(requestUrl);

  return {
    subject: `Emergency access request ${actionType} for ${ownerName} — Digital Estate Planner`,
    text: `Hello ${recipientName},\n\nThe emergency access request for ${ownerName} has been marked as ${label} on ${actedAtIso} UTC. Any pending recovery authorization has been halted.\n\nStatus link:\n${requestUrl}`,
    html: wrapEmailLayout(
      `Emergency Access Request ${label}`,
      `
        <p style="margin:0 0 14px; font-size:14px; line-height:1.6; color:#a8b8cf;">
          Hello ${safeRecipient}, the emergency access request for <strong>${safeOwner}</strong> was marked <strong>${escapeHtml(label)}</strong> on <strong>${escapeHtml(actedAtIso)} UTC</strong>. Recovery authorization is halted.
        </p>
        <p style="margin:0; font-size:12px; color:#8b9db8;">
          View audit history: <a href="${safeUrl}" style="color:#34d399;">${safeUrl}</a>
        </p>
      `
    ),
  };
}
