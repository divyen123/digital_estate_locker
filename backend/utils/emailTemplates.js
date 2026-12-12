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
