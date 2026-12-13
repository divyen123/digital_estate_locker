import nodemailer from "nodemailer";
import { getPrimaryFrontendUrl } from "../config/security.js";
import { AppError } from "../utils/AppError.js";
import {
  buildContactEmergencyReviewEmail,
  buildContactReviewCancelledEmail,
  buildDeviceOtpEmail,
  buildEmergencyAccessRequestedContactEmail,
  buildEmergencyAccessRequestedOwnerEmail,
  buildEmergencyRecoveryAuthorizedEmail,
  buildEmergencyRequestTerminalEmail,
  buildEmergencyVerificationUpdatedEmail,
  buildEmergencyWaitingStartedEmail,
  buildGracePeriodReminderEmail,
  buildInvitationDecisionEmail,
  buildMissedCheckInEmail,
  buildOwnerEmergencyReviewEmail,
  buildPasswordChangedEmail,
  buildPasswordResetEmail,
  buildTrustedContactInvitationEmail,
  buildUpcomingCheckInEmail,
  buildVerificationEmail,
} from "../utils/emailTemplates.js";

function isLoopbackHost(host) {
  return ["127.0.0.1", "localhost", "::1"].includes(
    String(host || "").trim().toLowerCase()
  );
}

/**
 * Checks whether required SMTP environment variables are configured.
 * External SMTP servers and production always require SMTP_USER and SMTP_PASS.
 *
 * @returns {{ configured: boolean, missing: string[] }}
 */
export function checkEmailConfiguration() {
  const host = process.env.SMTP_HOST?.trim();
  const port = Number(process.env.SMTP_PORT);
  const user = process.env.SMTP_USER?.trim();
  const pass = process.env.SMTP_PASS;
  const from = process.env.EMAIL_FROM?.trim();

  const missing = [];
  if (!host) missing.push("SMTP_HOST");
  if (!Number.isFinite(port) || port <= 0) missing.push("SMTP_PORT");
  if (!from) missing.push("EMAIL_FROM");

  const requiresAuth =
    process.env.NODE_ENV === "production" || (host && !isLoopbackHost(host));
  if (requiresAuth) {
    if (!user) missing.push("SMTP_USER");
    if (!pass) missing.push("SMTP_PASS");
  }

  return {
    configured: missing.length === 0,
    missing,
  };
}

/**
 * Builds a fresh Nodemailer transporter from current environment settings.
 */
function createSmtpTransporter() {
  const status = checkEmailConfiguration();
  if (!status.configured) {
    const devDetail =
      process.env.NODE_ENV === "development"
        ? ` Missing: ${status.missing.join(", ")}.`
        : "";
    throw new AppError(
      `Email delivery service is not configured.${devDetail}`,
      503,
      { code: "EMAIL_NOT_CONFIGURED" }
    );
  }

  const host = process.env.SMTP_HOST.trim();
  const port = Number(process.env.SMTP_PORT);
  const secure =
    String(process.env.SMTP_SECURE || "").toLowerCase() === "true" ||
    port === 465;
  const user = process.env.SMTP_USER?.trim();
  const pass = process.env.SMTP_PASS;

  const transportConfig = {
    host,
    port,
    secure,
    connectionTimeout: 8000,
    greetingTimeout: 8000,
    socketTimeout: 10000,
  };

  if (user && pass) {
    transportConfig.auth = { user, pass };
  } else if (isLoopbackHost(host)) {
    // Support local SMTP testing relays without TLS certificates
    transportConfig.tls = { rejectUnauthorized: false };
  }

  return nodemailer.createTransport(transportConfig);
}

async function sendMail({ to, subject, text, html }) {
  const transporter = createSmtpTransporter();
  const from = process.env.EMAIL_FROM.trim();

  try {
    await transporter.sendMail({
      from,
      to,
      subject,
      text,
      html,
    });
  } catch (error) {
    if (error instanceof AppError) {
      throw error;
    }
    throw new AppError(
      "Unable to deliver security email at this time. Please check SMTP configuration.",
      502,
      { code: "EMAIL_DELIVERY_FAILED" }
    );
  }
}

export async function sendVerificationEmail({ to, name, token }) {
  const frontendUrl = getPrimaryFrontendUrl();
  const verifyUrl = `${frontendUrl}/verify-email?token=${encodeURIComponent(token)}`;
  const content = buildVerificationEmail({ name, verifyUrl });
  await sendMail({ to, ...content });
}

export async function sendDeviceOtpEmail({
  to,
  name,
  otp,
  deviceName,
  ipAddress,
}) {
  const content = buildDeviceOtpEmail({ name, otp, deviceName, ipAddress });
  await sendMail({ to, ...content });
}

export async function sendPasswordResetEmail({ to, name, token }) {
  const frontendUrl = getPrimaryFrontendUrl();
  const resetUrl = `${frontendUrl}/reset-password?token=${encodeURIComponent(token)}`;
  const content = buildPasswordResetEmail({ name, resetUrl });
  await sendMail({ to, ...content });
}

export async function sendPasswordChangedNotification({
  to,
  name,
  deviceName,
  ipAddress,
}) {
  const content = buildPasswordChangedEmail({ name, deviceName, ipAddress });
  await sendMail({ to, ...content });
}

export async function sendTrustedContactInvitationEmail({
  to,
  contactName,
  ownerName,
  role,
  relationship,
  personalNote,
  token,
}) {
  const frontendUrl = getPrimaryFrontendUrl();
  const inviteUrl = `${frontendUrl}/invitations/respond?token=${encodeURIComponent(token)}`;
  const content = buildTrustedContactInvitationEmail({
    contactName,
    ownerName,
    role,
    relationship,
    personalNote,
    inviteUrl,
  });
  await sendMail({ to, ...content });
}

export async function sendInvitationDecisionNotification({
  to,
  ownerName,
  contactName,
  decision,
  role,
}) {
  const content = buildInvitationDecisionEmail({
    ownerName,
    contactName,
    decision,
    role,
  });
  await sendMail({ to, ...content });
}

export async function sendUpcomingCheckInReminderEmail({
  to,
  ownerName,
  dueAt,
  daysBefore,
}) {
  const frontendUrl = getPrimaryFrontendUrl();
  const checkInUrl = `${frontendUrl}/dead-mans-switch`;
  const dueAtIso = new Date(dueAt).toISOString().replace(".000Z", "Z");
  const content = buildUpcomingCheckInEmail({
    ownerName,
    dueAtIso,
    daysBefore,
    checkInUrl,
  });
  await sendMail({ to, ...content });
}

export async function sendMissedCheckInNoticeEmail({
  to,
  ownerName,
  missedAt,
  graceEndsAt,
  gracePeriodDays,
}) {
  const frontendUrl = getPrimaryFrontendUrl();
  const checkInUrl = `${frontendUrl}/dead-mans-switch`;
  const content = buildMissedCheckInEmail({
    ownerName,
    missedAtIso: new Date(missedAt).toISOString().replace(".000Z", "Z"),
    graceEndsAtIso: new Date(graceEndsAt).toISOString().replace(".000Z", "Z"),
    gracePeriodDays,
    checkInUrl,
  });
  await sendMail({ to, ...content });
}

export async function sendGracePeriodReminderEmail({
  to,
  ownerName,
  graceEndsAt,
}) {
  const frontendUrl = getPrimaryFrontendUrl();
  const checkInUrl = `${frontendUrl}/dead-mans-switch`;
  const content = buildGracePeriodReminderEmail({
    ownerName,
    graceEndsAtIso: new Date(graceEndsAt).toISOString().replace(".000Z", "Z"),
    checkInUrl,
  });
  await sendMail({ to, ...content });
}

export async function sendOwnerEmergencyReviewNoticeEmail({
  to,
  ownerName,
  initiatedAt,
  notifiedCount,
  reviewId,
}) {
  const frontendUrl = getPrimaryFrontendUrl();
  const reviewUrl = `${frontendUrl}/emergency-review/${encodeURIComponent(String(reviewId))}`;
  const content = buildOwnerEmergencyReviewEmail({
    ownerName,
    initiatedAtIso: new Date(initiatedAt).toISOString().replace(".000Z", "Z"),
    notifiedCount,
    reviewUrl,
  });
  await sendMail({ to, ...content });
}

export async function sendContactEmergencyReviewNoticeEmail({
  to,
  contactName,
  ownerName,
  initiatedAt,
  reviewId,
}) {
  const frontendUrl = getPrimaryFrontendUrl();
  const reviewUrl = `${frontendUrl}/emergency-review/${encodeURIComponent(String(reviewId))}`;
  const content = buildContactEmergencyReviewEmail({
    contactName,
    ownerName,
    initiatedAtIso: new Date(initiatedAt).toISOString().replace(".000Z", "Z"),
    reviewUrl,
  });
  await sendMail({ to, ...content });
}

export async function sendContactReviewCancelledNoticeEmail({
  to,
  contactName,
  ownerName,
  cancelledAt,
  reviewId,
}) {
  const frontendUrl = getPrimaryFrontendUrl();
  const reviewUrl = `${frontendUrl}/emergency-review/${encodeURIComponent(String(reviewId))}`;
  const content = buildContactReviewCancelledEmail({
    contactName,
    ownerName,
    cancelledAtIso: new Date(cancelledAt).toISOString().replace(".000Z", "Z"),
    reviewUrl,
  });
  await sendMail({ to, ...content });
}

export async function sendEmergencyAccessRequestedOwnerEmail({
  to,
  ownerName,
  requesterName,
  claimedEmergencyType,
  requestId,
}) {
  const frontendUrl = getPrimaryFrontendUrl();
  const requestUrl = `${frontendUrl}/emergency-access/requests/${encodeURIComponent(String(requestId))}`;
  const content = buildEmergencyAccessRequestedOwnerEmail({
    ownerName,
    requesterName,
    claimedEmergencyType,
    requestUrl,
  });
  await sendMail({ to, ...content });
}

export async function sendEmergencyAccessRequestedContactEmail({
  to,
  contactName,
  ownerName,
  requesterName,
  claimedEmergencyType,
  requestId,
}) {
  const frontendUrl = getPrimaryFrontendUrl();
  const requestUrl = `${frontendUrl}/emergency-access/requests/${encodeURIComponent(String(requestId))}`;
  const content = buildEmergencyAccessRequestedContactEmail({
    contactName,
    ownerName,
    requesterName,
    claimedEmergencyType,
    requestUrl,
  });
  await sendMail({ to, ...content });
}

export async function sendEmergencyVerificationUpdatedEmail({
  to,
  recipientName,
  ownerName,
  outcome,
  requestId,
}) {
  const frontendUrl = getPrimaryFrontendUrl();
  const requestUrl = `${frontendUrl}/emergency-access/requests/${encodeURIComponent(String(requestId))}`;
  const content = buildEmergencyVerificationUpdatedEmail({
    recipientName,
    ownerName,
    outcome,
    requestUrl,
  });
  await sendMail({ to, ...content });
}

export async function sendEmergencyWaitingStartedEmail({
  to,
  recipientName,
  ownerName,
  isOwner,
  waitingEndsAt,
  requestId,
}) {
  const frontendUrl = getPrimaryFrontendUrl();
  const requestUrl = `${frontendUrl}/emergency-access/requests/${encodeURIComponent(String(requestId))}`;
  const content = buildEmergencyWaitingStartedEmail({
    recipientName,
    ownerName,
    isOwner,
    waitingEndsAtIso: new Date(waitingEndsAt).toISOString().replace(".000Z", "Z"),
    requestUrl,
  });
  await sendMail({ to, ...content });
}

export async function sendEmergencyRecoveryAuthorizedEmail({
  to,
  recipientName,
  ownerName,
  isOwner,
  requestId,
}) {
  const frontendUrl = getPrimaryFrontendUrl();
  const requestUrl = `${frontendUrl}/emergency-access/requests/${encodeURIComponent(String(requestId))}`;
  const content = buildEmergencyRecoveryAuthorizedEmail({
    recipientName,
    ownerName,
    isOwner,
    requestUrl,
  });
  await sendMail({ to, ...content });
}

export async function sendEmergencyRequestTerminalEmail({
  to,
  recipientName,
  ownerName,
  actionType,
  actedAt,
  requestId,
}) {
  const frontendUrl = getPrimaryFrontendUrl();
  const requestUrl = `${frontendUrl}/emergency-access/requests/${encodeURIComponent(String(requestId))}`;
  const content = buildEmergencyRequestTerminalEmail({
    recipientName,
    ownerName,
    actionType,
    actedAtIso: new Date(actedAt).toISOString().replace(".000Z", "Z"),
    requestUrl,
  });
  await sendMail({ to, ...content });
}
