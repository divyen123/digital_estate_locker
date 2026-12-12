import nodemailer from "nodemailer";
import { getPrimaryFrontendUrl } from "../config/security.js";
import { AppError } from "../utils/AppError.js";
import {
  buildDeviceOtpEmail,
  buildInvitationDecisionEmail,
  buildPasswordChangedEmail,
  buildPasswordResetEmail,
  buildTrustedContactInvitationEmail,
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
