/**
 * Extracts a concise, user-friendly browser/OS description from User-Agent
 * strictly for session/device audit display (never used as an auth factor).
 *
 * @param {string | undefined} rawUserAgent
 * @returns {{ deviceName: string, userAgent: string }}
 */
export function parseDeviceMetadata(rawUserAgent) {
  const userAgent =
    typeof rawUserAgent === "string" && rawUserAgent.trim()
      ? rawUserAgent.trim().slice(0, 300)
      : "Unknown client";

  let browser = "Browser";
  if (/Edg\//i.test(userAgent)) {
    browser = "Microsoft Edge";
  } else if (/OPR\/|Opera/i.test(userAgent)) {
    browser = "Opera";
  } else if (/Chrome\//i.test(userAgent) && !/Chromium/i.test(userAgent)) {
    browser = "Google Chrome";
  } else if (/Firefox\//i.test(userAgent)) {
    browser = "Mozilla Firefox";
  } else if (/Safari\//i.test(userAgent) && !/Chrome\//i.test(userAgent)) {
    browser = "Safari";
  } else if (/curl|PostmanRuntime|node|axios/i.test(userAgent)) {
    browser = "HTTP Client";
  }

  let os = "Unknown OS";
  if (/Windows NT/i.test(userAgent)) {
    os = "Windows";
  } else if (/Android/i.test(userAgent)) {
    os = "Android";
  } else if (/iPhone|iPad|iPod/i.test(userAgent)) {
    os = "iOS";
  } else if (/Mac OS X|Macintosh/i.test(userAgent)) {
    os = "macOS";
  } else if (/Linux/i.test(userAgent)) {
    os = "Linux";
  }

  return {
    deviceName: `${browser} on ${os}`.slice(0, 120),
    userAgent,
  };
}

/**
 * Normalizes the client IP address for session/device audit display.
 *
 * @param {import("express").Request} req
 * @returns {string}
 */
export function getClientIp(req) {
  const raw = req.ip || req.socket?.remoteAddress || "unknown";
  return String(raw).replace(/^::ffff:/, "").slice(0, 64);
}
