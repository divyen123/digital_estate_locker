import TrustedDevice from "../models/TrustedDevice.js";
import { generateSecureToken, hashToken } from "../utils/crypto.js";

/**
 * Checks whether a raw cookie token maps to an active, unrevoked, unexpired
 * TrustedDevice record belonging to the specified user.
 *
 * @param {string} userId
 * @param {string | undefined} rawDeviceToken
 * @returns {Promise<import("../models/TrustedDevice.js").default | null>}
 */
export async function findValidTrustedDevice(userId, rawDeviceToken) {
  if (!userId || !rawDeviceToken || typeof rawDeviceToken !== "string") {
    return null;
  }

  const deviceTokenHash = hashToken(rawDeviceToken);
  const now = new Date();

  const device = await TrustedDevice.findOne({
    userId,
    deviceTokenHash,
    revokedAt: null,
    expiresAt: { $gt: now },
  });

  return device;
}

/**
 * Creates a high-entropy trusted-device credential, storing only its hash in MongoDB.
 *
 * @param {{ userId: string, deviceName: string, userAgent: string, ipAddress: string, maxAgeMs: number }} params
 * @returns {Promise<{ rawToken: string, device: object }>}
 */
export async function createTrustedDevice({
  userId,
  deviceName,
  userAgent,
  ipAddress,
  maxAgeMs,
}) {
  const rawToken = generateSecureToken(32);
  const deviceTokenHash = hashToken(rawToken);
  const expiresAt = new Date(Date.now() + maxAgeMs);

  const device = await TrustedDevice.create({
    userId,
    deviceTokenHash,
    deviceName,
    userAgent,
    ipAddress,
    lastUsedAt: new Date(),
    expiresAt,
  });

  return { rawToken, device };
}

/**
 * Lists active trusted devices owned by userId with current-browser marker.
 *
 * @param {string} userId
 * @param {string | undefined} currentRawToken
 */
export async function listTrustedDevicesForUser(userId, currentRawToken) {
  const now = new Date();
  const currentHash = currentRawToken ? hashToken(currentRawToken) : null;

  const devices = await TrustedDevice.find({
    userId,
    revokedAt: null,
    expiresAt: { $gt: now },
  })
    .select("+deviceTokenHash")
    .sort({ lastUsedAt: -1 });

  return devices.map((device) => ({
    id: String(device._id),
    deviceName: device.deviceName,
    userAgent: device.userAgent,
    ipAddress: device.ipAddress,
    lastUsedAt: device.lastUsedAt,
    expiresAt: device.expiresAt,
    createdAt: device.createdAt,
    isCurrent: Boolean(currentHash && device.deviceTokenHash === currentHash),
  }));
}

/**
 * Revokes a single trusted device belonging to userId.
 *
 * @param {string} userId
 * @param {string} deviceId
 * @param {string | undefined} currentRawToken
 * @returns {Promise<{ revoked: boolean, revokedCurrent: boolean }>}
 */
export async function revokeTrustedDeviceById(
  userId,
  deviceId,
  currentRawToken
) {
  const currentHash = currentRawToken ? hashToken(currentRawToken) : null;

  const device = await TrustedDevice.findOne({
    _id: deviceId,
    userId,
    revokedAt: null,
  }).select("+deviceTokenHash");

  if (!device) {
    return { revoked: false, revokedCurrent: false };
  }

  const revokedCurrent = Boolean(
    currentHash && device.deviceTokenHash === currentHash
  );
  device.revokedAt = new Date();
  await device.save();

  return { revoked: true, revokedCurrent };
}

/**
 * Revokes all trusted devices for a user (used after password reset).
 *
 * @param {string} userId
 * @returns {Promise<number>}
 */
export async function revokeAllTrustedDevicesForUser(userId) {
  const result = await TrustedDevice.updateMany(
    { userId, revokedAt: null },
    { $set: { revokedAt: new Date() } }
  );
  return result.modifiedCount || 0;
}
