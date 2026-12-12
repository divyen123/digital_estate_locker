import crypto from "node:crypto";
import mongoose from "mongoose";

const SESSIONS_COLLECTION = "sessions";

function getSessionsCollection() {
  if (mongoose.connection.readyState !== 1 || !mongoose.connection.db) {
    return null;
  }
  return mongoose.connection.db.collection(SESSIONS_COLLECTION);
}

/**
 * Ensures secondary index exists on session.userId for fast session lookup
 * and password-reset invalidation.
 */
export async function ensureSessionIndexes() {
  const collection = getSessionsCollection();
  if (!collection) {
    return;
  }
  await collection.createIndex({ "session.userId": 1, expires: 1 });
  await collection.createIndex(
    { "session.userId": 1, "session.sessionPublicId": 1 },
    { sparse: true }
  );
}

/**
 * Regenerates the Express session ID to prevent session fixation and binds
 * authenticated metadata to the server-side MongoDB session record.
 *
 * @param {import("express").Request} req
 * @param {import("../models/User.js").default} user
 * @param {{ deviceName: string, userAgent: string, ipAddress: string }} metadata
 * @returns {Promise<void>}
 */
export async function establishAuthenticatedSession(req, user, metadata) {
  await new Promise((resolve, reject) => {
    req.session.regenerate((err) => {
      if (err) return reject(err);
      return resolve();
    });
  });

  const now = Date.now();
  req.session.userId = String(user._id);
  req.session.sessionPublicId = crypto.randomUUID();
  req.session.authenticatedAt = now;
  req.session.createdAt = now;
  req.session.lastActivityAt = now;
  req.session.deviceName = metadata.deviceName;
  req.session.userAgent = metadata.userAgent;
  req.session.ipAddress = metadata.ipAddress;
  req.session.trustedDeviceId = metadata.trustedDeviceId || null;

  await new Promise((resolve, reject) => {
    req.session.save((err) => {
      if (err) return reject(err);
      return resolve();
    });
  });
}

/**
 * Destroys the active server-side session and clears the session cookie.
 *
 * @param {import("express").Request} req
 * @param {import("express").Response} res
 * @param {{ cookieNames: { session: string }, baseCookieOptions: object }} securityConfig
 * @returns {Promise<void>}
 */
export async function destroySessionAndClearCookie(req, res, securityConfig) {
  if (req.session) {
    await new Promise((resolve, reject) => {
      req.session.destroy((err) => {
        if (err) return reject(err);
        return resolve();
      });
    });
  }

  res.clearCookie(
    securityConfig.cookieNames.session,
    securityConfig.baseCookieOptions
  );
}

/**
 * Returns non-sensitive metadata for all active, unexpired sessions belonging to a user.
 * Never exposes the raw session ID (_id) or session cookie payload.
 *
 * @param {string} userId
 * @param {string} currentSessionId
 */
export async function listActiveUserSessions(userId, currentSessionId) {
  const collection = getSessionsCollection();
  if (!collection) {
    return [];
  }

  const now = new Date();
  const docs = await collection
    .find({
      "session.userId": String(userId),
      expires: { $gt: now },
    })
    .sort({ "session.lastActivityAt": -1 })
    .toArray();

  return docs
    .filter((doc) => doc.session?.sessionPublicId)
    .map((doc) => ({
      id: doc.session.sessionPublicId,
      deviceName: doc.session.deviceName || "Unknown browser",
      userAgent: doc.session.userAgent || "Unknown client",
      ipAddress: doc.session.ipAddress || "unknown",
      createdAt: doc.session.createdAt
        ? new Date(doc.session.createdAt).toISOString()
        : null,
      lastActivityAt: doc.session.lastActivityAt
        ? new Date(doc.session.lastActivityAt).toISOString()
        : null,
      expiresAt: doc.expires ? new Date(doc.expires).toISOString() : null,
      isCurrent: doc._id === currentSessionId,
    }));
}

/**
 * Revokes a single session owned by userId identified by its public UUID.
 *
 * @param {string} userId
 * @param {string} sessionPublicId
 * @param {string} currentSessionId
 * @returns {Promise<{ deletedCount: number, revokedCurrent: boolean }>}
 */
export async function revokeUserSession(
  userId,
  sessionPublicId,
  currentSessionId
) {
  const collection = getSessionsCollection();
  if (!collection) {
    return { deletedCount: 0, revokedCurrent: false };
  }

  const target = await collection.findOne({
    "session.userId": String(userId),
    "session.sessionPublicId": sessionPublicId,
  });

  if (!target) {
    return { deletedCount: 0, revokedCurrent: false };
  }

  const result = await collection.deleteOne({
    _id: target._id,
    "session.userId": String(userId),
  });

  return {
    deletedCount: result.deletedCount || 0,
    deletedSessionId: result.deletedCount ? target._id : null,
    revokedCurrent: target._id === currentSessionId,
  };
}

/**
 * Revokes all sessions bound to a specific trusted device ID (excluding an optional current session).
 * Returns the raw Mongo session IDs so associated AppUnlockGrants can be revoked atomically.
 *
 * @param {string} userId
 * @param {string} trustedDeviceId
 * @param {string | undefined} excludeSessionId
 * @returns {Promise<string[]>}
 */
export async function revokeSessionsByTrustedDevice(
  userId,
  trustedDeviceId,
  excludeSessionId
) {
  const collection = getSessionsCollection();
  if (!collection || !userId || !trustedDeviceId) {
    return [];
  }

  const filter = {
    "session.userId": String(userId),
    "session.trustedDeviceId": String(trustedDeviceId),
  };
  if (excludeSessionId) {
    filter._id = { $ne: excludeSessionId };
  }

  const matching = await collection
    .find(filter, { projection: { _id: 1 } })
    .toArray();
  if (matching.length === 0) {
    return [];
  }

  const ids = matching.map((doc) => doc._id);
  await collection.deleteMany({
    _id: { $in: ids },
    "session.userId": String(userId),
  });

  return ids;
}

/**
 * Revokes every server-side session belonging to userId.
 *
 * @param {string} userId
 * @returns {Promise<number>}
 */
export async function revokeAllUserSessions(userId) {
  const collection = getSessionsCollection();
  if (!collection) {
    return 0;
  }

  const result = await collection.deleteMany({
    "session.userId": String(userId),
  });
  return result.deletedCount || 0;
}
