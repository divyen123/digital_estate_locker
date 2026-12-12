import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { AppError } from "../utils/AppError.js";

const STORAGE_KEY_REGEX = /^[0-9a-f]{24}\/[0-9a-f]{32}\.enc$/i;

/**
 * Private local ciphertext storage adapter isolating randomized object files from
 * public static routes and rejecting any path-traversal attempts.
 * Designed around an object-key contract so S3/GCS private storage can swap in cleanly.
 *
 * @param {string} baseDir
 */
export function createLocalVaultStorage(baseDir) {
  const resolvedBaseDir = path.resolve(baseDir);

  function resolveSafePath(storageKey) {
    if (typeof storageKey !== "string" || !STORAGE_KEY_REGEX.test(storageKey)) {
      throw new AppError("Invalid storage reference.", 400, {
        code: "INVALID_STORAGE_KEY",
      });
    }

    const candidate = path.resolve(resolvedBaseDir, storageKey);
    if (!candidate.startsWith(`${resolvedBaseDir}${path.sep}`)) {
      throw new AppError("Forbidden storage path.", 403, {
        code: "INVALID_STORAGE_PATH",
      });
    }

    return candidate;
  }

  function createStorageKey(userId) {
    const normalizedUser = String(userId);
    if (!/^[0-9a-f]{24}$/i.test(normalizedUser)) {
      throw new AppError("Invalid owner identifier for file storage.", 400, {
        code: "INVALID_OWNER_ID",
      });
    }
    const randomId = crypto.randomBytes(16).toString("hex");
    return `${normalizedUser}/${randomId}.enc`;
  }

  async function saveEncryptedObject({ storageKey, ciphertextBuffer }) {
    const targetPath = resolveSafePath(storageKey);
    await fs.mkdir(path.dirname(targetPath), { recursive: true, mode: 0o700 });
    await fs.writeFile(targetPath, ciphertextBuffer, { mode: 0o600 });
    return { size: ciphertextBuffer.length };
  }

  async function readEncryptedObject({ storageKey }) {
    const targetPath = resolveSafePath(storageKey);
    try {
      return await fs.readFile(targetPath);
    } catch (error) {
      if (error?.code === "ENOENT") {
        throw new AppError("Encrypted document payload not found.", 404, {
          code: "FILE_NOT_FOUND",
        });
      }
      throw error;
    }
  }

  async function deleteEncryptedObject({ storageKey }) {
    if (!storageKey) {
      return;
    }
    const targetPath = resolveSafePath(storageKey);
    try {
      await fs.unlink(targetPath);
    } catch (error) {
      if (error?.code !== "ENOENT") {
        throw error;
      }
    }
  }

  return {
    createStorageKey,
    saveEncryptedObject,
    readEncryptedObject,
    deleteEncryptedObject,
  };
}
