import argon2 from "argon2";

const ARGON2_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 65536, // 64 MiB
  timeCost: 3,
  parallelism: 1,
};

let dummyHashPromise = null;

/**
 * Hashes a password or OTP secret using Argon2id with a unique library-generated salt.
 *
 * @param {string} plainSecret
 * @returns {Promise<string>}
 */
export async function hashSecret(plainSecret) {
  return argon2.hash(plainSecret, ARGON2_OPTIONS);
}

/**
 * Verifies a plaintext password or OTP against an Argon2id hash.
 *
 * @param {string} storedHash
 * @param {string} plainSecret
 * @returns {Promise<boolean>}
 */
export async function verifySecret(storedHash, plainSecret) {
  if (!storedHash || typeof plainSecret !== "string") {
    return false;
  }
  try {
    return await argon2.verify(storedHash, plainSecret);
  } catch {
    return false;
  }
}

/**
 * Runs a dummy Argon2id verification when a login email does not exist,
 * mitigating timing-based account enumeration.
 *
 * @param {string} candidatePassword
 * @returns {Promise<void>}
 */
export async function verifyDummyPassword(candidatePassword) {
  if (!dummyHashPromise) {
    dummyHashPromise = hashSecret("DummyTimingMitigation#2026!");
  }
  const dummyHash = await dummyHashPromise;
  await verifySecret(dummyHash, candidatePassword || "fallback");
}
