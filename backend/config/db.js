import mongoose from "mongoose";

let isListenersRegistered = false;

/**
 * Registers Mongoose connection lifecycle listeners once so runtime
 * disconnects and errors are logged clearly without duplicate handlers.
 */
function registerConnectionListeners() {
  if (isListenersRegistered) {
    return;
  }

  mongoose.connection.on("connected", () => {
    const { host, name } = mongoose.connection;
    console.log(`[MongoDB] Connected to database "${name}" at ${host}`);
  });

  mongoose.connection.on("disconnected", () => {
    console.warn("[MongoDB] Connection disconnected");
  });

  mongoose.connection.on("error", (error) => {
    console.error(`[MongoDB] Connection error: ${error.message}`);
  });

  isListenersRegistered = true;
}

/**
 * Establishes a MongoDB connection using MONGODB_URI from environment variables.
 * Never hardcodes credentials; returns connection outcome for startup reporting.
 *
 * @returns {Promise<{ connected: boolean, reason?: string }>}
 */
export async function connectDatabase() {
  const mongoUri = process.env.MONGODB_URI?.trim();

  if (!mongoUri) {
    console.warn(
      "[MongoDB] MONGODB_URI is not configured in backend/.env. Starting API without a database connection."
    );
    return {
      connected: false,
      reason: "MONGODB_URI environment variable is missing",
    };
  }

  registerConnectionListeners();

  try {
    await mongoose.connect(mongoUri, {
      serverSelectionTimeoutMS: 5000,
    });
    return { connected: true };
  } catch (error) {
    console.error(`[MongoDB] Initial connection failed: ${error.message}`);
    return {
      connected: false,
      reason: error.message,
    };
  }
}

/**
 * Closes the active Mongoose connection gracefully during server shutdown.
 *
 * @returns {Promise<void>}
 */
export async function disconnectDatabase() {
  if (mongoose.connection.readyState !== 0) {
    await mongoose.connection.close();
    console.log("[MongoDB] Connection closed cleanly");
  }
}

/**
 * Reports whether Mongoose currently holds an active database connection.
 * readyState === 1 indicates an established connection.
 *
 * @returns {{ connected: boolean, readyState: number }}
 */
export function getDatabaseStatus() {
  const readyState = mongoose.connection.readyState;
  return {
    connected: readyState === 1,
    readyState,
  };
}
