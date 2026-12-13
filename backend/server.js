import "./config/env.js";
import http from "node:http";
import MongoStore from "connect-mongo";
import mongoose from "mongoose";
import { createApp } from "./app.js";
import { connectDatabase, disconnectDatabase } from "./config/db.js";
import { getSecurityConfig } from "./config/security.js";
import { startDeadMansSwitchScheduler } from "./jobs/deadMansSwitchScheduler.js";
import EmergencyAssetKeyGrant from "./models/EmergencyAssetKeyGrant.js";
import KeyShareSet from "./models/KeyShareSet.js";
import { ensureSessionIndexes } from "./services/sessionService.js";

const PORT = Number(process.env.PORT) || 5000;
const NODE_ENV = process.env.NODE_ENV || "development";

let server;
let sessionStore = null;
let deadMansSwitchScheduler = null;
let isShuttingDown = false;

/**
 * Gracefully shuts down the HTTP server, session store, and MongoDB connection
 * on termination signals or fatal runtime errors.
 *
 * @param {string} signal
 * @param {number} exitCode
 */
async function shutdown(signal, exitCode = 0) {
  if (isShuttingDown) {
    return;
  }
  isShuttingDown = true;

  console.log(`\n[Server] Received ${signal}. Starting graceful shutdown...`);

  try {
    if (deadMansSwitchScheduler) {
      deadMansSwitchScheduler.stop();
      deadMansSwitchScheduler = null;
    }

    if (server) {
      server.closeIdleConnections?.();
      await new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      console.log("[Server] HTTP server closed");
    }

    if (sessionStore && typeof sessionStore.close === "function") {
      await sessionStore.close();
    }

    await disconnectDatabase();
    process.exit(exitCode);
  } catch (error) {
    console.error(`[Server] Error during shutdown: ${error.message}`);
    process.exit(1);
  }
}

async function startServer() {
  const securityConfig = getSecurityConfig();
  const dbStatus = await connectDatabase();

  if (dbStatus.connected) {
    await Promise.all([
      ensureSessionIndexes(),
      KeyShareSet.syncIndexes().catch(() => {}),
      EmergencyAssetKeyGrant.syncIndexes().catch(() => {}),
    ]);
    sessionStore = MongoStore.create({
      client: mongoose.connection.getClient(),
      collectionName: "sessions",
      stringify: false,
      ttl: Math.floor(securityConfig.sessionMaxAge / 1000),
      touchAfter: 60,
    });
    deadMansSwitchScheduler = startDeadMansSwitchScheduler({
      intervalMs: securityConfig.deadMansSwitchPollIntervalMs,
    });
  } else {
    console.warn(
      "[Server] Starting without MongoStore; authentication endpoints will return 503 until MongoDB connects."
    );
  }

  const app = createApp({ sessionStore });
  server = http.createServer(app);

  server.listen(PORT, () => {
    console.log(
      `[Server] Digital Estate Planner API running in ${NODE_ENV} mode on http://localhost:${PORT}`
    );
    console.log(
      `[Server] MongoDB status: ${dbStatus.connected ? "connected" : `disconnected (${dbStatus.reason})`}`
    );
  });

  server.on("error", (error) => {
    console.error(`[Server] HTTP server failed: ${error.message}`);
    shutdown("SERVER_ERROR", 1);
  });
}

process.on("SIGINT", () => shutdown("SIGINT", 0));
process.on("SIGTERM", () => shutdown("SIGTERM", 0));
process.on("unhandledRejection", (reason) => {
  console.error("[Server] Unhandled Promise Rejection:", reason);
  shutdown("UNHANDLED_REJECTION", 1);
});

startServer();
