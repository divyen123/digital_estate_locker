import "./config/env.js";
import http from "node:http";
import app from "./app.js";
import { connectDatabase, disconnectDatabase } from "./config/db.js";

const PORT = Number(process.env.PORT) || 5000;
const NODE_ENV = process.env.NODE_ENV || "development";

let server;
let isShuttingDown = false;

/**
 * Gracefully shuts down the HTTP server and closes the MongoDB connection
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
    if (server) {
      await new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      console.log("[Server] HTTP server closed");
    }

    await disconnectDatabase();
    process.exit(exitCode);
  } catch (error) {
    console.error(`[Server] Error during shutdown: ${error.message}`);
    process.exit(1);
  }
}

async function startServer() {
  const dbStatus = await connectDatabase();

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
