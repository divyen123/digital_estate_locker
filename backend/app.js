import cors from "cors";
import express from "express";
import helmet from "helmet";
import morgan from "morgan";
import { errorHandler } from "./middleware/errorHandler.js";
import { notFound } from "./middleware/notFound.js";
import healthRoutes from "./routes/healthRoutes.js";

const app = express();

function getAllowedOrigins() {
  return (process.env.FRONTEND_URL || "http://localhost:5173")
    .split(",")
    .map((origin) => origin.trim().replace(/\/$/, ""))
    .filter(Boolean);
}

// Security headers and origin-restricted CORS
app.use(helmet());
app.use(
  cors({
    origin(origin, callback) {
      // Allow requests without an Origin header (e.g., CLI health probes, server tools)
      if (!origin) {
        return callback(null, true);
      }

      const normalizedOrigin = origin.replace(/\/$/, "");
      if (getAllowedOrigins().includes(normalizedOrigin)) {
        return callback(null, true);
      }

      const corsError = new Error(`Origin ${origin} is not allowed by CORS`);
      corsError.statusCode = 403;
      return callback(corsError);
    },
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);

// Development request logging
if (process.env.NODE_ENV === "development") {
  app.use(morgan("dev"));
}

// Parse incoming JSON payloads with an explicit body size limit
app.use(express.json({ limit: "1mb" }));

// Phase 1 routes
app.use("/api/health", healthRoutes);

// 404 fallback and centralized error handler
app.use(notFound);
app.use(errorHandler);

export default app;
