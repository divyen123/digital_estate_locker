import dotenv from "dotenv";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Always load backend/.env regardless of the working directory used to launch Node
dotenv.config({ path: path.resolve(__dirname, "../.env") });
