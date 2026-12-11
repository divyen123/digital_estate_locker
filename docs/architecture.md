# System Architecture — Digital Estate Planner (Phase 1)

> **Status Notice:** This document describes both the **Phase 1 implemented foundation** and the **planned architecture** for future phases. Only the Phase 1 foundation is currently implemented in code.

## 1. High-Level Overview

**Digital Estate Planner** is structured as a decoupled JavaScript monorepo containing a React Single Page Application (`frontend/`) and a Node.js/Express REST API (`backend/`) backed by MongoDB (`Mongoose`).

```text
+-----------------------------------+        HTTPS / REST (JSON)        +-----------------------------------+
|          Frontend (SPA)           |  -------------------------------> |          Backend (API)            |
|  React 19 + Vite + Tailwind CSS   |    CORS restricted to origin      |   Node.js + Express + Helmet      |
|  React Router DOM + Axios         | <-------------------------------  |   Morgan + Centralized Errors     |
+-----------------------------------+        VITE_API_URL (/api)        +-----------------+-----------------+
                                                                                          |
                                                                                          | Mongoose ODM
                                                                                          v
                                                                        +-----------------------------------+
                                                                        |         MongoDB Database          |
                                                                        |   Configured via MONGODB_URI      |
                                                                        +-----------------------------------+
```

## 2. Monorepo Structure

```text
digital_estate_locker/ (Digital Estate Planner root)
├── frontend/                 # React + Vite SPA
│   ├── public/               # Static assets served verbatim
│   ├── src/
│   │   ├── assets/           # Bundled media & graphic assets (Phase 2+)
│   │   ├── components/       # Reusable UI building blocks (Navbar, Footer, Status, Cards)
│   │   ├── layouts/          # Page layout wrappers (MainLayout)
│   │   ├── pages/            # Route-level pages (Landing, Login/Register/Dashboard placeholders)
│   │   ├── routes/           # Client-side route table (React Router DOM)
│   │   ├── services/         # Axios HTTP client and API service modules
│   │   ├── hooks/            # Reusable React hooks (useApiHealth)
│   │   ├── context/          # React context providers (planned for Phase 2 auth/session)
│   │   ├── utils/            # Frontend helpers (planned for Phase 2+)
│   │   ├── App.jsx           # Root application component
│   │   ├── main.jsx          # React DOM entry point
│   │   └── index.css         # Global styles, theme tokens, Tailwind CSS
│   ├── .env.example          # Frontend environment variable template
│   ├── package.json
│   └── vite.config.js
│
├── backend/                  # Express.js API server
│   ├── config/               # Environment & MongoDB connection management (db.js)
│   ├── controllers/          # Request/response handlers (healthController.js)
│   ├── middleware/           # Cross-cutting middleware (notFound.js, errorHandler.js)
│   ├── models/               # Mongoose schemas (planned for Phase 2+)
│   ├── routes/               # Express route definitions (healthRoutes.js)
│   ├── services/             # Domain/business logic & crypto services (planned for Phase 2+)
│   ├── utils/                # Shared backend utilities (planned for Phase 2+)
│   ├── jobs/                 # Background schedulers e.g., Dead-Man's Switch (planned later)
│   ├── app.js                # Express app configuration & middleware pipeline
│   ├── server.js             # HTTP server bootstrap, DB connect & graceful shutdown
│   ├── .env.example          # Backend environment variable template
│   └── package.json
│
├── docs/                     # Architecture, schema, and security design docs
├── .gitignore
├── package.json              # Root orchestration scripts (concurrently)
└── README.md
```

> **Note on root directory naming:** The workspace root (`digital_estate_locker/`) acts as the monorepo project root so that `npm run dev` executes directly from the repository root.

## 3. Frontend Architecture (`frontend/`)

- **Build & Runtime:** Vite with ES Modules (`"type": "module"`).
- **Routing (`src/routes/AppRoutes.jsx`):** Uses `react-router-dom` with routes for:
  - `/` — Landing Page (project overview, differentiators, how-it-works, live API connectivity widget)
  - `/login` — Login UI Placeholder (no authentication implemented in Phase 1)
  - `/register` — Register UI Placeholder (no registration implemented in Phase 1)
  - `/dashboard` — Vault Dashboard UI Placeholder (no data/vault operations implemented in Phase 1)
  - `*` — Fallback Not Found page
- **Styling (`src/index.css`):** Tailwind CSS combined with semantic CSS custom properties (`color-scheme: dark`, dark navy/charcoal surfaces, emerald accents, accessible contrast, and `prefers-reduced-motion` support).
- **API Communication (`src/services/api.js`, `src/services/healthService.js`):**
  - A centralized Axios client configured with `baseURL: import.meta.env.VITE_API_URL || "http://localhost:5000"` and JSON headers.
  - Exposes `getApiHealth()` (`GET /api/health`) and `getDatabaseHealth()` (`GET /api/health/database`).
  - Only `VITE_*` variables are readable in the browser bundle; backend secrets never cross into `frontend/`.

## 4. Backend Architecture (`backend/`)

- **Runtime:** Node.js with ES Modules (`"type": "module"`).
- **Separation of `app.js` and `server.js`:**
  - `app.js` constructs and configures the Express application (security headers via `helmet`, origin-restricted `cors` using `FRONTEND_URL`, HTTP request logging via `morgan` in development, `express.json()` body parsing, route mounting, `notFound` 404 handler, and centralized `errorHandler`). Keeping `app.js` separate from `server.js` makes future unit/integration testing clean.
  - `server.js` loads `.env` via `dotenv`, initiates MongoDB connectivity through `config/db.js`, starts the HTTP server on `PORT`, and handles `SIGINT` / `SIGTERM` / `unhandledRejection` for graceful shutdown.
- **Database Layer (`config/db.js`):**
  - Uses `mongoose.connect(process.env.MONGODB_URI)` without hardcoded credentials.
  - Logs connection host and state clearly; handles connection failures cleanly and provides a helper (`getDatabaseStatus()`) backed by `mongoose.connection.readyState` for `GET /api/health/database`.
  - If `MONGODB_URI` is not configured or MongoDB is unreachable, `/api/health/database` returns HTTP `503 Service Unavailable` with explicit status details instead of faking success.

## 5. Phase 1 API Contract

| Method | Path | Purpose | Status Codes |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Verifies API process availability | `200 OK` |
| `GET` | `/api/health/database` | Reports real-time MongoDB connection status | `200 OK` (connected) / `503 Service Unavailable` (disconnected) |

## 6. Planned Future Phases (Not Yet Implemented)

- **Phase 2+ Authentication & App Lock:** User accounts, Argon2id hashing, server-side sessions, WebAuthn/Passkeys, and 6-digit PIN App Lock.
- **Encrypted Vault & Subscriptions:** Client/server-assisted AES-256-GCM encrypted asset storage and digital account/subscription inventory.
- **Trusted Contacts & Shamir's Secret Sharing:** Threshold key splitting (`KeyShares`) across trusted contacts.
- **Dead-Man's Switch & Emergency Recovery:** Scheduled `CheckIns` job runner (`backend/jobs/`), multi-party emergency verification (`EmergencyCases`), and lost-device recovery workflows.
