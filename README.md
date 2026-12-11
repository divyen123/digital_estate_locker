# Digital Estate Planner

> **Your Digital Life. Protected Beyond Tomorrow.**

Digital Estate Planner is a security-first digital estate management platform designed to help individuals organize critical digital assets and prepare controlled emergency access for trusted contacts during mobile device loss, long-term incapacitation, unexpected death, or inability to manage vital accounts.

---

## Current Status: Phase 1 (Project Initialization & Architecture)

Phase 1 establishes the monorepo foundation, React + Vite + Tailwind CSS frontend shell, Express + MongoDB backend API, health check integration, and architectural documentation.

**Not yet implemented (scheduled for future phases):**
- User registration, login, Argon2id hashing, sessions, WebAuthn/passkeys, and 6-digit PIN App Lock
- AES-256-GCM encrypted vault storage
- Trusted-contact invitations and Shamir's Secret Sharing (`t-of-n`)
- Dead-Man's Switch check-in scheduler and emergency verification workflows

---

## Monorepo Structure

```text
digital_estate_locker/
├── frontend/        # React + Vite + Tailwind CSS + Axios + React Router DOM
├── backend/         # Node.js + Express + Mongoose + Helmet + CORS + Morgan
├── docs/            # Architecture, planned schema, and security design docs
├── .gitignore
├── package.json     # Root development scripts via concurrently
└── README.md
```

---

## Prerequisites

- **Node.js** (v20+ recommended; verified on v24.12.0)
- **npm** (v10+)
- **MongoDB** (local instance or MongoDB Atlas connection string)

---

## Environment Configuration

Create `.env` files from the provided templates (never commit `.env` files):

1. **Backend (`backend/.env`):** copy `backend/.env.example`
   ```env
   PORT=5000
   NODE_ENV=development
   MONGODB_URI=mongodb://127.0.0.1:27017/digital_estate_planner
   FRONTEND_URL=http://localhost:5173
   ```

2. **Frontend (`frontend/.env`):** copy `frontend/.env.example`
   ```env
   VITE_API_URL=http://localhost:5000
   ```

---

## Installation & Running

Install dependencies across root, frontend, and backend:

```bash
npm run install:all
```

Start both frontend and backend concurrently from the root directory:

```bash
npm run dev
```

Or run each service separately:

```bash
npm run dev:frontend
npm run dev:backend
```

Default local URLs:
- **Frontend:** `http://localhost:5173`
- **Backend API:** `http://localhost:5000`

---

## Initial API Endpoints (Phase 1)

- `GET /api/health` — Returns `{ "success": true, "message": "Digital Estate Planner API is running" }`
- `GET /api/health/database` — Returns `{ "success": true, "database": "connected" }` (`200`) or HTTP `503` when disconnected

---

## Documentation

- [System Architecture](docs/architecture.md)
- [Planned Database Schema](docs/database-schema.md)
- [Security Design](docs/security-design.md)
